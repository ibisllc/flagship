import Foundation
import CryptoKit

/// Enrolment v3 (docs/architecture-v2/pq-suites.md §34.4-§34.5 R2, §31.5) over a QR pipe v3 channel (`QrPipeV3`,
/// channel `enrol`). Port of packages/protocol/src/enrolmentV3.ts: the request, the single-use §27.4 challenge and proof
/// (transcript = the channel's T), the result D builds (a fresh receipt, one `flagship/enrol-secret/v1` seal per
/// secret the secret-by-permission matrix allows, D's signed delivery statement) and the new device's acceptance of it,
/// plus the stored form that keeps a copy bound to its authenticated result. Vectors:
/// packages/protocol/test-vectors/enrolment-v3/ (EnrolmentV3VectorTests).
public enum EnrolmentV3 {
    public static let tagSecret = "flagship/enrol-secret/v1"
    public static let tagDelivery = "flagship/enrol-delivery/v1"
    public static let maxHops = 256
    /// §34.4 step 5 secret names, sorted.
    public static let secretNames = ["directory-key", "household-key", "srk", "thread-seed-root", "umk", "vault-root", "visitor-root", "wallet"]
    /// §26.3.1: the purpose sub-roots, each `HKDF-Expand(HKDF-Extract(32 zero bytes, SRK), info, 32)`.
    public static let subRootInfo: [String: String] = [
        "directory-key": "flagship/directory-key/v1", "household-key": "flagship/household-key/v2",
        "thread-seed-root": "flagship/thread-seed-root/v1", "vault-root": "flagship/vault-root/v1", "visitor-root": "flagship/visitor-root/v1",
    ]
    static let usePermission: [String: String] = [
        "directory-key": "use:directory", "household-key": "use:household", "thread-seed-root": "use:calls",
        "vault-root": "use:vault", "visitor-root": "use:apps", "wallet": "wallet",
    ]
    static let useKinds: Set<String> = ["phone", "browser", "key-surface"]

    public struct Request {
        public let message: JSONValue
        public let record: CredentialRecord
        public let requested: [String]
        public let label: String
        public var credId: String { record.credIdHex }
        public var recordHash: String { record.recordHashHex }
    }

    /// What D keeps between the challenge and the result (never sent). Single use (§27.4 step 4): the first proof
    /// checked against it consumes it (the KEM secrets are erased); `verified` gates `result`, which runs once.
    public final class ChallengeSecret {
        public let accountId: String
        public let challenge: String
        public let credId: String
        public private(set) var ssU: [UInt8]
        public let ctU: [UInt8]
        public private(set) var ssB: [UInt8]?
        public let ctB: [UInt8]?
        public internal(set) var used = false
        public internal(set) var verified = false
        public internal(set) var resultIssued = false
        public init(accountId: String, challenge: String, credId: String, ssU: [UInt8], ctU: [UInt8], ssB: [UInt8]?, ctB: [UInt8]?) {
            self.accountId = accountId; self.challenge = challenge; self.credId = credId
            self.ssU = ssU; self.ctU = ctU; self.ssB = ssB; self.ctB = ctB
        }
        func erase() {
            PqBin.zero(&ssU)
            if var b = ssB { PqBin.zero(&b); ssB = b }
        }
    }

    /// §31.5: the result's seals with D's delivery signature and the state they were delivered against.
    public struct StoredSecrets: Equatable {
        public let accountId: String
        public let credId: String
        public let version: Int64
        public let stateHash: String
        public let channel: String
        public let approver: String
        public let secrets: [(name: String, seal: String)]
        public let delivery: JSONValue
        public var json: JSONValue {
            [
                "v": 1, "accountId": .string(accountId), "credId": .string(credId), "version": .int(version), "stateHash": .string(stateHash),
                "channel": .string(channel), "approver": .string(approver),
                "secrets": .array(secrets.map { ["name": .string($0.name), "seal": .string($0.seal)] }), "delivery": delivery,
            ]
        }
        public static func == (a: StoredSecrets, b: StoredSecrets) -> Bool { a.json == b.json }
    }

    public struct Accepted {
        /// The effective head (§28.10); it holds this credential.
        public let state: AuthState.State
        public let permissions: [String]
        public let secrets: [String: [UInt8]]
        public let stored: StoredSecrets
    }
}

public struct EnrolError: Error, Equatable, CustomStringConvertible {
    public let code: String
    public init(_ code: String) { self.code = code }
    public var description: String { "enrolment-v3: \(code)" }
}

extension EnrolmentV3 {
    static func exactKeys(_ o: [String: JSONValue], _ required: [String], _ optional: [String] = []) throws {
        for k in required where o[k] == nil { throw EnrolError("bad-encoding") }
        for k in o.keys where !required.contains(k) && !optional.contains(k) { throw EnrolError("bad-encoding") }
    }

    static func hexBytes(_ s: String) -> [UInt8] { PqBin.unhex(s) ?? [] }

    /// A JSONValue as JSONSerialization output, for the `Any`-typed credential checks.
    static func anyOf(_ v: JSONValue?) -> Any? {
        switch v {
        case .none: return nil
        case .some(.null): return NSNull()
        case .some(.bool(let b)): return NSNumber(value: b)
        case .some(.number(let d)):
            if CanonicalJson.isSafeInteger(d) { return NSNumber(value: Int64(d)) }
            return NSNumber(value: d)
        case .some(.string(let s)): return s
        case .some(.brokenString(let u)): return String(decoding: u, as: UTF16.self)
        case .some(.array(let a)): return a.map { anyOf($0) ?? NSNull() }
        case .some(.object(let o)): return o.mapValues { anyOf($0) ?? NSNull() }
        }
    }

    static func record(_ v: JSONValue?) throws -> CredentialRecord {
        guard v?.object != nil else { throw EnrolError("bad-encoding") }
        do { return try Credential.parseRecord(anyOf(v)) } catch let e as CredentialError { throw EnrolError(e.code) }
    }

    /// §34.4 step 4: the first 8 bytes of credId as four groups of four lowercase hex digits.
    public static func fingerprint(credId: String) throws -> String {
        guard CanonicalJson.isLowerHex(credId, bytes: 32) else { throw EnrolError("bad-encoding") }
        let c = Array(credId)
        return stride(from: 0, to: 16, by: 4).map { String(c[$0..<($0 + 4)]) }.joined(separator: " ")
    }

    // MARK: step 1, the request

    /// Validates an `enrol-request` (record by §27.1, permissions by the §28.4 grammar, sorted and unique; label 1-64 B).
    public static func parseRequest(_ x: JSONValue) throws -> Request {
        guard let o = x.object else { throw EnrolError("bad-encoding") }
        if o["t"]?.string != "enrol-request" { throw EnrolError(o["t"]?.isJSString == true ? "unsupported-version" : "bad-encoding") }
        try exactKeys(o, ["t", "record", "requested", "label"])
        let r = try record(o["record"])
        guard let arr = o["requested"]?.array, !arr.isEmpty else { throw EnrolError("bad-encoding") }
        let req = arr.compactMap(\.string)
        guard req.count == arr.count, req.allSatisfy({ AuthState.parsePermission($0) != nil }),
              zip(req, req.dropFirst()).allSatisfy({ CanonicalJson.utf16Less($0, $1) }) else { throw EnrolError("bad-encoding") }
        guard let label = o["label"]?.string, !label.isEmpty, label.utf8.count <= 64 else { throw EnrolError("bad-encoding") }
        return Request(message: x, record: r, requested: req, label: label)
    }

    // MARK: steps 2-3, challenge and proof

    /// D, step 2, for the request it received. `challenge`/`eseeds` are for vectors only.
    public static func challenge(accountId: String, record r: CredentialRecord, challenge: String? = nil,
                                 eseeds: (unlock: [UInt8], backup: [UInt8]?)? = nil) throws -> (message: JSONValue, secret: ChallengeSecret) {
        guard CanonicalJson.isLowerHex(accountId, bytes: 16) else { throw EnrolError("bad-encoding") }
        if let e = eseeds, e.unlock.count != 64 || (e.backup.map { $0.count != 64 } ?? false) { throw EnrolError("bad-encoding") }
        let ch = challenge ?? PqBin.hex(PqBin.random(32))
        let k: (ctU: [UInt8], ssU: [UInt8], ctB: [UInt8]?, ssB: [UInt8]?)
        do { k = try Credential.kemConfirmChallenge(r, eseeds: eseeds) } catch let e as CredentialError { throw EnrolError(e.code) }
        var m: [String: JSONValue] = ["t": "enrol-challenge", "accountId": .string(accountId), "challenge": .string(ch), "ctUnlock": .string(PqBin.hex(k.ctU))]
        if let ctB = k.ctB { m["ctBackup"] = .string(PqBin.hex(ctB)) }
        return (.object(m), ChallengeSecret(accountId: accountId, challenge: ch, credId: r.credIdHex, ssU: k.ssU, ctU: k.ctU, ssB: k.ssB, ctB: k.ctB))
    }

    /// S, step 3. `signer` signs the PoP; `transcript` = the channel's T (hex).
    public static func prove(signer: CredentialSigner, kemUnlockSeed: [UInt8], kemBackupSeed: [UInt8]?,
                             record r: CredentialRecord, challenge challengeMsg: JSONValue, transcript: String) throws -> JSONValue {
        guard let m = challengeMsg.object, m["t"]?.string == "enrol-challenge" else { throw EnrolError("bad-encoding") }
        let hasB = r.kemBackupPub != nil
        try exactKeys(m, ["t", "accountId", "challenge", "ctUnlock"] + (hasB ? ["ctBackup"] : []))
        guard let accountId = m["accountId"]?.string, CanonicalJson.isLowerHex(accountId, bytes: 16),
              let challenge = m["challenge"]?.string, CanonicalJson.isLowerHex(challenge, bytes: 32),
              let ctU = m["ctUnlock"]?.string, CanonicalJson.isLowerHex(ctU, bytes: 1120),
              !hasB || CanonicalJson.isLowerHex(m["ctBackup"], bytes: 1120),
              CanonicalJson.isLowerHex(transcript, bytes: 32) else { throw EnrolError("bad-encoding") }
        let statement = Credential.popStatement(accountId: hexBytes(accountId), credId: r.credId, recordHash: r.recordHash,
                                                challenge: hexBytes(challenge), transcript: hexBytes(transcript))
        let confirm: [UInt8]
        do {
            confirm = try Credential.kemConfirmRespond(kemUnlockSeed: kemUnlockSeed, kemBackupSeed: kemBackupSeed, accountId: hexBytes(accountId),
                                                       credId: r.credId, challenge: hexBytes(challenge), recordHash: r.recordHash,
                                                       ctU: hexBytes(ctU), ctB: hasB ? hexBytes(m["ctBackup"]!.string!) : nil)
        } catch { throw EnrolError("decrypt-failed") }
        let pop = try Credential.sign(signer, purpose: Credential.tagEnrolPop, payload: PqBin.utf8(statement))
        let proof: [String: JSONValue] = [
            "t": "enrol-proof",
            "pop": ["cred": .string(pop.cred), "ed": .string(pop.ed), "mldsa": .string(pop.mldsa)],
            "kemConfirm": .string(PqBin.hex(confirm)),
        ]
        return .object(proof)
    }

    /// S, step 3, with software-held seeds.
    public static func prove(secrets s: SoftwareCredentialSecrets, record r: CredentialRecord, challenge: JSONValue, transcript: String) throws -> JSONValue {
        try prove(signer: s, kemUnlockSeed: s.kemUnlockSeed, kemBackupSeed: s.kemBackupSeed,
                  record: r, challenge: challenge, transcript: transcript)
    }

    /// D, after step 3: §27.4's checks against its single-use challenge ("ok" or the refusal; a second proof: "replayed").
    public static func verifyProof(record r: CredentialRecord, secret: ChallengeSecret, transcript: String, proof: JSONValue) -> String {
        if secret.used { return "replayed" }
        secret.used = true
        defer { secret.erase() }
        guard let o = proof.object else { return "bad-encoding" }
        if o["t"]?.string != "enrol-proof" { return o["t"]?.isJSString == true ? "unsupported-version" : "bad-encoding" }
        do { try exactKeys(o, ["t", "pop", "kemConfirm"]) } catch { return "bad-encoding" }
        guard CanonicalJson.isLowerHex(secret.accountId, bytes: 16), CanonicalJson.isLowerHex(secret.challenge, bytes: 32),
              CanonicalJson.isLowerHex(transcript, bytes: 32) else { return "bad-encoding" }
        if r.credIdHex != secret.credId { return "enrol-mismatch" }
        let kc = o["kemConfirm"]?.string.flatMap { CanonicalJson.isLowerHex($0, bytes: 32) ? hexBytes($0) : nil } ?? []
        do {
            try Credential.verifyEnrolmentProof(record: r, accountId: hexBytes(secret.accountId), challenge: hexBytes(secret.challenge),
                                                transcript: hexBytes(transcript), ssU: secret.ssU, ctU: secret.ctU,
                                                ssB: secret.ssB, ctB: secret.ctB, pop: anyOf(o["pop"]), kemConfirm: kc)
            secret.verified = true
            return "ok"
        } catch let e as CredentialError {
            return e.code
        } catch {
            return "bad-encoding"
        }
    }

    // MARK: §26.3.1 and §34.5

    /// One purpose sub-root from the SRK.
    public static func deriveSubRoot(srk: [UInt8], name: String) throws -> [UInt8] {
        guard srk.count == 32, let info = subRootInfo[name] else { throw EnrolError("bad-encoding") }
        let prk = HKDF<SHA256>.extract(inputKeyMaterial: SymmetricKey(data: srk), salt: [UInt8](repeating: 0, count: 32))
        return HKDF<SHA256>.expand(pseudoRandomKey: prk, info: PqBin.utf8(info), outputByteCount: 32).withUnsafeBytes { [UInt8]($0) }
    }

    /// Every purpose sub-root from the SRK, by name.
    public static func deriveSubRoots(srk: [UInt8]) throws -> [String: [UInt8]] {
        var out: [String: [UInt8]] = [:]
        for n in subRootInfo.keys { out[n] = try deriveSubRoot(srk: srk, name: n) }
        return out
    }

    /// §34.5: the secrets an entry of `kind` with `permissions` receives, sorted (UMK and SRK only for an admin phone;
    /// a sub-root per `use:*` and the wallet key per `wallet` on a phone, browser or key surface; nothing else).
    public static func secretsAllowed(kind: String, permissions: [String]) -> [String] {
        var out: [String] = []
        if kind == "phone" && permissions.contains("admin") { out += ["umk", "srk"] }
        if useKinds.contains(kind) { for (name, perm) in usePermission where permissions.contains(perm) { out.append(name) } }
        return out.sorted()
    }

    // MARK: step 5, the result

    static func sealContext(accountId: String, credId: String, umkEpoch: Int64, name: String) -> [[UInt8]] {
        [hexBytes(accountId), hexBytes(credId), PqBin.u64be(UInt64(max(umkEpoch, 0))), PqBin.utf8(name)]
    }

    /// SHA-256(for each secret in order: lp8(name) ‖ SHA-256(seal)), hex.
    public static func secretsDigest(_ secrets: [(name: String, seal: String)]) -> String {
        var all: [UInt8] = []
        for s in secrets { all += PqBin.lp8(PqBin.utf8(s.name)) + Array(SHA256.hash(data: hexBytes(s.seal))) }
        return PqBin.hex(Array(SHA256.hash(data: all)))
    }

    /// `flagship/enrol-delivery/v1|<accountId>|<credId>|<version>|<stateHash>|<channel>|<secretsDigest>` (§34.4 step 5).
    public static func deliveryStatement(accountId: String, credId: String, version: Int64, stateHash: String, channel: String, secretsDigest: String) -> String {
        [tagDelivery, accountId, credId, String(version), stateHash, channel, secretsDigest].joined(separator: "|")
    }

    static func isChannel(_ c: String) -> Bool { c == "none" || CanonicalJson.isLowerHex(c) }

    /// D, step 5. `hops` from genesis to the new head D just published (its last hop adds the credential; the newest
    /// `maxHops` are sent); `challenge` the secret whose proof verified (`enrol-mismatch` before, `replayed` after a
    /// result); `freshness` D's receipt rule for that head ("fresh" needed, §26.7.5); `secrets` by name; `channel` the
    /// transcript T (hex). `eseeds`/`issuedAt` are for vectors only.
    public static func result(hops: [JSONValue], challenge: ChallengeSecret, approver: CredentialSigner, credId: String, record r: CredentialRecord,
                              secrets: [String: [UInt8]], receipt: JSONValue, freshness: String, channel: String, issuedAt: UInt64? = nil,
                              eseeds: [String: [UInt8]]? = nil) throws -> JSONValue {
        if !challenge.verified || challenge.credId != credId { throw EnrolError("enrol-mismatch") }
        if challenge.resultIssued { throw EnrolError("replayed") }
        if freshness != "fresh" { throw EnrolError("auth-state-stale") }
        guard isChannel(channel) else { throw EnrolError("bad-encoding") }
        let approverId = PqBin.hex(Credential.credentialId(edPub: approver.edPub, mldsaPub: approver.mldsaPub))
        guard let first = hops.first?["body"], let head = hops.last?["body"],
              let entry = head["credentials"]?.array?.first(where: { $0["id"]?.string == credId }) else { throw EnrolError("enrol-mismatch") }
        let allowed = secretsAllowed(kind: entry["kind"]?.string ?? "", permissions: entry["permissions"]?.array?.compactMap(\.string) ?? [])
        if r.kemBackupPub == nil && !allowed.isEmpty { throw EnrolError("enrol-mismatch") }
        let accountId = head["accountId"]?.string ?? "", epoch = head["umkEpoch"]?.safeInt ?? 0
        let at = issuedAt ?? UInt64(Date().timeIntervalSince1970 * 1000)
        var sealed: [(name: String, seal: String)] = []
        for name in allowed {
            guard let pt = secrets[name], pt.count == 32, let kb = r.kemBackupPub else { throw EnrolError("enrol-mismatch") }
            let opts = HybridSealOptions(purpose: tagSecret, senderKeyId: hexBytes(approverId), issuedAt: at)
            let ctx = sealContext(accountId: accountId, credId: credId, umkEpoch: epoch, name: name)
            let blob = try eseeds?[name].map { try PqHybrid.hybridSealWithRandomness(recipientPublicKey: kb, options: opts, context: ctx, plaintext: pt, eseed: $0) }
                ?? PqHybrid.hybridSeal(recipientPublicKey: kb, options: opts, context: ctx, plaintext: pt)
            sealed.append((name, PqBin.hex(blob)))
        }
        let statement = deliveryStatement(accountId: accountId, credId: credId, version: head["version"]?.safeInt ?? 0,
                                          stateHash: try AuthState.stateHash(head), channel: channel, secretsDigest: secretsDigest(sealed))
        let sig = try Credential.sign(approver, purpose: tagDelivery, payload: PqBin.utf8(statement))
        challenge.resultIssued = true
        return .object([
            "t": "enrol-result", "genesisHash": .string(try AuthState.stateHash(first)), "hops": .array(Array(hops.suffix(maxHops))),
            "receipt": receipt, "secrets": .array(sealed.map { ["name": .string($0.name), "seal": .string($0.seal)] }),
            "delivery": ["cred": .string(sig.cred), "ed": .string(sig.ed), "mldsa": .string(sig.mldsa)],
        ])
    }

    /// S: the versions to fetch when the result does not start at genesis (`nil` when it does).
    public static func missingPrefix(_ message: JSONValue) throws -> (fromVersion: Int64, toVersion: Int64)? {
        guard let first = message["hops"]?.array?.first, !AuthState.isEffectEntry(first), let v = first["body"]?["version"]?.safeInt, v >= 1 else {
            throw EnrolError("bad-encoding")
        }
        return v == 1 ? nil : (1, v - 1)
    }

    static func secretsShape(_ x: JSONValue?) throws -> [(name: String, seal: String)] {
        guard let arr = x?.array else { throw EnrolError("bad-encoding") }
        var out: [(name: String, seal: String)] = []
        for e in arr {
            guard let o = e.object else { throw EnrolError("bad-encoding") }
            try exactKeys(o, ["name", "seal"])
            guard let n = o["name"]?.string, secretNames.contains(n), let s = o["seal"]?.string, CanonicalJson.isLowerHex(s) else { throw EnrolError("bad-encoding") }
            out.append((n, s))
        }
        if !zip(out, out.dropFirst()).allSatisfy({ $0.name < $1.name }) { throw EnrolError("bad-encoding") }
        return out
    }

    static func openDelivered(accountId: String, credId: String, version: Int64, stateHash: String, umkEpoch: Int64, channel: String,
                              secrets: [(name: String, seal: String)], delivery: JSONValue?, approver: (credId: String, edPub: [UInt8], mldsaPub: [UInt8]),
                              kemBackupSeed: [UInt8]?) throws -> [String: [UInt8]] {
        let statement = deliveryStatement(accountId: accountId, credId: credId, version: version, stateHash: stateHash, channel: channel,
                                          secretsDigest: secretsDigest(secrets))
        guard delivery?["cred"]?.string == approver.credId else { throw EnrolError("enrol-mismatch") }
        do {
            try Credential.verifySignature(edPub: approver.edPub, mldsaPub: approver.mldsaPub, purpose: tagDelivery, payload: PqBin.utf8(statement), sig: anyOf(delivery))
        } catch { throw EnrolError("enrol-mismatch") }
        if !secrets.isEmpty && kemBackupSeed == nil { throw EnrolError("enrol-mismatch") }
        var out: [String: [UInt8]] = [:]
        for s in secrets {
            let r: (header: EnvelopeHeaderV2, plaintext: [UInt8])
            do {
                r = try PqHybrid.hybridOpen(recipientSecretKey: kemBackupSeed!, expectedPurpose: tagSecret,
                                            context: sealContext(accountId: accountId, credId: credId, umkEpoch: umkEpoch, name: s.name), sealed: hexBytes(s.seal))
            } catch {
                for k in out.keys { PqBin.zero(&out[k]!) }
                throw EnrolError("decrypt-failed")
            }
            if PqBin.hex(r.header.senderKeyId) != approver.credId || r.plaintext.count != 32 {
                for k in out.keys { PqBin.zero(&out[k]!) }
                throw EnrolError(r.plaintext.count != 32 ? "bad-encoding" : "enrol-mismatch")
            }
            out[s.name] = r.plaintext
        }
        return out
    }

    /// S, after step 5 (as enrolmentV3.ts `acceptEnrolResult`): the chain (with `prefix` when the result does not start
    /// at genesis), the effective head, the receipt through `verifyReceipt` (P46) making that head fresh, the
    /// credential entry, the §34.5 names, D's delivery signature over these seals and `channel`, then the seals.
    public static func acceptResult(message: JSONValue, credId: String, recordHash: String, requested: [String], channel: String,
                                    kemBackupSeed: [UInt8]?, now: Int64, verifyReceipt: (JSONValue?) -> AuthState.VerifiedHeadReceipt?,
                                    verifyDecision: ((JSONValue?) throws -> JSONValue)? = nil, prefix: [JSONValue]? = nil) throws -> Accepted {
        guard let m = message.object else { throw EnrolError("bad-encoding") }
        if m["t"]?.string != "enrol-result" { throw EnrolError(m["t"]?.isJSString == true ? "unsupported-version" : "bad-encoding") }
        try exactKeys(m, ["t", "genesisHash", "hops", "receipt", "secrets", "delivery"])
        guard let genesis = m["genesisHash"]?.string, CanonicalJson.isLowerHex(genesis, bytes: 32),
              let hops = m["hops"]?.array, !hops.isEmpty, hops.count <= maxHops, isChannel(channel) else { throw EnrolError("bad-encoding") }
        let secrets = try secretsShape(m["secrets"])
        let missing = try missingPrefix(message)
        if missing != nil && hops.count < maxHops { throw EnrolError("bad-encoding") }
        if missing != nil && (prefix ?? []).isEmpty { throw EnrolError("auth-state-unknown") }
        let entries = missing != nil ? prefix! + hops : hops
        var states: [AuthState.State] = []
        let eff: AuthState.EffectiveHead
        do {
            eff = try AuthState.effectiveHead(entries, now: now, holder: .client, verifyDecision: verifyDecision, onState: { states.append($0) })
        } catch let r as AuthState.Refusal {
            throw EnrolError(r.code)
        }
        if (try? AuthState.stateHash(entries[0]["body"] ?? .null)) != genesis { throw EnrolError("auth-state-chain") }
        let state = eff.head
        let version = state.body["version"]?.safeInt ?? 0
        guard let vr = verifyReceipt(m["receipt"]) else { throw EnrolError("receipt-bad") }
        let fresh = AuthState.receiptFreshness(accountId: state.body["accountId"]?.string ?? "", version: version, stateHash: state.stateHash, receipts: [vr])
        if fresh == "needs-fetch" { throw EnrolError("auth-state-unknown") }
        if fresh != "fresh" { throw EnrolError("auth-state-stale") }
        guard let entry = AuthState.credentialIn(state.body, credId, now: now), entry["recordHash"]?.string == recordHash else {
            throw EnrolError("enrol-mismatch")
        }
        let perms = entry["permissions"]?.array?.compactMap(\.string) ?? []
        if !perms.allSatisfy({ requested.contains($0) }) { throw EnrolError("enrol-mismatch") }
        if secrets.map(\.name) != secretsAllowed(kind: entry["kind"]?.string ?? "", permissions: perms) { throw EnrolError("enrol-mismatch") }
        let last = entries[eff.at]
        if AuthState.isEffectEntry(last) || states.count < 2 { throw EnrolError("enrol-mismatch") }
        guard let signer = last["sigs"]?.array?.first(where: { $0["role"]?.string == "credential" })?["cred"]?.string,
              let prev = states.dropLast().last,
              let rh = prev.body["credentials"]?.array?.first(where: { $0["id"]?.string == signer })?["recordHash"]?.string,
              let rec = prev.records[rh], let edPub = rec["edPub"]?.string, let mlPub = rec["mldsaPub"]?.string else { throw EnrolError("enrol-mismatch") }
        let accountId = state.body["accountId"]?.string ?? "", epoch = state.body["umkEpoch"]?.safeInt ?? 0
        let opened = try openDelivered(accountId: accountId, credId: credId, version: version, stateHash: state.stateHash, umkEpoch: epoch, channel: channel,
                                       secrets: secrets, delivery: m["delivery"], approver: (signer, hexBytes(edPub), hexBytes(mlPub)), kemBackupSeed: kemBackupSeed)
        let stored = StoredSecrets(accountId: accountId, credId: credId, version: version, stateHash: state.stateHash, channel: channel,
                                   approver: signer, secrets: secrets, delivery: m["delivery"]!)
        return Accepted(state: state, permissions: perms, secrets: opened, stored: stored)
    }

    /// §31.5: opens stored enrolment secrets after re-verifying their binding against what the reader trusts from its own
    /// verified chain (the state at `version`: hash and epoch; the keys of the credential that signed the adding hop).
    public static func openStored(_ stored: JSONValue, accountId: String, credId: String, version: Int64, stateHash: String, umkEpoch: Int64,
                                  approver: (credId: String, edPub: [UInt8], mldsaPub: [UInt8]), kemBackupSeed: [UInt8]) throws -> [String: [UInt8]] {
        guard let o = stored.object else { throw EnrolError("bad-encoding") }
        if o["v"]?.safeInt != 1 { throw EnrolError("unsupported-version") }
        try exactKeys(o, ["v", "accountId", "credId", "version", "stateHash", "channel", "approver", "secrets", "delivery"])
        let secrets = try secretsShape(o["secrets"])
        guard o["accountId"]?.string == accountId, o["credId"]?.string == credId, o["version"]?.safeInt == version,
              o["stateHash"]?.string == stateHash, o["approver"]?.string == approver.credId, let ch = o["channel"]?.string, isChannel(ch) else {
            throw EnrolError("enrol-mismatch")
        }
        return try openDelivered(accountId: accountId, credId: credId, version: version, stateHash: stateHash, umkEpoch: umkEpoch, channel: ch,
                                 secrets: secrets, delivery: o["delivery"], approver: approver, kemBackupSeed: kemBackupSeed)
    }

    // MARK: a later delivery: widening and rotation (P28 follow-up, §33.2 step 6)

    public static let tagGrantDelivery = "flagship/grant-delivery/v1"

    /// `flagship/grant-delivery/v1|<accountId>|<credId>|<version>|<stateHash>|<secretsDigest>`.
    public static func grantStatement(accountId: String, credId: String, version: Int64, stateHash: String, secretsDigest: String) -> String {
        [tagGrantDelivery, accountId, credId, String(version), stateHash, secretsDigest].joined(separator: "|")
    }

    /// The approver, after publishing the hop that produced `state` (as enrolmentV3.ts `grantDelivery`): seals `names`
    /// (each allowed to `credId` in that state by §34.5) to the credential's backup KEM key and signs the statement.
    public static func grantDelivery(state: AuthState.State, approver: CredentialSigner, credId: String, record r: CredentialRecord,
                                     names: [String], secrets: [String: [UInt8]], issuedAt: UInt64? = nil, eseeds: [String: [UInt8]]? = nil) throws -> JSONValue {
        let head = state.body
        guard let entry = head["credentials"]?.array?.first(where: { $0["id"]?.string == credId }), entry["recordHash"]?.string == r.recordHashHex,
              let kb = r.kemBackupPub else { throw EnrolError("enrol-mismatch") }
        let wanted = Array(Set(names)).sorted()
        let allowed = secretsAllowed(kind: entry["kind"]?.string ?? "", permissions: entry["permissions"]?.array?.compactMap(\.string) ?? [])
        if wanted.isEmpty || wanted.contains(where: { !allowed.contains($0) }) { throw EnrolError("enrol-mismatch") }
        let approverId = PqBin.hex(Credential.credentialId(edPub: approver.edPub, mldsaPub: approver.mldsaPub))
        let accountId = head["accountId"]?.string ?? "", epoch = head["umkEpoch"]?.safeInt ?? 0
        let at = issuedAt ?? UInt64(Date().timeIntervalSince1970 * 1000)
        var sealed: [(name: String, seal: String)] = []
        for name in wanted {
            guard let pt = secrets[name], pt.count == 32 else { throw EnrolError("enrol-mismatch") }
            let opts = HybridSealOptions(purpose: tagSecret, senderKeyId: hexBytes(approverId), issuedAt: at)
            let ctx = sealContext(accountId: accountId, credId: credId, umkEpoch: epoch, name: name)
            let blob = try eseeds?[name].map { try PqHybrid.hybridSealWithRandomness(recipientPublicKey: kb, options: opts, context: ctx, plaintext: pt, eseed: $0) }
                ?? PqHybrid.hybridSeal(recipientPublicKey: kb, options: opts, context: ctx, plaintext: pt)
            sealed.append((name, PqBin.hex(blob)))
        }
        let version = head["version"]?.safeInt ?? 0
        let statement = grantStatement(accountId: accountId, credId: credId, version: version, stateHash: state.stateHash, secretsDigest: secretsDigest(sealed))
        let sig = try Credential.sign(approver, purpose: tagGrantDelivery, payload: PqBin.utf8(statement))
        return .object([
            "v": 1, "t": "grant-delivery", "accountId": .string(accountId), "credId": .string(credId), "version": .int(version),
            "stateHash": .string(state.stateHash), "approver": .string(approverId),
            "secrets": .array(sealed.map { ["name": .string($0.name), "seal": .string($0.seal)] }),
            "delivery": ["cred": .string(sig.cred), "ed": .string(sig.ed), "mldsa": .string(sig.mldsa)],
        ])
    }

    /// The credential, fetching a delivery (as enrolmentV3.ts `acceptGrantDelivery`): `states[i]` is the verified state
    /// of `entries[i]` from genesis, `head` the effective head. Returns the named version and the opened secrets.
    public static func acceptGrantDelivery(message: JSONValue, states: [AuthState.State], entries: [JSONValue], head: AuthState.State,
                                           credId: String, kemBackupSeed: [UInt8], now: Int64) throws -> (version: Int64, secrets: [String: [UInt8]]) {
        guard let m = message.object else { throw EnrolError("bad-encoding") }
        if m["t"]?.string != "grant-delivery" || m["v"]?.safeInt != 1 { throw EnrolError(m["t"]?.isJSString == true ? "unsupported-version" : "bad-encoding") }
        try exactKeys(m, ["v", "t", "accountId", "credId", "version", "stateHash", "approver", "secrets", "delivery"])
        guard let acct = m["accountId"]?.string, CanonicalJson.isLowerHex(acct, bytes: 16), let cid = m["credId"]?.string, CanonicalJson.isLowerHex(cid, bytes: 32),
              let sh = m["stateHash"]?.string, CanonicalJson.isLowerHex(sh, bytes: 32), let appr = m["approver"]?.string, CanonicalJson.isLowerHex(appr, bytes: 32),
              let v = m["version"]?.safeInt else { throw EnrolError("bad-encoding") }
        let secrets = try secretsShape(m["secrets"])
        if secrets.isEmpty || states.count != entries.count { throw EnrolError("bad-encoding") }
        if cid != credId || acct != head.body["accountId"]?.string || v < 2 || v > Int64(states.count) { throw EnrolError("enrol-mismatch") }
        let at = states[Int(v) - 1], before = states[Int(v) - 2]
        if at.stateHash != sh || at.body["version"]?.safeInt != v { throw EnrolError("enrol-mismatch") }
        let hop = entries[Int(v) - 1]
        if AuthState.isEffectEntry(hop) { throw EnrolError("enrol-mismatch") }
        guard let signer = hop["sigs"]?.array?.first(where: { $0["role"]?.string == "credential" })?["cred"]?.string, signer == appr,
              let ae = before.body["credentials"]?.array?.first(where: { $0["id"]?.string == signer }),
              ae["permissions"]?.array?.contains(.string("admin")) == true,
              let rh = ae["recordHash"]?.string, let rec = before.records[rh], let edPub = rec["edPub"]?.string, let mlPub = rec["mldsaPub"]?.string,
              let entry = at.body["credentials"]?.array?.first(where: { $0["id"]?.string == credId }) else { throw EnrolError("enrol-mismatch") }
        let allowed = secretsAllowed(kind: entry["kind"]?.string ?? "", permissions: entry["permissions"]?.array?.compactMap(\.string) ?? [])
        if secrets.contains(where: { !allowed.contains($0.name) }) { throw EnrolError("enrol-mismatch") }
        guard let live = AuthState.credentialIn(head.body, credId, now: now), live["recordHash"]?.string == entry["recordHash"]?.string else {
            throw EnrolError("enrol-mismatch")
        }
        let statement = grantStatement(accountId: acct, credId: credId, version: v, stateHash: at.stateHash, secretsDigest: secretsDigest(secrets))
        guard m["delivery"]?["cred"]?.string == signer else { throw EnrolError("enrol-mismatch") }
        do {
            try Credential.verifySignature(edPub: hexBytes(edPub), mldsaPub: hexBytes(mlPub), purpose: tagGrantDelivery, payload: PqBin.utf8(statement), sig: anyOf(m["delivery"]))
        } catch { throw EnrolError("enrol-mismatch") }
        let epoch = at.body["umkEpoch"]?.safeInt ?? 0
        var out: [String: [UInt8]] = [:]
        for s in secrets {
            let r: (header: EnvelopeHeaderV2, plaintext: [UInt8])
            do {
                r = try PqHybrid.hybridOpen(recipientSecretKey: kemBackupSeed, expectedPurpose: tagSecret,
                                            context: sealContext(accountId: acct, credId: credId, umkEpoch: epoch, name: s.name), sealed: hexBytes(s.seal))
            } catch {
                for k in out.keys { PqBin.zero(&out[k]!) }
                throw EnrolError("decrypt-failed")
            }
            if PqBin.hex(r.header.senderKeyId) != signer || r.plaintext.count != 32 {
                for k in out.keys { PqBin.zero(&out[k]!) }
                throw EnrolError(r.plaintext.count != 32 ? "bad-encoding" : "enrol-mismatch")
            }
            out[s.name] = r.plaintext
        }
        return (v, out)
    }
}
