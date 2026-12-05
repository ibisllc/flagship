import Foundation

/// Enrolment v3 (docs/architecture-v2/pq-suites.md §34.4) over a QR pipe v3 channel (`QrPipeV3`, channel `enrol`).
/// Port of packages/protocol/src/enrolmentV3.ts: the request, the §27.4 challenge and proof (transcript = the
/// channel's T), the result D builds and the new device's acceptance of it, with the secrets the confirmed
/// permissions allow sealed to the credential's `kemBackup` key. Vectors: packages/protocol/test-vectors/enrolment-v3/
/// (EnrolmentV3VectorTests).
public enum EnrolmentV3 {
    public static let tagSubRoots = "flagship/enrol-subroots/v1"
    public static let tagUmk = "flagship/enrol-umk/v1"
    public static let tagWallet = "flagship/enrol-wallet/v1"
    public static let subRootNames = ["directoryKey", "householdKey", "threadSeedRoot", "vaultRoot", "visitorRoot"]

    public struct Request {
        public let message: JSONValue
        public let record: CredentialRecord
        public let requested: [String]
        public let label: String
        public var credId: String { record.credIdHex }
        public var recordHash: String { record.recordHashHex }
    }

    /// What D keeps between the challenge and the proof (never sent).
    public struct ChallengeSecret {
        public let accountId: String
        public let challenge: String
        public let ssU: [UInt8]
        public let ssB: [UInt8]?
        public init(accountId: String, challenge: String, ssU: [UInt8], ssB: [UInt8]?) {
            self.accountId = accountId; self.challenge = challenge; self.ssU = ssU; self.ssB = ssB
        }
    }

    public struct SecretsAllowed: Equatable {
        public let subRoots: Bool
        public let wallet: Bool
        public let umk: Bool
    }

    public struct Accepted {
        public let state: AuthState.State
        public let permissions: [String]
        public let subRoots: [String: String]?
        public let walletKey: [UInt8]?
        public let umk: [UInt8]?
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
        guard CanonicalJson.isLowerHex(credId, bytes: 16) else { throw EnrolError("bad-encoding") }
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

    /// D, step 2. `challenge`/`eseeds` are for vectors only.
    public static func challenge(accountId: String, record r: CredentialRecord, challenge: String? = nil,
                                 eseeds: (unlock: [UInt8], backup: [UInt8]?)? = nil) throws -> (message: JSONValue, secret: ChallengeSecret) {
        guard CanonicalJson.isLowerHex(accountId, bytes: 16) else { throw EnrolError("bad-encoding") }
        if let e = eseeds, e.unlock.count != 64 || (e.backup.map { $0.count != 64 } ?? false) { throw EnrolError("bad-encoding") }
        let ch = challenge ?? PqBin.hex(PqBin.random(32))
        let k: (ctU: [UInt8], ssU: [UInt8], ctB: [UInt8]?, ssB: [UInt8]?)
        do { k = try Credential.kemConfirmChallenge(r, eseeds: eseeds) } catch let e as CredentialError { throw EnrolError(e.code) }
        var m: [String: JSONValue] = ["t": "enrol-challenge", "accountId": .string(accountId), "challenge": .string(ch), "ctUnlock": .string(PqBin.hex(k.ctU))]
        if let ctB = k.ctB { m["ctBackup"] = .string(PqBin.hex(ctB)) }
        return (.object(m), ChallengeSecret(accountId: accountId, challenge: ch, ssU: k.ssU, ssB: k.ssB))
    }

    /// S, step 3. `signer` signs the PoP, `checkpoint` (for `phone` and `key-surface`) the `popCheckpoint`;
    /// `transcript` = the channel's T (hex).
    public static func prove(signer: CredentialSigner, checkpoint: CredentialSigner?, kemUnlockSeed: [UInt8], kemBackupSeed: [UInt8]?,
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
        var proof: [String: JSONValue] = [
            "t": "enrol-proof",
            "pop": ["cred": .string(pop.cred), "ed": .string(pop.ed), "mldsa": .string(pop.mldsa)],
            "kemConfirm": .string(PqBin.hex(confirm)),
        ]
        if Credential.checkpointKeyKinds.contains(r.kind) {
            guard let checkpoint else { throw EnrolError("signature-missing") }
            let s = try Credential.signWithCheckpointKey(checkpoint, purpose: Credential.tagEnrolPop, payload: PqBin.utf8(statement))
            proof["popCheckpoint"] = ["ed": .string(s["ed"]!), "mldsa": .string(s["mldsa"]!)]
        }
        return .object(proof)
    }

    /// S, step 3, with software-held seeds.
    public static func prove(secrets s: SoftwareCredentialSecrets, record r: CredentialRecord, challenge: JSONValue, transcript: String) throws -> JSONValue {
        try prove(signer: s, checkpoint: s.checkpoint, kemUnlockSeed: s.kemUnlockSeed, kemBackupSeed: s.kemBackupSeed,
                  record: r, challenge: challenge, transcript: transcript)
    }

    /// D, after step 3: §27.4's checks against the challenge it sent ("ok" or the refusal code).
    public static func verifyProof(record r: CredentialRecord, secret: ChallengeSecret, transcript: String, proof: JSONValue) -> String {
        guard let o = proof.object else { return "bad-encoding" }
        if o["t"]?.string != "enrol-proof" { return o["t"]?.isJSString == true ? "unsupported-version" : "bad-encoding" }
        do { try exactKeys(o, ["t", "pop", "kemConfirm"], ["popCheckpoint"]) } catch { return "bad-encoding" }
        guard CanonicalJson.isLowerHex(secret.accountId, bytes: 16), CanonicalJson.isLowerHex(secret.challenge, bytes: 32),
              CanonicalJson.isLowerHex(transcript, bytes: 32) else { return "bad-encoding" }
        let kc = o["kemConfirm"]?.string.flatMap { CanonicalJson.isLowerHex($0, bytes: 32) ? hexBytes($0) : nil } ?? []
        do {
            try Credential.verifyEnrolmentProof(record: r, accountId: hexBytes(secret.accountId), challenge: hexBytes(secret.challenge),
                                                transcript: hexBytes(transcript), ssU: secret.ssU, ssB: secret.ssB,
                                                pop: anyOf(o["pop"]), popCheckpoint: anyOf(o["popCheckpoint"]), kemConfirm: kc)
            return "ok"
        } catch let e as CredentialError {
            return e.code
        } catch {
            return "bad-encoding"
        }
    }

    // MARK: step 5, the result

    /// Which secrets an entry of `kind` with `permissions` receives (§34.4 step 5).
    public static func secretsAllowed(kind: String, permissions: [String]) -> SecretsAllowed {
        SecretsAllowed(subRoots: kind != "watch" && kind != "share", wallet: permissions.contains("wallet"),
                       umk: kind == "phone" && permissions.contains("admin"))
    }

    static func sealContext(accountId: String, credId: String, umkEpoch: Int64) -> [[UInt8]] {
        [hexBytes(accountId), hexBytes(credId), PqBin.u64be(UInt64(max(umkEpoch, 0)))]
    }

    static func senderOf(_ approverCredId: String) -> [UInt8] {
        let id = hexBytes(approverCredId)
        return id + [UInt8](repeating: 0, count: max(0, 32 - id.count))
    }

    /// D, step 5. `hops` ends with the hop D just signed adding the credential; `approverCredId` is D's own
    /// credential. A secret the entry allows but the caller did not pass throws. `eseeds` and `issuedAt` are for
    /// vectors only.
    public static func result(hops: [JSONValue], checkpoint: JSONValue, approverCredId: String, credId: String, record r: CredentialRecord,
                              subRoots: [String: String]? = nil, walletKey: [UInt8]? = nil, umk: [UInt8]? = nil, issuedAt: UInt64? = nil,
                              eseeds: (subRoots: [UInt8]?, wallet: [UInt8]?, umk: [UInt8]?)? = nil) throws -> JSONValue {
        guard let first = hops.first?["body"], let head = hops.last?["body"],
              let entry = head["credentials"]?.array?.first(where: { $0["id"]?.string == credId }) else { throw EnrolError("enrol-mismatch") }
        let allow = secretsAllowed(kind: entry["kind"]?.string ?? "", permissions: entry["permissions"]?.array?.compactMap(\.string) ?? [])
        guard let kb = r.kemBackupPub else {
            if allow.subRoots || allow.wallet || allow.umk { throw EnrolError("enrol-mismatch") }
            return .object(["t": "enrol-result", "genesisHash": .string(try AuthState.stateHash(first)), "hops": .array(hops), "checkpoint": checkpoint])
        }
        let ctx = sealContext(accountId: head["accountId"]?.string ?? "", credId: credId, umkEpoch: head["umkEpoch"]?.safeInt ?? 0)
        let at = issuedAt ?? UInt64(Date().timeIntervalSince1970 * 1000)
        func seal(_ purpose: String, _ pt: [UInt8], _ eseed: [UInt8]?) throws -> JSONValue {
            let opts = HybridSealOptions(purpose: purpose, senderKeyId: senderOf(approverCredId), issuedAt: at)
            let sealed = try eseed.map { try PqHybrid.hybridSealWithRandomness(recipientPublicKey: kb, options: opts, context: ctx, plaintext: pt, eseed: $0) }
                ?? PqHybrid.hybridSeal(recipientPublicKey: kb, options: opts, context: ctx, plaintext: pt)
            return .string(PqBin.hex(sealed))
        }
        var out: [String: JSONValue] = ["t": "enrol-result", "genesisHash": .string(try AuthState.stateHash(first)), "hops": .array(hops), "checkpoint": checkpoint]
        if allow.subRoots {
            guard let sr = subRoots else { throw EnrolError("enrol-mismatch") }
            var obj: [String: JSONValue] = [:]
            for n in subRootNames { obj[n] = .optString(sr[n]) }
            out["subRoots"] = try seal(tagSubRoots, CanonicalJson.canonicalJsonBytes(.object(obj)), eseeds?.subRoots)
        }
        if allow.wallet {
            guard let w = walletKey else { throw EnrolError("enrol-mismatch") }
            out["wallet"] = try seal(tagWallet, w, eseeds?.wallet)
        }
        if allow.umk {
            guard let u = umk else { throw EnrolError("enrol-mismatch") }
            out["umk"] = try seal(tagUmk, u, eseeds?.umk)
        }
        return .object(out)
    }

    /// S, after step 5: verifies the chain from `genesisHash` (§28.3 codes), the checkpoint of the head (§28.7), that
    /// the head holds this credential with its record and at most the requested permissions, that exactly the allowed
    /// secrets are present and were sealed by the hop's signer (`enrol-mismatch`), then opens them (`decrypt-failed`).
    public static func acceptResult(message: JSONValue, credId: String, recordHash: String, requested: [String],
                                    kemBackupSeed: [UInt8]?, now: Int64) throws -> Accepted {
        guard let m = message.object else { throw EnrolError("bad-encoding") }
        if m["t"]?.string != "enrol-result" { throw EnrolError(m["t"]?.isJSString == true ? "unsupported-version" : "bad-encoding") }
        try exactKeys(m, ["t", "genesisHash", "hops", "checkpoint"], ["subRoots", "wallet", "umk"])
        guard let genesis = m["genesisHash"]?.string, CanonicalJson.isLowerHex(genesis, bytes: 32),
              let hops = m["hops"]?.array, !hops.isEmpty else { throw EnrolError("bad-encoding") }
        for k in ["subRoots", "wallet", "umk"] where m[k] != nil && !CanonicalJson.isLowerHex(m[k]) { throw EnrolError("bad-encoding") }
        var st: AuthState.State?
        do {
            for h in hops { st = try AuthState.verifyHop(st, h, now: now) }
        } catch let r as AuthState.Refusal {
            throw EnrolError(r.code)
        }
        guard let state = st else { throw EnrolError("bad-encoding") }
        if (try? AuthState.stateHash(hops[0]["body"] ?? .null)) != genesis { throw EnrolError("auth-state-chain") }
        let cp = AuthState.verifyCheckpoint(state, m["checkpoint"]!, now: now)
        if cp != "ok" { throw EnrolError(cp == "needs-fetch" ? "auth-state-unknown" : cp) }
        guard let entry = AuthState.credentialIn(state.body, credId, now: now), entry["recordHash"]?.string == recordHash else {
            throw EnrolError("enrol-mismatch")
        }
        let perms = entry["permissions"]?.array?.compactMap(\.string) ?? []
        if !perms.allSatisfy({ requested.contains($0) }) { throw EnrolError("enrol-mismatch") }
        let allow = secretsAllowed(kind: entry["kind"]?.string ?? "", permissions: perms)
        if (m["subRoots"] != nil) != allow.subRoots || (m["wallet"] != nil) != allow.wallet || (m["umk"] != nil) != allow.umk {
            throw EnrolError("enrol-mismatch")
        }
        let signer = hops.last?["sigs"]?.array?.first(where: { $0["role"]?.string == "credential" })?["cred"]?.string
        let ctx = sealContext(accountId: state.body["accountId"]?.string ?? "", credId: credId, umkEpoch: state.body["umkEpoch"]?.safeInt ?? 0)
        func open(_ purpose: String, _ sealed: String) throws -> [UInt8] {
            guard let seed = kemBackupSeed, let signer else { throw EnrolError("enrol-mismatch") }
            let r: (header: EnvelopeHeaderV2, plaintext: [UInt8])
            do { r = try PqHybrid.hybridOpen(recipientSecretKey: seed, expectedPurpose: purpose, context: ctx, sealed: hexBytes(sealed)) } catch {
                throw EnrolError("decrypt-failed")
            }
            if r.header.senderKeyId != senderOf(signer) { throw EnrolError("enrol-mismatch") }
            return r.plaintext
        }
        var subRoots: [String: String]?
        var walletKey: [UInt8]?
        var umk: [UInt8]?
        if let s = m["subRoots"]?.string {
            guard let o = JSONValue.parse(utf8: try open(tagSubRoots, s))?.object else { throw EnrolError("bad-encoding") }
            try exactKeys(o, subRootNames)
            var out: [String: String] = [:]
            for n in subRootNames {
                guard let v = o[n]?.string, CanonicalJson.isLowerHex(v, bytes: 32) else { throw EnrolError("bad-encoding") }
                out[n] = v
            }
            subRoots = out
        }
        if let s = m["wallet"]?.string {
            walletKey = try open(tagWallet, s)
            if walletKey?.count != 32 { throw EnrolError("bad-encoding") }
        }
        if let s = m["umk"]?.string {
            umk = try open(tagUmk, s)
            if umk?.count != 32 { throw EnrolError("bad-encoding") }
        }
        return Accepted(state: state, permissions: perms, subRoots: subRoots, walletKey: walletKey, umk: umk)
    }
}
