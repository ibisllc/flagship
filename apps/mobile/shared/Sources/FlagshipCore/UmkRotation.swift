import CryptoKit
import Foundation

/// UMK rotation (pq-suites.md §33.2-§33.4 R2, re-review finding 7; Q01 P27): an admin phone opens the delivery of a
/// rotation another holder started (derive and compare against the committed state), and reads the box journal's
/// rules for the progress and exposure it shows. Port of packages/protocol/src/umkRotation.ts; vectors
/// packages/protocol/test-vectors/umk-migration.
public enum UmkRotation {
    public static let tagDelivery = "flagship/umk-delivery/v1"
    public static let tagArchiveRewrap = "flagship/archive-rewrap/v1"

    public struct Failure: Error, Equatable, CustomStringConvertible {
        public let code: String
        public init(_ code: String) { self.code = code }
        public var description: String { "umk-rotation: \(code)" }
    }

    public struct Opened {
        public let migrationId: String
        public let toEpoch: Int64
        public var newUmk: [UInt8]
        public var oldUmk: [UInt8]
        public var newSrk: [UInt8]
        public var oldSrk: [UInt8]?
    }

    static func derive(_ umk: [UInt8], _ info: String) -> [UInt8] {
        RecoveryRecordV4.hkdf(ikm: umk, salt: [UInt8](repeating: 0, count: 32), info: Array(info.utf8))
    }

    /// Derive and compare (finding 7): the UMK proof key and the account backup recipient `umk` derives are what `body` names.
    public static func candidateMatches(_ umk: [UInt8], _ body: JSONValue) -> Bool {
        guard umk.count == 32,
              let ed = try? CanonicalJson.ed25519PublicKey(seed: derive(umk, "flagship/umk-proof/ed25519/v1")),
              let ml = try? PqHybrid.mldsa65PublicKey(seed: derive(umk, "flagship/umk-proof/mldsa65/v1")),
              let xw = try? PqHybrid.hybridSealKeygen(seed: derive(umk, "flagship/disk-backup/x-wing/v1")).publicKey else { return false }
        let k = body["umkProofKey"], r = body["accountBackupRecipient"]
        return k?["id"]?.string == PqBin.hex(Credential.credentialId(edPub: ed, mldsaPub: ml)) && k?["edPub"]?.string == PqBin.hex(ed) &&
            k?["mldsaPub"]?.string == PqBin.hex(ml) && r?["xwingPub"]?.string == PqBin.hex(xw) &&
            r?["keyId"]?.string == PqBin.hex(PqHybrid.pqKeyId(suite: 0x0001, publicKey: xw))
    }

    /// Every other admin phone or key surface of `body`, sorted: the holders a rotation delivers to.
    public static func holders(_ body: JSONValue, except: String?) -> [String] {
        let at = body["issuedAt"]?.safeInt ?? 0
        return (body["credentials"]?.array ?? []).compactMap { c -> String? in
            guard let id = c["id"]?.string, id != except, c["permissions"]?.array?.contains(.string("admin")) == true,
                  ["phone", "key-surface"].contains(c["kind"]?.string ?? "") else { return nil }
            if let exp = c["expiresAt"]?.safeInt, exp < at { return nil }
            return id
        }.sorted()
    }

    /// `flagship/umk-delivery/v1|accountId|credId|fromEpoch|toEpoch|migrationId|SHA-256(seal)`.
    public static func deliveryStatement(accountId: String, credId: String, fromEpoch: Int64, toEpoch: Int64, migrationId: String, seal: String) -> String {
        let digest = PqBin.hex(Array(SHA256.hash(data: PqBin.unhex(seal) ?? [])))
        return [tagDelivery, accountId, credId, String(fromEpoch), String(toEpoch), migrationId, digest].joined(separator: "|")
    }

    /// An admin phone opens its delivery: `states[i]` is the verified state of `entries[i]` from genesis, `head` the
    /// effective head (as umkRotation.ts `openUmkDelivery`). The caller wipes the keys it gets.
    public static func openDelivery(_ delivery: JSONValue, states: [AuthState.State], entries: [JSONValue], head: AuthState.State,
                                    credId: String, kemBackupSeed: [UInt8], now: Int64) throws -> Opened {
        guard let d = delivery.object else { throw Failure("bad-encoding") }
        if d["t"]?.string != "umk-delivery" || d["v"]?.safeInt != 1 { throw Failure(d["t"]?.isJSString == true ? "unsupported-version" : "bad-encoding") }
        let keys = ["v", "t", "accountId", "credId", "migrationId", "fromEpoch", "toEpoch", "initiator", "seal", "sig"]
        guard Set(d.keys) == Set(keys),
              let acct = d["accountId"]?.string, CanonicalJson.isLowerHex(acct, bytes: 16), let cid = d["credId"]?.string, CanonicalJson.isLowerHex(cid, bytes: 32),
              let mid = d["migrationId"]?.string, CanonicalJson.isLowerHex(mid, bytes: 16), let ini = d["initiator"]?.string, CanonicalJson.isLowerHex(ini, bytes: 32),
              let seal = d["seal"]?.string, CanonicalJson.isLowerHex(seal), let from = d["fromEpoch"]?.safeInt, let to = d["toEpoch"]?.safeInt,
              from >= 1, to == from + 1, d["sig"]?.object != nil else { throw Failure("bad-encoding") }
        if cid != credId || acct != head.body["accountId"]?.string { throw Failure("delivery-mismatch") }
        if states.count != entries.count { throw Failure("bad-encoding") }
        guard let i = states.firstIndex(where: { $0.body["transition"]?.string == "umk-rotate" && $0.body["umkEpoch"]?.safeInt == to }), i >= 1 else {
            throw Failure("auth-state-unknown")
        }
        let hop = entries[i]
        if AuthState.isEffectEntry(hop) { throw Failure("delivery-mismatch") }
        let before = states[i - 1], after = states[i]
        guard let signer = hop["sigs"]?.array?.first(where: { $0["role"]?.string == "credential" })?["cred"]?.string, signer == ini,
              let se = before.body["credentials"]?.array?.first(where: { $0["id"]?.string == signer }),
              se["permissions"]?.array?.contains(.string("admin")) == true,
              let rh = se["recordHash"]?.string, let rec = before.records[rh], let edPub = rec["edPub"]?.string, let mlPub = rec["mldsaPub"]?.string else {
            throw Failure("delivery-mismatch")
        }
        guard let me = AuthState.credentialIn(head.body, credId, now: now), me["permissions"]?.array?.contains(.string("admin")) == true,
              ["phone", "key-surface"].contains(me["kind"]?.string ?? "") else { throw Failure("not-a-holder") }
        guard d["sig"]?["cred"]?.string == signer else { throw Failure("delivery-mismatch") }
        do {
            try Credential.verifySignature(edPub: PqBin.unhex(edPub) ?? [], mldsaPub: PqBin.unhex(mlPub) ?? [], purpose: tagDelivery,
                                           payload: Array(deliveryStatement(accountId: acct, credId: cid, fromEpoch: from, toEpoch: to, migrationId: mid, seal: seal).utf8),
                                           sig: EnrolmentV3.anyOf(d["sig"]))
        } catch { throw Failure("delivery-mismatch") }
        var plain: [UInt8]
        do {
            let r = try PqHybrid.hybridOpen(recipientSecretKey: kemBackupSeed, expectedPurpose: tagDelivery,
                                            context: [PqBin.unhex(acct) ?? [], PqBin.unhex(cid) ?? [], PqBin.u64be(UInt64(to)), PqBin.unhex(mid) ?? []],
                                            sealed: PqBin.unhex(seal) ?? [])
            if PqBin.hex(r.header.senderKeyId) != ini { throw Failure("delivery-mismatch") }
            plain = r.plaintext
        } catch let f as Failure {
            throw f
        } catch {
            throw Failure("decrypt-failed")
        }
        defer { PqBin.zero(&plain) }
        guard let o = JSONValue.parse(String(decoding: plain, as: UTF8.self))?.object else { throw Failure("bad-encoding") }
        let allowed: Set<String> = ["migrationId", "newUmk", "oldUmk", "newSrk", "oldSrk"]
        guard Set(o.keys).isSubset(of: allowed), o["migrationId"]?.string == mid,
              let nu = o["newUmk"]?.string, CanonicalJson.isLowerHex(nu, bytes: 32), let ou = o["oldUmk"]?.string, CanonicalJson.isLowerHex(ou, bytes: 32),
              let ns = o["newSrk"]?.string, CanonicalJson.isLowerHex(ns, bytes: 32) else { throw Failure("bad-encoding") }
        if let os = o["oldSrk"], !(os.string.map { CanonicalJson.isLowerHex($0, bytes: 32) } ?? false) { throw Failure("bad-encoding") }
        var out = Opened(migrationId: mid, toEpoch: to, newUmk: PqBin.unhex(nu) ?? [], oldUmk: PqBin.unhex(ou) ?? [], newSrk: PqBin.unhex(ns) ?? [],
                         oldSrk: o["oldSrk"]?.string.flatMap { PqBin.unhex($0) })
        if !candidateMatches(out.newUmk, after.body) || !candidateMatches(out.oldUmk, before.body) {
            PqBin.zero(&out.newUmk); PqBin.zero(&out.oldUmk); PqBin.zero(&out.newSrk)
            throw Failure("umk-mismatch")
        }
        return out
    }

    // MARK: the box journal's rules (§33.3)

    public static func migrationPath(compromise: Bool, reencrypt: String) -> [String] {
        var p = ["state-advanced"]
        if compromise { p += ["slot-staged", "slot-verified"] }
        p += ["backup-sealed", "backup-verified", "wraps-committed"]
        if compromise { p.append("old-slot-retired") }
        if compromise && reencrypt == "requested" { p.append("reencrypt-running") }
        return p + ["done"]
    }

    public static func nextStep(step: String, compromise: Bool, reencrypt: String) -> String {
        let path = migrationPath(compromise: compromise, reencrypt: reencrypt)
        guard let i = path.firstIndex(of: step) else { return path[0] }
        return path[min(i + 1, path.count - 1)]
    }

    /// "exposed" | "rekeying" | "clear" (§33.4, O-3).
    public static func diskExposure(step: String, compromise: Bool, reencrypt: String) -> String {
        if compromise { return step == "done" && reencrypt == "requested" ? "clear" : "exposed" }
        return step == "done" ? "clear" : "rekeying"
    }

    /// The journal one step on, or `migration-step` for any other target.
    public static func advance(_ record: JSONValue, to: String, at: Int64, keyslotGen: Int64? = nil) throws -> JSONValue {
        guard var r = record.object, let step = r["step"]?.string, case .bool(let comp)? = r["compromise"], let re = r["reencrypt"]?.string else { throw Failure("bad-encoding") }
        if step == "done" || to != nextStep(step: step, compromise: comp, reencrypt: re) { throw Failure("migration-step") }
        r["step"] = .string(to)
        r["updatedAt"] = .int(at)
        if let g = keyslotGen { r["keyslotGen"] = .int(g) }
        return .object(r)
    }

    public static func oldMaterialDestroyable(_ records: [JSONValue]) -> Bool {
        records.allSatisfy { r in
            ["done", "old-slot-retired", "reencrypt-running"].contains(r["step"]?.string ?? "") &&
                (r["archives"]?.object?.values.allSatisfy { $0.string == "rewrapped" } ?? true)
        }
    }

    /// `flagship/archive-rewrap/v1|accountId|serverId|migrationId|archiveId|newRecipientKeyId|wrapDigest`.
    public static func archiveRewrapStatement(accountId: String, serverId: String, migrationId: String, archiveId: String, newRecipientKeyId: String, wrapDigest: String) throws -> String {
        for (v, n) in [(accountId, 16), (serverId, 32), (migrationId, 16), (archiveId, 16), (newRecipientKeyId, 32), (wrapDigest, 32)] where !CanonicalJson.isLowerHex(v, bytes: n) {
            throw Failure("bad-encoding")
        }
        return [tagArchiveRewrap, accountId, serverId, migrationId, archiveId, newRecipientKeyId, wrapDigest].joined(separator: "|")
    }
}
