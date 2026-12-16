import Foundation

/// Verify-only Swift port of packages/protocol/src/authState.ts (spec R2): the account's authorization state
/// (`flagship/auth-state/v1`, pq-suites.md §28: people, per-person recovery factors), the recovery-replace delta, its
/// effect entry and the effective head (§28.10), the cancel (§32.6), the recovery machine (§32.3), the receipt
/// freshness hook (§26.7.3) and the holder's floor rule (§28.5). The /boot projection is the box's and is not here.
/// Pinned by packages/protocol/test-vectors/auth-state (AuthStateVectorTests). Clean cutover (§26.1): one version;
/// any other is refused with `unsupported-version`.
///
/// Public API: AuthState.State, AuthState.Refusal, verifyHop, verifyChain, stateHash, proposalHash, hopTouchesPerson,
/// verifyProposal, applyRecoveryDelta, decisionFields, effectiveHead, requireEffective, receiptFreshness, holderCheck,
/// verifyRecoveryCancel, RecoveryRecord, RecoveryEvent, recoveryStep, parsePermission, isSensitive, credentialId,
/// recordHash, verifyCredentialSignature.
public enum AuthState {
    public static let tagAuthState = "flagship/auth-state/v1"
    public static let tagRecoveryProposal = "flagship/recovery-proposal/v1"
    public static let tagRecoveryCancel = "flagship/recovery-cancel/v1"
    public static let tagServerJoin = "flagship/server-join/v1"
    /// §28.12: a join slot lives no longer than the longest recipe (24 h).
    public static let joinSlotMaxMs: Int64 = 86_400_000
    public static let tagCredentialId = "flagship/credential-id/v1"
    public static let tagCredentialRecord = "flagship/credential-record/v1"
    public static let skewMs: Int64 = 300_000
    public static let receiptMaxAgeMs: Int64 = 86_400_000
    public static let recoveryDelaySec: Int64 = 259_200
    public static let maxSafe: Int64 = 9_007_199_254_740_991
    static let adminKinds = ["phone", "key-surface"]
    /// §26.8 caps (`bad-encoding` above them).
    static let capCredentials = 128, capPeople = 64, capServers = 64, capPermissions = 64, capRecords = 16, capSigs = 3, capSlots = 16, capBodyBytes = 262_144
    static let zeroHash = String(repeating: "0", count: 64)
    static let transitions = ["genesis", "change", "recovery-replace", "umk-rotate", "recovery-retire", "server-join"]
    static let roles = ["credential", "recovery-authority", "recovery-authority-new", "umk-proof", "umk-proof-new", "join-slot", "server"]
    static let levels = ["admin", "member"]
    static let kinds = ["phone", "watch", "browser", "key-surface", "share"]
    static let custody = ["software", "hardware-wrapped", "hardware"]
    static let fixedPerms = ["admin", "order:lifecycle", "order:apps", "order:members", "order:debug", "restore-unlock", "wallet",
                             "use:apps", "use:directory", "use:household", "use:calls", "use:vault"]

    /// A §26.5 refusal; `got` names the version received for `unsupported-version`; `at` the entry index of a chain walk.
    public struct Refusal: Error, Equatable {
        public let code: String
        public let got: String?
        public var at: Int?
        init(_ code: String, got: String? = nil, at: Int? = nil) { self.code = code; self.got = got; self.at = at }
    }

    /// An accepted state: its body, hash and the records (by recordHash) its credentials name.
    public struct State {
        public let body: JSONValue
        public let stateHash: String
        public let records: [String: JSONValue]
    }

    // MARK: helpers

    static func str(_ v: JSONValue?, _ k: String) -> String { v?[k]?.string ?? "" }
    static func int(_ v: JSONValue?, _ k: String) -> Int64 { v?[k]?.safeInt ?? -1 }
    static func lpTagHash(_ tag: String, _ bytes: [UInt8]) -> String {
        let t = Array(tag.utf8)
        return CanonicalJson.sha256Hex([UInt8(t.count)] + t + bytes)
    }
    static func unhex(_ s: String) -> [UInt8] { (try? CanonicalJson.hexToBytes(s)) ?? [] }
    static func sorted(_ keys: [String]) -> Bool {
        zip(keys, keys.dropFirst()).allSatisfy { CanonicalJson.utf16Less($0, $1) }
    }
    static func exactKeys(_ o: [String: JSONValue], _ req: [String], _ opt: [String] = []) throws {
        for k in req where o[k] == nil { throw Refusal("bad-encoding") }
        for k in o.keys where !req.contains(k) && !opt.contains(k) { throw Refusal("bad-encoding") }
    }
    static func ensure(_ ok: Bool, _ code: String = "bad-encoding") throws { if !ok { throw Refusal(code) } }
    static func gotString(_ v: JSONValue?) -> String {
        guard let v else { return "undefined" }
        if case .string(let s) = v { return s }
        if let n = v.safeInt { return String(n) }
        return (try? CanonicalJson.canonicalJson(v)) ?? "?"
    }
    static func canon(_ v: JSONValue?) -> String? { try? CanonicalJson.canonicalJson(v ?? .null) }
    static func same(_ a: JSONValue?, _ b: JSONValue?) -> Bool { canon(a) == canon(b) }
    static func canonBytes(_ v: JSONValue) throws -> [UInt8] {
        do { return try CanonicalJson.canonicalJsonBytes(v) } catch { throw Refusal("bad-encoding") }
    }
    static func arr(_ v: JSONValue?, _ k: String) -> [JSONValue] { v?[k]?.array ?? [] }
    static func with(_ v: JSONValue, _ changes: [String: JSONValue]) -> JSONValue {
        var o = v.object ?? [:]
        for (k, x) in changes { o[k] = x }
        return .object(o)
    }
    static func without(_ v: JSONValue, _ key: String) -> JSONValue {
        var o = v.object ?? [:]
        o[key] = nil
        return .object(o)
    }

    public static func credentialId(edPub: [UInt8], mldsaPub: [UInt8]) -> String {
        CanonicalJson.hex(Array(CanonicalJson.sha256(Array(tagCredentialId.utf8) + edPub + mldsaPub)))
    }
    public static func recordHash(_ record: JSONValue) throws -> String {
        lpTagHash(tagCredentialRecord, try CanonicalJson.canonicalJsonBytes(record))
    }
    public static func stateHash(_ body: JSONValue) throws -> String {
        lpTagHash(tagAuthState, try CanonicalJson.canonicalJsonBytes(body))
    }
    /// §32.2: the recovery-replace hop without its `rp3`.
    public static func proposalHash(_ hop: JSONValue) throws -> String {
        let o: JSONValue = ["body": hop["body"] ?? .null, "records": hop["records"] ?? .null, "sigs": hop["sigs"] ?? .null]
        return lpTagHash(tagRecoveryProposal, try CanonicalJson.canonicalJsonBytes(o))
    }
    static func recordId(_ r: JSONValue) -> String { credentialId(edPub: unhex(str(r, "edPub")), mldsaPub: unhex(str(r, "mldsaPub"))) }

    static func hexDigits(_ s: String) -> Bool { s.utf8.allSatisfy { (0x30...0x39).contains($0) || (0x61...0x66).contains($0) } }

    /// §27.2 steps 1, 3-5: "ok", "signature-missing", "bad-encoding", "bad-signature" or "mixed-credential".
    public static func verifyCredentialSignature(edPub: String, mldsaPub: String, purpose: String, payload: [UInt8], sig: JSONValue?) -> String {
        let ed = str(sig, "ed"), ml = str(sig, "mldsa")
        if ed.isEmpty || ml.isEmpty { return "signature-missing" }
        if !hexDigits(ed) || !hexDigits(ml) { return "bad-encoding" }
        guard CanonicalJson.isLowerHex(ed, bytes: 64), CanonicalJson.isLowerHex(ml, bytes: 3309) else { return "bad-signature" }
        let edp = unhex(edPub), mlp = unhex(mldsaPub)
        guard let m = try? PqHybrid.hybridSigMessage(publicKey: edp + mlp, purpose: purpose, payload: payload) else { return "bad-signature" }
        let edOk = PqHybrid.ed25519VerifyStrict(signature: unhex(ed), message: m, publicKey: edp)
        let mlOk = mlp.count == 1952 && PqPrim.mldsaVerify(mlp, m, ctx: PqBin.utf8(PqHybrid.tagHybridSigEd25519MlDsa65V1), sig: unhex(ml))
        if edOk && mlOk { return "ok" }
        return edOk || mlOk ? "mixed-credential" : "bad-signature"
    }
    static func verifySig(_ keys: JSONValue?, _ purpose: String, _ payload: [UInt8], _ s: JSONValue) -> String {
        verifyCredentialSignature(edPub: str(keys, "edPub"), mldsaPub: str(keys, "mldsaPub"), purpose: purpose, payload: payload, sig: s)
    }

    /// §28.4 grammar: (name, server).
    public static func parsePermission(_ p: String) -> (name: String, server: String?)? {
        if fixedPerms.contains(p) { return (p, nil) }
        guard let i = p.firstIndex(of: ":") else { return nil }
        let name = String(p[..<i]), server = String(p[p.index(after: i)...])
        let hex64 = server.utf8.count == 64 && CanonicalJson.isLowerHex(server)
        if ["unlock", "backup-open", "restore-to"].contains(name) && (hex64 || server == "*") { return (name, server) }
        if name == "lease" && hex64 { return (name, server) }
        return nil
    }
    /// §28.4 "Sensitive" (R2): an op name takes the §29.5 table's column F and com rows (`CommandV1.isSensitive`); a permission is
    /// sensitive when it is `admin`, `order:lifecycle`, `order:debug` or any `restore-to`.
    public static func isSensitive(_ p: String) -> Bool {
        if CommandV1.ops.contains(p) { return CommandV1.isSensitive(p, payload: [:]) }
        guard let q = parsePermission(p) else { return false }
        return ["admin", "order:lifecycle", "order:debug", "restore-to"].contains(q.name)
    }
    static func perms(_ c: JSONValue) -> [String] { c["permissions"]?.array?.compactMap(\.string) ?? [] }
    static func active(_ c: JSONValue, _ now: Int64) -> Bool { c["expiresAt"].flatMap(\.safeInt).map { now <= $0 } ?? true }
    /// The entry for `id` if it is unexpired at `now` (§28.1 R2): the hop's `issuedAt` for historical validation.
    public static func credentialIn(_ body: JSONValue, _ id: String, now: Int64) -> JSONValue? {
        guard let c = body["credentials"]?.array?.first(where: { str($0, "id") == id }), active(c, now) else { return nil }
        return c
    }
    public static func personIn(_ body: JSONValue, _ id: String) -> JSONValue? {
        body["people"]?.array?.first { str($0, "id") == id }
    }

    // MARK: parsing (§28.1, §28.2)

    static func obj(_ v: JSONValue?) throws -> [String: JSONValue] {
        guard let o = v?.object else { throw Refusal("bad-encoding") }
        return o
    }
    static func hexOk(_ v: JSONValue?, _ n: Int? = nil) -> Bool { CanonicalJson.isLowerHex(v, bytes: n) }
    static func time(_ v: JSONValue?) -> Bool { v?.time != nil }
    static func pos(_ v: JSONValue?) -> Bool { (v?.safeInt ?? 0) >= 1 }
    static func labelOk(_ l: JSONValue) -> Bool { hexOk(l) && (l.string?.utf8.count ?? 0) >= 56 }
    /// `rp3` is `.com`'s own factor grant (§32.2); verifiers only bound its shape.
    static func rp3Ok(_ v: JSONValue) -> Bool {
        guard let s = v.string, s.hasPrefix("rp3.") else { return false }
        let rest = s.utf8.dropFirst(4)
        return (1...256).contains(rest.count) && rest.allSatisfy { (0x30...0x39).contains($0) || (0x61...0x7a).contains($0) || $0 == 0x2e }
    }
    /// Wire text is read duplicate-member-safe (§26.8): a duplicate member is `bad-encoding`.
    static func textOrObj(_ v: JSONValue) throws -> JSONValue {
        guard case .string(let t) = v else { return v }
        guard !StrictJson.hasDuplicateMember(Data(t.utf8)), let p = JSONValue.parse(t) else { throw Refusal("bad-encoding") }
        return p
    }

    static func parseSignerKey(_ v: JSONValue?, extra: [String] = []) throws {
        let o = try obj(v)
        try exactKeys(o, ["id", "edPub", "mldsaPub"] + extra)
        try ensure(hexOk(o["id"], 32) && hexOk(o["edPub"], 32) && hexOk(o["mldsaPub"], 1952))
        try ensure(credentialId(edPub: unhex(str(v, "edPub")), mldsaPub: unhex(str(v, "mldsaPub"))) == str(v, "id"))
    }
    static func parseRecoverySet(_ v: JSONValue?) throws {
        try parseSignerKey(v, extra: ["escrowKemPub", "escrowKemKeyId", "escrowDigest"])
        try ensure(hexOk(v?["escrowKemPub"], 1216) && hexOk(v?["escrowKemKeyId"], 32) && hexOk(v?["escrowDigest"], 32))
        try ensure(CanonicalJson.hex(PqHybrid.pqKeyId(suite: 0x0001, publicKey: unhex(str(v, "escrowKemPub")))) == str(v, "escrowKemKeyId"))
    }
    static func parsePeople(_ v: JSONValue?) throws {
        guard let people = v?.array, people.count <= capPeople else { throw Refusal("bad-encoding") }
        for p in people {
            let o = try obj(p)
            try exactKeys(o, ["id", "level"], ["label", "recovery"])
            try ensure(hexOk(o["id"], 16) && levels.contains(o["level"]?.string ?? ""))
            if let l = o["label"] { try ensure(labelOk(l)) }
            if let r = o["recovery"] { try parseRecoverySet(r) }
        }
        try ensure(sorted(people.map { str($0, "id") }))
    }
    static func isDnsName(_ d: String) -> Bool {
        let labels = d.split(separator: ".", omittingEmptySubsequences: false)
        guard !d.isEmpty, d.utf8.count <= 253, labels.count >= 2 else { return false }
        return labels.allSatisfy { l in
            !l.isEmpty && l.utf8.count <= 63 && !l.hasPrefix("-") && !l.hasSuffix("-") &&
                l.utf8.allSatisfy { (0x61...0x7a).contains($0) || (0x30...0x39).contains($0) || $0 == 0x2d }
        }
    }
    @discardableResult
    static func parseEntries(_ v: JSONValue?, cap: Int) throws -> [JSONValue] {
        guard let creds = v?.array, creds.count <= cap else { throw Refusal("bad-encoding") }
        for e in creds {
            let m = try obj(e)
            guard kinds.contains(str(e, "kind")) else { throw Refusal("unsupported-version", got: gotString(m["kind"])) }
            let share = str(e, "kind") == "share"
            try exactKeys(m, ["id", "kind", "recordHash", "custody", "permissions"] + (share ? ["servers"] : ["person"]), ["label", "expiresAt"])
            if share {
                guard let sv = m["servers"]?.array, !sv.isEmpty else { throw Refusal("bad-encoding") }
                let ids = sv.compactMap(\.string)
                try ensure(ids.count == sv.count && sv.allSatisfy { hexOk($0, 32) } && sorted(ids))
            } else {
                try ensure(hexOk(m["person"], 16))
            }
            try ensure(hexOk(m["id"], 32) && hexOk(m["recordHash"], 32) && custody.contains(str(e, "custody")))
            guard let ps = m["permissions"]?.array, !ps.isEmpty, ps.count <= capPermissions else { throw Refusal("bad-encoding") }
            let names = ps.compactMap(\.string)
            try ensure(names.count == ps.count && names.allSatisfy { parsePermission($0) != nil } && sorted(names))
            if let l = m["label"] { try ensure(labelOk(l)) }
            if let x = m["expiresAt"] { try ensure(time(x)) }
        }
        try ensure(sorted(creds.map { str($0, "id") }))
        return creds
    }
    /// §28.12 reserved join slots, sorted by domain.
    static func parseSlots(_ v: JSONValue?) throws {
        guard let slots = v?.array, !slots.isEmpty, slots.count <= capSlots else { throw Refusal("bad-encoding") }
        for e in slots {
            let m = try obj(e)
            try exactKeys(m, ["domain", "enrolKey", "expiresAt", "unlockMode", "by"], ["replaces"])
            try ensure(isDnsName(str(e, "domain")) && time(m["expiresAt"]) && ["approve", "lease"].contains(str(e, "unlockMode")) &&
                hexOk(m["by"], 32) && (m["replaces"].map { hexOk($0, 32) } ?? true))
            try parseSignerKey(m["enrolKey"])
        }
        try ensure(sorted(slots.map { str($0, "domain") }))
    }

    static func parseBody(_ b: JSONValue?, gym: Bool) throws {
        let o = try obj(b)
        guard o["v"]?.isOne == true else { throw Refusal("unsupported-version", got: gotString(o["v"])) }
        guard transitions.contains(str(b, "transition")) else { throw Refusal("unsupported-version", got: gotString(o["transition"])) }
        try exactKeys(o, ["v", "accountId", "version", "prevHash", "transition", "issuedAt", "umkEpoch", "umkProofKey", "accountBackupRecipient",
                          "people", "recoveryDelaySec", "servers", "credentials"], ["policy", "slots"])
        try ensure(hexOk(o["accountId"], 16) && pos(o["version"]) && hexOk(o["prevHash"], 32) && time(o["issuedAt"]) && pos(o["umkEpoch"]))
        try parseSignerKey(o["umkProofKey"])
        let r = try obj(o["accountBackupRecipient"])
        try exactKeys(r, ["keyId", "xwingPub"])
        try ensure(hexOk(r["keyId"], 32) && hexOk(r["xwingPub"], 1216))
        try ensure(CanonicalJson.hex(PqHybrid.pqKeyId(suite: 0x0001, publicKey: unhex(str(o["accountBackupRecipient"], "xwingPub")))) ==
            str(o["accountBackupRecipient"], "keyId"))
        try ensure(gym ? pos(o["recoveryDelaySec"]) : o["recoveryDelaySec"]?.safeInt == recoveryDelaySec)
        try parsePeople(o["people"])
        guard let servers = o["servers"]?.array, servers.count <= capServers else { throw Refusal("bad-encoding") }
        var domains = Set<String>()
        for e in servers {
            let m = try obj(e)
            try exactKeys(m, ["serverId", "domain", "stkEd", "stkMldsa", "bootKeyId", "boxKemId", "custody", "unlockMode"])
            try ensure(hexOk(m["serverId"], 32) && hexOk(m["stkEd"], 32) && hexOk(m["stkMldsa"], 1952) && hexOk(m["bootKeyId"], 32) &&
                hexOk(m["boxKemId"], 32) && isDnsName(str(e, "domain")) && ["tpm", "software"].contains(str(e, "custody")) &&
                ["approve", "lease"].contains(str(e, "unlockMode")))
            try ensure(CanonicalJson.hex(PqHybrid.pqKeyId(suite: 0x0002, publicKey: unhex(str(e, "stkEd")) + unhex(str(e, "stkMldsa")))) == str(e, "serverId"))
            try ensure(domains.insert(str(e, "domain")).inserted)
        }
        try ensure(sorted(servers.map { str($0, "serverId") }))
        try parseEntries(o["credentials"], cap: capCredentials)
        if o["slots"] != nil { try parseSlots(o["slots"]) }
        try ensure(((try? CanonicalJson.canonicalJsonBytes(b ?? .null))?.count ?? Int.max) <= capBodyBytes)
        if let p = o["policy"] {
            let pm = try obj(p)
            try exactKeys(pm, ["minCustody"])
            for (k, v) in try obj(pm["minCustody"]) { try ensure(parsePermission(k) != nil && custody.contains(v.string ?? "")) }
        }
    }
    static func parseDelta(_ b: JSONValue?) throws {
        let o = try obj(b)
        guard o["v"]?.isOne == true else { throw Refusal("unsupported-version", got: gotString(o["v"])) }
        guard str(b, "transition") == "recovery-replace" else { throw Refusal("unsupported-version", got: gotString(o["transition"])) }
        try exactKeys(o, ["v", "accountId", "transition", "issuedAt", "baseVersion", "baseHash", "person", "add", "remove"], ["recovery"])
        try ensure(hexOk(o["accountId"], 16) && time(o["issuedAt"]) && pos(o["baseVersion"]) && hexOk(o["baseHash"], 32) && hexOk(o["person"], 16))
        let add = try parseEntries(o["add"], cap: capRecords)
        for a in add where str(a, "kind") == "share" || str(a, "person") != str(b, "person") { throw Refusal("bad-encoding") }
        guard let rm = o["remove"]?.array, rm.count <= capCredentials, rm.allSatisfy({ hexOk($0, 32) }),
              sorted(rm.compactMap(\.string)) else { throw Refusal("bad-encoding") }
        if let r = o["recovery"] { try parseRecoverySet(r) }
        try ensure(!(add.isEmpty && rm.isEmpty && o["recovery"] == nil))
        try ensure(((try? CanonicalJson.canonicalJsonBytes(b ?? .null))?.count ?? Int.max) <= capBodyBytes)
    }
    static func parseSig(_ v: JSONValue) throws {
        let o = try obj(v)
        let role = str(v, "role")
        try ensure(roles.contains(role))
        if role == "credential" {
            try exactKeys(o, ["role", "cred"], ["ed", "mldsa"])
            try ensure(hexOk(o["cred"], 32))
        } else if role == "recovery-authority" || role == "recovery-authority-new" {
            try exactKeys(o, ["role", "person"], ["ed", "mldsa"])
            try ensure(hexOk(o["person"], 16))
        } else {
            try exactKeys(o, ["role"], ["ed", "mldsa"])
        }
        for k in ["ed", "mldsa"] { if let x = o[k] { try ensure(x.string.map(hexDigits) ?? false) } }
    }
    /// Signatures sort by role\0(cred|person).
    static func sigKey(_ s: JSONValue) -> String { str(s, "role") + "\u{0}" + (s["cred"]?.string ?? s["person"]?.string ?? "") }
    static func parseRecord(_ r: JSONValue) throws {
        let o = try obj(r)
        guard o["v"]?.isOne == true else { throw Refusal("unsupported-version", got: gotString(o["v"])) }
        guard kinds.contains(str(r, "kind")) else { throw Refusal("unsupported-version", got: gotString(o["kind"])) }
        try exactKeys(o, ["v", "kind", "edPub", "mldsaPub", "kemUnlockPub", "custody", "createdAt"], ["kemBackupPub"])
        try ensure(hexOk(o["edPub"], 32) && hexOk(o["mldsaPub"], 1952) && hexOk(o["kemUnlockPub"], 1216))
        let backupOk = o["kemBackupPub"].map { hexOk($0, 1216) } ?? (str(r, "kind") == "watch")
        try ensure(backupOk && custody.contains(str(r, "custody")) && time(o["createdAt"]))
    }
    static func parseSigsAndRecords(_ o: [String: JSONValue]) throws {
        guard let sigs = o["sigs"]?.array, let records = o["records"]?.array, sigs.count <= capSigs, records.count <= capRecords else {
            throw Refusal("bad-encoding")
        }
        for s in sigs { try parseSig(s) }
        try ensure(sorted(sigs.map(sigKey)))
        for r in records { try parseRecord(r) }
        try ensure(sorted(records.map(recordId)))
    }
    /// A full-state hop (§28.2); a `recovery-replace` delta is never a chain hop (`auth-state-chain`).
    static func parseHopValue(_ h: JSONValue, gym: Bool) throws -> JSONValue {
        let h = try textOrObj(h)
        let o = try obj(h)
        if let b = o["body"]?.object, b["v"]?.isOne == true, b["transition"]?.string == "recovery-replace" { throw Refusal("auth-state-chain") }
        try parseBody(o["body"], gym: gym)
        try exactKeys(o, ["body", "sigs", "records"], ["rp3"])
        if let rp3 = o["rp3"] { try ensure(str(o["body"], "transition") == "recovery-retire" && rp3Ok(rp3)) }
        try parseSigsAndRecords(o)
        return h
    }
    static func parseProposalValue(_ h: JSONValue) throws -> JSONValue {
        let h = try textOrObj(h)
        let o = try obj(h)
        try parseDelta(o["body"])
        try exactKeys(o, ["body", "sigs", "records"], ["rp3"])
        if let rp3 = o["rp3"] { try ensure(rp3Ok(rp3)) }
        try parseSigsAndRecords(o)
        return h
    }
    static func sigKeyOk(_ ed: String, _ ml: String) -> Bool {
        (try? PqHybrid.parseHybridSigPublicKey(unhex(ed) + unhex(ml))) != nil && ml.utf8.count == 3904
    }
    static func requireHalves(_ s: JSONValue) throws {
        if str(s, "ed").isEmpty || str(s, "mldsa").isEmpty { throw Refusal("signature-missing") }
    }
    static func recordKeysOk(_ r: JSONValue) throws {
        if !sigKeyOk(str(r, "edPub"), str(r, "mldsaPub")) { throw Refusal("bad-public-key") }
        do {
            _ = try PqHybrid.parseHybridSealPublicKey(unhex(str(r, "kemUnlockPub")))
            if r["kemBackupPub"] != nil { _ = try PqHybrid.parseHybridSealPublicKey(unhex(str(r, "kemBackupPub"))) }
        } catch { throw Refusal("bad-public-key") }
        if r["kemBackupPub"] != nil && str(r, "kemBackupPub") == str(r, "kemUnlockPub") { throw Refusal("bad-public-key") }
    }
    static func recoverySetKeysOk(_ set: JSONValue) throws {
        if !sigKeyOk(str(set, "edPub"), str(set, "mldsaPub")) { throw Refusal("bad-public-key") }
        do { _ = try PqHybrid.parseHybridSealPublicKey(unhex(str(set, "escrowKemPub"))) } catch { throw Refusal("bad-public-key") }
    }
    /// §26.8 deterministic delivery: exactly the records the entries name that no entry of `prevCreds` names.
    static func resolveRecords(_ entries: [JSONValue], _ prevCreds: [JSONValue], _ carried: [JSONValue],
                               _ store: [String: JSONValue]) throws -> (merged: [String: JSONValue], fresh: [String: JSONValue]) {
        var fresh: [String: JSONValue] = [:]
        for r in carried { fresh[recordId(r)] = r }
        let known = Set(prevCreds.map { str($0, "recordHash") })
        var used = Set<String>()
        var merged: [String: JSONValue] = [:]
        for c in entries {
            let rh = str(c, "recordHash")
            let rec: JSONValue
            if known.contains(rh) {
                guard let r = store[rh], recordId(r) == str(c, "id") else { throw Refusal("bad-encoding") }
                rec = r
            } else {
                guard let r = fresh[str(c, "id")], try recordHash(r) == rh else { throw Refusal("bad-encoding") }
                used.insert(str(c, "id"))
                rec = r
            }
            try ensure(str(rec, "kind") == str(c, "kind") && str(rec, "custody") == str(c, "custody"))
            merged[rh] = rec
        }
        try ensure(used.count == fresh.count)
        return (merged, fresh)
    }

    // MARK: verifying a hop (§28.3)

    /// `verifyHop` of a hop's wire text, read duplicate-member-safe (§26.8): a duplicate member is `bad-encoding`.
    public static func verifyHop(_ prev: State?, text: String, records: [String: JSONValue]? = nil, now: Int64, gym: Bool = false) throws -> State {
        try verifyHop(prev, .string(text), records: records, now: now, gym: gym)
    }

    /// Verifies `hop` after `prev` (nil for a genesis) in the order of §28.3; throws the first failing check's Refusal.
    public static func verifyHop(_ prev: State?, _ hopJson: JSONValue, records: [String: JSONValue]? = nil, now: Int64, gym: Bool = false) throws -> State {
        let hop = try parseHopValue(hopJson, gym: gym)
        let store = records ?? prev?.records ?? [:]
        let body = hop["body"]!
        let (merged, fresh) = try resolveRecords(arr(body, "credentials"), arr(prev?.body, "credentials"), arr(hop, "records"), store)
        if !sigKeyOk(str(body["umkProofKey"], "edPub"), str(body["umkProofKey"], "mldsaPub")) ||
            !arr(body, "servers").allSatisfy({ sigKeyOk(str($0, "stkEd"), str($0, "stkMldsa")) }) ||
            !arr(body, "slots").allSatisfy({ sigKeyOk(str($0["enrolKey"], "edPub"), str($0["enrolKey"], "mldsaPub")) }) {
            throw Refusal("bad-public-key")
        }
        for p in arr(body, "people") { if let r = p["recovery"] { try recoverySetKeysOk(r) } }
        do { _ = try PqHybrid.parseHybridSealPublicKey(unhex(str(body["accountBackupRecipient"], "xwingPub"))) } catch { throw Refusal("bad-public-key") }
        for r in fresh.values { try recordKeysOk(r) }

        let transition = str(body, "transition")
        if let p = prev {
            if transition == "genesis" || str(body, "accountId") != str(p.body, "accountId") || int(body, "version") != int(p.body, "version") + 1 ||
                str(body, "prevHash") != p.stateHash || !(int(body, "issuedAt") > int(p.body, "issuedAt")) {
                throw Refusal("auth-state-chain")
            }
        } else if transition != "genesis" || int(body, "version") != 1 || str(body, "prevHash") != zeroHash {
            throw Refusal("auth-state-chain")
        }
        if int(body, "issuedAt") > now + skewMs { throw Refusal("not-yet-valid") }
        let sigs = arr(hop, "sigs")
        if transition == "server-join", let p = prev {
            try checkServerJoin(p, body, sigs)
            try checkKindsAndPeople(body)
            try checkInvariants(body)
            return State(body: body, stateHash: try stateHash(body), records: merged)
        }
        try checkSigners(prev, body, sigs, merged)
        try checkScope(prev?.body, body, sigs)
        try checkInvariants(body)
        return State(body: body, stateHash: try stateHash(body), records: merged)
    }

    /// The recovery set of the person `credId` belongs to, in `body` (for a change: `credId`'s person from `prevBody`).
    static func recoverySetOfSigner(_ body: JSONValue, _ credId: String, _ at: Int64, _ prevBody: JSONValue? = nil) -> JSONValue? {
        guard let e = credentialIn(prevBody ?? body, credId, now: at), let person = e["person"]?.string else { return nil }
        return personIn(body, person)?["recovery"]
    }

    /// The exact signature set of each full-state transition (§28.3 R2), checked and verified.
    static func checkSigners(_ prev: State?, _ body: JSONValue, _ sigs: [JSONValue], _ merged: [String: JSONValue]) throws {
        let payload = try canonBytes(body)
        let transition = str(body, "transition")
        let genesis = transition == "genesis"
        let keyState = genesis ? body : prev?.body ?? .null
        let keyRecords = genesis ? merged : prev?.records ?? [:]
        let have = sigs.map { str($0, "role") }.sorted()
        func only(_ want: [String]) -> Bool { want.sorted() == have }
        let credSig = sigs.first { str($0, "role") == "credential" }
        let issuedAt = int(body, "issuedAt")
        switch transition {
        case "genesis":
            // The founder's person may start without recovery factors [P48]: then only its credential signs.
            let set = credSig.flatMap { recoverySetOfSigner(body, str($0, "cred"), issuedAt) }
            if !only(set != nil ? ["credential", "recovery-authority"] : ["credential"]) { throw Refusal("auth-state-signers") }
        case "change":
            let prevSet = credSig.flatMap { recoverySetOfSigner(prev?.body ?? .null, str($0, "cred"), issuedAt) }
            let newSet = credSig.flatMap { recoverySetOfSigner(body, str($0, "cred"), issuedAt, prev?.body) }
            let setting = newSet != nil && !same(prevSet, newSet)
            if !only(setting ? ["credential", "recovery-authority-new"] : ["credential"]) { throw Refusal("auth-state-signers") }
        case "umk-rotate":
            if !only(["credential", "umk-proof", "umk-proof-new"]) { throw Refusal("auth-state-signers") }
        case "recovery-retire":
            if !only(["recovery-authority", "umk-proof"]) { throw Refusal("auth-state-signers") }
        default:
            throw Refusal("auth-state-chain")
        }
        var signerEntry: JSONValue?
        for s in sigs {
            try requireHalves(s)
            var keys: JSONValue?
            switch str(s, "role") {
            case "credential":
                // §28.11 historical validation: unexpired at the hop's own issuedAt.
                signerEntry = credentialIn(keyState, str(s, "cred"), now: issuedAt)
                keys = signerEntry.flatMap { keyRecords[str($0, "recordHash")] }
                if keys == nil { throw Refusal("signer-unknown") }
            case "recovery-authority":
                guard let p = personIn(keyState, str(s, "person")), str(p, "level") == "admin" else { throw Refusal("auth-state-signers") }
                guard let r = p["recovery"] else { throw Refusal(transition == "recovery-retire" ? "recovery-retired" : "auth-state-signers") }
                keys = r
            case "recovery-authority-new":
                guard let r = personIn(body, str(s, "person"))?["recovery"] else { throw Refusal("auth-state-signers") }
                keys = r
            case "umk-proof": keys = prev?.body["umkProofKey"]
            default: keys = body["umkProofKey"]
            }
            let r = verifySig(keys, tagAuthState, payload, s)
            if r != "ok" { throw Refusal(r) }
        }
        // §28.3 self-removal: a credential without `admin` may sign only the change that removes itself.
        if let e = signerEntry, !perms(e).contains("admin"),
           !(transition == "change" && isSelfRemoval(prev?.body ?? .null, body, str(e, "id"))) {
            throw Refusal("auth-state-signers")
        }
        // The person rules: a factor-setting genesis or change binds the authority to the credential signer's person.
        let raSig = sigs.first { ["recovery-authority", "recovery-authority-new"].contains(str($0, "role")) }
        if raSig != nil && (genesis || transition == "change") {
            guard let e = signerEntry, let ra = raSig, ra["person"]?.string == e["person"]?.string else { throw Refusal("auth-state-signers") }
        }
    }

    /// The bytes a `server-join` signer signs (§28.12): `role` is `slot` or `server`.
    public static func serverJoinMessage(role: String, accountId: String, joinStateHash: String) -> [UInt8] {
        [UInt8]("\(tagServerJoin)|\(role)|\(accountId)|\(joinStateHash)".utf8)
    }

    /// §28.12: the state a `server-join` makes from `prev`, computed the same by every verifier.
    public static func applyServerJoin(_ prev: JSONValue, _ entry: JSONValue, issuedAt: Int64) throws -> JSONValue {
        let domain = str(entry, "domain")
        guard let slot = arr(prev, "slots").first(where: { str($0, "domain") == domain }) else { throw Refusal("slot-unavailable") }
        let gone = slot["replaces"]?.string
        let servers = (arr(prev, "servers").filter { str($0, "domain") != domain && (gone == nil || str($0, "serverId") != gone) } + [entry])
            .sorted { str($0, "serverId") < str($1, "serverId") }
        let lease = str(entry, "unlockMode") == "lease" ? "lease:\(str(entry, "serverId"))" : nil
        var credentials: [JSONValue] = []
        for c in arr(prev, "credentials") {
            var permissions = perms(c).filter { gone == nil || parsePermission($0)?.server != gone }
            if let l = lease, str(c, "id") == str(slot, "by"), !permissions.contains(l) {
                permissions = (permissions + [l]).sorted { CanonicalJson.utf16Less($0, $1) }
            }
            let shared = c["servers"]?.array.map { $0.filter { gone == nil || $0.string != gone } }
            if permissions.isEmpty || (shared?.isEmpty ?? false) { continue }
            var next = with(c, ["permissions": .array(permissions.map { .string($0) })])
            if let shared { next = with(next, ["servers": .array(shared)]) }
            credentials.append(next)
        }
        let slots = arr(prev, "slots").filter { str($0, "domain") != domain }
        let body = with(prev, [
            "version": .int(int(prev, "version") + 1), "prevHash": .string(try stateHash(prev)), "transition": "server-join",
            "issuedAt": .int(issuedAt), "servers": .array(servers), "credentials": .array(credentials),
        ])
        return slots.isEmpty ? without(body, "slots") : with(body, ["slots": .array(slots)])
    }

    /// §28.12: exactly one slot filled, unexpired, its reserver still `admin`; signed by the slot key and the new STK.
    static func checkServerJoin(_ prev: State, _ body: JSONValue, _ sigs: [JSONValue]) throws {
        let left = Set(arr(body, "slots").map { str($0, "domain") })
        let filled = arr(prev.body, "slots").filter { !left.contains(str($0, "domain")) }
        guard filled.count == 1 else { throw Refusal("slot-unavailable") }
        let slot = filled[0]
        let issued = int(body, "issuedAt")
        if issued > int(slot, "expiresAt") { throw Refusal("expired") }
        guard let by = credentialIn(prev.body, str(slot, "by"), now: issued), perms(by).contains("admin") else { throw Refusal("permission-denied") }
        let domain = str(slot, "domain")
        guard let entry = arr(body, "servers").first(where: { str($0, "domain") == domain }) else { throw Refusal("auth-state-scope") }
        let held = arr(prev.body, "servers").first { str($0, "domain") == domain }
        let roles = sigs.map { str($0, "role") }
        if roles.count != 2 || !roles.contains("join-slot") || !roles.contains("server") { throw Refusal("auth-state-signers") }
        let hash = try stateHash(body)
        let stk: JSONValue = ["edPub": .string(str(entry, "stkEd")), "mldsaPub": .string(str(entry, "stkMldsa"))]
        for s in sigs {
            try requireHalves(s)
            let server = str(s, "role") == "server"
            let r = verifySig(server ? stk : slot["enrolKey"], tagServerJoin,
                              serverJoinMessage(role: server ? "server" : "slot", accountId: str(body, "accountId"), joinStateHash: hash), s)
            if r != "ok" { throw Refusal(r) }
        }
        if held?["serverId"]?.string != slot["replaces"]?.string || str(entry, "unlockMode") != str(slot, "unlockMode") ||
            arr(prev.body, "servers").contains(where: { str($0, "serverId") == str(entry, "serverId") && str($0, "domain") != domain }) {
            throw Refusal("auth-state-scope")
        }
        if !same(try applyServerJoin(prev.body, entry, issuedAt: issued), body) { throw Refusal("auth-state-scope") }
    }

    /// §28.12: the slots a `change` adds or alters.
    static func checkNewSlots(_ prev: JSONValue, _ next: JSONValue, _ signer: String) throws {
        let issued = int(next, "issuedAt")
        for s in arr(next, "slots") {
            let domain = str(s, "domain")
            if let before = arr(prev, "slots").first(where: { str($0, "domain") == domain }), same(before, s) { continue }
            let held = arr(next, "servers").first { str($0, "domain") == domain }
            if str(s, "by") != signer || held?["serverId"]?.string != s["replaces"]?.string || !(int(s, "expiresAt") > issued) ||
                int(s, "expiresAt") > issued + joinSlotMaxMs + skewMs {
                throw Refusal("auth-state-scope")
            }
        }
    }

    /// §28.13: what a `change` may do to the server list. A server enters it only by a `server-join`, so a `change` adds
    /// none and alters no key of one; it may drop a server and switch its `unlockMode`: to `approve` (no credential keeps
    /// `lease:<serverId>`), or to `lease` (only the signer's own credential gains it).
    static func checkServersChange(_ prev: JSONValue, _ next: JSONValue, _ signer: String) throws {
        var held: [String: JSONValue] = [:]
        for s in arr(prev, "servers") { held[str(s, "serverId")] = s }
        func leaseHolders(_ b: JSONValue, _ id: String) -> Set<String> {
            Set(arr(b, "credentials").filter { perms($0).contains("lease:\(id)") }.map { str($0, "id") })
        }
        func withoutMode(_ v: JSONValue) -> JSONValue {
            var o = v.object ?? [:]
            o["unlockMode"] = nil
            return .object(o)
        }
        for server in arr(next, "servers") {
            let id = str(server, "serverId")
            guard let old = held[id], same(withoutMode(old), withoutMode(server)) else { throw Refusal("auth-state-scope") }
            if str(old, "unlockMode") == str(server, "unlockMode") { continue }
            if str(server, "unlockMode") == "approve" {
                if !leaseHolders(next, id).isEmpty { throw Refusal("auth-state-scope") }
            } else {
                let before = leaseHolders(prev, id)
                if leaseHolders(next, id).contains(where: { $0 != signer && !before.contains($0) }) { throw Refusal("auth-state-scope") }
            }
        }
    }

    /// §28.4 kind limits, the people rules of §28.1 and `servers` references; shared by every full state.
    static func checkKindsAndPeople(_ b: JSONValue) throws {
        let ids = Set(arr(b, "servers").map { str($0, "serverId") })
        var people: [String: JSONValue] = [:]
        for p in arr(b, "people") { people[str(p, "id")] = p }
        for p in arr(b, "people") where p["recovery"] != nil && str(p, "level") != "admin" { throw Refusal("auth-state-scope") }
        for c in arr(b, "credentials") {
            let kind = str(c, "kind")
            if kind != "share" && people[str(c, "person")] == nil { throw Refusal("auth-state-scope") }
            let shareServers = (c["servers"]?.array ?? []).compactMap(\.string)
            for p in perms(c) {
                guard let q = parsePermission(p) else { throw Refusal("bad-encoding") }
                if let s = q.server, s != "*", !ids.contains(s) { throw Refusal("auth-state-scope") }
                let bad: Bool
                switch kind {
                case "browser": bad = ["admin", "restore-unlock"].contains(q.name)
                case "watch": bad = q.name != "unlock"
                case "share":
                    bad = !(q.name == "unlock" && q.server != "*" && shareServers.contains(q.server ?? "")) &&
                        !["order:apps", "order:members", "order:lifecycle"].contains(q.name)
                default: bad = false
                }
                if bad { throw Refusal("auth-state-scope") }
                if q.name == "admin" && (!adminKinds.contains(kind) || str(people[str(c, "person")], "level") != "admin") { throw Refusal("auth-state-scope") }
                if (q.name == "wallet" || q.name.hasPrefix("use:")) && (kind == "watch" || kind == "share") { throw Refusal("auth-state-scope") }
            }
            for sv in shareServers where !ids.contains(sv) { throw Refusal("auth-state-scope") }
        }
    }

    static func checkInvariants(_ body: JSONValue) throws {
        let creds = arr(body, "credentials")
        if !creds.contains(where: { active($0, int(body, "issuedAt")) && perms($0).contains("admin") }) { throw Refusal("no-admin-left") }
        if let min = body["policy"]?["minCustody"]?.object {
            for c in creds {
                let have = custody.firstIndex(of: str(c, "custody")) ?? 0
                for p in perms(c) {
                    if let need = min[p]?.string, have < (custody.firstIndex(of: need) ?? 0) { throw Refusal("custody-below-policy") }
                }
            }
        }
    }

    static func checkScope(_ prev: JSONValue?, _ b: JSONValue, _ sigs: [JSONValue]) throws {
        try checkKindsAndPeople(b)
        let credCred = str(sigs.first { str($0, "role") == "credential" }, "cred")
        guard let p = prev else {
            if int(b, "umkEpoch") != 1 || b["slots"] != nil { throw Refusal("auth-state-scope") }
            // Only the founder's own person may carry a factor set at genesis.
            let founderPerson = arr(b, "credentials").first { str($0, "id") == credCred }?["person"]?.string
            for q in arr(b, "people") where q["recovery"] != nil && q["id"]?.string != founderPerson { throw Refusal("auth-state-scope") }
            return
        }
        func keep(_ f: [String]) throws { for k in f where !same(p[k], b[k]) { throw Refusal("auth-state-scope") } }
        switch str(b, "transition") {
        case "change":
            try keep(["umkEpoch", "umkProofKey", "accountBackupRecipient", "recoveryDelaySec"])
            // Only the signer's own person's factors may change.
            let signerPerson = credentialIn(p, credCred, now: int(b, "issuedAt")).flatMap { $0["person"]?.string }
            var prevPeople: [String: JSONValue] = [:]
            for q in arr(p, "people") { prevPeople[str(q, "id")] = q }
            for q in arr(b, "people") {
                if q["id"]?.string == signerPerson { continue }
                if !same(prevPeople[str(q, "id")]?["recovery"], q["recovery"]) { throw Refusal("auth-state-scope") }
            }
            try checkNewSlots(p, b, credCred)
            try checkServersChange(p, b, credCred)
        case "umk-rotate":
            try keep(["servers", "slots", "policy", "recoveryDelaySec", "people"])
            if int(b, "umkEpoch") != int(p, "umkEpoch") + 1 || str(b["umkProofKey"], "id") == str(p["umkProofKey"], "id") ||
                str(b["accountBackupRecipient"], "keyId") == str(p["accountBackupRecipient"], "keyId") {
                throw Refusal("auth-state-scope")
            }
        case "recovery-retire":
            // Exactly one person's recovery set removed, nothing else changed.
            let removed = arr(p, "people").filter { $0["recovery"] != nil && personIn(b, str($0, "id"))?["recovery"] == nil }
            guard removed.count == 1 else { throw Refusal("auth-state-scope") }
            let rid = str(removed[0], "id")
            let people = arr(p, "people").map { str($0, "id") == rid ? without($0, "recovery") : $0 }
            let strip: (JSONValue) -> JSONValue = { with($0, ["version": .int(0), "prevHash": .string(""), "transition": .string(""), "issuedAt": .int(0)]) }
            if !same(strip(with(p, ["people": .array(people)])), strip(b)) { throw Refusal("auth-state-scope") }
        default:
            throw Refusal("auth-state-chain")
        }
    }

    /// §28.3 self-removal: `next` is `prev` with exactly `credId` removed and nothing else changed (beyond version,
    /// prevHash, transition and issuedAt).
    public static func isSelfRemoval(_ prev: JSONValue, _ next: JSONValue, _ credId: String) -> Bool {
        let creds = arr(prev, "credentials")
        guard creds.contains(where: { str($0, "id") == credId }) else { return false }
        let strip: (JSONValue) -> JSONValue = { with($0, ["version": .int(0), "prevHash": .string(""), "transition": .string(""), "issuedAt": .int(0)]) }
        return same(strip(with(prev, ["credentials": .array(creds.filter { str($0, "id") != credId })])), strip(next))
    }

    /// Verifies a chain of full-state hops from its genesis; the result is the head. A refusal carries `at`.
    public static func verifyChain(_ hops: [JSONValue], now: Int64, gym: Bool = false) throws -> State {
        var state: State?
        for (i, h) in hops.enumerated() {
            do { state = try verifyHop(state, h, now: now, gym: gym) } catch var r as Refusal { r.at = i; throw r }
        }
        guard let s = state else { throw Refusal("bad-encoding", at: 0) }
        return s
    }

    /// True when the hop from `prev` to `body` touches person `personId`: its entry, factor set or credentials (§32.3).
    public static func hopTouchesPerson(_ prev: JSONValue, _ body: JSONValue, _ personId: String) -> Bool {
        if !same(personIn(prev, personId), personIn(body, personId)) { return true }
        func of(_ b: JSONValue) -> JSONValue { .array(arr(b, "credentials").filter { $0["person"]?.string == personId }) }
        return !same(of(prev), of(body))
    }

    // MARK: the recovery-replace delta (§28.3 R2, §32.2)

    /// A recovery-replace delta verified against its base state: signature-valid, never usable before its effect.
    public struct Proposal: Equatable {
        public let hop: JSONValue
        public let proposalHash: String
        public let person: String
        public let baseVersion: Int64
        public let baseHash: String
        /// `delta.issuedAt + recoveryDelaySec·1000` (§32.3).
        public let cancelBy: Int64
        public init(hop: JSONValue, proposalHash: String, person: String, baseVersion: Int64, baseHash: String, cancelBy: Int64) {
            self.hop = hop; self.proposalHash = proposalHash; self.person = person; self.baseVersion = baseVersion
            self.baseHash = baseHash; self.cancelBy = cancelBy
        }
    }

    static func verifyDeltaSigs(_ base: JSONValue, _ hop: JSONValue) throws {
        let sigs = arr(hop, "sigs")
        let r = sigs.map { str($0, "role") }
        if r.count != 2 || !r.contains("recovery-authority") || !r.contains("umk-proof") { throw Refusal("auth-state-signers") }
        let payload = try canonBytes(hop["body"] ?? .null)
        for s in sigs {
            try requireHalves(s)
            let keys: JSONValue?
            if str(s, "role") == "recovery-authority" {
                if str(s, "person") != str(hop["body"], "person") { throw Refusal("auth-state-signers") }
                keys = personIn(base, str(s, "person"))?["recovery"]
            } else {
                keys = base["umkProofKey"]
            }
            let v = verifySig(keys, tagAuthState, payload, s)
            if v != "ok" { throw Refusal(v) }
        }
    }
    static func personView(_ b: JSONValue, _ id: String) -> JSONValue {
        ["person": personIn(b, id) ?? .null, "creds": .array(arr(b, "credentials").filter { $0["person"]?.string == id })]
    }
    static func applyDelta(_ head: State, _ base: State, _ hop: JSONValue, issuedAt: Int64) throws -> State {
        let d = hop["body"] ?? .null
        let pid = str(d, "person")
        // §32.3: nothing touching P was accepted while the delta waited.
        if !same(personView(head.body, pid), personView(base.body, pid)) { throw Refusal("auth-state-scope") }
        if !(issuedAt > int(head.body, "issuedAt")) { throw Refusal("auth-state-chain") }
        let ofP = Set(arr(base.body, "credentials").filter { $0["person"]?.string == pid }.map { str($0, "id") })
        let remove = arr(d, "remove").compactMap(\.string)
        for id in remove where !ofP.contains(id) { throw Refusal("auth-state-scope") }
        let removed = Set(remove)
        let kept = arr(head.body, "credentials").filter { !removed.contains(str($0, "id")) }
        let add = arr(d, "add")
        for a in add where kept.contains(where: { str($0, "id") == str(a, "id") }) { throw Refusal("auth-state-scope") }
        let credentials = (kept + add).sorted { CanonicalJson.utf16Less(str($0, "id"), str($1, "id")) }
        if credentials.count > capCredentials { throw Refusal("bad-encoding") }
        let people = arr(head.body, "people").map { p -> JSONValue in
            if str(p, "id") == pid, let r = d["recovery"] { return with(p, ["recovery": r]) }
            return p
        }
        let body = with(head.body, ["version": .int(int(head.body, "version") + 1), "prevHash": .string(head.stateHash),
                                    "transition": .string("recovery-replace"), "issuedAt": .int(issuedAt), "people": .array(people),
                                    "credentials": .array(credentials)])
        var records = head.records
        for r in arr(hop, "records") { records[try recordHash(r)] = r }
        var merged: [String: JSONValue] = [:]
        for c in credentials {
            guard let r = records[str(c, "recordHash")] else { throw Refusal("bad-encoding") }
            merged[str(c, "recordHash")] = r
        }
        try checkKindsAndPeople(body)
        try checkInvariants(body)
        return State(body: body, stateHash: try stateHash(body), records: merged)
    }

    /// verifyProposal of authState.ts: a recovery-replace delta against its base state; signature-valid only.
    public static func verifyProposal(_ base: State, _ hopJson: JSONValue, now: Int64, gym: Bool = false) throws -> Proposal {
        let hop = try parseProposalValue(hopJson)
        let d = hop["body"]!
        let (_, fresh) = try resolveRecords(arr(d, "add"), arr(base.body, "credentials"), arr(hop, "records"), base.records)
        for r in fresh.values { try recordKeysOk(r) }
        if let r = d["recovery"] { try recoverySetKeysOk(r) }
        if str(d, "accountId") != str(base.body, "accountId") || int(d, "baseVersion") != int(base.body, "version") ||
            str(d, "baseHash") != base.stateHash || !(int(d, "issuedAt") > int(base.body, "issuedAt")) {
            throw Refusal("auth-state-chain")
        }
        if int(d, "issuedAt") > now + skewMs { throw Refusal("not-yet-valid") }
        guard let p = personIn(base.body, str(d, "person")), str(p, "level") == "admin" else { throw Refusal("auth-state-scope") }
        if p["recovery"] == nil { throw Refusal("recovery-retired") }
        try verifyDeltaSigs(base.body, hop)
        _ = try applyDelta(base, base, hop, issuedAt: int(d, "issuedAt"))
        return Proposal(hop: hop, proposalHash: try proposalHash(hop), person: str(d, "person"), baseVersion: int(d, "baseVersion"),
                        baseHash: str(d, "baseHash"), cancelBy: int(d, "issuedAt") + int(base.body, "recoveryDelaySec") * 1000)
    }

    /// applyRecoveryDelta of authState.ts: S' = apply(head, delta) at effect, `S'.issuedAt = cancelBy`.
    public static func applyRecoveryDelta(head: State, base: State, _ hopJson: JSONValue) throws -> State {
        let hop = try parseProposalValue(hopJson)
        let d = hop["body"]!
        if str(d, "accountId") != str(base.body, "accountId") || int(d, "baseVersion") != int(base.body, "version") || str(d, "baseHash") != base.stateHash {
            throw Refusal("auth-state-chain")
        }
        guard let p = personIn(base.body, str(d, "person")), str(p, "level") == "admin" else { throw Refusal("auth-state-scope") }
        if p["recovery"] == nil { throw Refusal("recovery-retired") }
        try verifyDeltaSigs(base.body, hop)
        return try applyDelta(head, base, hop, issuedAt: int(d, "issuedAt") + int(base.body, "recoveryDelaySec") * 1000)
    }

    /// decisionFields of authState.ts: a recovery decision's fields, encoding only (P46 adds the receipt-key
    /// signature). Throws `bad-encoding` / `unsupported-version`; returns the fields without `v` and `sig`.
    public static func decisionFields(_ x: JSONValue?) throws -> JSONValue {
        guard var o = x?.object else { throw Refusal("bad-encoding") }
        guard o["v"]?.isOne == true else { throw Refusal("unsupported-version") }
        try exactKeys(o, ["v", "accountId", "proposalHash", "outcome", "baseVersion", "baseHash", "cancelBy", "decidedAt", "cancelDigest"], ["sig"])
        let outcome = o["outcome"]?.string
        try ensure(hexOk(o["accountId"], 16) && hexOk(o["proposalHash"], 32) && (outcome == "cancelled" || outcome == "effective") &&
            pos(o["baseVersion"]) && hexOk(o["baseHash"], 32) && time(o["cancelBy"]) && time(o["decidedAt"]) &&
            (outcome == "effective" ? o["cancelDigest"]?.string == "none" : hexOk(o["cancelDigest"], 32)))
        o["v"] = nil
        o["sig"] = nil
        return .object(o)
    }
    static func decisionMatches(_ d: JSONValue, proposalHash: String, baseVersion: Int64, baseHash: String, cancelBy: Int64, accountId: String) -> Bool {
        str(d, "accountId") == accountId && str(d, "proposalHash") == proposalHash && d["baseVersion"]?.safeInt == baseVersion &&
            str(d, "baseHash") == baseHash && d["cancelBy"]?.safeInt == cancelBy
    }

    // MARK: the effective head (§28.10)

    public enum ChainHolder { case client, com, box }
    public struct EffectiveHead {
        /// The last effective state: the only usable authority.
        public let head: State
        /// Index of the entry that produced `head`.
        public let at: Int
        /// Entries after `at` that were not taken: never usable.
        public let pending: Int
        /// "decision-missing", "wait" or "receipt" when the walk stopped early.
        public let stop: String?
    }

    /// An entry of a chain response is a full-state hop or an effect entry (§28.3 R2).
    public static func isEffectEntry(_ x: JSONValue) -> Bool {
        guard let o = x.object else { return false }
        return o["effect"] != nil && o["delta"] != nil
    }

    /// effectiveHead of authState.ts. `verifyDecision` returns a decision's verified fields or throws a Refusal;
    /// without it an effect entry is never effective. A refusal carries `at`.
    public static func effectiveHead(_ entries: [JSONValue], now: Int64, holder: ChainHolder, gym: Bool = false,
                                     verifyDecision: ((JSONValue?) throws -> JSONValue)? = nil, waitPassed: ((String) -> Bool)? = nil,
                                     receiptVersion: Int64? = nil, onState: ((State) -> Void)? = nil) throws -> EffectiveHead {
        var state: State?
        var at = -1
        var states: [Int64: State] = [:]
        for (i, e) in entries.enumerated() {
            let next: State
            do {
                if isEffectEntry(e) {
                    guard let head = state else { throw Refusal("auth-state-chain") }
                    switch try verifyEffect(head, states, e, holder: holder, verifyDecision: verifyDecision, waitPassed: waitPassed) {
                    case .stop(let why):
                        return EffectiveHead(head: head, at: at, pending: entries.count - i, stop: why)
                    case .state(let s):
                        if let rv = receiptVersion, int(s.body, "version") > rv {
                            return EffectiveHead(head: head, at: at, pending: entries.count - i, stop: "receipt")
                        }
                        next = s
                    }
                } else {
                    let s = try verifyHop(state, e, now: now, gym: gym)
                    if let rv = receiptVersion, int(s.body, "version") > rv {
                        return EffectiveHead(head: state ?? s, at: at, pending: entries.count - i, stop: "receipt")
                    }
                    next = s
                }
            } catch var r as Refusal {
                r.at = i
                throw r
            }
            state = next
            states[int(next.body, "version")] = next
            onState?(next)
            at = i
        }
        guard let s = state else { throw Refusal("bad-encoding", at: 0) }
        return EffectiveHead(head: s, at: at, pending: 0, stop: nil)
    }

    enum EffectOutcome { case state(State), stop(String) }

    static func verifyEffect(_ head: State, _ states: [Int64: State], _ e: JSONValue, holder: ChainHolder,
                             verifyDecision: ((JSONValue?) throws -> JSONValue)?, waitPassed: ((String) -> Bool)?) throws -> EffectOutcome {
        let o = try obj(e)
        try exactKeys(o, ["effect", "delta", "decision"])
        try ensure(hexOk(o["effect"], 32))
        let hop = try parseProposalValue(o["delta"]!)
        if hop["rp3"] != nil { throw Refusal("bad-encoding") }
        let d = hop["body"]!
        guard let base = states[int(d, "baseVersion")], base.stateHash == str(d, "baseHash") else { throw Refusal("auth-state-chain") }
        let ph = try proposalHash(hop)
        let cancelBy = int(d, "issuedAt") + int(base.body, "recoveryDelaySec") * 1000
        guard let verify = verifyDecision else { return .stop("decision-missing") }
        let dec = try verify(o["decision"])
        if !decisionMatches(dec, proposalHash: ph, baseVersion: int(d, "baseVersion"), baseHash: str(d, "baseHash"), cancelBy: cancelBy,
                            accountId: str(head.body, "accountId")) {
            throw Refusal("auth-state-chain")
        }
        if str(dec, "outcome") != "effective" { throw Refusal("equivocation") }
        if holder == .box && !(waitPassed?(ph) ?? false) { return .stop("wait") }
        let s = try applyRecoveryDelta(head: head, base: base, hop)
        if s.stateHash != str(e, "effect") { throw Refusal("auth-state-chain") }
        return .state(s)
    }

    /// requireEffective of authState.ts.
    public static func requireEffective(effective: (version: Int64, stateHash: String), used: (version: Int64, stateHash: String)) -> String {
        if used.version > effective.version { return "authority-pending" }
        if used.version < effective.version { return "auth-state-stale" }
        return used.stateHash == effective.stateHash ? "ok" : "auth-state-fork"
    }

    // MARK: freshness: the receipt hook (§26.7.3)

    /// A head receipt P46 verified, with this holder's first-verify time (`trustedNow`) and elapsed clock.
    public struct VerifiedHeadReceipt: Equatable {
        public var accountId: String
        public var version: Int64
        public var stateHash: String
        public var pending: String
        public var issuedAt: Int64
        public var firstVerifiedAt: Int64
        public var elapsedSinceVerifyMs: Int64
        /// §26.7.4: `false` for a receipt verified before the holder's last restart.
        public var verifiedThisBoot: Bool?
        public init(accountId: String, version: Int64, stateHash: String, pending: String, issuedAt: Int64, firstVerifiedAt: Int64,
                    elapsedSinceVerifyMs: Int64, verifiedThisBoot: Bool? = nil) {
            self.accountId = accountId; self.version = version; self.stateHash = stateHash; self.pending = pending; self.issuedAt = issuedAt
            self.firstVerifiedAt = firstVerifiedAt; self.elapsedSinceVerifyMs = elapsedSinceVerifyMs; self.verifiedThisBoot = verifiedThisBoot
        }
    }
    /// §26.7.3 rule 1: elapsed time since first verification + max(0, firstVerifiedAt − issuedAt).
    public static func receiptAgeMs(_ r: VerifiedHeadReceipt) -> Int64 { r.elapsedSinceVerifyMs + max(0, r.firstVerifiedAt - r.issuedAt) }
    /// receiptFreshness of authState.ts: "fresh", "needs-fetch" or "auth-state-stale".
    public static func receiptFreshness(accountId: String, version: Int64, stateHash: String, receipts: [VerifiedHeadReceipt]) -> String {
        let valid = receipts.filter {
            $0.accountId == accountId && $0.verifiedThisBoot != false && $0.issuedAt <= $0.firstVerifiedAt + skewMs &&
                $0.elapsedSinceVerifyMs >= 0 && receiptAgeMs($0) <= receiptMaxAgeMs
        }
        if valid.contains(where: { $0.version > version }) { return "needs-fetch" }
        if valid.contains(where: { $0.version == version && $0.stateHash == stateHash }) { return "fresh" }
        return "auth-state-stale"
    }

    // MARK: holder floor (§28.5)

    /// "advance" / "same", or throws auth-state-fork / auth-state-rollback.
    public static func holderCheck(floor: (version: Int64, stateHash: String)?, offered: (version: Int64, stateHash: String),
                                   accepted: [Int64: String] = [:]) throws -> String {
        guard let f = floor, offered.version <= f.version else { return "advance" }
        if offered.version == f.version {
            if offered.stateHash == f.stateHash { return "same" }
            throw Refusal("auth-state-fork")
        }
        if let k = accepted[offered.version], k != offered.stateHash { throw Refusal("auth-state-fork") }
        throw Refusal("auth-state-rollback")
    }

    // MARK: the cancel (§32.6)

    /// `flagship/recovery-cancel/v1|<accountId>|<proposalHash>|<cancellerPersonId>|<baseHash>|<issuedAt>`.
    public static func recoveryCancelBytes(accountId: String, proposalHash: String, canceller: String, baseHash: String, issuedAt: Int64) -> [UInt8] {
        Array([tagRecoveryCancel, accountId, proposalHash, canceller, baseHash, String(issuedAt)].joined(separator: "|").utf8)
    }

    public struct VerifiedCancel {
        public let cancel: JSONValue
        public let canceller: String
        /// The state after the retire hop, when the head it follows was given.
        public let retired: State?
    }

    /// verifyRecoveryCancel of authState.ts. `head` is the state the retire hop follows, when known.
    public static func verifyRecoveryCancel(base: State, proposal: Proposal, _ cancelJson: JSONValue, head: State? = nil,
                                            now: Int64 = maxSafe, gym: Bool = false) throws -> VerifiedCancel {
        let c = try textOrObj(cancelJson)
        let o = try obj(c)
        guard o["v"]?.isOne == true else { throw Refusal("unsupported-version", got: gotString(o["v"])) }
        try exactKeys(o, ["v", "accountId", "proposalHash", "canceller", "baseHash", "issuedAt", "sigs", "retireHop"], ["rp3"])
        guard hexOk(o["accountId"], 16), hexOk(o["proposalHash"], 32), hexOk(o["canceller"], 16), hexOk(o["baseHash"], 32),
              time(o["issuedAt"]), let sigs = o["sigs"]?.array, sigs.count == 2 else { throw Refusal("bad-encoding") }
        if let rp3 = o["rp3"] { try ensure(rp3Ok(rp3)) }
        for s in sigs { try parseSig(s) }
        try ensure(sorted(sigs.map(sigKey)))
        let canceller = str(c, "canceller")
        if str(c, "accountId") != str(base.body, "accountId") || str(c, "baseHash") != base.stateHash || str(c, "baseHash") != proposal.baseHash {
            throw Refusal("auth-state-chain")
        }
        if str(c, "proposalHash") != proposal.proposalHash { throw Refusal("recovery-not-pending") }
        guard let q = personIn(base.body, canceller), str(q, "level") == "admin", let qr = q["recovery"] else { throw Refusal("auth-state-signers") }
        if sigs.map({ str($0, "role") }).sorted() != ["recovery-authority", "umk-proof"] { throw Refusal("auth-state-signers") }
        let bytes = recoveryCancelBytes(accountId: str(c, "accountId"), proposalHash: str(c, "proposalHash"), canceller: canceller,
                                        baseHash: str(c, "baseHash"), issuedAt: int(c, "issuedAt"))
        for s in sigs {
            try requireHalves(s)
            let ra = str(s, "role") == "recovery-authority"
            if ra && str(s, "person") != canceller { throw Refusal("auth-state-signers") }
            let r = verifySig(ra ? qr : base.body["umkProofKey"], tagRecoveryCancel, bytes, s)
            if r != "ok" { throw Refusal(r) }
        }
        let retire = try parseHopValue(o["retireHop"]!, gym: gym)
        if str(retire["body"], "transition") != "recovery-retire" { throw Refusal("bad-encoding") }
        guard let rs = arr(retire, "sigs").first(where: { str($0, "role") == "recovery-authority" }), str(rs, "person") == canceller else {
            throw Refusal("auth-state-signers")
        }
        var retired: State?
        if let h = head {
            let r = try verifyHop(h, o["retireHop"]!, now: now, gym: gym)
            retired = r
            if personIn(h.body, proposal.person)?["recovery"] == nil || personIn(r.body, proposal.person)?["recovery"] != nil {
                throw Refusal("auth-state-scope")
            }
        }
        return VerifiedCancel(cancel: c, canceller: canceller, retired: retired)
    }

    // MARK: recovery (§32.3 R2)

    public struct RecoveryRecord: Equatable {
        public var proposalHash: String
        public var person: String
        public var baseVersion: Int64
        public var baseHash: String
        public var hop: JSONValue
        /// `delta.issuedAt + recoveryDelaySec·1000`: one deadline from signed data at every holder.
        public var cancelBy: Int64
        /// When this holder first saw the proposal, on `trustedNow`.
        public var firstSeenAt: Int64
        /// Box: the elapsed clock (§26.7.4) at first sight; power-off time never counts.
        public var firstSeenElapsed: Int64?
        /// "pending", "cancelled" or "effective".
        public var state: String
        /// The verified decision's fields.
        public var decision: JSONValue?

        public init(proposalHash: String, person: String, baseVersion: Int64, baseHash: String, hop: JSONValue, cancelBy: Int64,
                    firstSeenAt: Int64, firstSeenElapsed: Int64? = nil, state: String, decision: JSONValue? = nil) {
            self.proposalHash = proposalHash; self.person = person; self.baseVersion = baseVersion; self.baseHash = baseHash; self.hop = hop
            self.cancelBy = cancelBy; self.firstSeenAt = firstSeenAt; self.firstSeenElapsed = firstSeenElapsed; self.state = state
            self.decision = decision
        }
    }
    /// Whose rule applies: `.com` judges cancels by receipt time; a box follows `.com`'s decisions and keeps its own wait.
    public enum RecoveryHolder { case com, box }
    public enum RecoveryEvent {
        /// A proposal verified with `verifyProposal`. `.com`: `grant` = P's factor grant checked; box: its elapsed clock.
        case proposal(Proposal, grant: Bool, elapsed: Int64?)
        /// A cancel verified with `verifyRecoveryCancel`. `.com`: `grant` = Q's factor grant; box: the verified decision.
        case cancel(proposalHash: String, issuedAt: Int64, grant: Bool, decision: JSONValue?)
        /// Any other hop from the head; `touches` = `hopTouchesPerson(prev, body, record.person)`.
        case hop(touches: Bool)
        /// Time passed. Box: its elapsed clock, the verified decision and whether receipts cover the effect.
        case tick(elapsed: Int64?, decision: JSONValue?, receiptCovers: Bool)
    }

    /// §32.3 as a pure function: the new record, whether the delta takes effect now and whether the cancel committed.
    public static func recoveryStep(_ record: RecoveryRecord?, head: State, event: RecoveryEvent, now: Int64,
                                    holder: RecoveryHolder = .box) throws -> (record: RecoveryRecord?, effect: Bool, retire: Bool) {
        let pending = record?.state == "pending" ? record : nil
        let delay = int(head.body, "recoveryDelaySec") * 1000
        func conflict(_ d: JSONValue?) -> Bool {
            guard let d, let r = record, let rd = r.decision else { return false }
            return str(d, "proposalHash") == r.proposalHash && !same(d, rd)
        }
        switch event {
        case .proposal(let p, let grant, let elapsed):
            if let pr = pending {
                if pr.proposalHash == p.proposalHash { return (pr, false, false) }
                throw Refusal("recovery-pending")
            }
            guard let person = personIn(head.body, p.person), str(person, "level") == "admin" else { throw Refusal("auth-state-scope") }
            if person["recovery"] == nil { throw Refusal("recovery-retired") }
            if holder == .com {
                if p.baseVersion != int(head.body, "version") || p.baseHash != head.stateHash { throw Refusal("auth-state-chain") }
                let t = int(p.hop["body"], "issuedAt")
                if t > now + skewMs { throw Refusal("not-yet-valid") }
                if now - t > skewMs { throw Refusal("expired") }
                if !grant { throw Refusal("factors-required") }
            } else if p.baseVersion > int(head.body, "version") {
                throw Refusal("auth-state-chain")
            }
            return (RecoveryRecord(proposalHash: p.proposalHash, person: p.person, baseVersion: p.baseVersion, baseHash: p.baseHash, hop: p.hop,
                                   cancelBy: p.cancelBy, firstSeenAt: now, firstSeenElapsed: holder == .box ? elapsed : nil, state: "pending"),
                    false, false)
        case .cancel(let h, let issuedAt, let grant, let decision):
            if conflict(decision) { throw Refusal("equivocation") }
            guard var r = record, r.proposalHash == h, r.state != "cancelled" else { throw Refusal("recovery-not-pending") }
            if r.state == "effective" { throw Refusal("recovery-effective") }
            if holder == .com {
                if now > r.cancelBy { throw Refusal("recovery-late") }
                if issuedAt >= r.cancelBy { throw Refusal("recovery-effective") }
                if !grant { throw Refusal("factors-required") }
                r.state = "cancelled"
                return (r, false, true)
            }
            if issuedAt >= r.cancelBy { throw Refusal("recovery-effective") }
            guard let d = decision, str(d, "proposalHash") == r.proposalHash, str(d, "outcome") == "cancelled" else { return (r, false, false) }
            r.state = "cancelled"
            r.decision = d
            return (r, false, true)
        case .hop(let touches):
            if pending != nil && touches { throw Refusal("recovery-pending") }
            return (record, false, false)
        case .tick(let elapsed, let decision, let receiptCovers):
            if conflict(decision) { throw Refusal("equivocation") }
            guard var p = pending else { return (record, false, false) }
            if holder == .com {
                if now > p.cancelBy { p.state = "effective"; return (p, true, false) }
                return (record, false, false)
            }
            guard let d = decision, str(d, "proposalHash") == p.proposalHash, str(d, "outcome") == "effective" else { return (record, false, false) }
            var waited = false
            if now - p.firstSeenAt >= delay, let fe = p.firstSeenElapsed, let el = elapsed, el - fe >= delay { waited = true }
            p.decision = d
            if !waited || !receiptCovers { return (p, false, false) }
            p.state = "effective"
            return (p, true, false)
        }
    }
}
