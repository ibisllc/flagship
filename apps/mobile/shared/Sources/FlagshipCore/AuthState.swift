import Foundation

/// Verify-only Swift port of packages/protocol/src/authState.ts: the account's authorization state
/// (`flagship/auth-state/v1`, pq-suites.md §28), checkpoints and the 24-hour rule (§28.7), the recovery-replace
/// machine (§32.3) and the holder's floor rule (§28.5). The /boot projection is the box's and is not here.
/// Pinned by packages/protocol/test-vectors/auth-state (AuthStateVectorTests). Clean cutover (§26.1): one version;
/// any other is refused with `unsupported-version`.
///
/// Public API: AuthState.State, AuthState.Refusal, verifyHop, stateHash, verifyCheckpoint, freshnessDetail,
/// freshness, holderCheck, RecoveryRecord, RecoveryEvent, recoveryStep, parsePermission, isSensitive,
/// credentialId, recordHash, verifyCredentialSignature.
public enum AuthState {
    public static let tagAuthState = "flagship/auth-state/v1"
    public static let tagAuthCheckpoint = "flagship/auth-checkpoint/v1"
    public static let tagCredentialId = "flagship/credential-id/v1"
    public static let tagCredentialRecord = "flagship/credential-record/v1"
    public static let skewMs: Int64 = 300_000
    public static let checkpointMaxAgeMs: Int64 = 86_400_000
    public static let recoveryDelaySec: Int64 = 259_200
    /// §32.3 (O-12): a retry within 30 days of a cancel waits 7 days and cannot be cancelled.
    public static let recoveryRetryDelayMs: Int64 = 604_800_000
    public static let recoveryRetryWindowMs: Int64 = 2_592_000_000
    static let commandWindowR: Int64 = 600_000
    static let adminKinds = ["phone", "key-surface"]
    /// §26.8 caps (`bad-encoding` above them).
    static let capCredentials = 128, capServers = 64, capPermissions = 64, capRecords = 16, capSigs = 3, capBodyBytes = 262_144
    static let zeroHash = String(repeating: "0", count: 64)
    static let transitions = ["genesis", "change", "recovery-replace", "umk-rotate"]
    static let roles = ["credential", "recovery-authority", "umk-proof", "umk-proof-new"]
    static let kinds = ["phone", "watch", "browser", "key-surface", "share"]
    static let custody = ["software", "hardware-wrapped", "hardware"]

    /// A §26.5 refusal; `got` names the version received for `unsupported-version`.
    public struct Refusal: Error, Equatable {
        public let code: String
        public let got: String?
        init(_ code: String, got: String? = nil) { self.code = code; self.got = got }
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

    public static func credentialId(edPub: [UInt8], mldsaPub: [UInt8]) -> String {
        CanonicalJson.hex(Array(CanonicalJson.sha256(Array(tagCredentialId.utf8) + edPub + mldsaPub)))
    }
    public static func recordHash(_ record: JSONValue) throws -> String {
        lpTagHash(tagCredentialRecord, try CanonicalJson.canonicalJsonBytes(record))
    }
    public static func stateHash(_ body: JSONValue) throws -> String {
        lpTagHash(tagAuthState, try CanonicalJson.canonicalJsonBytes(body))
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

    /// §28.4 grammar: (name, server).
    public static func parsePermission(_ p: String) -> (name: String, server: String?)? {
        let fixed = ["admin", "order:lifecycle", "order:apps", "order:members", "order:debug", "restore-unlock", "wallet"]
        if fixed.contains(p) { return (p, nil) }
        guard let i = p.firstIndex(of: ":") else { return nil }
        let name = String(p[..<i]), server = String(p[p.index(after: i)...])
        let hex64 = server.utf8.count == 64 && CanonicalJson.isLowerHex(server)
        if ["unlock", "backup-open", "restore-to"].contains(name) && (hex64 || server == "*") { return (name, server) }
        if name == "lease" && hex64 { return (name, server) }
        return nil
    }
    /// §28.4 "Sensitive": an op name takes the §29.5 table's Sens. column (`CommandV1.isSensitive`); a permission is
    /// sensitive when it is `admin`, `order:lifecycle`, `order:debug` or any `restore-to`.
    public static func isSensitive(_ p: String) -> Bool {
        if CommandV1.ops.contains(p) { return CommandV1.isSensitive(p, payload: [:]) }
        guard let q = parsePermission(p) else { return false }
        return ["admin", "order:lifecycle", "order:debug", "restore-to"].contains(q.name)
    }
    static func perms(_ c: JSONValue) -> [String] { c["permissions"]?.array?.compactMap(\.string) ?? [] }
    static func active(_ c: JSONValue, _ now: Int64) -> Bool { c["expiresAt"].flatMap(\.safeInt).map { now <= $0 } ?? true }
    public static func credentialIn(_ body: JSONValue, _ id: String, now: Int64) -> JSONValue? {
        body["credentials"]?.array?.first { str($0, "id") == id && active($0, now) }
    }

    // MARK: parsing (§28.1, §28.2)

    static func obj(_ v: JSONValue?) throws -> [String: JSONValue] {
        guard let o = v?.object else { throw Refusal("bad-encoding") }
        return o
    }
    static func hexOk(_ v: JSONValue?, _ n: Int? = nil) -> Bool { CanonicalJson.isLowerHex(v, bytes: n) }
    static func time(_ v: JSONValue?) -> Bool { v?.time != nil }
    static func pos(_ v: JSONValue?) -> Bool { (v?.safeInt ?? 0) >= 1 }

    static func parseSignerKey(_ v: JSONValue?) throws {
        let o = try obj(v)
        try exactKeys(o, ["id", "edPub", "mldsaPub"])
        try ensure(hexOk(o["id"], 32) && hexOk(o["edPub"], 32) && hexOk(o["mldsaPub"], 1952))
        try ensure(credentialId(edPub: unhex(str(v, "edPub")), mldsaPub: unhex(str(v, "mldsaPub"))) == str(v, "id"))
    }
    static func isDnsName(_ d: String) -> Bool {
        let labels = d.split(separator: ".", omittingEmptySubsequences: false)
        guard !d.isEmpty, d.utf8.count <= 253, labels.count >= 2 else { return false }
        return labels.allSatisfy { l in
            !l.isEmpty && l.utf8.count <= 63 && !l.hasPrefix("-") && !l.hasSuffix("-") &&
                l.utf8.allSatisfy { (0x61...0x7a).contains($0) || (0x30...0x39).contains($0) || $0 == 0x2d }
        }
    }
    static func parseBody(_ b: JSONValue?, gym: Bool) throws {
        let o = try obj(b)
        guard o["v"]?.isOne == true else { throw Refusal("unsupported-version", got: gotString(o["v"])) }
        guard transitions.contains(str(b, "transition")) else { throw Refusal("unsupported-version", got: gotString(o["transition"])) }
        try exactKeys(o, ["v", "accountId", "version", "prevHash", "transition", "issuedAt", "umkEpoch", "umkProofKey", "accountBackupRecipient",
                          "recoveryAuthority", "recoveryDelaySec", "servers", "credentials"], ["policy"])
        try ensure(hexOk(o["accountId"], 16) && pos(o["version"]) && hexOk(o["prevHash"], 32) && time(o["issuedAt"]) && pos(o["umkEpoch"]))
        try parseSignerKey(o["umkProofKey"])
        try parseSignerKey(o["recoveryAuthority"])
        let r = try obj(o["accountBackupRecipient"])
        try exactKeys(r, ["keyId", "xwingPub"])
        try ensure(hexOk(r["keyId"], 32) && hexOk(r["xwingPub"], 1216))
        try ensure(CanonicalJson.hex(PqHybrid.pqKeyId(suite: 0x0001, publicKey: unhex(str(o["accountBackupRecipient"], "xwingPub")))) ==
            str(o["accountBackupRecipient"], "keyId"))
        try ensure(gym ? pos(o["recoveryDelaySec"]) : o["recoveryDelaySec"]?.safeInt == recoveryDelaySec)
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
        guard let creds = o["credentials"]?.array, creds.count <= capCredentials else { throw Refusal("bad-encoding") }
        for e in creds {
            let m = try obj(e)
            guard kinds.contains(str(e, "kind")) else { throw Refusal("unsupported-version", got: gotString(m["kind"])) }
            let share = str(e, "kind") == "share"
            try exactKeys(m, ["id", "kind", "recordHash", "custody", "permissions"] + (share ? ["servers"] : []), ["label", "expiresAt"])
            if share {
                guard let sv = m["servers"]?.array, !sv.isEmpty else { throw Refusal("bad-encoding") }
                let ids = sv.compactMap(\.string)
                try ensure(ids.count == sv.count && sv.allSatisfy { hexOk($0, 32) } && sorted(ids))
            }
            try ensure(hexOk(m["id"], 32) && hexOk(m["recordHash"], 32) && custody.contains(str(e, "custody")))
            guard let ps = m["permissions"]?.array, !ps.isEmpty, ps.count <= capPermissions else { throw Refusal("bad-encoding") }
            let names = ps.compactMap(\.string)
            try ensure(names.count == ps.count && names.allSatisfy { parsePermission($0) != nil } && sorted(names))
            if let l = m["label"] { try ensure(hexOk(l) && (l.string?.utf8.count ?? 0) >= 56) }
            if let x = m["expiresAt"] { try ensure(time(x)) }
        }
        try ensure(sorted(creds.map { str($0, "id") }))
        try ensure(((try? CanonicalJson.canonicalJsonBytes(b ?? .null))?.count ?? Int.max) <= capBodyBytes)
        if let p = o["policy"] {
            let pm = try obj(p)
            try exactKeys(pm, ["minCustody"])
            for (k, v) in try obj(pm["minCustody"]) { try ensure(parsePermission(k) != nil && custody.contains(v.string ?? "")) }
        }
    }
    static func parseSig(_ v: JSONValue) throws {
        let o = try obj(v)
        let role = str(v, "role")
        try ensure(roles.contains(role))
        if role == "credential" {
            try exactKeys(o, ["role", "cred"], ["ed", "mldsa"])
            try ensure(hexOk(o["cred"], 32))
        } else {
            try exactKeys(o, ["role"], ["ed", "mldsa"])
        }
        for k in ["ed", "mldsa"] { if let x = o[k] { try ensure(x.string.map(hexDigits) ?? false) } }
    }
    static func parseRecord(_ r: JSONValue) throws {
        let o = try obj(r)
        guard o["v"]?.isOne == true else { throw Refusal("unsupported-version", got: gotString(o["v"])) }
        guard kinds.contains(str(r, "kind")) else { throw Refusal("unsupported-version", got: gotString(o["kind"])) }
        try exactKeys(o, ["v", "kind", "edPub", "mldsaPub", "kemUnlockPub", "custody", "createdAt"], ["kemBackupPub"])
        try ensure(hexOk(o["edPub"], 32) && hexOk(o["mldsaPub"], 1952) && hexOk(o["kemUnlockPub"], 1216))
        let backupOk = o["kemBackupPub"].map { hexOk($0, 1216) } ?? (str(r, "kind") == "watch")
        try ensure(backupOk && custody.contains(str(r, "custody")) && time(o["createdAt"]))
    }
    static func parseHop(_ h: JSONValue, gym: Bool) throws {
        let o = try obj(h)
        try parseBody(o["body"], gym: gym)
        try exactKeys(o, ["body", "sigs", "records"], ["rp3"])
        if let rp3 = o["rp3"] {
            let parts = (rp3.string ?? "").split(separator: ".", omittingEmptySubsequences: false)
            let ok = str(o["body"], "transition") == "recovery-replace" && parts.count == 3 && parts[0] == "rp3" &&
                !parts[1].isEmpty && parts[1].utf8.count <= 16 && parts[1].utf8.allSatisfy { (0x30...0x39).contains($0) } &&
                parts[2].utf8.count == 64 && CanonicalJson.isLowerHex(String(parts[2]))
            try ensure(ok)
        }
        guard let sigs = o["sigs"]?.array, let records = o["records"]?.array, sigs.count <= capSigs, records.count <= capRecords else {
            throw Refusal("bad-encoding")
        }
        for s in sigs { try parseSig(s) }
        try ensure(sorted(sigs.map { str($0, "role") + "\u{0}" + str($0, "cred") }))
        for r in records { try parseRecord(r) }
        try ensure(sorted(records.map(recordId)))
    }
    static func sigKeyOk(_ ed: String, _ ml: String) -> Bool {
        (try? PqHybrid.parseHybridSigPublicKey(unhex(ed) + unhex(ml))) != nil && ml.utf8.count == 3904
    }

    // MARK: verifying a hop (§28.3)

    static func requiredRoles(_ t: String) -> [String] {
        switch t {
        case "genesis": return ["credential", "recovery-authority"]
        case "change": return ["credential"]
        case "recovery-replace": return ["recovery-authority", "umk-proof"]
        default: return ["credential", "umk-proof", "umk-proof-new"]
        }
    }

    /// `verifyHop` of a hop's wire text, read duplicate-member-safe (§26.8): a duplicate member is `bad-encoding`.
    public static func verifyHop(_ prev: State?, text: String, records: [String: JSONValue]? = nil, now: Int64, gym: Bool = false) throws -> State {
        guard !StrictJson.hasDuplicateMember(Data(text.utf8)), let v = JSONValue.parse(text) else { throw Refusal("bad-encoding") }
        return try verifyHop(prev, v, records: records, now: now, gym: gym)
    }

    /// Verifies `hop` after `prev` (nil for a genesis) in the order of §28.3; throws the first failing check's Refusal.
    public static func verifyHop(_ prev: State?, _ hop: JSONValue, records: [String: JSONValue]? = nil, now: Int64, gym: Bool = false) throws -> State {
        try parseHop(hop, gym: gym)
        let store = records ?? prev?.records ?? [:]
        let body = hop["body"]!
        var fresh: [String: JSONValue] = [:]
        for r in hop["records"]?.array ?? [] { fresh[recordId(r)] = r }
        // §26.8 deterministic delivery: exactly the records the body names that no entry of S_prev names.
        let carried = Set((prev?.body["credentials"]?.array ?? []).map { str($0, "recordHash") })
        var used = Set<String>()
        var merged: [String: JSONValue] = [:]
        let creds = body["credentials"]?.array ?? []
        for c in creds {
            let rh = str(c, "recordHash")
            let rec: JSONValue
            if carried.contains(rh) {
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
        for k in ["umkProofKey", "recoveryAuthority"] where !sigKeyOk(str(body[k], "edPub"), str(body[k], "mldsaPub")) {
            throw Refusal("bad-public-key")
        }
        for s in body["servers"]?.array ?? [] where !sigKeyOk(str(s, "stkEd"), str(s, "stkMldsa")) { throw Refusal("bad-public-key") }
        do {
            try PqHybrid.parseHybridSealPublicKey(unhex(str(body["accountBackupRecipient"], "xwingPub")))
            for id in used {
                let r = fresh[id]!
                if !sigKeyOk(str(r, "edPub"), str(r, "mldsaPub")) { throw Refusal("bad-public-key") }
                try PqHybrid.parseHybridSealPublicKey(unhex(str(r, "kemUnlockPub")))
                if r["kemBackupPub"] != nil {
                    try PqHybrid.parseHybridSealPublicKey(unhex(str(r, "kemBackupPub")))
                    if str(r, "kemBackupPub") == str(r, "kemUnlockPub") { throw Refusal("bad-public-key") }
                }
            }
        } catch { throw Refusal("bad-public-key") }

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

        let sigs = hop["sigs"]?.array ?? []
        guard requiredRoles(transition).sorted() == sigs.map({ str($0, "role") }).sorted() else { throw Refusal("auth-state-signers") }
        let payload = try CanonicalJson.canonicalJsonBytes(body)
        let genesis = transition == "genesis"
        let keyState = genesis ? body : prev!.body
        let keyRecords = genesis ? merged : prev!.records
        for s in sigs {
            if str(s, "ed").isEmpty || str(s, "mldsa").isEmpty { throw Refusal("signature-missing") }
            var keys: JSONValue?
            var entry: JSONValue?
            switch str(s, "role") {
            case "credential":
                // §28.11 historical validation: unexpired at the hop's own issuedAt.
                entry = credentialIn(keyState, str(s, "cred"), now: int(body, "issuedAt"))
                keys = entry.flatMap { keyRecords[str($0, "recordHash")] }
                if keys == nil { throw Refusal("signer-unknown") }
            case "recovery-authority": keys = keyState["recoveryAuthority"]
            case "umk-proof": keys = prev?.body["umkProofKey"]
            default: keys = body["umkProofKey"]
            }
            let r = verifyCredentialSignature(edPub: str(keys, "edPub"), mldsaPub: str(keys, "mldsaPub"), purpose: tagAuthState, payload: payload, sig: s)
            if r != "ok" { throw Refusal(r) }
            if let e = entry, !perms(e).contains("admin") { throw Refusal("auth-state-signers") }
        }
        try checkScope(prev?.body, body)
        if !creds.contains(where: { active($0, int(body, "issuedAt")) && perms($0).contains("admin") }) { throw Refusal("no-admin-left") }
        if let min = body["policy"]?["minCustody"]?.object {
            for c in creds {
                let have = custody.firstIndex(of: str(c, "custody")) ?? 0
                for p in perms(c) {
                    if let need = min[p]?.string, have < (custody.firstIndex(of: need) ?? 0) { throw Refusal("custody-below-policy") }
                }
            }
        }
        return State(body: body, stateHash: try stateHash(body), records: merged)
    }

    static func checkScope(_ prev: JSONValue?, _ b: JSONValue) throws {
        let ids = Set((b["servers"]?.array ?? []).map { str($0, "serverId") })
        for c in b["credentials"]?.array ?? [] {
            let kind = str(c, "kind")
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
                if q.name == "admin" && !adminKinds.contains(kind) { throw Refusal("auth-state-scope") }
                if q.name == "wallet" && (kind == "watch" || kind == "share") { throw Refusal("auth-state-scope") }
            }
            for sv in shareServers where !ids.contains(sv) { throw Refusal("auth-state-scope") }
        }
        guard let p = prev else {
            if int(b, "umkEpoch") != 1 { throw Refusal("auth-state-scope") }
            return
        }
        func keep(_ f: [String]) -> Bool { f.allSatisfy { canon(p[$0]) == canon(b[$0]) } }
        func id(_ v: JSONValue, _ k: String, _ f: String) -> String { str(v[k], f) }
        let ok: Bool
        switch str(b, "transition") {
        case "change":
            ok = keep(["umkEpoch", "umkProofKey", "accountBackupRecipient", "recoveryDelaySec"])
        case "recovery-replace":
            ok = keep(["umkEpoch", "umkProofKey", "accountBackupRecipient", "servers", "policy", "recoveryDelaySec"]) &&
                id(b, "recoveryAuthority", "id") != id(p, "recoveryAuthority", "id")
        default:
            ok = keep(["servers", "policy", "recoveryDelaySec"]) && int(b, "umkEpoch") == int(p, "umkEpoch") + 1 &&
                id(b, "umkProofKey", "id") != id(p, "umkProofKey", "id") &&
                id(b, "accountBackupRecipient", "keyId") != id(p, "accountBackupRecipient", "keyId") &&
                id(b, "recoveryAuthority", "id") != id(p, "recoveryAuthority", "id")
        }
        if !ok { throw Refusal("auth-state-scope") }
    }

    // MARK: checkpoints (§28.7): interim until P02R/P46 (R2 deletes them), signed by an admin credential's own pair

    public static func checkpointBytes(accountId: String, version: Int64, stateHash: String, issuedAt: Int64) -> [UInt8] {
        Array([tagAuthCheckpoint, accountId, String(version), stateHash, String(issuedAt)].joined(separator: "|").utf8)
    }

    /// "ok", "needs-fetch" or a refusal code, in the order of verifyCheckpoint in authState.ts.
    public static func verifyCheckpoint(_ head: State, _ c: JSONValue, now: Int64) -> String {
        guard let o = c.object else { return "bad-encoding" }
        guard o["v"]?.isOne == true else { return "unsupported-version" }
        do {
            try exactKeys(o, ["v", "accountId", "version", "stateHash", "issuedAt", "sig"])
            try ensure(hexOk(o["accountId"], 16) && pos(o["version"]) && hexOk(o["stateHash"], 32) && time(o["issuedAt"]))
            let sg = try obj(o["sig"])
            try ensure(sg["role"]?.string == "credential")
            try exactKeys(sg, ["role", "cred"], ["ed", "mldsa"])
            try ensure(hexOk(sg["cred"], 32))
            for k in ["ed", "mldsa"] { if let x = sg[k] { try ensure(x.string.map(hexDigits) ?? false) } }
        } catch let r as Refusal { return r.code } catch { return "bad-encoding" }
        let issued = int(c, "issuedAt"), version = int(c, "version"), headVersion = int(head.body, "version")
        if str(c, "accountId") != str(head.body, "accountId") { return "bad-encoding" }
        if issued > now + skewMs { return "not-yet-valid" }
        if now - issued > checkpointMaxAgeMs || version < headVersion { return "auth-state-stale" }
        if version > headVersion { return "needs-fetch" }
        if str(c, "stateHash") != head.stateHash { return "auth-state-fork" }
        let sig = o["sig"]
        if str(sig, "ed").isEmpty || str(sig, "mldsa").isEmpty { return "signature-missing" }
        guard let entry = credentialIn(head.body, str(sig, "cred"), now: now), let rec = head.records[str(entry, "recordHash")] else {
            return "signer-unknown"
        }
        let bytes = checkpointBytes(accountId: str(c, "accountId"), version: version, stateHash: str(c, "stateHash"), issuedAt: issued)
        let r = verifyCredentialSignature(edPub: str(rec, "edPub"), mldsaPub: str(rec, "mldsaPub"), purpose: tagAuthCheckpoint, payload: bytes, sig: sig)
        if r != "ok" { return r }
        return perms(entry).contains("admin") ? "ok" : "permission-denied"
    }

    /// freshnessDetail: "fresh", "needs-fetch", or the first checkpoint's refusal ("auth-state-stale" when none).
    /// `command` = an already verified command's (signer credId, issuedAt).
    public static func freshnessDetail(_ head: State, checkpoints: [JSONValue], now: Int64, command: (signer: String, issuedAt: Int64)? = nil) -> String {
        let results = checkpoints.map { verifyCheckpoint(head, $0, now: now) }
        if results.contains("needs-fetch") { return "needs-fetch" }
        if results.contains("ok") { return "fresh" }
        if let cmd = command, let e = credentialIn(head.body, cmd.signer, now: now), perms(e).contains("admin"),
           cmd.issuedAt <= now + skewMs, now - cmd.issuedAt <= checkpointMaxAgeMs {
            return "fresh"
        }
        return results.first ?? "auth-state-stale"
    }
    public static func freshness(_ head: State, checkpoints: [JSONValue], now: Int64, command: (signer: String, issuedAt: Int64)? = nil) -> String {
        let d = freshnessDetail(head, checkpoints: checkpoints, now: now, command: command)
        return d == "fresh" || d == "needs-fetch" ? d : "auth-state-stale"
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

    // MARK: recovery (§32.3)

    public struct RecoveryRecord: Equatable {
        public var proposalHash: String
        public var baseVersion: Int64
        public var baseHash: String
        public var hop: JSONValue
        public var firstSeenAt: Int64
        /// `hop.body.issuedAt + delay`: a cancel must be signed before it (the same at every holder).
        public var cancelBy: Int64
        public var effectAt: Int64
        /// A retry within 30 days of a cancel: 7-day delay, cannot be cancelled, freezes the state (O-12).
        public var retry: Bool
        public var state: String
        /// The accepted cancel command's `issuedAt`.
        public var cancelledAt: Int64?

        public init(proposalHash: String, baseVersion: Int64, baseHash: String, hop: JSONValue, firstSeenAt: Int64, cancelBy: Int64,
                    effectAt: Int64, retry: Bool, state: String, cancelledAt: Int64? = nil) {
            self.proposalHash = proposalHash; self.baseVersion = baseVersion; self.baseHash = baseHash; self.hop = hop
            self.firstSeenAt = firstSeenAt; self.cancelBy = cancelBy; self.effectAt = effectAt; self.retry = retry
            self.state = state; self.cancelledAt = cancelledAt
        }
    }
    /// Whose rule applies: `.com` decides cancels; a box also waits its own full delay and for `.com`'s head.
    public enum RecoveryHolder { case com, box }
    public enum RecoveryEvent {
        /// A recovery-replace hop the caller verified against the head.
        case proposal(JSONValue)
        /// A recovery.cancel command `.com`'s gate verified; `qualified` = `canCancelRecoveryIn`.
        case cancel(proposalHash: String, issuedAt: Int64, qualified: Bool)
        /// A change / umk-rotate hop from the head; `qualified` = its signer passes `canCancelRecoveryIn`.
        case hop(qualified: Bool)
        /// Time passed. Box: `comHead` = `.com` serves the proposal as its head.
        case tick(comHead: Bool)
    }

    /// Interim until P02R (R2 deletes `uv`; cancels become factor-proved): `admin` and custody hardware-wrapped or hardware.
    public static func canCancelRecovery(entry: JSONValue, record: JSONValue?) -> Bool {
        perms(entry).contains("admin") && ["hardware-wrapped", "hardware"].contains(str(entry, "custody"))
    }
    public static func canCancelRecoveryIn(_ head: State, _ credId: String, now: Int64) -> Bool {
        guard let e = credentialIn(head.body, credId, now: now) else { return false }
        return canCancelRecovery(entry: e, record: head.records[str(e, "recordHash")])
    }

    /// §32.3 as a pure function: the new record and whether the proposal takes effect now.
    public static func recoveryStep(_ record: RecoveryRecord?, head: State, event: RecoveryEvent, now: Int64,
                                    holder: RecoveryHolder = .box) throws -> (record: RecoveryRecord?, accept: Bool) {
        let pending = record?.state == "pending" ? record : nil
        switch event {
        case .proposal(let hop):
            let body = hop["body"] ?? .null
            guard str(body, "transition") == "recovery-replace" else { throw Refusal("bad-encoding") }
            let ph = try stateHash(body)
            if let p = pending {
                if p.proposalHash == ph { return (p, false) }
                throw Refusal("recovery-pending")
            }
            guard int(body, "version") == int(head.body, "version") + 1, str(body, "prevHash") == head.stateHash else { throw Refusal("auth-state-chain") }
            let issued = int(body, "issuedAt")
            if holder == .com {
                if issued > now + skewMs { throw Refusal("not-yet-valid") }
                if now - issued > skewMs { throw Refusal("expired") }
            }
            var retry = false
            if let r = record, r.state == "cancelled", let c = r.cancelledAt { retry = issued - c < recoveryRetryWindowMs }
            let delay = retry ? recoveryRetryDelayMs : int(head.body, "recoveryDelaySec") * 1000
            let cancelBy = issued + delay
            let comEffect = cancelBy + commandWindowR + skewMs
            return (RecoveryRecord(proposalHash: ph, baseVersion: int(head.body, "version"), baseHash: head.stateHash, hop: hop, firstSeenAt: now,
                                   cancelBy: cancelBy, effectAt: holder == .com ? comEffect : max(now + delay, comEffect), retry: retry,
                                   state: "pending"), false)
        case .cancel(let h, let issuedAt, let qualified):
            guard qualified else { throw Refusal("permission-denied") }
            guard var r = record, r.proposalHash == h else { throw Refusal("recovery-not-pending") }
            if r.state == "effective" { throw Refusal("recovery-effective") }
            guard r.state == "pending" else { throw Refusal("recovery-not-pending") }
            if issuedAt >= r.cancelBy { throw Refusal("recovery-effective") }
            if r.retry { throw Refusal("recovery-not-cancellable") }
            r.state = "cancelled"
            r.cancelledAt = issuedAt
            return (r, false)
        case .hop(let qualified):
            guard var p = pending else { return (record, false) }
            if p.retry || !qualified { throw Refusal("recovery-pending") }
            p.state = "void"
            return (p, false)
        case .tick(let comHead):
            guard var p = pending, now >= p.effectAt, holder == .com || comHead else { return (record, false) }
            p.state = "effective"
            return (p, true)
        }
    }
}
