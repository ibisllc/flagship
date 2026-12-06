import Foundation

/// `flagship/command/v1` (docs/architecture-v2/pq-suites.md §29): the one signed form of every owner order in 0.5.
/// The phone signs with one credential (§27.2); the box and `.com` verify. Port of
/// packages/protocol/src/command.ts (`commandCanonical`, `payloadHash`, `commandHash`, `signCommand`); shared
/// vectors packages/protocol/test-vectors/command-v1. Clean cutover (§26.1): one version, and an op outside the
/// §29.5 table is refused before anything is signed.
public enum CommandV1 {
    public static let tag = "flagship/command/v1"

    /// §29.5 column F per op (R2): "F" needs a fresh head receipt for the verifier's head, "-" runs on the last
    /// effective head, "com" is judged at `.com` on its own head. A test keeps it equal to the vectors.
    public static let freshClasses: [String: String] = [
        "server.update": "F", "server.decommission": "F", "server.migrate": "F", "server.self-delete": "F",
        "server.order": "F", "server.power": "F", "server.backup-policy": "F", "server.backup-now": "-",
        "server.restore": "F", "server.rescue": "-", "server.offline-control": "-", "com.migration-control": "com", "server.disk-backup-verified": "F", "server.umk-migrate": "F", "server.reencrypt": "F", "debug.grant": "F",
        "server.front-page": "F", "server.journal-read": "F",
        "debug.revoke": "-", "app.install": "F", "app.uninstall": "F", "app.env": "F", "app.copy": "F", "app.egress": "F",
        "app.access-list": "F", "app.api-key-create": "F", "app.api-key-revoke": "-", "app.db-write": "F",
        "app.chat-approval": "F", "app.gpu-approval": "F", "members.invite": "com", "members.invite-withdraw": "com",
        "members.rank": "F", "members.access-mode": "F", "members.remove": "F", "keys.swk-deliver": "F",
        "keys.cgk-deliver": "F", "share.update": "F", "server.op-ack": "F", "server.equivocation-ack": "-", "com.read-token": "com", "com.server-create": "com",
        "com.rck-register": "com", "com.lock-clear": "com", "com.voici-name": "com", "com.recovery-totp": "com",
        "com.assurance-connector": "com", "com.lease-deposit": "com", "com.unlock-wraps-read": "com",
        "com.account-rename": "com", "wallet.reissue": "com", "com.op-ack": "com", "com.profile-write": "com",
        "com.device-label": "com", "com.push-token": "com",
    ]

    /// The op names of the §29.5 table (the verifiers check each op's payload, permission and window).
    public static let ops: Set<String> = Set(freshClasses.keys)

    static let routineWindowMs: Int64 = 600_000
    static let destructiveWindowMs: Int64 = 1_209_600_000

    /// Per op: the permission as §29.5 names it and the window (ms). Clients read it only to avoid asking for a
    /// signature the verifier would refuse and to pick `expiresAt`; the box and `.com` decide. A test keeps it equal to
    /// packages/protocol/src/commandOps.ts (through the webapp's COMMAND_OP_RULES).
    public static let rules: [String: (permission: String, windowMs: Int64)] = {
        let R = routineWindowMs, D = destructiveWindowMs
        return [
            "server.update": ("order:lifecycle", D), "server.decommission": ("order:lifecycle", D), "server.migrate": ("order:lifecycle", D),
            "server.self-delete": ("order:lifecycle", D), "server.order": ("order:lifecycle", D), "server.power": ("order:lifecycle", R),
            "server.backup-policy": ("order:lifecycle", R), "server.backup-now": ("order:lifecycle", R), "server.restore": ("restore-to:<this sid>", R),
            "server.rescue": ("admin", R), "server.offline-control": ("admin", R), "com.migration-control": ("order:lifecycle", R), "server.disk-backup-verified": ("admin or restore-unlock", R),
            "server.umk-migrate": ("admin", R), "server.reencrypt": ("admin", R),
            "server.front-page": ("order:apps", R), "server.journal-read": ("admin", R),
            "debug.grant": ("order:debug", R), "debug.revoke": ("order:debug", R),
            "app.install": ("order:apps", R), "app.uninstall": ("order:apps", R), "app.env": ("order:apps", R), "app.copy": ("order:apps", R),
            "app.egress": ("order:apps", R), "app.access-list": ("order:apps", R), "app.api-key-create": ("order:apps", R),
            "app.api-key-revoke": ("order:apps", R), "app.db-write": ("order:apps", R), "app.chat-approval": ("order:apps", R),
            "app.gpu-approval": ("order:apps", R), "members.invite": ("order:members (rank member) / admin (higher)", R),
            "members.invite-withdraw": ("order:members (own invites) / admin", R), "members.rank": ("admin", R),
            "members.access-mode": ("admin", R), "members.remove": ("admin", R), "keys.swk-deliver": ("admin", D),
            "keys.cgk-deliver": ("admin", D), "share.update": ("order:lifecycle (share credential)", R), "server.op-ack": ("admin", R), "server.equivocation-ack": ("admin", R),
            "com.read-token": ("any unexpired credential", R), "com.server-create": ("admin", R), "com.rck-register": ("admin", R),
            "com.lock-clear": ("admin", R), "com.voici-name": ("order:apps", R), "com.recovery-totp": ("admin", R),
            "com.assurance-connector": ("admin", R), "com.lease-deposit": ("lease:<server>", R),
            "com.unlock-wraps-read": ("unlock:<server> or lease:<server>", R), "com.account-rename": ("order:lifecycle", R),
            "wallet.reissue": ("wallet", R), "com.op-ack": ("admin", R), "com.profile-write": ("order:lifecycle", R),
            "com.device-label": ("use:directory", R), "com.push-token": ("any unexpired credential", R),
        ]
    }()

    /// The permissions of which the signer must hold one (as packages/protocol/src/command.ts); nil = any credential.
    public static func requiredPermissions(_ op: String, serverId: String, payload: [String: JSONValue]) throws -> [String]? {
        guard let rule = rules[op] else { throw PqHybridError("unsupported-version") }
        switch op {
        case "server.restore": return ["restore-to:\(serverId)"]
        case "members.invite": return [payload["rank"]?.string == "member" ? "order:members" : "admin"]
        case "members.invite-withdraw": return ["order:members", "admin"]
        case "share.update": return ["order:lifecycle"]
        case "com.read-token", "com.push-token": return nil
        case "com.lease-deposit": return ["lease:\(payload["server"]?.string ?? "")"]
        case "com.unlock-wraps-read": return ["unlock:\(payload["server"]?.string ?? "")", "lease:\(payload["server"]?.string ?? "")"]
        case "server.disk-backup-verified": return ["admin", "restore-unlock"]
        default: return [rule.permission]
        }
    }

    /// A granted list covers `needed` (exact, or `<name>:*` for a server-scoped permission).
    public static func permissionMatches(_ granted: [String], _ needed: String) -> Bool {
        if granted.contains(needed) { return true }
        guard let i = needed.firstIndex(of: ":") else { return false }
        let sid = needed[needed.index(after: i)...]
        return i > needed.startIndex && CanonicalJson.isLowerHex(String(sid), bytes: 32) && granted.contains("\(needed[..<i]):*")
    }

    /// May a credential holding `permissions` sign `op` for `serverId` with `payload`?
    public static func maySign(_ permissions: [String], op: String, serverId: String, payload: [String: JSONValue]) -> Bool {
        guard rules[op] != nil else { return false }
        guard let need = try? requiredPermissions(op, serverId: serverId, payload: payload) else { return true }
        return need.contains { permissionMatches(permissions, $0) }
    }

    /// The ops sensitive without column F: the `com` ops judged as sensitive on `.com`'s head (`members.invite` only
    /// above Member) and `server.equivocation-ack` (column "-": a held proof refuses every F op).
    static let sensitiveNonFOps: Set<String> = [
        "members.invite", "com.server-create", "com.rck-register", "com.lock-clear", "com.recovery-totp",
        "com.assurance-connector", "com.account-rename", "com.op-ack", "com.profile-write", "server.equivocation-ack",
    ]

    /// The payload-conditional rows: with `payload[field]` one of the values the op is routine and not sensitive.
    static let routineWhen: [String: (field: String, values: Set<String>)] = [
        "app.chat-approval": ("decision", ["deny", "revoke"]),
        "app.gpu-approval": ("decision", ["withdraw"]),
        "members.invite": ("rank", ["member"]),
    ]

    private static func routine(_ op: String, _ payload: [String: JSONValue]) -> Bool {
        guard let r = routineWhen[op], let v = payload[r.field]?.string else { return false }
        return r.values.contains(v)
    }

    /// Column F for this op and payload (payload rows applied); an unknown op is "-".
    public static func freshClass(_ op: String, payload: [String: JSONValue]) -> String {
        guard let f = freshClasses[op] else { return "-" }
        return f == "F" && routine(op, payload) ? "-" : f
    }

    /// Does the op need a fresh head receipt beside it (column F is "F")?
    public static func needsReceipt(_ op: String, payload: [String: JSONValue]) -> Bool {
        freshClass(op, payload: payload) == "F"
    }

    /// §28.4 R2 "Sensitive operation": column F (payload rows applied), or an op the table marks sensitive.
    public static func isSensitive(_ op: String, payload: [String: JSONValue]) -> Bool {
        guard let f = freshClasses[op] else { return false }
        if routine(op, payload) { return false }
        return f == "F" || sensitiveNonFOps.contains(op)
    }

    /// A fresh `opId` (§26.2, §29.4): u64be(intentAt) ‖ 8 random bytes, chosen once per intent and reused by its retries.
    public static func opId(intentAt: Int64, random8: [UInt8]? = nil) -> String {
        let r = random8 ?? PqBin.random(8)
        precondition(intentAt >= 0 && r.count == 8)
        let t = UInt64(intentAt)
        return PqBin.hex((0..<8).map { UInt8(truncatingIfNeeded: t >> (56 - 8 * UInt64($0))) } + r)
    }

    /// opBinding = SHA-256(lp8("flagship/op-binding/v1") ‖ accountId(16) ‖ utf8(serverId) ‖ utf8(op) ‖ payloadHash(32)).
    public static func opBinding(_ c: Unsigned) throws -> String {
        let tag = Array("flagship/op-binding/v1".utf8)
        guard let account = PqBin.unhex(c.accountId), let ph = PqBin.unhex(try payloadHash(c.payload)) else {
            throw PqHybridError("bad-encoding")
        }
        return CanonicalJson.sha256Hex([UInt8(tag.count)] + tag + account + Array(c.serverId.utf8) + Array(c.op.utf8) + ph)
    }

    /// Every wire field but `sig`.
    public struct Unsigned: Equatable {
        public var op: String
        public var accountId: String
        public var serverId: String
        public var signer: String
        public var authVersion: Int64
        public var stateHash: String
        public var payload: [String: JSONValue]
        public var nonce: String
        public var issuedAt: Int64
        public var expiresAt: Int64

        public init(op: String, accountId: String, serverId: String, signer: String, authVersion: Int64, stateHash: String,
                    payload: [String: JSONValue], nonce: String, issuedAt: Int64, expiresAt: Int64) {
            self.op = op; self.accountId = accountId; self.serverId = serverId; self.signer = signer
            self.authVersion = authVersion; self.stateHash = stateHash; self.payload = payload; self.nonce = nonce
            self.issuedAt = issuedAt; self.expiresAt = expiresAt
        }
    }

    public struct Sig: Equatable {
        public let cred: String
        public let ed: String
        public let mldsa: String
    }

    public struct Signed: Equatable {
        public let command: Unsigned
        public let sig: Sig

        /// The wire object of §29.1.
        public var wire: JSONValue {
            .object([
                "v": 1, "op": .string(command.op), "accountId": .string(command.accountId),
                "serverId": .string(command.serverId), "signer": .string(command.signer),
                "authVersion": .int(command.authVersion), "stateHash": .string(command.stateHash),
                "payload": .object(command.payload), "nonce": .string(command.nonce),
                "issuedAt": .int(command.issuedAt), "expiresAt": .int(command.expiresAt),
                "sig": .object(["cred": .string(sig.cred), "ed": .string(sig.ed), "mldsa": .string(sig.mldsa)]),
            ])
        }
    }

    /// SHA-256(canonicalJson(payload)), lowercase hex.
    public static func payloadHash(_ payload: [String: JSONValue]) throws -> String {
        CanonicalJson.sha256Hex(try CanonicalJson.canonicalJsonBytes(.object(payload)))
    }

    /// The canonical bytes as text (§29.1).
    public static func canonical(_ c: Unsigned) throws -> String {
        [tag, c.op, c.accountId, c.serverId, c.signer, String(c.authVersion), c.stateHash, try payloadHash(c.payload),
         c.nonce, String(c.issuedAt), String(c.expiresAt)].joined(separator: "|")
    }

    /// SHA-256(canonical bytes ‖ sig.ed ‖ sig.mldsa), the replay identity (§29.4).
    public static func commandHash(_ s: Signed) throws -> String {
        guard let ed = PqBin.unhex(s.sig.ed), let ml = PqBin.unhex(s.sig.mldsa) else { throw PqHybridError("bad-signature") }
        return CanonicalJson.sha256Hex(Array(try canonical(s.command).utf8) + ed + ml)
    }

    /// A fresh 16-byte nonce (§26.2).
    public static func nonce() -> String { PqBin.hex(PqBin.random(16)) }

    /// Signs with this credential's two seeds (`signer` must be its credential id). `deterministic` only for vectors;
    /// CryptoKit's Ed25519 half is hedged, so only the ML-DSA half repeats byte for byte.
    /// Signs with a credential whose halves may live apart (a Secure Enclave ML-DSA key, a wrapped seed); `signer`
    /// must be its credential id.
    public static func sign(_ c: Unsigned, signer: CredentialSigner) throws -> Signed {
        guard ops.contains(c.op) else { throw PqHybridError("unsupported-version") }
        guard c.payload["opId"]?.string != nil else { throw PqHybridError("bad-encoding") }
        let s = try Credential.sign(signer, purpose: tag, payload: Array(try canonical(c).utf8))
        guard s.cred == c.signer else { throw PqHybridError("signer-unknown") }
        return Signed(command: c, sig: Sig(cred: s.cred, ed: s.ed, mldsa: s.mldsa))
    }

    public static func sign(_ c: Unsigned, edSeed: [UInt8], mldsaSeed: [UInt8], deterministic: Bool = false) throws -> Signed {
        guard ops.contains(c.op) else { throw PqHybridError("unsupported-version") }
        guard c.payload["opId"]?.string != nil else { throw PqHybridError("bad-encoding") }
        let s = try PqHybrid.hybridSign(secretKey: edSeed + mldsaSeed, purpose: tag, payload: Array(try canonical(c).utf8),
                                        deterministic: deterministic)
        return Signed(command: c, sig: Sig(cred: c.signer, ed: PqBin.hex(Array(s[0..<64])), mldsa: PqBin.hex(Array(s[64...]))))
    }
}
