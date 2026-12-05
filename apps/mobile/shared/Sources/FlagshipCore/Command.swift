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
        "server.restore": "F", "server.rescue": "F", "server.disk-backup-verified": "F", "debug.grant": "F",
        "debug.revoke": "-", "app.install": "F", "app.uninstall": "F", "app.env": "F", "app.copy": "F", "app.egress": "F",
        "app.access-list": "F", "app.api-key-create": "F", "app.api-key-revoke": "-", "app.db-write": "F",
        "app.chat-approval": "F", "app.gpu-approval": "F", "members.invite": "com", "members.invite-withdraw": "com",
        "members.rank": "F", "members.access-mode": "F", "members.remove": "F", "keys.swk-deliver": "F",
        "keys.cgk-deliver": "F", "share.update": "F", "server.op-ack": "F", "com.read-token": "com", "com.server-create": "com",
        "com.rck-register": "com", "com.lock-clear": "com", "com.voici-name": "com", "com.recovery-totp": "com",
        "com.assurance-connector": "com", "com.lease-deposit": "com", "com.unlock-wraps-read": "com",
        "com.account-rename": "com", "wallet.reissue": "com", "com.op-ack": "com",
    ]

    /// The op names of the §29.5 table (the verifiers check each op's payload, permission and window).
    public static let ops: Set<String> = Set(freshClasses.keys)

    /// The `com` ops judged as sensitive on `.com`'s head (`members.invite` only above Member).
    static let comSensitiveOps: Set<String> = [
        "members.invite", "com.server-create", "com.rck-register", "com.lock-clear", "com.recovery-totp",
        "com.assurance-connector", "com.account-rename", "com.op-ack",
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

    /// §28.4 R2 "Sensitive operation": column F (payload rows applied), or a `com` op judged as sensitive.
    public static func isSensitive(_ op: String, payload: [String: JSONValue]) -> Bool {
        guard let f = freshClasses[op] else { return false }
        if routine(op, payload) { return false }
        return f == "F" || (f == "com" && comSensitiveOps.contains(op))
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
    public static func sign(_ c: Unsigned, edSeed: [UInt8], mldsaSeed: [UInt8], deterministic: Bool = false) throws -> Signed {
        guard ops.contains(c.op) else { throw PqHybridError("unsupported-version") }
        guard c.payload["opId"]?.string != nil else { throw PqHybridError("bad-encoding") }
        let s = try PqHybrid.hybridSign(secretKey: edSeed + mldsaSeed, purpose: tag, payload: Array(try canonical(c).utf8),
                                        deterministic: deterministic)
        return Signed(command: c, sig: Sig(cred: c.signer, ed: PqBin.hex(Array(s[0..<64])), mldsa: PqBin.hex(Array(s[64...]))))
    }
}
