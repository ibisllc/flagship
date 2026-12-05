import Foundation

/// `flagship/command/v1` (docs/architecture-v2/pq-suites.md §29): the one signed form of every owner order in 0.5.
/// The phone signs with one credential (§27.2); the box and `.com` verify. Port of
/// packages/protocol/src/command.ts (`commandCanonical`, `payloadHash`, `commandHash`, `signCommand`); shared
/// vectors packages/protocol/test-vectors/command-v1. Clean cutover (§26.1): one version, and an op outside the
/// §29.5 table is refused before anything is signed.
public enum CommandV1 {
    public static let tag = "flagship/command/v1"

    /// The op names of the §29.5 table (the verifiers check each op's payload, permission and window).
    public static let ops: Set<String> = [
        "server.update", "server.decommission", "server.migrate", "server.self-delete", "server.order", "server.power",
        "server.backup-policy", "server.backup-now", "server.restore", "server.rescue", "debug.grant", "debug.revoke",
        "app.install", "app.uninstall", "app.env", "app.copy", "app.egress", "app.access-list", "app.api-key-create",
        "app.api-key-revoke", "app.db-write", "app.chat-approval", "app.gpu-approval", "members.invite",
        "members.invite-withdraw", "members.rank", "members.access-mode", "members.remove", "keys.swk-deliver",
        "keys.cgk-deliver", "share.update", "recovery.cancel", "com.read-token", "com.server-create", "com.rck-register",
        "com.lock-clear", "com.voici-name", "com.recovery-totp", "com.assurance-connector", "com.lease-deposit",
        "com.unlock-wraps-read", "com.account-rename",
    ]

    /// The §29.5 Sens. column (`members.invite` is sensitive above Member, `server.backup-now` is not).
    static let sensitiveOps: Set<String> = [
        "server.update", "server.decommission", "server.migrate", "server.self-delete", "server.order", "server.power",
        "server.backup-policy", "server.restore", "server.rescue", "debug.grant", "debug.revoke", "members.rank",
        "members.access-mode", "members.remove", "keys.swk-deliver", "keys.cgk-deliver", "share.update", "recovery.cancel",
        "com.server-create", "com.rck-register", "com.lock-clear", "com.recovery-totp", "com.assurance-connector", "com.account-rename",
    ]

    public static func isSensitive(_ op: String, payload: [String: JSONValue]) -> Bool {
        if op == "members.invite" { return payload["rank"]?.string != "member" }
        return sensitiveOps.contains(op)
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
        let s = try PqHybrid.hybridSign(secretKey: edSeed + mldsaSeed, purpose: tag, payload: Array(try canonical(c).utf8),
                                        deterministic: deterministic)
        return Signed(command: c, sig: Sig(cred: c.signer, ed: PqBin.hex(Array(s[0..<64])), mldsa: PqBin.hex(Array(s[64...]))))
    }
}
