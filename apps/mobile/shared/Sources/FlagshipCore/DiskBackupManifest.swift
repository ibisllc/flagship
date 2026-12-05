import Foundation
import CryptoKit

/// The disk-backup manifest (pq-suites.md §31.2 R2; Q01 P23), the Swift twin of
/// `packages/protocol/src/diskBackupManifest.ts` (same bytes, same codes). Phones only verify and open: the box signs.
///
///   pCommit  = SHA-256(lp8("flagship/disk-backup-pcommit/v1") ‖ serverId(32) ‖ u64be(keyslotGen) ‖ P(64))
///   manifest = flagship/disk-backup-manifest/v1|accountId|serverId|recipientKeyId|umkEpoch|keyslotGen|pCommit|sealedDigest|issuedAt
///
/// The STK, recipient key id and `umkEpoch` come from the effective authorization head the phone verified, never from
/// the relay. Vectors: `packages/protocol/test-vectors/disk-backup-manifest/vectors.json`.
public enum DiskBackupManifest {
    public static let purpose = "flagship/disk-backup-manifest/v1"
    public static let tagPCommit = "flagship/disk-backup-pcommit/v1"
    typealias Failure = AccountBackupRecipient.Failure

    public struct Manifest: Equatable, Sendable {
        public let accountId: String
        public let serverId: String
        public let recipientKeyId: String
        public let umkEpoch: Int64
        public let keyslotGen: Int64
        public let pCommit: String
        public let sealedDigest: String
        public let issuedAt: Int64
        public let sig: String
    }

    private static let wireKeys: Set<String> = ["v", "accountId", "serverId", "recipientKeyId", "umkEpoch", "keyslotGen", "pCommit", "sealedDigest", "issuedAt", "sig"]
    private static let maxSafeInteger: Int64 = (1 << 53) - 1

    private static func isHexOf(_ v: Any?, _ bytes: Int) -> Bool {
        guard let s = v as? String, s.utf8.count == bytes * 2 else { return false }
        return PqBin.unhex(s) != nil
    }

    private static func safeInt(_ v: Any?) -> Int64? {
        guard let n = v as? NSNumber, CFGetTypeID(n) != CFBooleanGetTypeID() else { return nil }
        let d = n.doubleValue
        guard d.isFinite, d == d.rounded(), abs(d) <= Double(maxSafeInteger) else { return nil }
        return Int64(d)
    }

    public static func pCommit(serverId: String, keyslotGen: Int64, passphrase: [UInt8]) throws -> String {
        guard isHexOf(serverId, 32), keyslotGen >= 1, keyslotGen <= maxSafeInteger,
              passphrase.count == AccountBackupRecipient.passphraseLen else { throw Failure("bad-encoding") }
        var msg = [UInt8(tagPCommit.utf8.count)] + PqBin.utf8(tagPCommit) + (PqBin.unhex(serverId) ?? [])
        msg += (0..<8).reversed().map { UInt8(truncatingIfNeeded: UInt64(keyslotGen) >> (UInt64($0) * 8)) }
        msg += passphrase
        defer { PqBin.zero(&msg) }
        return PqBin.hex(Array(SHA256.hash(data: msg)))
    }

    public static func statement(_ m: Manifest) -> [UInt8] {
        PqBin.utf8([purpose, m.accountId, m.serverId, m.recipientKeyId, String(m.umkEpoch), String(m.keyslotGen),
                    m.pCommit, m.sealedDigest, String(m.issuedAt)].joined(separator: "|"))
    }

    /// The public shape check: exact keys, `v` 1 (another number is `unsupported-version`).
    public static func parse(_ wire: Any?) throws -> Manifest {
        guard let o = wire as? [String: Any] else { throw Failure("bad-encoding") }
        guard let v = o["v"] as? NSNumber, CFGetTypeID(v) != CFBooleanGetTypeID() else { throw Failure("bad-encoding") }
        guard v.doubleValue == 1 else { throw Failure("unsupported-version") }
        guard Set(o.keys) == wireKeys else { throw Failure("bad-encoding") }
        guard isHexOf(o["accountId"], 16), isHexOf(o["serverId"], 32), isHexOf(o["recipientKeyId"], 32),
              isHexOf(o["pCommit"], 32), isHexOf(o["sealedDigest"], 32), isHexOf(o["sig"], PqHybrid.sigLen),
              let umkEpoch = safeInt(o["umkEpoch"]), umkEpoch >= 1,
              let keyslotGen = safeInt(o["keyslotGen"]), keyslotGen >= 1,
              let issuedAt = safeInt(o["issuedAt"]), issuedAt >= 0 else { throw Failure("bad-encoding") }
        return Manifest(accountId: o["accountId"] as! String, serverId: o["serverId"] as! String,
                        recipientKeyId: o["recipientKeyId"] as! String, umkEpoch: umkEpoch, keyslotGen: keyslotGen,
                        pCommit: o["pCommit"] as! String, sealedDigest: o["sealedDigest"] as! String, issuedAt: issuedAt,
                        sig: o["sig"] as! String)
    }

    /// Verifies a deposited copy against the effective head (a JSON object: `accountId`, `umkEpoch`,
    /// `accountBackupRecipient.keyId`, `servers[].serverId/stkEd/stkMldsa`) before opening it.
    public static func verifyCopy(head: [String: Any], backup: Any?, manifest: Any?, expectAccountId: String,
                                  expectServerId: String, minKeyslotGen: Int64? = nil) throws -> (Manifest, AccountBackupRecipient.DiskBackupWire) {
        guard head["accountId"] as? String == expectAccountId else { throw Failure("wrong-server") }
        let servers = head["servers"] as? [[String: Any]] ?? []
        guard let server = servers.first(where: { $0["serverId"] as? String == expectServerId }),
              let ed = server["stkEd"] as? String, let ml = server["stkMldsa"] as? String,
              let stk = PqBin.unhex(ed + ml) else { throw Failure("wrong-server") }
        let m = try parse(manifest)
        let b = try AccountBackupRecipient.parseDiskBackup(backup)
        do {
            try PqHybrid.hybridVerify(publicKey: stk, purpose: purpose, payload: statement(m), signature: PqBin.unhex(m.sig) ?? [])
        } catch {
            throw Failure("bad-signature")
        }
        guard m.accountId == b.accountId, m.serverId == b.serverId, m.recipientKeyId == b.recipientKeyId,
              m.umkEpoch == b.umkEpoch else { throw Failure("bad-encoding") }
        guard m.sealedDigest == PqBin.hex(Array(SHA256.hash(data: PqBin.unhex(b.sealed) ?? []))) else { throw Failure("bad-encoding") }
        guard m.serverId == expectServerId else { throw Failure("wrong-server") }
        guard m.accountId == expectAccountId else { throw Failure("bad-encoding") }
        let recipient = (head["accountBackupRecipient"] as? [String: Any])?["keyId"] as? String
        guard m.recipientKeyId == recipient, m.umkEpoch == safeInt(head["umkEpoch"]) else { throw Failure("bad-encoding") }
        if let minKeyslotGen, m.keyslotGen < minKeyslotGen { throw Failure("backup-generation") }
        return (m, b)
    }

    /// Verify, open with the UMK and check the commitment (restore and the reopen check).
    public static func openVerified(umk: [UInt8], head: [String: Any], backup: Any?, manifest: Any?, expectAccountId: String,
                                    expectServerId: String, minKeyslotGen: Int64? = nil) throws -> (passphrase: [UInt8], manifest: Manifest) {
        let (m, _) = try verifyCopy(head: head, backup: backup, manifest: manifest, expectAccountId: expectAccountId,
                                    expectServerId: expectServerId, minKeyslotGen: minKeyslotGen)
        var p = try AccountBackupRecipient.openDiskBackup(umk: umk, wire: backup, expectAccountId: expectAccountId, expectServerId: expectServerId)
        guard try pCommit(serverId: m.serverId, keyslotGen: m.keyslotGen, passphrase: p) == m.pCommit else {
            PqBin.zero(&p)
            throw Failure("decrypt-failed")
        }
        return (p, m)
    }
}
