import Foundation
import CryptoKit

/// The account backup recipient and the disk-key backup (pq-suites.md §31.1-§31.2; Q01 P23), the Swift twin of
/// `packages/protocol/src/accountBackupRecipient.ts` (same bytes, same codes).
///
///   PRK  = HKDF-Extract-SHA256(salt = 32 zero bytes, IKM = UMK)
///   seed = HKDF-Expand-SHA256(PRK, "flagship/disk-backup/x-wing/v1", 32)
///   (sk, pk) = X-Wing.KeyGen(seed); keyId = keyId(0x0001, pk)
///
/// Only an admin phone or the recovery surface derives it (§26.3). A sealer takes `pk` and `keyId` from a verified
/// authorization state, never from a relay answer, and checks the id against the key (`checkRecipient`). The backup
/// is `flagship/hybrid-seal/v1` to that key, purpose `flagship/disk-backup/v3`, sender key id = serverId, context
/// [accountId(16), serverId(32), u16be(3), recipientKeyId(32)], header issuedAt, plaintext the 64-byte disk passphrase.
/// Vectors: `packages/protocol/test-vectors/account-backup-v3/vectors.json`.
public enum AccountBackupRecipient {
    public static let info = "flagship/disk-backup/x-wing/v1"
    public static let purposeDiskBackupV3 = "flagship/disk-backup/v3"
    public static let diskBackupFormatVersion = 3
    public static let passphraseLen = 64

    /// Codes as the TS module: `bad-encoding`, `unsupported-version`, `bad-public-key`, `wrong-server`, `decrypt-failed`.
    public struct Failure: Error, Equatable, CustomStringConvertible {
        public let code: String
        public init(_ code: String) { self.code = code }
        public var description: String { code }
    }

    /// The state's `accountBackupRecipient` (lowercase hex).
    public struct Recipient: Equatable, Sendable {
        public let keyId: String
        public let xwingPub: String
        public init(keyId: String, xwingPub: String) { self.keyId = keyId; self.xwingPub = xwingPub }
    }

    /// `{ v: 3, accountId, serverId, recipientKeyId, umkEpoch, issuedAt, sealed }`.
    public struct DiskBackupWire: Equatable, Sendable {
        public let accountId: String
        public let serverId: String
        public let recipientKeyId: String
        public let umkEpoch: Int64
        public let issuedAt: Int64
        public let sealed: String
        public var v: Int { AccountBackupRecipient.diskBackupFormatVersion }

        public init(accountId: String, serverId: String, recipientKeyId: String, umkEpoch: Int64, issuedAt: Int64, sealed: String) {
            self.accountId = accountId; self.serverId = serverId; self.recipientKeyId = recipientKeyId
            self.umkEpoch = umkEpoch; self.issuedAt = issuedAt; self.sealed = sealed
        }

        public var jsonObject: [String: Any] {
            ["v": v, "accountId": accountId, "serverId": serverId, "recipientKeyId": recipientKeyId,
             "umkEpoch": NSNumber(value: umkEpoch), "issuedAt": NSNumber(value: issuedAt), "sealed": sealed]
        }
    }

    private static let wireKeys: Set<String> = ["v", "accountId", "serverId", "recipientKeyId", "umkEpoch", "issuedAt", "sealed"]
    private static let maxSafeInteger: Int64 = (1 << 53) - 1

    private static func fail(_ code: String) -> Failure { Failure(code) }

    private static func isHexOf(_ v: Any?, _ bytes: Int) -> Bool {
        guard let s = v as? String, s.utf8.count == bytes * 2 else { return false }
        return PqBin.unhex(s) != nil
    }

    private static func isHex(_ v: Any?) -> Bool {
        guard let s = v as? String, let b = PqBin.unhex(s) else { return false }
        return !b.isEmpty
    }

    private static func safeInt(_ v: Any?) -> Int64? {
        guard let n = v as? NSNumber, CFGetTypeID(n) != CFBooleanGetTypeID() else { return nil }
        let d = n.doubleValue
        guard d.isFinite, d == d.rounded(), abs(d) <= Double(maxSafeInteger) else { return nil }
        return Int64(d)
    }

    private static func checkIds(_ accountId: Any?, _ serverId: Any?) throws {
        guard isHexOf(accountId, 16), isHexOf(serverId, 32) else { throw fail("bad-encoding") }
    }

    private static func context(_ accountId: String, _ serverId: String, _ recipientKeyId: String) -> [[UInt8]] {
        [PqBin.unhex(accountId) ?? [], PqBin.unhex(serverId) ?? [], PqBin.u16be(diskBackupFormatVersion), PqBin.unhex(recipientKeyId) ?? []]
    }

    /// The recipient's X-Wing seed from the UMK (admin phone or recovery surface only, §26.3).
    public static func deriveSeed(umk: [UInt8]) throws -> [UInt8] {
        guard umk.count == 32 else { throw fail("bad-encoding") }
        let prk = HKDF<SHA256>.extract(inputKeyMaterial: SymmetricKey(data: umk), salt: [UInt8](repeating: 0, count: 32))
        return HKDF<SHA256>.expand(pseudoRandomKey: prk, info: PqBin.utf8(info), outputByteCount: 32).withUnsafeBytes { [UInt8]($0) }
    }

    /// The state's `accountBackupRecipient` for a UMK.
    public static func recipient(umk: [UInt8]) throws -> Recipient {
        var seed = try deriveSeed(umk: umk)
        defer { PqBin.zero(&seed) }
        let pk = try PqHybrid.hybridSealKeygen(seed: seed).publicKey
        return Recipient(keyId: PqBin.hex(PqHybrid.pqKeyId(suite: PqHybrid.suiteHybridSealV1, publicKey: pk)), xwingPub: PqBin.hex(pk))
    }

    /// A sealer's check of the recipient it was handed: a valid X-Wing key whose id is the stated id. Returns pk.
    public static func checkRecipient(_ r: Recipient) throws -> [UInt8] {
        try checkRecipient(["keyId": r.keyId, "xwingPub": r.xwingPub])
    }

    /// The same check over a JSON object (a state's `accountBackupRecipient`).
    public static func checkRecipient(_ r: Any?) throws -> [UInt8] {
        guard let o = r as? [String: Any] else { throw fail("bad-encoding") }
        guard isHexOf(o["keyId"], 32), isHex(o["xwingPub"]), let keyId = o["keyId"] as? String,
              let raw = (o["xwingPub"] as? String).flatMap({ PqBin.unhex($0) }) else { throw fail("bad-encoding") }
        let pk: [UInt8]
        do {
            pk = try PqHybrid.parseHybridSealPublicKey(raw)
        } catch {
            throw fail("bad-public-key")
        }
        guard PqBin.hex(PqHybrid.pqKeyId(suite: PqHybrid.suiteHybridSealV1, publicKey: pk)) == keyId else { throw fail("bad-public-key") }
        return pk
    }

    /// Seals the disk passphrase for the account. `eseed` for vectors only.
    public static func sealDiskBackup(recipient: Recipient, accountId: String, serverId: String, umkEpoch: Int64, issuedAt: Int64,
                                      passphrase: [UInt8], eseed: [UInt8]? = nil) throws -> DiskBackupWire {
        let pk = try checkRecipient(recipient)
        try checkIds(accountId, serverId)
        guard umkEpoch >= 1, umkEpoch <= maxSafeInteger else { throw fail("bad-encoding") }
        guard issuedAt >= 0, issuedAt <= maxSafeInteger else { throw fail("bad-encoding") }
        guard passphrase.count == passphraseLen else { throw fail("bad-encoding") }
        let opts = HybridSealOptions(purpose: purposeDiskBackupV3, senderKeyId: PqBin.unhex(serverId) ?? [], issuedAt: UInt64(issuedAt))
        let ctx = context(accountId, serverId, recipient.keyId)
        let sealed: [UInt8]
        if let eseed {
            sealed = try PqHybrid.hybridSealWithRandomness(recipientPublicKey: pk, options: opts, context: ctx, plaintext: passphrase, eseed: eseed)
        } else {
            sealed = try PqHybrid.hybridSeal(recipientPublicKey: pk, options: opts, context: ctx, plaintext: passphrase)
        }
        return DiskBackupWire(accountId: accountId, serverId: serverId, recipientKeyId: recipient.keyId,
                              umkEpoch: umkEpoch, issuedAt: issuedAt, sealed: PqBin.hex(sealed))
    }

    /// The public shape check: exact keys, `v` 3 (else `unsupported-version`), and an envelope whose header agrees
    /// with the wire: suite, purpose, sender = serverId, recipient = recipientKeyId, issuedAt, a 64-byte plaintext.
    public static func parseDiskBackup(_ wire: Any?) throws -> DiskBackupWire {
        guard let o = wire as? [String: Any] else { throw fail("bad-encoding") }
        guard let v = o["v"] as? NSNumber, CFGetTypeID(v) != CFBooleanGetTypeID() else { throw fail("bad-encoding") }
        guard v.doubleValue == Double(diskBackupFormatVersion) else { throw fail("unsupported-version") }
        guard Set(o.keys) == wireKeys else { throw fail("bad-encoding") }
        try checkIds(o["accountId"], o["serverId"])
        guard isHexOf(o["recipientKeyId"], 32) else { throw fail("bad-encoding") }
        guard let umkEpoch = safeInt(o["umkEpoch"]), umkEpoch >= 1 else { throw fail("bad-encoding") }
        guard let issuedAt = safeInt(o["issuedAt"]), issuedAt >= 0 else { throw fail("bad-encoding") }
        guard isHex(o["sealed"]), let accountId = o["accountId"] as? String, let serverId = o["serverId"] as? String,
              let recipientKeyId = o["recipientKeyId"] as? String, let sealedHex = o["sealed"] as? String,
              let sealed = PqBin.unhex(sealedHex) else { throw fail("bad-encoding") }
        let header: EnvelopeHeaderV2
        do {
            header = try PqHybrid.decodeEnvelope(sealed).header
        } catch {
            throw fail("bad-encoding")
        }
        guard header.suite == PqHybrid.suiteHybridSealV1, header.purpose == purposeDiskBackupV3 else { throw fail("unsupported-version") }
        guard header.senderKeyId == (PqBin.unhex(serverId) ?? []) else { throw fail("bad-encoding") }
        guard let rid = header.recipientKeyId, PqBin.hex(rid) == recipientKeyId else { throw fail("bad-encoding") }
        guard header.issuedAt == UInt64(issuedAt) else { throw fail("bad-encoding") }
        guard header.bodyLen == PqHybrid.sealEncLen + passphraseLen + PqHybrid.sealTagLen else { throw fail("bad-encoding") }
        return DiskBackupWire(accountId: accountId, serverId: serverId, recipientKeyId: recipientKeyId,
                              umkEpoch: umkEpoch, issuedAt: issuedAt, sealed: sealedHex)
    }

    /// Opens a disk-key backup with the UMK, for the server and account the caller expects (from its verified state,
    /// never from the wire): another server's copy is `wrong-server`; a copy whose envelope was made for another
    /// account, server or recipient fails as `decrypt-failed`.
    public static func openDiskBackup(umk: [UInt8], wire: Any?, expectAccountId: String, expectServerId: String) throws -> [UInt8] {
        let w = try parseDiskBackup(wire)
        try checkIds(expectAccountId, expectServerId)
        guard w.serverId == expectServerId else { throw fail("wrong-server") }
        var seed = try deriveSeed(umk: umk)
        defer { PqBin.zero(&seed) }
        do {
            let pk = try PqHybrid.hybridSealKeygen(seed: seed).publicKey
            let mine = PqBin.hex(PqHybrid.pqKeyId(suite: PqHybrid.suiteHybridSealV1, publicKey: pk))
            guard mine == w.recipientKeyId else { throw fail("decrypt-failed") }
            let opened = try PqHybrid.hybridOpen(recipientSecretKey: seed, expectedPurpose: purposeDiskBackupV3,
                                                 context: context(expectAccountId, expectServerId, mine), sealed: PqBin.unhex(w.sealed) ?? [])
            guard opened.plaintext.count == passphraseLen else { throw fail("decrypt-failed") }
            return opened.plaintext
        } catch is PqHybridError {
            throw fail("decrypt-failed")
        }
    }
}
