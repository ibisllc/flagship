import CryptoKit
import Foundation
import FlagshipAPI

/// Server backups v3 (docs/architecture-v2/pq-suites.md §31.3, §31.4, §31.7; Q01 P24): the Swift port of
/// packages/protocol/src/serverBackupV3.ts, pinned by test-vectors/server-backup-v3. A backup has a random 32-byte content
/// key `CK`, wrapped to the account recovery recipient (any UMK holder), to each credential granted `backup-open` and,
/// optionally, under a passcode. The box makes the file; a phone opens it with its UMK, its own `kemBackup` seed or the
/// passcode, and hands `CK` to a destination box sealed to that box's receive key.
///
/// The passcode slot's Argon2id key is the iOS package's (`ServerBackupPasscode`); the passcode paths here take it as a
/// closure.
public enum ServerBackupV3 {
    public static let formatVersion = 3
    public static let purposeWrap = "flagship/server-backup-wrap/v3"
    public static let saltData = "flagship/server-backup-data/v3"
    public static let saltBody = "flagship/server-backup-body/v3"
    static let tagSlot = "flagship/server-backup-slot/v3"
    static let tagBody = "flagship/server-backup-body/v3"
    static let tagFrame = "flagship/server-backup-data/v3"
    public static let magic = "flagship-backup"
    /// The data file's first bytes; v2 files start with `flagship-backup-data/v2\n` and are refused.
    public static let dataMagic = "flagship-backup-data/v3\n"
    public static let maxCredentialWraps = 64
    static let fileMax = 256 * 1024
    static let wrapPlaintextLen = 32

    /// `bad-encoding`, `unsupported-version`, `bad-public-key`, `wrong-account`, `wrong-server`, `wrong-archive`,
    /// `no-wrap`, `decrypt-failed`, `locked`, `damaged`, `restore-mismatch`.
    public struct Failure: Error, Equatable, CustomStringConvertible {
        public let code: String
        public var description: String { code }
        public init(_ code: String) { self.code = code }
    }
    private static func fail(_ c: String) -> Failure { Failure(c) }

    private static func isHex(_ v: String?, _ bytes: Int? = nil) -> Bool {
        guard let v, !v.isEmpty, PqBin.unhex(v) != nil else { return false }
        return bytes == nil || v.utf8.count == bytes! * 2
    }
    private static func unhex(_ s: String) throws -> [UInt8] {
        guard let b = PqBin.unhex(s) else { throw fail("bad-encoding") }
        return b
    }
    private static func sha256Hex(_ b: [UInt8]) -> String { PqBin.hex(Array(SHA256.hash(data: b))) }

    // MARK: keys

    private static func derive(_ ck: [UInt8], _ archiveId: String, _ salt: String) throws -> [UInt8] {
        guard ck.count == 32, isHex(archiveId, 16) else { throw fail("bad-encoding") }
        let k = HKDF<SHA256>.deriveKey(inputKeyMaterial: SymmetricKey(data: ck), salt: Data(salt.utf8), info: Data(try unhex(archiveId)), outputByteCount: 32)
        return k.withUnsafeBytes { Array($0) }
    }
    public static func dataKey(contentKey: [UInt8], archiveId: String) throws -> [UInt8] { try derive(contentKey, archiveId, saltData) }
    public static func bodyKey(contentKey: [UInt8], archiveId: String) throws -> [UInt8] { try derive(contentKey, archiveId, saltBody) }
    /// The 12-byte nonce of frame `index`.
    public static func frameNonce(_ index: UInt64) -> [UInt8] { [0, 0, 0, 0] + PqBin.u64be(index) }
    /// Frames are bound to the backup and to whether they are the last one.
    public static func frameAad(archiveId: String, last: Bool) -> [UInt8] { PqBin.utf8("\(tagFrame)|\(archiveId)|\(last ? 1 : 0)") }

    // MARK: wraps

    public struct Ids: Equatable, Sendable {
        public let accountId: String, serverId: String, archiveId: String
        public init(accountId: String, serverId: String, archiveId: String) { self.accountId = accountId; self.serverId = serverId; self.archiveId = archiveId }
        func check() throws { guard isHex(accountId, 16), isHex(serverId, 32), isHex(archiveId, 16) else { throw fail("bad-encoding") } }
    }

    private static func wrapContext(_ i: Ids, role: String, recipientId: String) throws -> [[UInt8]] {
        guard isHex(recipientId, 32) else { throw fail("bad-encoding") }
        return [try unhex(i.accountId), try unhex(i.serverId), try unhex(i.archiveId), PqBin.utf8(role), try unhex(recipientId)]
    }

    /// One slot of a backup file: an `account` or `credential` wrap, or the `passcode` slot.
    public struct Slot: Equatable, Sendable {
        public let kind: String
        public var credId: String? = nil
        public var recipientKeyId: String? = nil
        public var sealedHex: String? = nil
        public var kdf: ServerBackupKdf? = nil
        public var nonceHex: String? = nil
        public var wrappedHex: String? = nil
        public var isWrap: Bool { kind == "account" || kind == "credential" }
    }

    /// Seals `CK` to one recipient (`recipientPub` an X-Wing public key). `role` is `account` (recipientId = the
    /// recipient's key id) or `credential` (recipientId = the credential id). `eseed` for vectors only.
    public static func sealWrap(_ ids: Ids, role: String, recipientId: String, recipientPub: [UInt8], contentKey: [UInt8], issuedAt: Int64,
                                eseed: [UInt8]? = nil) throws -> Slot {
        try ids.check()
        guard role == "account" || role == "credential", contentKey.count == wrapPlaintextLen, issuedAt >= 0 else { throw fail("bad-encoding") }
        let pk: [UInt8]
        do { pk = try PqHybrid.parseHybridSealPublicKey(recipientPub) } catch { throw fail("bad-public-key") }
        let opts = HybridSealOptions(purpose: purposeWrap, senderKeyId: try unhex(ids.serverId), issuedAt: UInt64(issuedAt))
        let ctx = try wrapContext(ids, role: role, recipientId: recipientId)
        let sealed = try eseed != nil
            ? PqHybrid.hybridSealWithRandomness(recipientPublicKey: pk, options: opts, context: ctx, plaintext: contentKey, eseed: eseed!)
            : PqHybrid.hybridSeal(recipientPublicKey: pk, options: opts, context: ctx, plaintext: contentKey)
        let keyId = PqBin.hex(PqHybrid.pqKeyId(suite: PqHybrid.suiteHybridSealV1, publicKey: pk))
        return role == "account"
            ? Slot(kind: "account", recipientKeyId: keyId, sealedHex: PqBin.hex(sealed))
            : Slot(kind: "credential", credId: recipientId, recipientKeyId: keyId, sealedHex: PqBin.hex(sealed))
    }

    /// Opens one wrap with the recipient's X-Wing seed: `CK`, or a `Failure`.
    public static func openWrap(_ ids: Ids, wrap: Slot, recipientSeed: [UInt8]) throws -> [UInt8] {
        try ids.check()
        guard let recipientId = wrap.kind == "account" ? wrap.recipientKeyId : wrap.credId, let sealed = wrap.sealedHex else { throw fail("bad-encoding") }
        do {
            let r = try PqHybrid.hybridOpen(recipientSecretKey: recipientSeed, expectedPurpose: purposeWrap,
                                            context: try wrapContext(ids, role: wrap.kind, recipientId: recipientId), sealed: try unhex(sealed))
            guard r.header.senderKeyId == (try unhex(ids.serverId)), r.plaintext.count == wrapPlaintextLen else { throw fail("decrypt-failed") }
            return r.plaintext
        } catch let f as Failure {
            throw f
        } catch {
            throw fail("decrypt-failed")
        }
    }

    // MARK: the passcode slot

    static func passcodeAad(_ archiveId: String, _ k: ServerBackupKdf) -> Data {
        Data([tagSlot, "passcode", archiveId, k.algo, "m=\(k.m)", "t=\(k.t)", "p=\(k.p)", k.saltHex].joined(separator: "|").utf8)
    }

    /// Wraps `CK` under a passcode key (`kek` is the Argon2id of the passcode under `kdf`, see `ServerBackupPasscode`).
    public static func wrapPasscodeSlot(archiveId: String, contentKey: [UInt8], kek: [UInt8], kdf: ServerBackupKdf, nonce: [UInt8]) throws -> Slot {
        guard isHex(archiveId, 16), contentKey.count == 32, nonce.count == 12, kdf.isValid else { throw fail("bad-encoding") }
        let box = try AES.GCM.seal(contentKey, using: SymmetricKey(data: kek), nonce: AES.GCM.Nonce(data: nonce), authenticating: passcodeAad(archiveId, kdf))
        return Slot(kind: "passcode", kdf: kdf, nonceHex: PqBin.hex(nonce), wrappedHex: PqBin.hex(Array(box.ciphertext + box.tag)))
    }

    static func openPasscodeSlot(archiveId: String, slot: Slot, kek: [UInt8]) -> [UInt8]? {
        guard let kdf = slot.kdf, let n = slot.nonceHex.flatMap(PqBin.unhex), let w = slot.wrappedHex.flatMap(PqBin.unhex), w.count == 48,
              let box = try? AES.GCM.SealedBox(nonce: AES.GCM.Nonce(data: n), ciphertext: w.prefix(32), tag: w.suffix(16)),
              let key = try? AES.GCM.open(box, using: SymmetricKey(data: kek), authenticating: passcodeAad(archiveId, kdf)), key.count == 32 else { return nil }
        return [UInt8](key)
    }

    // MARK: the backup file

    public struct File: Equatable, Sendable {
        public let accountId: String, serverId: String, archiveId: String
        public let slots: [Slot]
        public let bodyNonceHex: String, bodyHex: String
        public var ids: Ids { Ids(accountId: accountId, serverId: serverId, archiveId: archiveId) }
        public var passcodeSlot: Slot? { slots.first { $0.kind == "passcode" } }
        public var accountWrap: Slot? { slots.first { $0.kind == "account" } }
        public func wrap(for credId: String) -> Slot? { slots.first { $0.kind == "credential" && $0.credId == credId } }
    }

    private static func parseWrap(_ o: [String: Any], serverId: String) throws -> Slot {
        let credential = o["kind"] as? String == "credential"
        guard credential || o["kind"] as? String == "account" else { throw fail("bad-encoding") }
        guard Set(o.keys) == (credential ? ["credId", "kind", "recipientKeyId", "sealedHex"] : ["kind", "recipientKeyId", "sealedHex"]) else { throw fail("bad-encoding") }
        let credId = o["credId"] as? String
        guard !credential || isHex(credId, 32), let rk = o["recipientKeyId"] as? String, isHex(rk, 32),
              let sealed = o["sealedHex"] as? String, isHex(sealed), sealed.utf8.count <= 8192 else { throw fail("bad-encoding") }
        guard let h = try? PqHybrid.decodeEnvelope(try unhex(sealed)).header else { throw fail("bad-encoding") }
        guard h.suite == PqHybrid.suiteHybridSealV1, h.purpose == purposeWrap else { throw fail("unsupported-version") }
        guard h.senderKeyId == (try unhex(serverId)) else { throw fail("wrong-server") }
        guard let rid = h.recipientKeyId, PqBin.hex(rid) == rk else { throw fail("bad-encoding") }
        guard h.bodyLen == PqHybrid.sealEncLen + wrapPlaintextLen + PqHybrid.sealTagLen else { throw fail("bad-encoding") }
        return Slot(kind: credential ? "credential" : "account", credId: credential ? credId : nil, recipientKeyId: rk, sealedHex: sealed)
    }

    private static func parseSlot(_ raw: Any, serverId: String) throws -> Slot {
        guard let s = raw as? [String: Any] else { throw fail("damaged") }
        if s["kind"] as? String == "passcode" {
            guard let nonce = s["nonceHex"] as? String, isHex(nonce, 12), let w = s["wrappedHex"] as? String, isHex(w, 48),
                  let k = s["kdf"] as? [String: Any], k["algo"] as? String == "argon2id", let salt = k["saltHex"] as? String, isHex(salt, 16),
                  let m = ServerBackupFormat.int(k["m"]), let t = ServerBackupFormat.int(k["t"]), let p = ServerBackupFormat.int(k["p"]) else { throw fail("damaged") }
            let kdf = ServerBackupKdf(m: Int(m), t: Int(t), p: Int(p), saltHex: salt)
            guard kdf.isValid else { throw fail("damaged") }
            return Slot(kind: "passcode", kdf: kdf, nonceHex: nonce, wrappedHex: w)
        }
        do { return try parseWrap(s, serverId: serverId) } catch { throw fail("damaged") }
    }

    /// Reads a backup file's outer layer: any other version is `unsupported-version`, any damage `damaged`.
    public static func parse(_ data: Data) throws -> File {
        guard data.count <= fileMax, let o = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any], o["magic"] as? String == magic else { throw fail("bad-encoding") }
        guard ServerBackupFormat.int(o["v"]) == Int64(formatVersion) else { throw fail("unsupported-version") }
        guard Set(o.keys) == ["accountId", "archiveId", "bodyHex", "bodyNonceHex", "magic", "serverId", "slots", "v"] else { throw fail("damaged") }
        guard let a = o["accountId"] as? String, isHex(a, 16), let s = o["serverId"] as? String, isHex(s, 32), let id = o["archiveId"] as? String, isHex(id, 16),
              let bn = o["bodyNonceHex"] as? String, isHex(bn, 12), let bh = o["bodyHex"] as? String, isHex(bh), bh.utf8.count >= 34,
              let raw = o["slots"] as? [Any], !raw.isEmpty, raw.count <= maxCredentialWraps + 2 else { throw fail("damaged") }
        let slots = try raw.map { try parseSlot($0, serverId: s) }
        var seen = Set<String>()
        for sl in slots where !seen.insert(sl.kind == "credential" ? "credential:\(sl.credId ?? "")" : sl.kind).inserted { throw fail("damaged") }
        return File(accountId: a, serverId: s, archiveId: id, slots: slots, bodyNonceHex: bn, bodyHex: bh)
    }

    private static func bodyAad(_ f: Ids) -> Data { Data("\(tagBody)|\(f.accountId)|\(f.serverId)|\(f.archiveId)".utf8) }

    /// Seals the body (its JSON text) under `bodyKey(CK)`; the ids are in its AAD. For tests and parity (the box writes real files).
    public static func sealFile(_ ids: Ids, contentKey: [UInt8], slots: [Slot], bodyJson: Data, nonce: [UInt8]) throws -> File {
        try ids.check()
        guard nonce.count == 12 else { throw fail("bad-encoding") }
        let key = try bodyKey(contentKey: contentKey, archiveId: ids.archiveId)
        let box = try AES.GCM.seal(bodyJson, using: SymmetricKey(data: key), nonce: AES.GCM.Nonce(data: nonce), authenticating: bodyAad(ids))
        return File(accountId: ids.accountId, serverId: ids.serverId, archiveId: ids.archiveId, slots: slots, bodyNonceHex: PqBin.hex(nonce),
                    bodyHex: PqBin.hex(Array(box.ciphertext + box.tag)))
    }

    /// Opens the body with `CK`; `damaged` when it was changed.
    public static func openBody(_ f: File, contentKey: [UInt8]) throws -> ServerBackupFormat.Body {
        let key = try bodyKey(contentKey: contentKey, archiveId: f.archiveId)
        guard let n = PqBin.unhex(f.bodyNonceHex), let sealed = PqBin.unhex(f.bodyHex), sealed.count >= 16,
              let box = try? AES.GCM.SealedBox(nonce: AES.GCM.Nonce(data: n), ciphertext: sealed.prefix(sealed.count - 16), tag: sealed.suffix(16)),
              let plain = try? AES.GCM.open(box, using: SymmetricKey(data: key), authenticating: bodyAad(f.ids)),
              let body = ServerBackupFormat.parseBody(plain) else { throw fail("damaged") }
        return body
    }

    // MARK: opening

    public struct Opened: Equatable, Sendable {
        public let file: File
        public let body: ServerBackupFormat.Body
        public let contentKey: [UInt8]
        /// `account` | `credential` | `passcode`
        public let via: String
    }

    private static func opened(_ f: File, _ ck: [UInt8], _ via: String) throws -> Opened { Opened(file: f, body: try openBody(f, contentKey: ck), contentKey: ck, via: via) }

    private static func checkExpect(_ f: File, accountId: String, serverId: String?) throws {
        if f.accountId != accountId { throw fail("wrong-account") }
        if let serverId, f.serverId != serverId { throw fail("wrong-server") }
    }

    /// Any UMK holder: the `account` wrap, opened with the account backup recipient's seed (from the UMK).
    public static func openWithUmk(_ f: File, umk: [UInt8], accountId: String, serverId: String? = nil) throws -> Opened {
        try checkExpect(f, accountId: accountId, serverId: serverId)
        guard let wrap = f.accountWrap else { throw fail("no-wrap") }
        var seed = try AccountBackupRecipient.deriveSeed(umk: umk)
        defer { PqBin.zero(&seed) }
        return try opened(f, try openWrap(f.ids, wrap: wrap, recipientSeed: seed), "account")
    }

    /// An enrolled device: its own `credential` wrap, opened with its `kemBackup` seed. `no-wrap` when it was not granted this backup.
    public static func openWithCredential(_ f: File, credId: String, kemBackupSeed: [UInt8], accountId: String, serverId: String? = nil) throws -> Opened {
        try checkExpect(f, accountId: accountId, serverId: serverId)
        guard let wrap = f.wrap(for: credId) else { throw fail("no-wrap") }
        return try opened(f, try openWrap(f.ids, wrap: wrap, recipientSeed: kemBackupSeed), "credential")
    }

    /// Anyone with the passcode: `kek` is the Argon2id of the normalized passcode under the passcode slot's `kdf`.
    public static func openWithPasscode(_ f: File, kek: (ServerBackupKdf) throws -> [UInt8]) throws -> Opened {
        guard let slot = f.passcodeSlot, let kdf = slot.kdf else { throw fail("no-wrap") }
        guard let key = openPasscodeSlot(archiveId: f.archiveId, slot: slot, kek: try kek(kdf)) else { throw fail("locked") }
        return try opened(f, key, "passcode")
    }

    // MARK: rewrap and exposure (§33.2 step 5, §33.4)

    /// After a UMK rotation: opens the `account` wrap with the old UMK and seals `CK` to the new recipient.
    public static func rewrapAccountWrap(_ f: File, oldUmk: [UInt8], newRecipient: AccountBackupRecipient.Recipient, issuedAt: Int64, eseed: [UInt8]? = nil) throws -> Slot {
        let old = try openWithUmk(f, umk: oldUmk, accountId: f.accountId, serverId: f.serverId)
        return try sealWrap(f.ids, role: "account", recipientId: newRecipient.keyId, recipientPub: try unhex(newRecipient.xwingPub), contentKey: old.contentKey,
                            issuedAt: issuedAt, eseed: eseed)
    }

    /// The file with its `account` wrap replaced (other slots stay).
    public static func replaceAccountWrap(_ f: File, with wrap: Slot) throws -> File {
        guard wrap.kind == "account" else { throw fail("bad-encoding") }
        return File(accountId: f.accountId, serverId: f.serverId, archiveId: f.archiveId, slots: [wrap] + f.slots.filter { $0.kind != "account" },
                    bodyNonceHex: f.bodyNonceHex, bodyHex: f.bodyHex)
    }

    /// `SHA-256` of a wrap's envelope (the `wrapDigest` of `archiveRewrapStatement`).
    public static func wrapDigest(_ w: Slot) throws -> String { sha256Hex(try unhex(w.sealedHex ?? "")) }

    /// §33.4: whether anyone who is not a current holder could still open this backup's key.
    public static func keyExposure(_ f: File, madeAt: Int64, compromiseCommittedAt: [Int64], revokedCredIds: [String]) -> (exposed: Bool, reasons: [String]) {
        var reasons: [String] = []
        if compromiseCommittedAt.contains(where: { madeAt < $0 }) { reasons.append("compromise") }
        let revoked = Set(revokedCredIds)
        if f.slots.contains(where: { $0.kind == "credential" && revoked.contains($0.credId ?? "") }) { reasons.append("revoked-holder") }
        return (!reasons.isEmpty, reasons)
    }

    // MARK: restore (§31.4)

    public struct RestoreBinding: Sendable {
        public let accountId: String, destinationServerId: String, archiveId: String
        /// SHA-256 over the whole `.flagship` file, hex.
        public let archiveDigest: String
        public init(accountId: String, destinationServerId: String, archiveId: String, archiveDigest: String) {
            self.accountId = accountId; self.destinationServerId = destinationServerId; self.archiveId = archiveId; self.archiveDigest = archiveDigest
        }
        func context() throws -> [[UInt8]] {
            guard isHex(accountId, 16), isHex(destinationServerId, 32), isHex(archiveId, 16), isHex(archiveDigest, 32) else { throw fail("bad-encoding") }
            return [try unhex(accountId), try unhex(destinationServerId), try unhex(archiveId), PqBin.utf8("restore"), try unhex(archiveDigest)]
        }
    }

    /// The restoring device's envelope: `CK` sealed to the destination box's receive key. The sender key id is the opening
    /// credential's id (or 32 zero bytes for a UMK holder without one).
    public static func sealRestoreEnvelope(_ b: RestoreBinding, boxKemPub: [UInt8], senderId: String, contentKey: [UInt8], issuedAt: Int64, eseed: [UInt8]? = nil) throws -> String {
        guard contentKey.count == 32, isHex(senderId, 32), issuedAt >= 0 else { throw fail("bad-encoding") }
        let pk: [UInt8]
        do { pk = try PqHybrid.parseHybridSealPublicKey(boxKemPub) } catch { throw fail("bad-public-key") }
        let opts = HybridSealOptions(purpose: purposeWrap, senderKeyId: try unhex(senderId), issuedAt: UInt64(issuedAt))
        let sealed = try eseed != nil
            ? PqHybrid.hybridSealWithRandomness(recipientPublicKey: pk, options: opts, context: try b.context(), plaintext: contentKey, eseed: eseed!)
            : PqHybrid.hybridSeal(recipientPublicKey: pk, options: opts, context: try b.context(), plaintext: contentKey)
        return PqBin.hex(sealed)
    }

    /// What a `server.restore` command's `keyEnvelopeDigest` names.
    public static func restoreEnvelopeDigest(_ envelopeHex: String) throws -> String { sha256Hex(try unhex(envelopeHex)) }

    /// SHA-256 over the whole `.flagship` file, hex: the `archiveDigest` of a restore binding.
    public static func archiveDigest(_ file: Data) -> String { PqBin.hex(Array(SHA256.hash(data: file))) }
}
