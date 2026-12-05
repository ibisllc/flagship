import Foundation
import CryptoKit
import LocalAuthentication
import FlagshipCore

/// The iPhone's own Q01 credential (docs/architecture-v2/pq-suites.md §27; Q01 P07): four independent keys from the OS
/// RNG, never derived from the UMK or any account secret, made on this phone and never leaving it.
///
/// - ML-DSA-65: a `SecureEnclave.MLDSA65` key when the runtime probe finds one can be made (iOS 26+ with an enclave)
///   and an unlocked session's authentication context is at hand; otherwise a software seed.
/// - Ed25519, the KEM unlock and backup seeds (and the ML-DSA seed when software): one blob sealed to this profile's
///   Secure Enclave wrapping key (the same key that seals the UMK; Face ID or the passcode opens it).
/// - Custody label (§27.3): the weaker half. Apple's enclave has no Ed25519, so a phone with an enclave is
///   `hardware-wrapped` (an enclave ML-DSA key beside it included); without one, `software`.
///
/// Opened seeds stay in memory for the unlocked session only (cleared with the session key cache).
public final class PhoneCredentialStore: @unchecked Sendable {
    public static let shared = PhoneCredentialStore()

    struct Stored: Codable {
        var v: Int
        var accountId: String
        var credId: String
        var record: String
        var sealed: Data
        var ephemeralPub: Data
        /// `SecureEnclave.MLDSA65` key blob when the ML-DSA half lives in the enclave.
        var enclaveMldsa: Data?
    }

    /// A credential made for an enrolment and not yet kept: its secrets in memory.
    public final class Pending: @unchecked Sendable {
        public let record: CredentialRecord
        let seeds: SoftwareCredentialSecrets
        let enclave: Data?
        let signerImpl: CredentialSigner
        init(record: CredentialRecord, seeds: SoftwareCredentialSecrets, enclave: Data?, signer: CredentialSigner) {
            self.record = record; self.seeds = seeds; self.enclave = enclave; self.signerImpl = signer
        }
        public var enrolCredential: EnrolCredential {
            EnrolCredential(record: record, signer: signerImpl, kemUnlockSeed: seeds.kemUnlockSeed, kemBackupSeed: seeds.kemBackupSeed)
        }
        public var signer: CredentialSigner { signerImpl }
    }

    private let lock = NSLock()
    private var opened: [String: (signer: CredentialSigner, kemUnlock: [UInt8], kemBackup: [UInt8])] = [:]

    /// This credential's sub-roots for the unlocked session (Q01 P15), erased with the session.
    public private(set) lazy var subRoots = SubRootProvider(
        openSilently: { [weak self] in self?.enrolSecretsIfOpen() },
        open: { [weak self] reason in try await self?.enrolSecrets(reason: reason) ?? [:] })

    public init() { _ = subRoots }

    private static func aad(_ accountId: String, _ credId: String) -> Data {
        Data(["flagship/q01-phone-credential/v1", accountId, credId].joined(separator: "|").utf8)
    }

    // MARK: generation

    /// A fresh phone credential (§27.1), not yet stored.
    public static func generate(now: Int64 = Int64(Date().timeIntervalSince1970 * 1000)) throws -> Pending {
        let probe = CredentialCustodyProbe.run()
        let seeds = try SoftwareCredentialSecrets.generate(kind: "phone")
        var signer: CredentialSigner = seeds
        var enclaveBlob: Data?
        if probe.mldsa == .hardware, let ctx = Keystore.sessionAuthContext, let e = enclaveSigner(seeds: seeds, ctx: ctx) {
            signer = e.signer
            enclaveBlob = e.blob
        }
        let record = try recordOf(signer: signer, seeds: seeds, custody: probe.label, createdAt: now)
        return Pending(record: record, seeds: seeds, enclave: enclaveBlob, signer: signer)
    }

    static func recordOf(signer: CredentialSigner, seeds: SoftwareCredentialSecrets, custody: CredentialCustody, createdAt: Int64) throws -> CredentialRecord {
        try Credential.record(kind: "phone", signer: signer, kemUnlockSeed: seeds.kemUnlockSeed, kemBackupSeed: seeds.kemBackupSeed,
                              custody: custody, createdAt: createdAt)
    }

    struct EnclaveSigner: CredentialSigner {
        let edSeed: [UInt8]
        let edPub: [UInt8]
        let mldsaPub: [UInt8]
        let sign: ([UInt8], [UInt8]) throws -> [UInt8]
        func edSign(_ m: [UInt8]) throws -> [UInt8] { Array(try Curve25519.Signing.PrivateKey(rawRepresentation: edSeed).signature(for: m)) }
        func mldsaSign(_ m: [UInt8], context: [UInt8]) throws -> [UInt8] { try sign(m, context) }
    }

    private static func enclaveSigner(seeds: SoftwareCredentialSecrets, ctx: LAContext) -> (signer: CredentialSigner, blob: Data)? {
        #if targetEnvironment(simulator)
        return nil
        #else
        guard #available(iOS 26.0, macOS 26.0, *), SecureEnclave.isAvailable,
              let access = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, [.privateKeyUsage, .userPresence], nil),
              let key = try? SecureEnclave.MLDSA65.PrivateKey(accessControl: access, authenticationContext: ctx) else { return nil }
        return (enclaveSigner(seeds.edSeed, key), key.dataRepresentation)
        #endif
    }

    #if !targetEnvironment(simulator)
    @available(iOS 26.0, macOS 26.0, *)
    private static func enclaveSigner(_ edSeed: [UInt8], _ key: SecureEnclave.MLDSA65.PrivateKey) -> CredentialSigner {
        let edPub = (try? Array(Curve25519.Signing.PrivateKey(rawRepresentation: edSeed).publicKey.rawRepresentation)) ?? []
        return EnclaveSigner(edSeed: edSeed, edPub: edPub, mldsaPub: Array(key.publicKey.rawRepresentation)) { m, c in
            Array(try key.signature(for: Data(m), context: Data(c)))
        }
    }
    #endif

    // MARK: keeping and opening

    /// Keeps `pending` for `accountId` in the ACTIVE profile (set it first): one prompt the first time, to make the
    /// profile's wrapping key.
    public func save(_ pending: Pending, accountId: String, reason: String) async throws {
        try await Keystore.ensureWrappingKey(reason: reason)
        let s = pending.seeds
        let mldsa = pending.enclave == nil ? s.mldsaSeed : []
        let blob = Data(s.edSeed + s.kemUnlockSeed + (s.kemBackupSeed ?? []) + mldsa)
        let sealed = try Keystore.pqSealSeed(blob, aad: Self.aad(accountId, pending.record.credIdHex))
        let stored = Stored(v: 1, accountId: accountId, credId: pending.record.credIdHex, record: pending.record.canonicalJson,
                            sealed: sealed.sealed, ephemeralPub: sealed.ephemeralPub, enclaveMldsa: pending.enclave)
        try Keystore.q01CredentialWrite(try JSONEncoder().encode(stored))
        remember(accountId, (pending.signerImpl, s.kemUnlockSeed, s.kemBackupSeed ?? []))
    }

    private func load() -> Stored? {
        guard let raw = Keystore.q01CredentialRead(), let s = try? JSONDecoder().decode(Stored.self, from: raw), s.v == 1 else { return nil }
        return s
    }

    /// The active profile's credential: account and credential ids and the record (nil when this phone has none).
    public func current() -> (accountId: String, credId: String, record: CredentialRecord)? {
        guard let s = load(), let r = try? Credential.parseRecord(s.record) else { return nil }
        return (s.accountId, s.credId, r)
    }

    private func remember(_ accountId: String, _ v: (signer: CredentialSigner, kemUnlock: [UInt8], kemBackup: [UInt8])) {
        lock.lock(); defer { lock.unlock() }
        opened[accountId] = v
    }

    private func cached(_ accountId: String) -> (signer: CredentialSigner, kemUnlock: [UInt8], kemBackup: [UInt8])? {
        lock.lock(); defer { lock.unlock() }
        return opened[accountId]
    }

    /// Drops the opened seeds and the sub-roots (wired to the session key cache).
    public func clearSession() {
        lock.lock()
        opened.removeAll()
        lock.unlock()
        subRoots.clear()
    }

    private func open(reason: String) async throws -> (accountId: String, signer: CredentialSigner, kemUnlock: [UInt8], kemBackup: [UInt8]) {
        guard let s = load() else { throw CredentialError("no-credential") }
        if let c = cached(s.accountId) { return (s.accountId, c.signer, c.kemUnlock, c.kemBackup) }
        let blob = [UInt8](try await Keystore.pqOpenSeed(s.sealed, ephemeralPub: s.ephemeralPub, aad: Self.aad(s.accountId, s.credId), reason: reason))
        guard blob.count == 96 || blob.count == 128 else { throw CredentialError("bad-secret-key") }
        let ed = Array(blob[0..<32]), ku = Array(blob[32..<64]), kb = Array(blob[64..<96])
        let signer: CredentialSigner
        if blob.count == 128 {
            signer = try SoftwareCredentialSecrets(edSeed: ed, mldsaSeed: Array(blob[96..<128]), kemUnlockSeed: ku, kemBackupSeed: kb)
        } else {
            signer = try enclaveSigner(ed: ed, blob: s.enclaveMldsa)
        }
        let record = try Credential.parseRecord(s.record)
        guard signer.edPub == record.edPub, signer.mldsaPub == record.mldsaPub else { throw CredentialError("bad-secret-key") }
        remember(s.accountId, (signer, ku, kb))
        return (s.accountId, signer, ku, kb)
    }

    private func enclaveSigner(ed: [UInt8], blob: Data?) throws -> CredentialSigner {
        #if targetEnvironment(simulator)
        throw CredentialError("bad-secret-key")
        #else
        guard #available(iOS 26.0, macOS 26.0, *), let blob, let ctx = Keystore.sessionAuthContext,
              let key = try? SecureEnclave.MLDSA65.PrivateKey(dataRepresentation: blob, authenticationContext: ctx) else {
            throw CredentialError("locked")
        }
        return Self.enclaveSigner(ed, key)
        #endif
    }

    /// The credential's signer for the active profile (Face ID or the passcode unless the session is unlocked).
    public func signer(reason: String) async throws -> CredentialSigner { try await open(reason: reason).signer }

    /// The KEM backup seed (opens the enrolment secrets sealed to this credential).
    public func kemBackupSeed(reason: String) async throws -> [UInt8] { try await open(reason: reason).kemBackup }

    /// The enrolment secrets delivered to this credential, re-verified against its chain and opened (one prompt unless
    /// the session is unlocked). Empty when this phone holds no credential.
    public func enrolSecrets(reason: String) async throws -> [String: [UInt8]] {
        guard let session = try session() else { return [:] }
        let seed = try await kemBackupSeed(reason: reason)
        return try session.openEnrolSecrets(kemBackupSeed: seed, now: Int64(Date().timeIntervalSince1970 * 1000))
    }

    /// The same without a prompt: nil unless this session already opened the credential.
    public func enrolSecretsIfOpen() -> [String: [UInt8]]? {
        guard let s = load(), let c = cached(s.accountId), let session = try? session() else { return nil }
        return try? session.openEnrolSecrets(kemBackupSeed: c.kemBackup, now: Int64(Date().timeIntervalSince1970 * 1000))
    }

    /// The KEM unlock seed (opens disk-unlock wraps, P20).
    public func kemUnlockSeed(reason: String) async throws -> [UInt8] { try await open(reason: reason).kemUnlock }

    // MARK: the chain (public; a file, since a long chain outgrows a keychain item)

    private static func chainURL(profile: String) -> URL? {
        guard let dir = try? FileManager.default.url(for: .applicationSupportDirectory, in: .userDomainMask, appropriateFor: nil, create: true)
            .appendingPathComponent("flagship-q01", isDirectory: true) else { return nil }
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let name = profile.lowercased().replacingOccurrences(of: "/", with: "_")
        return dir.appendingPathComponent("chain-\(name).json")
    }

    /// The active profile's chain record.
    public func loadChain() -> CredentialChainRecord? {
        guard let u = Self.chainURL(profile: Keystore.activeProfileId), let d = try? Data(contentsOf: u) else { return nil }
        return try? JSONDecoder().decode(CredentialChainRecord.self, from: d)
    }

    public func saveChain(_ chain: CredentialChainRecord) throws {
        guard let u = Self.chainURL(profile: Keystore.activeProfileId) else { throw CredentialError("no-storage") }
        try JSONEncoder().encode(chain).write(to: u, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
    }

    func forgetChain(profile: String) {
        if let u = Self.chainURL(profile: profile) { try? FileManager.default.removeItem(at: u) }
        clearSession()
    }

    /// A hint for showing admin-only controls (no signature is checked here; every flow that acts verifies the chain
    /// through `session()`): the newest stored hop names this phone's credential with `admin`.
    public func holdsAdminCredential() -> Bool {
        guard let chain = loadChain(), let cur = current(), cur.credId == chain.credId,
              let last = chain.hops.last.flatMap({ JSONValue.parse($0) })?["body"],
              let entry = last["credentials"]?.array?.first(where: { $0["id"]?.string == cur.credId }) else { return false }
        return entry["permissions"]?.array?.contains(.string("admin")) == true
    }

    /// The active profile's credential session, verified from genesis (nil when this phone holds no Q01 credential).
    public func session(now: Int64 = Int64(Date().timeIntervalSince1970 * 1000)) throws -> CredentialSession? {
        guard let chain = loadChain(), let cur = current(), cur.accountId == chain.accountId, cur.credId == chain.credId else { return nil }
        return try CredentialSession(chain: chain, now: now)
    }
}
