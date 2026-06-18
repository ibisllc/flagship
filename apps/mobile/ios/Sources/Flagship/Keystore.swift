import Foundation
import CryptoKit
import LocalAuthentication
import Security
import FlagshipCore
import FlagshipAPI

/// User Master Key (UMK) — root of identity for a Flagship account.
///
/// Persistence model:
///   1. A wrapping keypair is held in the Secure Enclave (real devices)
///      or as a non-SE EC keypair in the Keychain (simulator). Biometric
///      ACL gates access on both paths.
///   2. A 32-byte UMK seed is generated with the CryptoKit CSPRNG,
///      wrapped with AES-GCM under a key derived via HKDF-SHA256 over
///      an ECDH(wrapping_priv, ephemeral_pub) raw secret, and the
///      wrapped blob + ephemeral public key land in the Keychain.
///   3. Derived keys (BAK = boot, IRK = identity-rotation, SWK = server-
///      wrap) come from HKDF over the unwrapped UMK with info string
///      `flagship/<purpose>/v1[|<scope>]` — same canonical tag prefix
///      used everywhere else in the codebase.
public struct Keystore {
    /// Called first by `wipe()` (`true` from `wipeAllProfiles()`): drops what the app keeps for the account outside
    /// the keychain (the voi.ci page copy, MessagesStore).
    public nonisolated(unsafe) static var onWipe: ((_ allProfiles: Bool) -> Void)?


    public enum KeystoreError: Error, LocalizedError {
        case keyNotFound
        case biometricFailed(OSStatus)
        case derivationFailed(String)
        case wrapFailed(String)
        case unwrapFailed(String)
        case keychainFailed(OSStatus)

        /// Said to a person, so no status code or key-handling jargon: the
        /// detail stays in the case for a log.
        public var errorDescription: String? {
            switch self {
            case .keyNotFound:
                return String(localized: "This device doesn't hold your account key yet.")
            case .biometricFailed:
                return String(localized: "This device couldn't confirm it was you. Try again.")
            case .derivationFailed, .wrapFailed, .unwrapFailed, .keychainFailed:
                return String(localized: "Your account key couldn't be read on this device. Try again.")
            }
        }
    }

    public init() {}

    // MARK: - Multi-profile (per-profile keying)

    /// Sentinel profileId for the legacy / default slot. When the active
    /// profile is this (or nil / empty), every per-profile Keychain item
    /// uses the EXACT legacy account string — so on-disk layout and
    /// behavior are byte-identical to the single-profile era. Non-default
    /// profiles get a `.<profileId>` account suffix.
    public static let defaultProfileId = "__default__"

    /// Account string under which the active-profile pointer is persisted.
    /// This pointer itself is device-global (one per app), so it lives
    /// under a fixed legacy-style account, never suffixed.
    private static let activeProfilePointerAccount = "com.flagship.profile.active"

    /// In-process cache of the active profileId. Lazily hydrated from the
    /// persisted pointer on first access so a fresh launch resumes the
    /// last-active profile without an explicit `setActiveProfile`.
    private static var _activeProfileId: String?
    private static var _activeProfileHydrated = false
    private static let activeProfileLock = NSLock()

    // MARK: - Session key cache ("trust the unlocked session")
    //
    // The unwrapped UMK, held in memory for the duration of an unlocked session,
    // keyed by profileId. Populated the first time a derive unwraps the UMK — one
    // Secure-Enclave use, i.e. one Face ID, per session — then reused for every
    // later derive WITHOUT re-prompting. This is the same "trust the session once
    // it's unlocked" model the other two clients already use: the webapp keeps the
    // UMK in memory (`session.umk`) and Android caches the IRK seed behind a
    // freshness window (BiometricAuthority). iOS was the outlier — every derive
    // opened a fresh LAContext against a `.biometryCurrentSet` Secure-Enclave key,
    // so a background refresh that needed to derive (an owed SWK/CGK/pairing
    // deposit) re-prompted Face ID on the Home screen, seemingly at random.
    //
    // The cache is RAM-only (never persisted — strictly more conservative than
    // Android's on-disk seed cache) and is dropped the instant the app re-locks,
    // backgrounds, or signs out (`clearSessionKeyCache`, wired to `isUnlocked ->
    // false`) and on a profile switch. The biometric therefore still gates each
    // *session*; it just no longer fires again mid-session.
    private static var _sessionUmk: [String: SymmetricKey] = [:]
    private static let sessionUmkLock = NSLock()

    /// True iff the active profile's UMK is already cached for this unlocked
    /// session — i.e. a derive can proceed WITHOUT prompting for Face ID. The
    /// automatic SWK/CGK/pairing deposit path checks this so a periodic refresh
    /// never *initiates* a biometric prompt: it either rides an already-unlocked
    /// session silently or defers until the user next authenticates.
    public static func hasSessionKey() -> Bool {
        let p = activeProfileId
        sessionUmkLock.lock(); defer { sessionUmkLock.unlock() }
        return _sessionUmk[p] != nil
    }

    /// Drop every cached session UMK. Wired to `isUnlocked -> false` (lock /
    /// background / sign-out) so the in-memory key never outlives the unlocked
    /// session; also called on a profile switch and on a full wipe.
    public static func clearSessionKeyCache() {
        sessionUmkLock.lock()
        _sessionUmk.removeAll()
        _sessionContext = nil
        sessionUmkLock.unlock()
        PqKeyStore.shared.clearSession()
        PhoneCredentialStore.shared.clearSession()
    }

    /// The context the user authenticated at the app lock this session, kept so work that needs
    /// a Secure Enclave key (a PQ key, the admin root) can use it without a second prompt.
    /// Dropped with the session cache.
    private static var _sessionContext: LAContext?

    static var sessionAuthContext: LAContext? {
        sessionUmkLock.lock(); defer { sessionUmkLock.unlock() }
        return _sessionContext
    }

    // Synchronous cache read/write helpers — the NSLock is acquired and released
    // entirely inside these non-async functions (never held across an await), so
    // the async `unwrappedUMK` can use the cache without tripping Swift 6's
    // "no NSLock in async contexts" rule.
    private static func cachedSessionUmk(_ profile: String) -> SymmetricKey? {
        sessionUmkLock.lock(); defer { sessionUmkLock.unlock() }
        return _sessionUmk[profile]
    }
    private static func storeSessionUmk(_ umk: SymmetricKey, for profile: String) {
        sessionUmkLock.lock()
        _sessionUmk[profile] = umk
        let observer = _sessionUmkObserver
        sessionUmkLock.unlock()
        observer?(umk.withUnsafeBytes { Data($0) })
    }

    private static var _sessionUmkObserver: (@Sendable (Data) -> Void)?

    /// Called with the UMK each time this session unwraps it, for work that
    /// needs it once (keeping the account device key at hand for read
    /// tokens, docs/account-read-token.md). Never prompts by itself.
    public static func setSessionUmkObserver(_ observer: (@Sendable (Data) -> Void)?) {
        sessionUmkLock.lock(); defer { sessionUmkLock.unlock() }
        _sessionUmkObserver = observer
    }
    /// A key replacement must never leave the OLD key behind in the session
    /// cache: every later derive would hand back the pre-replacement IRK, so the
    /// app would keep signing with a key `.com` has just retired. Swap it in
    /// place when the session already holds one; never ADD an entry here — the
    /// lock/unlock lifecycle alone decides when a key may sit in memory.
    private static func replaceCachedSessionUmk(_ umk: SymmetricKey, for profile: String) {
        sessionUmkLock.lock(); defer { sessionUmkLock.unlock() }
        if _sessionUmk[profile] != nil { _sessionUmk[profile] = umk }
    }

    /// Normalize a caller-supplied profileId to the canonical slot key.
    /// nil / empty / whitespace-only → the default sentinel. Otherwise
    /// trimmed + lowercased (the profileId is the profile's `cloudName`,
    /// lowercased — mirrored on Android/webapp).
    private static func normalizeProfileId(_ id: String?) -> String {
        guard let id else { return defaultProfileId }
        let trimmed = id.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return trimmed.isEmpty ? defaultProfileId : trimmed
    }

    /// The active profileId, hydrating from the persisted pointer once.
    public static var activeProfileId: String {
        activeProfileLock.lock(); defer { activeProfileLock.unlock() }
        if !_activeProfileHydrated {
            if let d = keychainRead(account: activeProfilePointerAccount),
               let s = String(data: d, encoding: .utf8) {
                _activeProfileId = normalizeProfileId(s)
            } else {
                _activeProfileId = defaultProfileId
            }
            _activeProfileHydrated = true
        }
        return _activeProfileId ?? defaultProfileId
    }

    /// Point every subsequent per-profile operation at `id`'s slot.
    /// nil / empty → the legacy default slot. The pointer is persisted so
    /// the next launch resumes the same profile. Calling with the default
    /// sentinel restores byte-identical legacy behavior.
    public static func setActiveProfile(_ id: String?) {
        let normalized = normalizeProfileId(id)
        activeProfileLock.lock()
        _activeProfileId = normalized
        _activeProfileHydrated = true
        activeProfileLock.unlock()
        // A different profile has a different UMK; never let one profile's
        // cached session key be reachable after a switch.
        clearSessionKeyCache()
        // Persist the pointer (device-global, never suffixed). The default
        // sentinel is stored too so an explicit reset survives relaunch.
        try? keychainWrite(account: activeProfilePointerAccount,
                           data: Data(normalized.utf8))
    }

    /// Map a legacy base account string to the active profile's slot.
    /// The default profile returns the base UNCHANGED (byte-identical to
    /// the single-profile layout); non-default profiles get a
    /// `.<profileId>` suffix (e.g. `com.flagship.umk.wrapped.jay-family`).
    private static func account(_ base: String) -> String {
        account(base, profile: activeProfileId)
    }

    private static func account(_ base: String, profile: String) -> String {
        let normalized = normalizeProfileId(profile)
        return normalized == defaultProfileId ? base : "\(base).\(normalized)"
    }

    // MARK: - Existence

    public static var hasWrappedUMK: Bool {
        keychainRead(account: account(KCKey.wrappedUmk)) != nil
            && keychainRead(account: account(KCKey.ephemeralPub)) != nil
    }

    // MARK: - Generation

    /// Generate a fresh UMK seed, wrap it under a Secure-Enclave-derived
    /// key, and persist the ciphertext + ephemeral public key.
    public static func generateUMK(reason: String = String(localized: "Create your Flagship account")) async throws {
        try await installUMK(SymmetricKey(size: .bits256), reason: reason)
    }

    /// E2 — atomically install a pre-existing UMK seed. Used by the
    /// Wipe & restart ceremony: the caller has just generated a fresh
    /// 32-byte UMK locally (so the ceremony can sign the canonical
    /// bytes with the OLD IRK derived from the OLD UMK before we
    /// overwrite). After this returns, deriveIRK() / deriveBAK() /
    /// deriveSWK() all derive against the NEW UMK.
    ///
    /// Also resets the IRK version slot to v1 and clears any pending
    /// rotation, so the new IRK is `HKDF(newUMK, "flagship/irk/v1")`.
    public static func installUMK(_ umkSeed: SymmetricKey, reason: String) async throws {
        let umkBytes = umkSeed.withUnsafeBytes { Data($0) }
        let ephemeral = P256.KeyAgreement.PrivateKey()
        let wrapper = try await WrappingKeypair.createOrLoad(reason: reason)
        let ecdhBytes = try wrapper.ecdh(ephemeralPublic: ephemeral.publicKey)
        let wrappingKey = hkdf(from: ecdhBytes, info: "flagship/umk-wrap/v1")
        do {
            let sealed = try AES.GCM.seal(umkBytes, using: wrappingKey)
            guard let combined = sealed.combined else {
                throw KeystoreError.wrapFailed("no combined representation")
            }
            try keychainWrite(account: account(KCKey.wrappedUmk), data: combined, sync: .deviceLocal)
            try keychainWrite(account: account(KCKey.ephemeralPub), data: ephemeral.publicKey.x963Representation, sync: .deviceLocal)
            // Reset the IRK version state — fresh UMK → fresh v1 IRK.
            try setCurrentIrkVersion(1)
            try setPendingIrkRotationVersion(nil)
            replaceCachedSessionUmk(umkSeed, for: activeProfileId)
        } catch let e as KeystoreError {
            throw e
        } catch {
            throw KeystoreError.wrapFailed(String(describing: error))
        }
    }

    /// Convenience: point at `profile`'s slot, then install. nil → the
    /// default/legacy slot. Equivalent to `setActiveProfile(profile)`
    /// followed by `installUMK(_:reason:)` — the active-pointer approach
    /// is primary, but add-profile flows can use this to land a new
    /// profile's UMK in its own slot in one call.
    public static func installUMK(_ umkSeed: SymmetricKey, reason: String, profile: String?) async throws {
        setActiveProfile(profile)
        try await installUMK(umkSeed, reason: reason)
    }

    /// E2 — read the current UMK as raw bytes. Used by the Wipe
    /// ceremony to surface the OLD UMK seed for hashing / comparison
    /// before installing a new one. The biometric prompt fires under
    /// the hood since UMK lives behind WrappingKeypair.
    /// True when an unlock failed only because the system could not show its prompt now (the app was
    /// not frontmost, or another prompt was up), not because the owner declined or the key is gone.
    public static func isPromptUnavailable(_ error: Error) -> Bool {
        if let la = error as? LAError {
            return [.notInteractive, .systemCancel, .appCancel].contains(la.code)
        }
        let ns = error as NSError
        if ns.domain == LAErrorDomain {
            return [LAError.Code.notInteractive.rawValue, LAError.Code.systemCancel.rawValue, LAError.Code.appCancel.rawValue].contains(ns.code)
        }
        // errSecInteractionNotAllowed, errSecInteractionRequired ("User interaction required.")
        if ns.domain == NSOSStatusErrorDomain { return ns.code == -25308 || ns.code == -25315 }
        if let underlying = ns.userInfo[NSUnderlyingErrorKey] as? Error { return isPromptUnavailable(underlying) }
        return false
    }

    public static func currentUMK(reason: String) async throws -> SymmetricKey {
        return try await unwrappedUMK(reason: reason)
    }

    public static func storeAccountDeviceSigningKey(
        _ key: Curve25519.Signing.PrivateKey,
        accountId: String,
        deviceId: String
    ) throws {
        try keychainWrite(
            account: account("com.flagship.account-device.\(deviceId)", profile: accountId),
            data: key.rawRepresentation,
            sync: .deviceLocal
        )
    }

    /// The ID `.com` registered for this device on `accountId`'s account (device-local).
    public static func storeAccountDeviceId(_ deviceId: String, accountId: String) {
        guard AccountMetadata.isDeviceId(deviceId) else { return }
        try? keychainWrite(account: account(KCKey.accountDeviceId, profile: accountId), data: Data(deviceId.utf8), sync: .deviceLocal)
    }

    public static func accountDeviceId(accountId: String) -> String? {
        guard let raw = keychainRead(account: account(KCKey.accountDeviceId, profile: accountId)),
              let id = String(data: raw, encoding: .utf8), AccountMetadata.isDeviceId(id) else { return nil }
        return id
    }

    /// The device id this phone had on `accountId`'s account before it signed out (sign-out erases the device key
    /// but keeps this opaque id), so a recovery finds its own entry again and never takes another device's.
    public static func formerAccountDeviceId(accountId: String) -> String? {
        guard let raw = keychainRead(account: account(formerAccountDeviceIdSlot, profile: accountId)),
              let id = String(data: raw, encoding: .utf8), AccountMetadata.isDeviceId(id) else { return nil }
        return id
    }

    public static func clearFormerAccountDeviceId(accountId: String) {
        keychainDelete(account: account(formerAccountDeviceIdSlot, profile: accountId))
    }

    private static let formerAccountDeviceIdSlot = "com.flagship.account-device-former"

    public static func deleteAccountDeviceSigningKey(accountId: String, deviceId: String) {
        keychainDelete(account: account("com.flagship.account-device.\(deviceId)", profile: accountId))
    }

    /// Forget this device's account device id and stored account device key for `accountId` (the account removed
    /// this device: docs/revocation-ui.md). `wipe()` clears the active profile's slots; these two are filed under
    /// the account id.
    public static func forgetAccountDevice(accountId: String, deviceId: String?) {
        if let deviceId, !deviceId.isEmpty {
            keychainDelete(account: account("com.flagship.account-device.\(deviceId)", profile: accountId))
        }
        keychainDelete(account: account(KCKey.accountDeviceId, profile: accountId))
    }

    /// This device's account device key when it is stored on the device
    /// (joined devices), readable without a prompt; nil when it is derived
    /// from the UMK instead.
    public static func storedAccountDeviceSigningKey(
        accountId: String,
        deviceId: String
    ) -> Curve25519.Signing.PrivateKey? {
        guard let raw = keychainRead(account: account("com.flagship.account-device.\(deviceId)", profile: accountId)) else {
            return nil
        }
        return try? Curve25519.Signing.PrivateKey(rawRepresentation: raw)
    }

    // MARK: - Account read tokens

    public static func loadAccountReadTokens() -> [String: StoredAccountReadToken] {
        guard let data = keychainRead(account: KCKey.accountReadTokens),
              let map = try? JSONDecoder().decode([String: StoredAccountReadToken].self, from: data)
        else { return [:] }
        return map
    }

    public static func saveAccountReadTokens(_ map: [String: StoredAccountReadToken]) {
        if map.isEmpty {
            keychainDelete(account: KCKey.accountReadTokens)
            return
        }
        guard let data = try? JSONEncoder().encode(map) else { return }
        try? keychainWrite(account: KCKey.accountReadTokens, data: data, sync: .deviceLocal)
    }

    // MARK: - Store purchases (voucher requests in flight, the purchase log)

    /// A device-local Keychain item for the in-app voucher shop (docs/payments-privacy-and-rails.md §11): it outlives
    /// a reinstall, never syncs to iCloud, and holds no account name.
    public static func shopItem(_ name: String) -> Data? { keychainRead(account: "com.flagship.shop.\(name)") }

    public static func setShopItem(_ name: String, _ data: Data?) {
        let slot = "com.flagship.shop.\(name)"
        guard let data else { keychainDelete(account: slot); return }
        try? keychainWrite(account: slot, data: data, sync: .deviceLocal)
    }

    /// This device's admin-key recovery request for `username` (docs/account-key-rotation.md "Lost the device that held
    /// the admin key"): the request key and the passkey's wrap key until the release. Device-local, never synced.
    public static func adminKeyRecoveryItem(_ username: String) -> Data? {
        keychainRead(account: account("com.flagship.admin-key-recovery", profile: username.lowercased()))
    }

    public static func setAdminKeyRecoveryItem(_ username: String, _ data: Data?) {
        let slot = account("com.flagship.admin-key-recovery", profile: username.lowercased())
        guard let data else { keychainDelete(account: slot); return }
        try? keychainWrite(account: slot, data: data, sync: .deviceLocal)
    }

    public static func accountDeviceSigningKey(
        umk: Data,
        accountId: String,
        deviceId: String
    ) throws -> Curve25519.Signing.PrivateKey {
        let slot = account("com.flagship.account-device.\(deviceId)", profile: accountId)
        if let raw = keychainRead(account: slot) {
            return try Curve25519.Signing.PrivateKey(rawRepresentation: raw)
        }
        return try AccountMetadata.deriveAccountDeviceKey(umk: umk, accountId: accountId, deviceId: deviceId)
    }

    /// This device's account device key: the stored one, else derived from
    /// the UMK (one biometric unless the session already holds it).
    public static func deriveAccountDeviceKey(
        accountId: String,
        deviceId: String,
        reason: String
    ) async throws -> Curve25519.Signing.PrivateKey {
        let u = accountId.lowercased()
        if let stored = storedAccountDeviceSigningKey(accountId: u, deviceId: deviceId) { return stored }
        let umk = try await unwrappedUMK(reason: reason)
        return try AccountMetadata.deriveAccountDeviceKey(
            umk: umk.withUnsafeBytes { Data($0) }, accountId: u, deviceId: deviceId)
    }

    /// The account device key without a prompt (stored, or from the UMK this
    /// session holds), or nil.
    public static func sessionAccountDeviceKey(accountId: String, deviceId: String) -> Curve25519.Signing.PrivateKey? {
        let u = accountId.lowercased()
        if let stored = storedAccountDeviceSigningKey(accountId: u, deviceId: deviceId) { return stored }
        guard let umk = sessionUMKIfCached() else { return nil }
        return try? AccountMetadata.deriveAccountDeviceKey(umk: umk, accountId: u, deviceId: deviceId)
    }

    // MARK: - Derivation

    /// Per-server symmetric wrap key (SWK). Used by app-backup encryption.
    public static func deriveSWK(serverId: String, reason: String) async throws -> SymmetricKey {
        let umk = try await unwrappedUMK(reason: reason)
        return derive(umk: umk, info: "flagship/swk/v1|\(serverId)")
    }

    /// Per-server Ed25519 BAK keypair. Signs boot-approval challenges.
    public static func deriveBAK(serverId: String, reason: String) async throws -> Curve25519.Signing.PrivateKey {
        let umk = try await unwrappedUMK(reason: reason)
        let seed = derive(umk: umk, info: "flagship/bak/v1|\(serverId)")
        return try Curve25519.Signing.PrivateKey(rawRepresentation: seed.withUnsafeBytes { Data($0) })
    }

    /// The box's Service Workload Key (SWK) as lowercase hex — the deterministic
    /// `HKDF-SHA256(UMK seed, info="flagship.swk.v1|<serverId>")` the daemon
    /// re-derives nowhere (the box can't: it has no UMK), so the phone provisions
    /// it at create-time as an UNSIGNED `swkHex` recipe sibling. This is the BOX
    /// SWK via `ServerKeys.deriveSwk` (DOTS) — the protocol/daemon derivation —
    /// NOT the app-backup `Keystore.deriveSWK` (SLASHES, `flagship/swk/v1|…`),
    /// which is a deliberately different key. The unambiguous name guards against
    /// confusing the two.
    public static func deriveBoxServiceWorkloadKey(serverId: String, reason: String) async throws -> String {
        let umk = try await unwrappedUMK(reason: reason)
        let umkData = umk.withUnsafeBytes { Data($0) }
        guard let swk = ServerKeys.deriveSwk(umkSeed: umkData, serverId: serverId) else {
            throw KeystoreError.derivationFailed("box SWK for \(serverId)")
        }
        return HexUtil.encode(swk)
    }

    /// SWK provisioning in ONE biometric: the IRK and the box's deterministic
    /// SWK (hex), both from a single UMK unwrap (a separate SWK call would
    /// re-prompt Face ID during server creation). The SWK is the box-side
    /// `ServerKeys.deriveSwk` (DOTS) key — NOT the app-backup `deriveSWK`
    /// (slashes). The box's own key (STK) is never derived: the box makes it at
    /// install and the phone pins it at the first blessing (docs/first-contact.md).
    public static func deriveIRKAndBoxSwk(
        serverId: String,
        reason: String
    ) async throws -> (irk: Curve25519.Signing.PrivateKey, boxSwkHex: String) {
        let umk = try await unwrappedUMK(reason: reason)
        let irkSeed = irkSeedFor(umk: umk, version: currentIrkVersion())
        let irk = try Curve25519.Signing.PrivateKey(
            rawRepresentation: irkSeed.withUnsafeBytes { Data($0) }
        )
        let umkData = umk.withUnsafeBytes { Data($0) }
        guard let swk = ServerKeys.deriveSwk(umkSeed: umkData, serverId: serverId) else {
            throw KeystoreError.derivationFailed("box SWK for \(serverId)")
        }
        return (irk, HexUtil.encode(swk))
    }

    /// CGK provisioning twin of `deriveIRKAndBoxSwk` for per-service
    /// leadership (Phase 6): the IRK plus the per-CLOUD Cloud Gossip Key (hex) in
    /// ONE biometric. The CGK is `CloudGossip.deriveCGK(umk.seed)` — per cloud,
    /// NOT per server (no serverId), so it is the same key for every box of the
    /// account. The phone seals it to a box's REGISTERED identity at deposit time.
    public static func deriveIRKAndCgk(
        reason: String
    ) async throws -> (irk: Curve25519.Signing.PrivateKey, cgkHex: String) {
        let umk = try await unwrappedUMK(reason: reason)
        let irkSeed = irkSeedFor(umk: umk, version: currentIrkVersion())
        let irk = try Curve25519.Signing.PrivateKey(
            rawRepresentation: irkSeed.withUnsafeBytes { Data($0) }
        )
        let umkData = umk.withUnsafeBytes { Data($0) }
        guard let cgk = CloudGossip.deriveCGK(umkSeed: umkData) else {
            throw KeystoreError.derivationFailed("cloud gossip key (CGK)")
        }
        return (irk, HexUtil.encode(cgk))
    }

    /// Stable Account Identity Key (AID, `flagship/account-id/v1`) from this credential's visitor root
    /// (`use:apps`; Q01 P15): the friend signs the redeem/visit with it, and an author's recorded identity in
    /// invites. One prompt unless the session is unlocked.
    public static func deriveAccountId(reason: String) async throws -> Curve25519.Signing.PrivateKey {
        try SubRoots.visitorAccountId(try await subRoot(SubRoots.visitorRoot, reason: reason))
    }

    /// The household AEAD key (`use:household`; Q01 P15): this credential's household sub-root itself. It seals the
    /// `{name, photo?}` invite bundle and share owner notes; every device holding it opens them.
    public static func deriveHouseholdKey(reason: String) async throws -> Data {
        Data(try await subRoot(SubRoots.householdKey, reason: reason))
    }

    /// The key that seals one server archive (`ServerArchive.deriveKey`):
    /// server-id independent, so any device of the account can back up a server
    /// or import a backup onto a server with a different name.
    public static func deriveServerArchiveKey(archiveId: String, reason: String) async throws -> Data {
        let umk = try await unwrappedUMK(reason: reason)
        let umkData = umk.withUnsafeBytes { Data($0) }
        guard let key = ServerArchive.deriveKey(umkSeed: umkData, archiveId: archiveId) else {
            throw KeystoreError.derivationFailed("server archive key")
        }
        return key
    }

    /// Keys for a server's scheduled backups (`flagship/server-archive-keys/v1`):
    /// `count` fresh archive ids with the account's key for each, and the
    /// sensitive-order key that signs the batch (the admin root when this
    /// device holds it, else the IRK), under ONE approval: the UMK and the
    /// admin root unseal through the same Secure-Enclave wrapper.
    public static func mintServerArchiveKeys(
        count: Int,
        reason: String
    ) async throws -> (keys: [ArchiveKey], signer: Curve25519.Signing.PrivateKey) {
        #if DEBUG
        if let seed = GymSeams.accountRootSeed {
            let signer: Curve25519.Signing.PrivateKey
            if let g = gymAdminRoot() { signer = g } else { signer = try await deriveIRK(reason: reason) }
            return (ArchiveKeys.mint(umkSeed: seed, count: count), signer)
        }
        #endif
        let profile = activeProfileId
        if !hasAdminRoot {
            let umk = try await unwrappedUMK(reason: reason)
            let irkSeed = irkSeedFor(umk: umk, version: currentIrkVersion())
            let irk = try Curve25519.Signing.PrivateKey(rawRepresentation: irkSeed.withUnsafeBytes { Data($0) })
            return (ArchiveKeys.mint(umkSeed: umk.withUnsafeBytes { Data($0) }, count: count), irk)
        }
        let wrapper = try await WrappingKeypair.createOrLoad(reason: reason)
        let umk: SymmetricKey
        if let cached = cachedSessionUmk(profile) {
            umk = cached
        } else {
            guard
                let wrapped = keychainRead(account: account(KCKey.wrappedUmk)),
                let ephemeralRaw = keychainRead(account: account(KCKey.ephemeralPub)),
                let ephemeralPub = try? P256.KeyAgreement.PublicKey(x963Representation: ephemeralRaw)
            else { throw KeystoreError.keyNotFound }
            umk = try unwrapUMK(wrapped: wrapped, ephemeralPub: ephemeralPub, wrapper: wrapper, profile: profile)
        }
        let admin = try unwrapAdminRoot(wrapper: wrapper)
        return (ArchiveKeys.mint(umkSeed: umk.withUnsafeBytes { Data($0) }, count: count), admin)
    }

    /// Whether `mintServerArchiveKeys` can run without a prompt now: the
    /// session already holds the UMK and the signer needs nothing more (no
    /// admin root to unseal), or the gym's fixed keys stand in.
    public static var canMintServerArchiveKeysSilently: Bool {
        #if DEBUG
        if GymSeams.accountRootSeed != nil { return true }
        #endif
        return !hasAdminRoot && hasSessionKey()
    }

    /// Gating v2 author path: the author's stable AID (visitor root) and the household key under one prompt. v2
    /// SIGNS the create / revoke / list-query with the AID, so the box can verify against the stable owner key.
    public static func deriveInviteAuthorAidKeys(
        reason: String
    ) async throws -> (aid: Curve25519.Signing.PrivateKey, household: Data) {
        let visitor = try await subRoot(SubRoots.visitorRoot, reason: reason)
        let household = try await subRoot(SubRoots.householdKey, reason: reason)
        return (try SubRoots.visitorAccountId(visitor), Data(household))
    }

    /// The visitor's id for ONE app on the hosting account (`flagship/app-aid/v2|<zone>|<appRef>` from the visitor
    /// root): the redeem/visit/knock/accept signer they present to that app (never the global AID).
    public static func deriveAppAccountId(
        accountZone: String,
        appRef: String,
        reason: String
    ) async throws -> Curve25519.Signing.PrivateKey {
        try SubRoots.visitorAppAccountId(try await subRoot(SubRoots.visitorRoot, reason: reason), accountZone: accountZone, appRef: appRef)
    }

    /// GYM-ONLY IRK override. A box provisioned by the protocol / webapp (e.g.
    /// the gym `provision-for-webapp.ts`) pins the PROTOCOL dot-form IRK
    /// (`flagship.irk.v1`), which differs from this Keystore's slash-form
    /// (`flagship/irk/v1`). When the gym live-adopt seam sets this, EVERY
    /// box-op signer that defaults to `deriveIRK` (journal / power / front-page)
    /// signs with the box's actual owner key — so the live e2e drives those flows
    /// UI-driven against the right key. nil in production (the seam is gated on a
    /// gym-only launch arg). Mirrors the `SignOutPolicy.gymForceBlockNoRecovery`
    /// gym-override pattern.
    public nonisolated(unsafe) static var gymAdoptedIrkOverride: Curve25519.Signing.PrivateKey?

    /// Account-level Ed25519 IRK keypair. Signs identity-rotation orders.
    ///
    /// Reads `currentIrkVersion()` from Keychain (defaulting to v1 on
    /// first launch / legacy installs) and derives via
    /// `HKDF(umk, "flagship/irk/v<N>")`. The version slot is bumped
    /// by Replace device (B7) and Wipe & restart (E2), invalidating
    /// any leaked-disk OLD IRK private key on a stolen peer device.
    public static func deriveIRK(reason: String) async throws -> Curve25519.Signing.PrivateKey {
        if let override = gymAdoptedIrkOverride { return override }
        return try await deriveIRK(reason: reason, version: currentIrkVersion())
    }

    /// The UMK this unlocked session already holds, or nil. Never prompts:
    /// background work that only rides an unlocked session reads this.
    public static func sessionUMKIfCached() -> Data? {
        cachedSessionUmk(activeProfileId)?.withUnsafeBytes { Data($0) }
    }

    /// The thread-seed root for Messages and the voi.ci page (`use:calls`; Q01 P15): the one this unlocked session
    /// holds, else one prompt. Every Messages key derives from it with the labels the UMK used.
    public static func threadSeedRoot(reason: String) async throws -> Data {
        Data(try await subRoot(SubRoots.threadSeedRoot, reason: reason))
    }

    /// The thread-seed root without a prompt (the unlocked session's), or nil.
    public static func threadSeedRootIfCached() -> Data? {
        subRootIfCached(SubRoots.threadSeedRoot).map { Data($0) }
    }

    /// The account IRK from the UMK this session already holds, or nil.
    /// Never prompts.
    public static func sessionIRKIfCached() -> Curve25519.Signing.PrivateKey? {
        guard let umk = cachedSessionUmk(activeProfileId) else { return nil }
        let seed = irkSeedFor(umk: umk, version: currentIrkVersion())
        return try? Curve25519.Signing.PrivateKey(rawRepresentation: seed.withUnsafeBytes { Data($0) })
    }

    /// Explicit-version variant. Used by the Replace device + Wipe
    /// ceremonies to derive BOTH the OLD (current N) and the NEW
    /// (N+1) IRK during a rotation, without first persisting the
    /// new version (which only happens after the server CAS succeeds).
    public static func deriveIRK(reason: String, version: Int) async throws -> Curve25519.Signing.PrivateKey {
        let umk = try await unwrappedUMK(reason: reason)
        let seed = irkSeedFor(umk: umk, version: version)
        return try Curve25519.Signing.PrivateKey(rawRepresentation: seed.withUnsafeBytes { Data($0) })
    }

    /// Account-open fast path — generate + install a fresh UMK and derive the
    /// account IRK from the SAME in-memory seed in ONE biometric ceremony.
    /// `installUMK`'s wrap step is the only Secure-Enclave private-key op (a
    /// single Face ID); deriving the IRK from the in-memory seed needs no
    /// second unwrap, so opening an account prompts ONCE instead of twice
    /// (the `generateUMK` + `deriveIRK` storm the user hit). The result is
    /// byte-identical to `deriveIRK()` run right after `generateUMK()`:
    /// `installUMK` resets the IRK version to v1 and we derive at that version.
    public static func generateUMKAndDeriveIRK(
        reason: String = String(localized: "Open your Flagship account")
    ) async throws -> Curve25519.Signing.PrivateKey {
        let umkSeed = SymmetricKey(size: .bits256)
        try await installUMK(umkSeed, reason: reason)
        let seed = irkSeedFor(umk: umkSeed, version: currentIrkVersion())
        return try Curve25519.Signing.PrivateKey(rawRepresentation: seed.withUnsafeBytes { Data($0) })
    }

    // MARK: - Admin master root (Slice D — device authority root)

    /// HKDF info string for the AES-GCM key that wraps the admin-root seed. A
    /// DIFFERENT info than the UMK wrap (`flagship/umk-wrap/v1`) so, even when
    /// both secrets ride the SAME Secure-Enclave ECDH secret (the single-Face-ID
    /// account-open path), they seal under distinct keys.
    private static let adminRootWrapInfo = "flagship/adminroot-wrap/v1"

    /// Is a sealed admin master root present for the active profile? Cheap +
    /// biometric-free (checks the sealed-seed slot AND the public-key slot).
    /// The signing gate (§8.3) keys off this: present ⇒ this device is an admin,
    /// sensitive orders sign under the admin root; absent ⇒ legacy owner-IRK.
    public static var hasAdminRoot: Bool {
        #if DEBUG
        if GymSeams.adminRootSeed != nil { return true }
        #endif
        return keychainRead(account: account(KCKey.adminRootWrapped)) != nil
            && keychainRead(account: account(KCKey.adminRootPub)) != nil
    }

    /// The active profile's admin-root PUBLIC key as lowercase hex, or nil if no
    /// admin root is sealed. Biometric-free (the pub is stored device-local but
    /// NOT secret) so account-claim / recipe-mint can pin it without a prompt.
    public static func adminRootPubHex() -> String? {
        #if DEBUG
        if let gym = gymAdminRoot() { return HexUtil.encode(gym.publicKey.rawRepresentation) }
        #endif
        guard let raw = keychainRead(account: account(KCKey.adminRootPub)) else { return nil }
        return HexUtil.encode(raw)
    }

    /// Account-open fast path (§1.2) — in ONE Secure-Enclave ECDH (a single Face
    /// ID) generate + install the UMK, derive the account IRK from the same
    /// in-memory seed, AND mint + seal a FRESH RANDOM admin master root.
    ///
    /// The admin root is a brand-new Ed25519 keypair, NOT derived from the UMK:
    /// the first device holds it ⇒ it is admin by default. Both secrets seal
    /// under keys derived from the ONE ECDH secret (distinct HKDF infos), so the
    /// wrap costs no extra biometric. Both roots are stored in device-local Keychain slots.
    ///
    /// Returns the IRK (for the username claim + recipe signing) and the admin
    /// root's pubkey hex (published to `.com` at claim + pinned into the recipe
    /// AuthCode).
    public static func openAccountRoots(
        reason: String = String(localized: "Open your Flagship account")
    ) async throws -> (irk: Curve25519.Signing.PrivateKey, adminRoot: Curve25519.Signing.PrivateKey, adminRootPubHex: String) {
        let umkSeed = SymmetricKey(size: .bits256)
        let umkBytes = umkSeed.withUnsafeBytes { Data($0) }
        let ephemeral = P256.KeyAgreement.PrivateKey()
        let wrapper = try await WrappingKeypair.createOrLoad(reason: reason)
        let ecdhBytes = try wrapper.ecdh(ephemeralPublic: ephemeral.publicKey)  // single biometric
        do {
            // 1. UMK — sealed + persisted exactly as installUMK does.
            let umkWrapKey = hkdf(from: ecdhBytes, info: "flagship/umk-wrap/v1")
            let umkSealed = try AES.GCM.seal(umkBytes, using: umkWrapKey)
            guard let umkCombined = umkSealed.combined else {
                throw KeystoreError.wrapFailed("no combined representation")
            }
            try keychainWrite(account: account(KCKey.wrappedUmk), data: umkCombined, sync: .deviceLocal)
            try keychainWrite(account: account(KCKey.ephemeralPub), data: ephemeral.publicKey.x963Representation, sync: .deviceLocal)
            try setCurrentIrkVersion(1)
            try setPendingIrkRotationVersion(nil)

            // 2. Admin master root — fresh random Ed25519, sealed device-local
            //    under the SAME ECDH secret (distinct HKDF info) + its ephemeral.
            let adminKey = Curve25519.Signing.PrivateKey()
            let adminWrapKey = hkdf(from: ecdhBytes, info: adminRootWrapInfo)
            let adminSealed = try AES.GCM.seal(adminKey.rawRepresentation, using: adminWrapKey)
            guard let adminCombined = adminSealed.combined else {
                throw KeystoreError.wrapFailed("admin-root: no combined representation")
            }
            try keychainWrite(account: account(KCKey.adminRootWrapped), data: adminCombined, sync: .deviceLocal)
            try keychainWrite(account: account(KCKey.adminRootEphemeralPub), data: ephemeral.publicKey.x963Representation, sync: .deviceLocal)
            try keychainWrite(account: account(KCKey.adminRootPub), data: adminKey.publicKey.rawRepresentation, sync: .deviceLocal)

            let irkSeed = irkSeedFor(umk: umkSeed, version: currentIrkVersion())
            let irk = try Curve25519.Signing.PrivateKey(rawRepresentation: irkSeed.withUnsafeBytes { Data($0) })
            storeSessionUmk(umkSeed, for: activeProfileId)
            return (irk, adminKey, HexUtil.encode(adminKey.publicKey.rawRepresentation))
        } catch let e as KeystoreError {
            throw e
        } catch {
            throw KeystoreError.wrapFailed(String(describing: error))
        }
    }

    /// Mint + seal a FRESH admin master root for the active profile (§1.2),
    /// returning its pubkey hex. Standalone twin of `openAccountRoots` for flows
    /// that already have a UMK (e.g. a retry after a partial open, or promoting
    /// this very device). One biometric (its own SE ECDH). Overwrites any
    /// existing admin-root slots — callers gate on `hasAdminRoot`.
    @discardableResult
    public static func generateAdminRoot(
        reason: String = String(localized: "Create your Flagship admin key")
    ) async throws -> String {
        let ephemeral = P256.KeyAgreement.PrivateKey()
        let wrapper = try await WrappingKeypair.createOrLoad(reason: reason)
        let ecdhBytes = try wrapper.ecdh(ephemeralPublic: ephemeral.publicKey)
        do {
            let adminKey = Curve25519.Signing.PrivateKey()
            let adminWrapKey = hkdf(from: ecdhBytes, info: adminRootWrapInfo)
            let sealed = try AES.GCM.seal(adminKey.rawRepresentation, using: adminWrapKey)
            guard let combined = sealed.combined else {
                throw KeystoreError.wrapFailed("admin-root: no combined representation")
            }
            try keychainWrite(account: account(KCKey.adminRootWrapped), data: combined, sync: .deviceLocal)
            try keychainWrite(account: account(KCKey.adminRootEphemeralPub), data: ephemeral.publicKey.x963Representation, sync: .deviceLocal)
            try keychainWrite(account: account(KCKey.adminRootPub), data: adminKey.publicKey.rawRepresentation, sync: .deviceLocal)
            return HexUtil.encode(adminKey.publicKey.rawRepresentation)
        } catch let e as KeystoreError {
            throw e
        } catch {
            throw KeystoreError.wrapFailed(String(describing: error))
        }
    }

    /// Seal an EXISTING admin master root seed (32 raw Ed25519 bytes) into the
    /// active profile's device-local slots. Slice D §4.2 (promote via sealed
    /// root) + §5.2 (recovery re-establishes the escrowed root) + the rotate
    /// action (re-seal the freshly-minted root). Twin of `generateAdminRoot`,
    /// but instead of minting a random key it wraps the PROVIDED seed — the
    /// promote-a-device bundle and the WebAuthn-PRF escrow both deliver the
    /// SAME root byte-for-byte, so an admitted / recovered / rotated device
    /// becomes a bare-master-root admin. Device-local (NO `kSecAttrSynchronizable`)
    /// so authority never rides iCloud sync (residual-risk #6). One biometric
    /// (its own SE ECDH). Overwrites any existing admin-root slots.
    @discardableResult
    public static func importAdminRoot(
        seed: Data,
        reason: String = String(localized: "Set up your admin key on this device")
    ) async throws -> String {
        // Round-trips through CryptoKit so a malformed seed throws here rather
        // than silently persisting an unusable authority root.
        let adminKey = try Curve25519.Signing.PrivateKey(rawRepresentation: seed)
        let ephemeral = P256.KeyAgreement.PrivateKey()
        let wrapper = try await WrappingKeypair.createOrLoad(reason: reason)
        let ecdhBytes = try wrapper.ecdh(ephemeralPublic: ephemeral.publicKey)
        do {
            let adminWrapKey = hkdf(from: ecdhBytes, info: adminRootWrapInfo)
            let sealed = try AES.GCM.seal(adminKey.rawRepresentation, using: adminWrapKey)
            guard let combined = sealed.combined else {
                throw KeystoreError.wrapFailed("admin-root: no combined representation")
            }
            try keychainWrite(account: account(KCKey.adminRootWrapped), data: combined, sync: .deviceLocal)
            try keychainWrite(account: account(KCKey.adminRootEphemeralPub), data: ephemeral.publicKey.x963Representation, sync: .deviceLocal)
            try keychainWrite(account: account(KCKey.adminRootPub), data: adminKey.publicKey.rawRepresentation, sync: .deviceLocal)
            return HexUtil.encode(adminKey.publicKey.rawRepresentation)
        } catch let e as KeystoreError {
            throw e
        } catch {
            throw KeystoreError.wrapFailed(String(describing: error))
        }
    }

    /// The admin master root's Ed25519 signing key, biometric-gated (like
    /// `deriveIRK`): unseal the device-local seed under the Secure-Enclave
    /// wrapping key. Signs sensitive/destructive orders (§8.3). Throws
    /// `.keyNotFound` if this device holds no admin root.
    public static func adminRootKey(
        reason: String = String(localized: "Authorize an admin action")
    ) async throws -> Curve25519.Signing.PrivateKey {
        #if DEBUG
        if let gym = gymAdminRoot() { return gym }
        #endif
        return try unwrapAdminRoot(wrapper: try await WrappingKeypair.createOrLoad(reason: reason))
    }

    #if DEBUG
    /// Gym-only (`-smoke-admin-root`): the fixed admin root the mock `.com`
    /// and boxes pin, so admin-signed orders reach them as on a real account.
    public static func gymAdminRoot() -> Curve25519.Signing.PrivateKey? {
        GymSeams.adminRootSeed.flatMap { try? Curve25519.Signing.PrivateKey(rawRepresentation: $0) }
    }
    #endif

    #if DEBUG
    /// Gym-only: the IRK the smoke session's fixed account root derives, for
    /// the mocks to pin. Nil outside `-smoke-mode`.
    public static func gymIRK() -> Curve25519.Signing.PrivateKey? {
        guard let seed = GymSeams.accountRootSeed else { return nil }
        let irkSeed = irkSeedFor(umk: SymmetricKey(data: seed), version: currentIrkVersion())
        return try? Curve25519.Signing.PrivateKey(rawRepresentation: irkSeed.withUnsafeBytes { Data($0) })
    }
    #endif

    /// The admin master root, unwrapped with a context the owner has just
    /// authenticated (no second prompt).
    public static func adminRootKey(authenticatedBy context: LAContext) throws -> Curve25519.Signing.PrivateKey {
        #if DEBUG
        if let gym = gymAdminRoot() { return gym }
        #endif
        return try unwrapAdminRoot(wrapper: try WrappingKeypair.load(context: context))
    }

    private static func unwrapAdminRoot(wrapper: WrappingKeypair) throws -> Curve25519.Signing.PrivateKey {
        guard
            let wrapped = keychainRead(account: account(KCKey.adminRootWrapped)),
            let ephemeralRaw = keychainRead(account: account(KCKey.adminRootEphemeralPub))
        else {
            throw KeystoreError.keyNotFound
        }
        let ephemeralPub: P256.KeyAgreement.PublicKey
        do {
            ephemeralPub = try P256.KeyAgreement.PublicKey(x963Representation: ephemeralRaw)
        } catch {
            throw KeystoreError.unwrapFailed("admin-root: bad ephemeral pubkey: \(error)")
        }
        let ecdhBytes = try wrapper.ecdh(ephemeralPublic: ephemeralPub)
        let unwrapKey = hkdf(from: ecdhBytes, info: adminRootWrapInfo)
        do {
            let box = try AES.GCM.SealedBox(combined: wrapped)
            let seed = try AES.GCM.open(box, using: unwrapKey)
            let key = try Curve25519.Signing.PrivateKey(rawRepresentation: seed)
            adminRootOpened(key)
            return key
        } catch {
            throw KeystoreError.unwrapFailed(String(describing: error))
        }
    }

    /// Called each time a Face ID moment opens the admin root, so work that can only
    /// be signed with it (the owed app-name grants, docs/first-contact.md) rides a
    /// biometric the owner does anyway. Set once by the app.
    nonisolated(unsafe) public static var onAdminRootOpened: (@Sendable (Curve25519.Signing.PrivateKey) -> Void)?

    private static func adminRootOpened(_ key: Curve25519.Signing.PrivateKey) {
        onAdminRootOpened?(key)
    }

    /// The signing key for a SENSITIVE/destructive order (§8.3), GATED: if this
    /// device holds an admin master root, sign with it (the authority root);
    /// else fall back to the owner IRK (legacy, for pre-wipe accounts that have
    /// no admin root — the box/.com transition gate still accepts the IRK when
    /// no admin root is pinned). Canonical bytes are IDENTICAL either way — only
    /// the signing key changes. Non-sensitive orders (pairing, deposits) keep
    /// calling `deriveIRK` directly and are unaffected.
    public static func sensitiveOrderSigningKey(
        reason: String = String(localized: "Authorize this action")
    ) async throws -> Curve25519.Signing.PrivateKey {
        if hasAdminRoot {
            return try await adminRootKey(reason: reason)
        }
        return try await deriveIRK(reason: reason)
    }

    /// Boot-unlock approval fast path — unwrap the UMK ONCE and derive every
    /// key the approve ceremony needs (account IRK + this server's BAK) from
    /// the same in-memory seed. Behind a memoizing provider this collapses the
    /// old 3–4 Face ID storm (mailbox fetch, unseal-with-BAK, unseal-with-IRK,
    /// response header, lease deposit) into ONE biometric. The returned keys
    /// are byte-identical to `deriveIRK()` + `deriveBAK(serverId:)`.
    public static func deriveApprovalKeys(
        serverId: String,
        reason: String
    ) async throws -> (irk: Curve25519.Signing.PrivateKey, bak: Curve25519.Signing.PrivateKey) {
        let umk = try await unwrappedUMK(reason: reason)
        let irkSeed = irkSeedFor(umk: umk, version: currentIrkVersion())
        let bakSeed = derive(umk: umk, info: "flagship/bak/v1|\(serverId)")
        let irk = try Curve25519.Signing.PrivateKey(rawRepresentation: irkSeed.withUnsafeBytes { Data($0) })
        let bak = try Curve25519.Signing.PrivateKey(rawRepresentation: bakSeed.withUnsafeBytes { Data($0) })
        return (irk, bak)
    }

    /// Slice D boot-approval fast path — `deriveApprovalKeys` PLUS the admin
    /// master root, all under ONE biometric. The first-boot approval both
    /// releases the disk key (IRK/BAK) AND mints the RootEntitlement that
    /// authorizes the box to serve (admin-root-signed on a reburned admin-pinned
    /// box), so the ceremony needs both keys. Both the UMK and the admin-root
    /// seed seal under the SAME Secure-Enclave wrapping key (distinct HKDF
    /// infos), so a SINGLE `LAContext`/wrapper authenticates both ECDH unwraps —
    /// the admin root costs no second Face ID. `adminRoot` is nil when this
    /// device holds none (legacy / pre-wipe) ⇒ the caller signs the entitlement
    /// under the IRK. The IRK/BAK are byte-identical to `deriveApprovalKeys`.
    public static func deriveApprovalKeysWithAdminRoot(
        serverId: String,
        reason: String
    ) async throws -> (irk: Curve25519.Signing.PrivateKey, bak: Curve25519.Signing.PrivateKey, adminRoot: Curve25519.Signing.PrivateKey?) {
        let profile = activeProfileId
        guard
            let wrappedUmk = keychainRead(account: account(KCKey.wrappedUmk, profile: profile)),
            let umkEphRaw = keychainRead(account: account(KCKey.ephemeralPub, profile: profile))
        else {
            throw KeystoreError.keyNotFound
        }
        let umkEph: P256.KeyAgreement.PublicKey
        do {
            umkEph = try P256.KeyAgreement.PublicKey(x963Representation: umkEphRaw)
        } catch {
            throw KeystoreError.unwrapFailed("bad ephemeral pubkey: \(error)")
        }

        // ONE wrapper / LAContext ⇒ ONE biometric covers every ECDH below.
        let wrapper = try await WrappingKeypair.createOrLoad(reason: reason)

        // UMK → IRK + BAK (byte-identical to deriveApprovalKeys).
        let umkEcdh = try wrapper.ecdh(ephemeralPublic: umkEph)
        let umkKey = hkdf(from: umkEcdh, info: "flagship/umk-wrap/v1")
        let umk: SymmetricKey
        do {
            let plaintext = try AES.GCM.open(try AES.GCM.SealedBox(combined: wrappedUmk), using: umkKey)
            umk = SymmetricKey(data: plaintext)
            localizeLegacyUMK(wrapped: wrappedUmk, ephemeral: umkEphRaw, profile: profile)
        } catch {
            throw KeystoreError.unwrapFailed(String(describing: error))
        }
        let irkSeed = irkSeedFor(umk: umk, version: currentIrkVersion())
        let bakSeed = derive(umk: umk, info: "flagship/bak/v1|\(serverId)")
        let irk = try Curve25519.Signing.PrivateKey(rawRepresentation: irkSeed.withUnsafeBytes { Data($0) })
        let bak = try Curve25519.Signing.PrivateKey(rawRepresentation: bakSeed.withUnsafeBytes { Data($0) })

        // Admin master root (Slice D) — SAME wrapper, so no second prompt.
        // Absent slots ⇒ nil (legacy / pre-wipe): the caller signs under the IRK.
        var adminRoot: Curve25519.Signing.PrivateKey? = nil
        if
            let wrappedAdmin = keychainRead(account: account(KCKey.adminRootWrapped)),
            let adminEphRaw = keychainRead(account: account(KCKey.adminRootEphemeralPub)),
            let adminEph = try? P256.KeyAgreement.PublicKey(x963Representation: adminEphRaw)
        {
            let adminEcdh = try wrapper.ecdh(ephemeralPublic: adminEph)
            let adminKey = hkdf(from: adminEcdh, info: adminRootWrapInfo)
            do {
                let seed = try AES.GCM.open(try AES.GCM.SealedBox(combined: wrappedAdmin), using: adminKey)
                adminRoot = try Curve25519.Signing.PrivateKey(rawRepresentation: seed)
            } catch {
                throw KeystoreError.unwrapFailed("admin-root: \(error)")
            }
        }
        if let adminRoot { adminRootOpened(adminRoot) }
        return (irk, bak, adminRoot)
    }

    /// Current IRK HKDF version. Defaults to 1 if the slot is absent
    /// — covers legacy installs that pre-date the rotation primitive.
    public static func currentIrkVersion() -> Int {
        guard let d = keychainRead(account: account(KCKey.irkVersion)),
              let s = String(data: d, encoding: .utf8),
              let n = Int(s),
              n >= 1
        else { return 1 }
        return n
    }

    /// Persist a new IRK version. Caller is expected to have just
    /// successfully completed a server-side IRK swap via either
    /// `/api/users/:u/re-pair/complete` or `/api/users/:u/wipe-restart`.
    /// Bumping locally before the server confirms would brick this
    /// device's ability to sign — every operation would derive a
    /// version the server doesn't know about.
    public static func setCurrentIrkVersion(_ version: Int) throws {
        precondition(version >= 1, "IRK version must be >= 1")
        try keychainWrite(account: account(KCKey.irkVersion), data: Data(String(version).utf8))
        // A completed rotation (and a fresh UMK) always lands in this app's own derivation.
        keychainDelete(account: account(KCKey.irkScheme))
    }

    /// Which client's derivation the CURRENT version uses (`IrkLineage.own` unless an account
    /// another client made was adopted).
    public static func currentIrkScheme() -> IrkLineage.Scheme {
        guard let d = keychainRead(account: account(KCKey.irkScheme)),
              let s = String(data: d, encoding: .utf8),
              let scheme = IrkLineage.Scheme(rawValue: s)
        else { return IrkLineage.own }
        return scheme
    }

    /// The account holds `key` (found by IrkLineage among this UMK's derivations, any client's,
    /// any version): make it the current IRK, so every IRK signature (the next rotation's old key
    /// included) is made by the key `.com` and the boxes know. Called after installUMK when this
    /// device recovers or joins an account another client made.
    public static func adoptRegisteredIrk(_ key: IrkLineage.Key) throws {
        try setCurrentIrkVersion(key.version)
        if key.scheme != IrkLineage.own {
            try keychainWrite(account: account(KCKey.irkScheme), data: Data(key.scheme.rawValue.utf8))
        }
    }

    /// The IRK seed at `version`: the adopted scheme for the current version, else this app's own.
    private static func irkSeedFor(umk: SymmetricKey, version: Int) -> SymmetricKey {
        let scheme = version == currentIrkVersion() ? currentIrkScheme() : IrkLineage.own
        return IrkLineage.seed(umk: umk, scheme: scheme, version: version)
    }

    // Optional "pending re-pair" marker — lets a future app launch
    // see that a rotation is in flight (Replace device initiated but
    // not yet completed) and decide whether to poll the server's
    // complete endpoint. Stored as the pending version number; absent
    // means no pending rotation.

    public static func pendingIrkRotationVersion() -> Int? {
        guard let d = keychainRead(account: account(KCKey.irkPendingVersion)),
              let s = String(data: d, encoding: .utf8),
              let n = Int(s),
              n >= 1
        else { return nil }
        return n
    }

    public static func setPendingIrkRotationVersion(_ version: Int?) throws {
        let acct = account(KCKey.irkPendingVersion)
        if let version {
            precondition(version >= 1, "pending IRK version must be >= 1")
            try keychainWrite(account: acct, data: Data(String(version).utf8))
        } else {
            keychainDelete(account: acct)
        }
    }

    public static func pushSealSeed(profile: String = activeProfileId) -> [UInt8]? {
        guard let raw = keychainRead(account: account(KCKey.pushSealSeed, profile: profile)), raw.count == 32 else { return nil }
        return Array(raw)
    }

    public static func loadOrCreatePushSealSeed(profile: String = activeProfileId) throws -> [UInt8] {
        if let seed = pushSealSeed(profile: profile) { return seed }
        let data = SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) }
        try keychainWrite(account: account(KCKey.pushSealSeed, profile: profile), data: data, sync: .deviceLocal)
        return Array(data)
    }

    public static func setSealedPushTokenId(_ tokenId: String?, profile: String) throws {
        let slot = account(KCKey.sealedPushTokenId, profile: profile)
        if let tokenId {
            try keychainWrite(account: slot, data: Data(tokenId.utf8), sync: .deviceLocal)
        } else {
            keychainDelete(account: slot)
        }
    }

    public static func sealedPushTokenId(profile: String) -> String? {
        guard let data = keychainRead(account: account(KCKey.sealedPushTokenId, profile: profile)) else { return nil }
        return String(data: data, encoding: .utf8)
    }

    /// Last-registered push token-id, returned by .com from
    /// /api/push/register. Stored so we can DELETE on sign-out.
    public static func setPushTokenId(_ id: String?) throws {
        if let id, let bytes = id.data(using: .utf8) {
            try keychainWrite(account: KCKey.pushTokenId, data: bytes)
        } else {
            keychainDelete(account: KCKey.pushTokenId)
        }
    }

    public static func pushTokenId() -> String? {
        guard let d = keychainRead(account: KCKey.pushTokenId) else { return nil }
        return String(data: d, encoding: .utf8)
    }

    // MARK: - Watch delegate key (opt-in quick-approve)

    /// Load the active watch-delegate signing key, or mint a fresh one if
    /// none exists. Mirrors `loadOrCreatePushX25519`: a per-device Ed25519
    /// key persisted as raw bytes, NOT derived from the (biometric-gated)
    /// UMK — so signing a boot approval with it never prompts for Face ID
    /// while the phone is unlocked. The IRK attests this key's pubkey via a
    /// `WatchDelegateKey` envelope at enrollment; the cloud + boot worker
    /// accept its signature for boot approval ONLY.
    ///
    /// Stored `.deviceLocal` so it is bound to THIS device — a restored
    /// device inherits nothing and must re-enroll, matching the per-device
    /// opt-in model.
    public static func loadOrCreateWatchDelegateKey() throws -> Curve25519.Signing.PrivateKey {
        let acct = account(KCKey.watchDelegateSeed)
        if let raw = keychainRead(account: acct),
           let pk = try? Curve25519.Signing.PrivateKey(rawRepresentation: raw) {
            return pk
        }
        let pk = Curve25519.Signing.PrivateKey()
        try keychainWrite(account: acct, data: pk.rawRepresentation, sync: .deviceLocal)
        return pk
    }

    /// The active watch-delegate key if one is enrolled on this device,
    /// else nil. The boot-approval signing path uses this: present ⇒ sign
    /// with the delegate (no prompt); absent ⇒ fall back to the IRK.
    public static func watchDelegateKey() -> Curve25519.Signing.PrivateKey? {
        guard let raw = keychainRead(account: account(KCKey.watchDelegateSeed)),
              let pk = try? Curve25519.Signing.PrivateKey(rawRepresentation: raw)
        else { return nil }
        return pk
    }

    /// Persist / clear the active delegate's grantId — needed to mint the
    /// IRK-signed RevokeWatchDelegate when the toggle flips off.
    public static func setWatchDelegateGrantId(_ id: String?) throws {
        let acct = account(KCKey.watchDelegateGrantId)
        if let id, let bytes = id.data(using: .utf8) {
            try keychainWrite(account: acct, data: bytes, sync: .deviceLocal)
        } else {
            keychainDelete(account: acct)
        }
    }

    public static func watchDelegateGrantId() -> String? {
        guard let d = keychainRead(account: account(KCKey.watchDelegateGrantId)) else { return nil }
        return String(data: d, encoding: .utf8)
    }

    /// Drop the delegate key + its grantId from this device. Called on
    /// toggle-off, Replace device, and Wipe & restart. The server-side
    /// revoke (IRK-signed) is the authority; this clears the local key so a
    /// stale device can't keep signing even before the revoke propagates.
    public static func clearWatchDelegate() {
        keychainDelete(account: account(KCKey.watchDelegateSeed))
        keychainDelete(account: account(KCKey.watchDelegateGrantId))
        keychainDelete(account: account(KCKey.watchBootSeed))
    }

    /// The boot-only X25519 key a watch copy of a server's disk key is sealed
    /// to (docs/watch-boot-approval-without-unlock.md, option (a)). The Secure
    /// Enclave holds no X25519 key, and a `.userPresence` item can't be read
    /// while the iPhone is locked, which is the case this key exists for. So it
    /// is stored like the delegate signing key: this device only, never
    /// synced, readable after the first unlock; the presence is the watch's
    /// own Approve, and it opens nothing but the copies the owner deposited.
    public static func loadOrCreateWatchBootKey() throws -> Curve25519.KeyAgreement.PrivateKey {
        if let k = watchBootKey() { return k }
        let k = Curve25519.KeyAgreement.PrivateKey()
        try keychainWrite(account: account(KCKey.watchBootSeed), data: k.rawRepresentation, sync: .deviceLocal)
        return k
    }

    public static func watchBootKey() -> Curve25519.KeyAgreement.PrivateKey? {
        guard let raw = keychainRead(account: account(KCKey.watchBootSeed)) else { return nil }
        return try? Curve25519.KeyAgreement.PrivateKey(rawRepresentation: raw)
    }

    // MARK: - ACME account key (#28 — cert-minting authority)

    /// Load the profile's ACME account key (ECDSA P-256), minting a fresh
    /// one on first call. The raw 32-byte private scalar is persisted under
    /// `.cloudRoot` (iCloud-synced) so an iCloud-restored device inherits
    /// the same cert-minting authority, and is read back as a
    /// `P256.Signing.PrivateKey(rawRepresentation:)`.
    ///
    /// Unlike the UMK, this key is NOT biometric-gated and is stored
    /// exportably: cert issuance is a background operation that must not
    /// prompt for Face ID, and the raw scalar must be readable so it can be
    /// escrowed into the WebAuthn-PRF recovery envelope (see
    /// `AcmeAccountKey.wrapForEscrow`). The escrow is what makes losing
    /// every device non-fatal for issuance.
    public static func loadOrCreateAcmeAccountKey() throws -> P256.Signing.PrivateKey {
        let acct = account(KCKey.acmeAccountKeyScalar)
        if let raw = keychainRead(account: acct),
           let pk = try? P256.Signing.PrivateKey(rawRepresentation: raw) {
            return pk
        }
        let pk = P256.Signing.PrivateKey()
        try keychainWrite(account: acct, data: pk.rawRepresentation, sync: .cloudRoot)
        return pk
    }

    /// The profile's ACME account-key private scalar as raw bytes, or nil if
    /// none has been minted. Used by the recovery-enrollment path to escrow
    /// the key without forcing a (potentially prompting) keygen.
    public static func acmeAccountKeyScalar() -> Data? {
        keychainRead(account: account(KCKey.acmeAccountKeyScalar))
    }

    /// Install a recovered ACME account-key scalar into the profile's slot.
    /// Used by the recovery RESTORE path after `AcmeAccountKey.unwrapFromEscrow`
    /// yields the original 32-byte scalar. Validates that the bytes form a
    /// well-formed P-256 private key before writing.
    public static func importAcmeAccountKey(scalar: Data) throws {
        // Round-trips through CryptoKit so a malformed scalar throws here
        // rather than silently persisting an unusable key.
        _ = try P256.Signing.PrivateKey(rawRepresentation: scalar)
        try keychainWrite(account: account(KCKey.acmeAccountKeyScalar), data: scalar, sync: .cloudRoot)
    }

    // MARK: - Wipe (sign-out / tests)

    /// Wipe ONLY the active profile's key slots — so signing out of one
    /// profile (or self-revoking the current account) doesn't nuke the
    /// other profiles' device keys. For the default profile the cleared
    /// set + on-disk behavior is byte-identical to the historical wipe
    /// (it also clears the device-global push channel, since the legacy
    /// single-profile install owned it). Non-default profiles clear only
    /// their suffixed UMK / ephemeral / sim-wrap / IRK slots + their own
    /// Secure-Enclave wrapping key; device-global push keys + the active-
    /// profile pointer survive. Use `wipeAllProfiles()` for a full reset.
    public static func wipe() {
        onWipe?(false)
        let id = activeProfileId
        var accounts = [account(KCKey.wrappedUmk, profile: id),
                        account(KCKey.ephemeralPub, profile: id),
                        account(KCKey.simWrapPriv, profile: id),
                        account(KCKey.irkVersion, profile: id),
                        account(KCKey.irkPendingVersion, profile: id),
                        account(KCKey.irkScheme, profile: id),
                        account(KCKey.watchDelegateSeed, profile: id),
                        account(KCKey.watchDelegateGrantId, profile: id),
                        account(KCKey.watchBootSeed, profile: id),
                        account(KCKey.acmeAccountKeyScalar, profile: id),
                        account(KCKey.adminRootWrapped, profile: id),
                        account(KCKey.adminRootEphemeralPub, profile: id),
                        account(KCKey.adminRootPub, profile: id),
                        account(KCKey.accountDeviceId, profile: id)]
        accounts += AccountKeyRotationSlots.all.map { account($0, profile: id) }
        // Signing out erases this device's account key (a key left here could still sign as a registered device)
        // and keeps only its opaque id, so a recovery on this phone can find its entry again.
        if let raw = keychainRead(account: account(KCKey.accountDeviceId, profile: id)),
           let deviceId = String(data: raw, encoding: .utf8), AccountMetadata.isDeviceId(deviceId) {
            accounts.append(account("com.flagship.account-device.\(deviceId)", profile: id))
            try? keychainWrite(account: account(formerAccountDeviceIdSlot, profile: id), data: raw, sync: .deviceLocal)
        }
        if id == defaultProfileId {
            // Legacy parity: the default install owned the device push channel.
            accounts.append(KCKey.pushX25519Priv)
            accounts.append(KCKey.pushTokenId)
        }
        accounts.append(account(KCKey.pushSealSeed, profile: id))
        accounts.append(account(KCKey.sealedPushTokenId, profile: id))
        accounts.append(account(q01CredentialSlot, profile: id))
        PhoneCredentialStore.shared.forgetChain(profile: id)
        for account in accounts {
            keychainDelete(account: account)
        }
        keychainDelete(account: KCKey.accountReadTokens)
        WrappingKeypair.deleteSEKeyIfExists(profile: id)
        // The serving renewal key and its delegation record go with the account's keys.
        RenewalKey.delete(profile: id)
        // Architecture v2: the PQ halves of this profile's identities go with them.
        pqRecordsDeleteAll(profile: id)
        PqKeyStore.shared.clearSession()
        // A wiped account must not leave cert pins or server-key pins behind.
        CertPinRegistry.shared.clear()
    }

    /// Full reset across EVERY profile + device-global keys. Currently
    /// only the active-profile + default device-global slots are wiped
    /// (there's no enumeration of arbitrary profile suffixes in the
    /// Keychain); callers that need a profile-by-profile sweep should
    /// `setActiveProfile` + `wipe()` per known profile, then call this.
    /// Provided so a deliberate "reset this device entirely" path has a
    /// named home distinct from the per-profile `wipe()`.
    public static func wipeAllProfiles() {
        onWipe?(true)
        // Clear the active profile's slot, the legacy/default slot, and
        // the device-global push channel + active pointer.
        let known = Set([activeProfileId, defaultProfileId])
        for id in known {
            if let raw = keychainRead(account: account(KCKey.accountDeviceId, profile: id)),
               let deviceId = String(data: raw, encoding: .utf8), AccountMetadata.isDeviceId(deviceId) {
                keychainDelete(account: account("com.flagship.account-device.\(deviceId)", profile: id))
            }
            keychainDelete(account: account(formerAccountDeviceIdSlot, profile: id))
            for base in [KCKey.wrappedUmk, KCKey.ephemeralPub, KCKey.simWrapPriv,
                         KCKey.irkVersion, KCKey.irkPendingVersion, KCKey.irkScheme,
                         KCKey.watchDelegateSeed, KCKey.watchDelegateGrantId, KCKey.watchBootSeed, KCKey.pushSealSeed, KCKey.sealedPushTokenId,
                         KCKey.acmeAccountKeyScalar,
                         KCKey.adminRootWrapped, KCKey.adminRootEphemeralPub,
                         KCKey.adminRootPub, KCKey.accountDeviceId] + AccountKeyRotationSlots.all {
                keychainDelete(account: account(base, profile: id))
            }
            WrappingKeypair.deleteSEKeyIfExists(profile: id)
        }
        keychainDelete(account: KCKey.pushX25519Priv)
        keychainDelete(account: KCKey.pushTokenId)
        keychainDelete(account: KCKey.accountReadTokens)
        keychainDelete(account: activeProfilePointerAccount)
        // The per-profile loop above only knows {active, default}; a profile
        // created under any OTHER id leaves a stale wrappedUMK behind (the
        // Keychain survives an app delete+reinstall and accumulates across
        // accounts), and a leftover wrappedUMK whose Secure-Enclave key is gone
        // fails to unwrap on the next open-account ("authenticationFailure").
        // So a deliberate full reset sweeps EVERY flagship Keychain item by
        // class — generic passwords (wrapped UMK / ephemeral / sim-wrap / push /
        // irk-version / watch-delegate / acme) AND keys (the SE wrapping keys) —
        // scoped to this app's Keychain access group. Leaves nothing behind.
        //
        // kSecAttrSynchronizableAny is REQUIRED: the UMK / ephemeral / sim-wrap
        // are written `.cloudRoot` (kSecAttrSynchronizable=true), and a
        // SecItemDelete WITHOUT this attribute matches ONLY non-synced items —
        // so without it the wrapped UMK survived sign-out AND an app
        // delete+reinstall (iCloud Keychain restored it), letting Face ID
        // re-derive the supposedly-erased identity.
        for cls in [kSecClassGenericPassword, kSecClassKey] {
            SecItemDelete([
                kSecClass as String: cls,
                kSecAttrSynchronizable as String: kSecAttrSynchronizableAny,
            ] as CFDictionary)
        }
        activeProfileLock.lock()
        _activeProfileId = defaultProfileId
        _activeProfileHydrated = true
        activeProfileLock.unlock()
        clearSessionKeyCache()
        PqKeyStore.shared.clearSession()
        CertPinRegistry.shared.clear()
    }

    // MARK: - Account rename

    /// "Choose your own account name": the profile slot is named after the account, so a rename moves every
    /// per-profile item (wrapped UMK, admin root, device id, IRK version, PQ records, …) from `old`'s slot to
    /// `new`'s, re-tags the Secure Enclave wrapping key, and carries the active pointer and this session's UMK
    /// across. Idempotent: run again after a crash, it moves whatever is still under `old` (writes first, deletes
    /// after). Never used on the default slot.
    public static func moveProfileSlot(from old: String, to new: String) {
        let o = normalizeProfileId(old), n = normalizeProfileId(new)
        guard o != n, o != defaultProfileId, n != defaultProfileId else { return }
        let suffix = "." + o
        var found: [String: KeychainSyncClass] = [:]
        let q: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrSynchronizable as String: kSecAttrSynchronizableAny,
            kSecMatchLimit as String: kSecMatchLimitAll,
            kSecReturnAttributes as String: true,
        ]
        var result: CFTypeRef?
        if SecItemCopyMatching(q as CFDictionary, &result) == errSecSuccess, let rows = result as? [[String: Any]] {
            for row in rows {
                guard let acct = row[kSecAttrAccount as String] as? String else { continue }
                let synced = (row[kSecAttrSynchronizable as String] as? NSNumber)?.boolValue ?? false
                found[acct] = synced ? .cloudRoot : .deviceLocal
            }
        }
        for acct in InMemoryStore.shared.accounts(prefix: "com.flagship.") where found[acct] == nil {
            found[acct] = InMemoryStore.shared.syncClass(account: acct) ?? .deviceLocal
        }
        let mine = found.filter { $0.key.hasPrefix("com.flagship.") && $0.key.hasSuffix(suffix) }
        for (acct, sync) in mine {
            guard let data = keychainRead(account: acct) else { continue }
            let base = String(acct.dropLast(suffix.count))
            let targetSync: KeychainSyncClass = (base == KCKey.wrappedUmk || base == KCKey.ephemeralPub) ? .deviceLocal : sync
            do {
                try keychainWrite(account: base + "." + n, data: data, sync: targetSync)
            } catch {
                return
            }
        }
        for acct in mine.keys { keychainDelete(account: acct) }
        PhoneCredentialStore.shared.moveChain(from: o, to: n)
        #if !targetEnvironment(simulator)
        // The tag moved with the slot unless the old slot already pointed elsewhere (an earlier rename's fallback).
        if keychainRead(account: account(KCKey.seKeyTagOverride, profile: n)) == nil {
            let status = SecItemUpdate([
                kSecClass as String: kSecClassKey,
                kSecAttrApplicationTag as String: Data(account(KCKey.seKeyTag, profile: o).utf8),
            ] as CFDictionary, [
                kSecAttrApplicationTag as String: Data(account(KCKey.seKeyTag, profile: n).utf8),
            ] as CFDictionary)
            // A key the Keychain won't re-tag stays where it is and the new slot names it.
            if status != errSecSuccess && status != errSecItemNotFound {
                try? keychainWrite(account: account(KCKey.seKeyTagOverride, profile: n),
                                   data: Data(account(KCKey.seKeyTag, profile: o).utf8), sync: .deviceLocal)
            }
        }
        #endif
        sessionUmkLock.lock()
        if let umk = _sessionUmk.removeValue(forKey: o) { _sessionUmk[n] = umk }
        sessionUmkLock.unlock()
        if activeProfileId == o {
            activeProfileLock.lock()
            _activeProfileId = n
            _activeProfileHydrated = true
            activeProfileLock.unlock()
            try? keychainWrite(account: activeProfilePointerAccount, data: Data(n.utf8))
        }
    }

    // MARK: - Internals

    private static func unwrappedUMK(reason: String) async throws -> SymmetricKey {
        // Trust the unlocked session: once this session has unwrapped the UMK
        // (one Secure-Enclave use = one Face ID), reuse it for every later derive
        // without re-prompting. The cache is cleared on lock/background/sign-out
        // (clearSessionKeyCache), so the biometric still gates each *session*.
        #if DEBUG
        if let seed = GymSeams.accountRootSeed {
            return SymmetricKey(data: seed)
        }
        #endif
        let profile = activeProfileId
        if let cached = cachedSessionUmk(profile) {
            return cached
        }

        guard
            let wrapped = keychainRead(account: account(KCKey.wrappedUmk)),
            let ephemeralRaw = keychainRead(account: account(KCKey.ephemeralPub))
        else {
            throw KeystoreError.keyNotFound
        }

        let ephemeralPub: P256.KeyAgreement.PublicKey
        do {
            ephemeralPub = try P256.KeyAgreement.PublicKey(x963Representation: ephemeralRaw)
        } catch {
            throw KeystoreError.unwrapFailed("bad ephemeral pubkey: \(error)")
        }

        let wrapper = try await WrappingKeypair.createOrLoad(reason: reason)
        return try unwrapUMK(wrapped: wrapped, ephemeralPub: ephemeralPub, wrapper: wrapper, profile: profile)
    }

    /// Unwrap the UMK into this session's cache with a context the user has
    /// just authenticated (the lock screen), so the account keys are at
    /// hand without a second prompt (docs/account-read-token.md). Best
    /// effort: on any failure the session simply has no key yet.
    public static func cacheSessionUMK(authenticatedBy context: LAContext) {
        let profile = activeProfileId
        guard cachedSessionUmk(profile) == nil,
              let wrapped = keychainRead(account: account(KCKey.wrappedUmk)),
              let ephemeralRaw = keychainRead(account: account(KCKey.ephemeralPub)),
              let ephemeralPub = try? P256.KeyAgreement.PublicKey(x963Representation: ephemeralRaw),
              let wrapper = try? WrappingKeypair.load(context: context)
        else { return }
        sessionUmkLock.lock()
        _sessionContext = context
        sessionUmkLock.unlock()
        _ = try? unwrapUMK(wrapped: wrapped, ephemeralPub: ephemeralPub, wrapper: wrapper, profile: profile)
    }

    /// The admin root without a prompt: only through the context the app lock authenticated
    /// this session, else nil.
    public static func sessionAdminRoot() -> Curve25519.Signing.PrivateKey? {
        #if DEBUG
        if let gym = gymAdminRoot() { return gym }
        #endif
        guard hasAdminRoot, let ctx = sessionAuthContext else { return nil }
        return try? adminRootKey(authenticatedBy: ctx)
    }

    // MARK: - PQ seed wrapping (architecture v2, PqKeyStore)

    /// HKDF info for the AES-GCM key that seals a software ML-DSA seed. The seed is sealed to the
    /// Secure Enclave wrapping key's PUBLIC half (ECIES), so making a key never prompts; opening it
    /// is one Secure Enclave ECDH, gated like the UMK.
    static let pqSeedWrapInfo = "flagship/pq-seed-wrap/v1"

    static func pqSealSeed(_ seed: Data, aad: Data) throws -> (sealed: Data, ephemeralPub: Data) {
        let sePub = try WrappingKeypair.publicKey()
        let eph = P256.KeyAgreement.PrivateKey()
        let shared = try eph.sharedSecretFromKeyAgreement(with: sePub).withUnsafeBytes { Data($0) }
        let box = try AES.GCM.seal(seed, using: hkdf(from: shared, info: pqSeedWrapInfo), authenticating: aad)
        guard let combined = box.combined else { throw KeystoreError.wrapFailed("pq seed: no combined representation") }
        return (combined, eph.publicKey.x963Representation)
    }

    static func pqOpenSeed(_ sealed: Data, ephemeralPub: Data, aad: Data, context: LAContext) throws -> Data {
        let eph = try P256.KeyAgreement.PublicKey(x963Representation: ephemeralPub)
        let shared = try WrappingKeypair.load(context: context).ecdh(ephemeralPublic: eph)
        do {
            return try AES.GCM.open(AES.GCM.SealedBox(combined: sealed), using: hkdf(from: shared, info: pqSeedWrapInfo), authenticating: aad)
        } catch {
            throw KeystoreError.unwrapFailed("pq seed: \(error)")
        }
    }

    /// `pqOpenSeed` with this session's unlock, else one prompt (`reason`).
    static func pqOpenSeed(_ sealed: Data, ephemeralPub: Data, aad: Data, reason: String) async throws -> Data {
        if let ctx = sessionAuthContext, let seed = try? pqOpenSeed(sealed, ephemeralPub: ephemeralPub, aad: aad, context: ctx) {
            return seed
        }
        let eph = try P256.KeyAgreement.PublicKey(x963Representation: ephemeralPub)
        let shared = try await WrappingKeypair.createOrLoad(reason: reason).ecdh(ephemeralPublic: eph)
        do {
            return try AES.GCM.open(AES.GCM.SealedBox(combined: sealed), using: hkdf(from: shared, info: pqSeedWrapInfo), authenticating: aad)
        } catch {
            throw KeystoreError.unwrapFailed("sealed seed: \(error)")
        }
    }

    /// Makes this profile's Secure Enclave wrapping key if it has none yet (one prompt, `reason`), so seeds can be
    /// sealed to its public half (Q01 P07: a phone that joins an account holds no UMK slot that would make it).
    static func ensureWrappingKey(reason: String) async throws {
        if (try? WrappingKeypair.publicKey()) != nil { return }
        _ = try await WrappingKeypair.createOrLoad(reason: reason)
    }

    /// The phone credential's slot (Q01 P07, `PhoneCredentialStore`), per profile; erased by `wipe()`.
    static let q01CredentialSlot = "com.flagship.q01.credential"
    static func q01CredentialRead() -> Data? { keychainRead(account: account(q01CredentialSlot)) }
    static func q01CredentialWrite(_ data: Data) throws { try keychainWrite(account: account(q01CredentialSlot), data: data, sync: .deviceLocal) }
    static func q01CredentialDelete(profile: String? = nil) { keychainDelete(account: account(q01CredentialSlot, profile: profile ?? activeProfileId)) }

    static func pqRecordRead(_ base: String) -> Data? { keychainRead(account: account(base)) }
    static func pqRecordWrite(_ base: String, _ data: Data) throws { try keychainWrite(account: account(base), data: data, sync: .deviceLocal) }
    static func pqRecordDelete(_ base: String) { keychainDelete(account: account(base)) }

    /// Erases every PQ identity key of a profile (architecture v2): the wrapped ML-DSA seeds and
    /// the Secure Enclave ML-DSA keys' records. Called by `wipe()` (sign out, Remove this device,
    /// Wipe & restart), so no PQ half outlives the account keys it was bound to.
    static func pqRecordsDeleteAll(profile: String) {
        for acct in pqRecordAccounts(profile: profile) { keychainDelete(account: acct) }
    }

    /// Every PQ identity record of the active profile whose slot starts with `prefix`
    /// (`com.flagship.pq-identity.<role>.`).
    static func pqRecords(prefix: String) -> [Data] {
        pqRecordAccounts(profile: activeProfileId).filter { $0.hasPrefix(prefix) }.compactMap { keychainRead(account: $0) }
    }

    private static func pqRecordAccounts(profile: String) -> [String] {
        let prefix = "com.flagship.pq-identity."
        let normalized = normalizeProfileId(profile)
        let mine: (String) -> Bool = { acct in
            guard acct.hasPrefix(prefix) else { return false }
            if normalized != defaultProfileId { return acct.hasSuffix(".\(normalized)") }
            // Default profile: the slot ends with the identity's 16-hex key prefix, no suffix.
            let last = acct.split(separator: ".").last.map(String.init) ?? ""
            return last.count == 16 && last.allSatisfy { $0.isHexDigit }
        }
        var found = InMemoryStore.shared.accounts(prefix: prefix)
        let q: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrSynchronizable as String: kSecAttrSynchronizableAny,
            kSecMatchLimit as String: kSecMatchLimitAll,
            kSecReturnAttributes as String: true,
        ]
        var result: CFTypeRef?
        if SecItemCopyMatching(q as CFDictionary, &result) == errSecSuccess, let rows = result as? [[String: Any]] {
            found += rows.compactMap { $0[kSecAttrAccount as String] as? String }
        }
        return Set(found).filter(mine).sorted()
    }

    private static func unwrapUMK(
        wrapped: Data,
        ephemeralPub: P256.KeyAgreement.PublicKey,
        wrapper: WrappingKeypair,
        profile: String
    ) throws -> SymmetricKey {
        let ecdhBytes = try wrapper.ecdh(ephemeralPublic: ephemeralPub)
        let unwrapKey = hkdf(from: ecdhBytes, info: "flagship/umk-wrap/v1")

        do {
            let box = try AES.GCM.SealedBox(combined: wrapped)
            let plaintext = try AES.GCM.open(box, using: unwrapKey)
            let umk = SymmetricKey(data: plaintext)
            localizeLegacyUMK(wrapped: wrapped, ephemeral: ephemeralPub.x963Representation, profile: profile)
            storeSessionUmk(umk, for: profile)
            return umk
        } catch {
            throw KeystoreError.unwrapFailed(String(describing: error))
        }
    }

    /// Retire a legacy cloud copy only after the original device unwraps it and holds a complete local copy.
    private static func localizeLegacyUMK(wrapped: Data, ephemeral: Data, profile: String) {
        let slots = [
            (account(KCKey.wrappedUmk, profile: profile), wrapped),
            (account(KCKey.ephemeralPub, profile: profile), ephemeral),
        ]
        guard slots.allSatisfy({ keychainRead(account: $0.0, sync: .cloudRoot) == $0.1 }) else { return }
        do {
            for (name, bytes) in slots {
                try keychainWrite(account: name, data: bytes, sync: .deviceLocal, preserveLegacy: true)
            }
        } catch {
            return
        }
        for (name, bytes) in slots {
            guard keychainRead(account: name, sync: .cloudRoot) == bytes else { continue }
            let query: [String: Any] = [
                kSecClass as String: kSecClassGenericPassword,
                kSecAttrAccount as String: name,
                kSecAttrSynchronizable as String: kCFBooleanTrue as Any,
            ]
            SecItemDelete(query as CFDictionary)
        }
    }

    private static func hkdf(from ikm: Data, info: String) -> SymmetricKey {
        HKDF<SHA256>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: ikm),
            salt: Data("flagship/wrap-salt/v1".utf8),
            info: Data(info.utf8),
            outputByteCount: 32
        )
    }

    private static func derive(umk: SymmetricKey, info: String) -> SymmetricKey {
        HKDF<SHA256>.deriveKey(
            inputKeyMaterial: umk,
            info: Data(info.utf8),
            outputByteCount: 32
        )
    }

    // MARK: - Keychain helpers

    fileprivate enum KCKey {
        static let wrappedUmk          = "com.flagship.umk.wrapped"
        static let accountDeviceId     = "com.flagship.account-device-id"
        static let ephemeralPub        = "com.flagship.umk.ephemeralpub"
        static let simWrapPriv         = "com.flagship.umk.simwrap"
        static let seKeyTag            = "com.flagship.umk.se"
        /// After an account rename whose Secure Enclave key could not be re-tagged: the tag the slot's key keeps.
        static let seKeyTagOverride    = "com.flagship.umk.se-tag"
        static let pushSealSeed        = "com.flagship.push.xwing.seed"
        static let pushX25519Priv      = "com.flagship.push.x25519priv"
        static let pushTokenId         = "com.flagship.push.tokenid"
        static let sealedPushTokenId   = "com.flagship.push.xwing.tokenid"
        /// B7/E2 — HKDF version counter for IRK derivation. Absent → v1. */
        static let irkVersion          = "com.flagship.irk.version"
        /// B7 — pending re-pair target version while a rotation is
        /// in flight. Cleared on completion or abort. */
        static let irkPendingVersion   = "com.flagship.irk.pendingVersion"
        static let irkScheme           = "com.flagship.irk.scheme"
        /// Watch delegate key — the raw 32-byte Ed25519 seed for the opt-in
        /// "quick approve a boot from the Watch" signing key. Stored
        /// `.deviceLocal` (NOT iCloud-synced, this-device-only) so it never
        /// rides a restore to another device + is readable while the phone is
        /// unlocked WITHOUT a biometric prompt — that silent-while-unlocked
        /// property is the whole point. The IRK stays biometric-gated. */
        static let watchDelegateSeed    = "com.flagship.watchdelegate.seed"
        /// The active delegate's grantId (UUID) — needed to build the
        /// IRK-signed RevokeWatchDelegate when the toggle flips off. */
        static let watchDelegateGrantId = "com.flagship.watchdelegate.grantid"
        /// The watch's boot-only X25519 key (raw 32 bytes), `.deviceLocal`.
        static let watchBootSeed        = "com.flagship.watchdelegate.bootkey"
        /// Account read tokens (docs/account-read-token.md), a JSON map of
        /// username → token. `.deviceLocal` and non-biometric: a token only
        /// reads `.com`'s per-account state, and polls must never prompt.
        static let accountReadTokens    = "com.flagship.account-read-tokens"
        /// #28 — the ACME account key's raw 32-byte P-256 private scalar.
        /// This is the authority to mint the user's TLS certs (ES256 LE
        /// account key). Stored EXPORTABLY + NON-biometric (cert issuance
        /// must not prompt for Face ID) + `.cloudRoot`-synced so an
        /// iCloud-restored device inherits it, AND escrowed into the
        /// WebAuthn-PRF recovery envelope so losing every device doesn't
        /// brick issuance. Profile-scoped like the UMK slots. */
        static let acmeAccountKeyScalar = "com.flagship.acme-account-key.scalar"
        /// Slice D (docs/device-admin-tier-spec.md §1.2) — the ADMIN MASTER
        /// ROOT: a fresh RANDOM Ed25519 seed (NOT UMK-derived) the first device
        /// mints at account creation, sealed AES-GCM under the profile's
        /// Secure-Enclave wrapping key (biometric, exactly like the UMK) and
        /// stored `.deviceLocal` (NON-synced, ThisDeviceOnly). This is the
        /// membership-vs-authority custody line: the UMK/IRK sync across the
        /// user's Apple-ID devices, the admin root does NOT — only devices
        /// explicitly promoted to admin hold it. Three slots mirror the UMK
        /// layout: the sealed seed, the ephemeral pubkey used to derive its wrap
        /// key, and the (non-secret) admin-root PUBLIC key for cheap presence +
        /// pubHex reads without a biometric. */
        static let adminRootWrapped      = "com.flagship.adminroot.wrapped"
        static let adminRootEphemeralPub = "com.flagship.adminroot.ephemeralpub"
        static let adminRootPub          = "com.flagship.adminroot.pub"
    }

    /// The active profile's sim-wrap Keychain account (default → legacy).
    fileprivate static func profileScopedSimWrapAccount() -> String {
        account(KCKey.simWrapPriv)
    }

    /// The active profile's Secure-Enclave application tag (default →
    /// legacy). Non-default profiles suffix the tag so each profile's
    /// wrapping key is distinct.
    fileprivate static func profileScopedSEKeyTag(profile: String? = nil) -> String {
        let p = profile ?? activeProfileId
        if let d = keychainRead(account: account(KCKey.seKeyTagOverride, profile: p)), let tag = String(data: d, encoding: .utf8) { return tag }
        return account(KCKey.seKeyTag, profile: p)
    }

    fileprivate static func keychainWrite(account: String, data: Data) throws {
        try keychainWrite(account: account, data: data, sync: .cloudRoot)
    }

    /// W8 — write a Keychain item under the iCloud-sync class indicated
    /// by `sync`. The wrapped account root and its companion public key use
    /// `.deviceLocal`, like the device credential and admin root.
    internal static func keychainWrite(account: String, data: Data, sync: KeychainSyncClass, preserveLegacy: Bool = false) throws {
        // We must filter by Synchronizable to avoid stale ghost entries
        // from a prior class. Without Synchronizable, SecItemDelete only
        // matches non-synced items; an existing synced item under the
        // same account would silently shadow the new write.
        var baseQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrAccount as String: account
        ]
        baseQuery[kSecAttrSynchronizable as String] = kSecAttrSynchronizableAny
        if !preserveLegacy { SecItemDelete(baseQuery as CFDictionary) }

        var add: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrAccount as String: account
        ]
        add[kSecValueData as String] = data
        switch sync {
        case .cloudRoot:
            add[kSecAttrSynchronizable as String] = kCFBooleanTrue
            // iCloud-syncing items can't use *ThisDeviceOnly accessibility.
            add[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlock
        case .deviceLocal:
            add[kSecAttrSynchronizable as String] = kCFBooleanFalse
            add[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        }
        let status = SecItemAdd(add as CFDictionary, nil)
        if status == errSecSuccess { return }
        if preserveLegacy, status == errSecDuplicateItem, keychainRead(account: account, sync: sync) == data { return }
        // Test bundles on the iOS Simulator (no app host) run without
        // the Keychain entitlement, so SecItemAdd returns -34018. Fall
        // back to a process-local in-memory store so unit tests can
        // exercise the wrap/unwrap round-trip end-to-end. Production
        // sim runs always have the entitlement; this branch is
        // entirely for the test harness.
        if status == errSecMissingEntitlement {
            InMemoryStore.shared.write(account: account, data: data, sync: sync)
            return
        }
        throw KeystoreError.keychainFailed(status)
    }

    /// Delete a Generic-Password Keychain item + its in-memory mirror.
    /// kSecAttrSynchronizableAny is REQUIRED: our writes are `.cloudRoot`
    /// (kSecAttrSynchronizable=true) and a SecItemDelete WITHOUT this
    /// attribute matches ONLY non-synced items — so omitting it left the
    /// synced wrapped UMK behind on sign-out (and it came back from iCloud
    /// Keychain after a reinstall). Reads already use SynchronizableAny.
    fileprivate static func keychainDelete(account: String) {
        let q: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrAccount as String: account,
            kSecAttrSynchronizable as String: kSecAttrSynchronizableAny,
        ]
        SecItemDelete(q as CFDictionary)
        InMemoryStore.shared.remove(account: account)
    }

    fileprivate static func keychainRead(account: String, sync: KeychainSyncClass? = nil) -> Data? {
        // Older profiles may still hold the wrapped key in the synchronized class.
        let synchronizable: CFTypeRef
        switch sync {
        case .cloudRoot: synchronizable = kCFBooleanTrue
        case .deviceLocal: synchronizable = kCFBooleanFalse
        case nil: synchronizable = kSecAttrSynchronizableAny
        }
        let q: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
            kSecAttrSynchronizable as String: synchronizable
        ]
        var result: AnyObject?
        let status = SecItemCopyMatching(q as CFDictionary, &result)
        if status == errSecSuccess, let data = result as? Data { return data }
        // Fall back to the in-memory store (see keychainWrite for why).
        if let sync, InMemoryStore.shared.syncClass(account: account) != sync { return nil }
        return InMemoryStore.shared.read(account: account)
    }
}

/// W8 — iCloud Keychain sync class for stored items.
///
///   - `.cloudRoot` items set `kSecAttrSynchronizable=true`. The cloud
///     root identity (today's wrapped UMK / IRK / ephemeral pubkey)
///     MUST sync so iCloud-restore on a new device pulls the same
///     identity through.
///   - `.deviceLocal` items set `kSecAttrSynchronizable=false`. Per-
///     device device-IRKs (not yet shipped — we still hold the cloud
///     IRK directly) MUST NOT sync; an iPad restored from another
///     iPad's iCloud backup needs to mint its OWN device IRK rather
///     than cloning the source iPad's identity. The enum is plumbed
///     in today so the future device-IRK split has a typed home.
public enum KeychainSyncClass: Sendable, Equatable {
    case cloudRoot
    case deviceLocal
}

/// Process-local fallback for environments where the Keychain refuses
/// writes (notably iOS Simulator test bundles with no app host).
/// NEVER hit on real devices or production-sim runs — production paths
/// always have the Keychain entitlement.
final class InMemoryStore: @unchecked Sendable {
    static let shared = InMemoryStore()
    private let lock = NSLock()
    private var items: [String: Data] = [:]
    /// W8 test surface — last-write sync class per account. Production
    /// reads ignore this; KeychainSyncClassTests asserts on it to verify
    /// that `keychainWrite(..., sync:)` plumbs the flag through.
    private var syncClasses: [String: KeychainSyncClass] = [:]

    func read(account: String) -> Data? {
        lock.lock(); defer { lock.unlock() }
        return items[account]
    }
    func write(account: String, data: Data) {
        write(account: account, data: data, sync: .cloudRoot)
    }
    func write(account: String, data: Data, sync: KeychainSyncClass) {
        lock.lock(); defer { lock.unlock() }
        items[account] = data
        syncClasses[account] = sync
    }
    func remove(account: String) {
        lock.lock(); defer { lock.unlock() }
        items.removeValue(forKey: account)
        syncClasses.removeValue(forKey: account)
    }
    func accounts(prefix: String) -> [String] {
        lock.lock(); defer { lock.unlock() }
        return items.keys.filter { $0.hasPrefix(prefix) }
    }
    /// W8 test-only — last-write sync class for `account`, or nil if
    /// nothing has been written.
    func syncClass(account: String) -> KeychainSyncClass? {
        lock.lock(); defer { lock.unlock() }
        return syncClasses[account]
    }
}

/// W8 test surface — internal accessors for the in-memory fallback
/// store. Lives at module scope so the test target can call them
/// without piercing `fileprivate`.
public enum KeystoreTestSupport {
    /// Write through the production keychainWrite path under the chosen
    /// sync class. On the simulator test bundle this lands in the
    /// in-memory store (no Keychain entitlement); the result is
    /// observable via `lastWrittenSyncClass`.
    public static func write(account: String, data: Data, sync: KeychainSyncClass) throws {
        try Keystore.keychainWrite(account: account, data: data, sync: sync)
    }
    static func read(account: String) -> Data? {
        Keystore.keychainRead(account: account)
    }

    /// The sync class the in-memory fallback recorded for the last write
    /// to `account`. Nil before the first write.
    public static func lastWrittenSyncClass(account: String) -> KeychainSyncClass? {
        InMemoryStore.shared.syncClass(account: account)
    }
    /// Clear the in-memory store so test ordering doesn't leak.
    public static func wipeInMemory(account: String) {
        InMemoryStore.shared.remove(account: account)
    }
}

/// Wrapping keypair abstraction. Real devices use the Secure Enclave;
/// the simulator falls back to a non-SE P-256 keypair persisted in the
/// Keychain. Both expose the same `ecdh(...) -> Data` API.
fileprivate struct WrappingKeypair {
    private let _ecdh: (P256.KeyAgreement.PublicKey) throws -> Data

    func ecdh(ephemeralPublic: P256.KeyAgreement.PublicKey) throws -> Data {
        try _ecdh(ephemeralPublic)
    }

    static func createOrLoad(reason: String) async throws -> WrappingKeypair {
        let ctx = LAContext()
        ctx.localizedReason = reason

        // Each profile gets its OWN wrapping keypair so a profile's UMK
        // can only be unwrapped under its own slot. The default profile
        // resolves to the legacy account / SE tag (byte-identical).
        let simAccount = Keystore.profileScopedSimWrapAccount()
        let seTag = Keystore.profileScopedSEKeyTag()

        #if targetEnvironment(simulator)
        return try simulatorKeypair(account: simAccount)
        #else
        return try secureEnclaveKeypair(context: ctx, tag: Data(seTag.utf8))
        #endif
    }

    /// Load the existing wrapping keypair with an already-authenticated
    /// context (no second prompt).
    static func load(context: LAContext) throws -> WrappingKeypair {
        let simAccount = Keystore.profileScopedSimWrapAccount()
        let seTag = Keystore.profileScopedSEKeyTag()
        #if targetEnvironment(simulator)
        return try simulatorKeypair(account: simAccount)
        #else
        _ = simAccount
        return try secureEnclaveKeypair(context: context, tag: Data(seTag.utf8))
        #endif
    }

    /// The wrapping key's public half, without a prompt (sealing to it needs no private-key use).
    static func publicKey() throws -> P256.KeyAgreement.PublicKey {
        let simAccount = Keystore.profileScopedSimWrapAccount()
        let seTag = Keystore.profileScopedSEKeyTag()
        #if targetEnvironment(simulator)
        _ = seTag
        guard let raw = Keystore.keychainRead(account: simAccount) else { throw Keystore.KeystoreError.keyNotFound }
        return try P256.KeyAgreement.PrivateKey(rawRepresentation: raw).publicKey
        #else
        _ = simAccount
        let lookup: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrApplicationTag as String: Data(seTag.utf8),
            kSecReturnRef as String: true
        ]
        var existing: AnyObject?
        guard SecItemCopyMatching(lookup as CFDictionary, &existing) == errSecSuccess, let ref = existing,
              let pub = SecKeyCopyPublicKey(ref as! SecKey),
              let x963 = SecKeyCopyExternalRepresentation(pub, nil) as Data?
        else { throw Keystore.KeystoreError.keyNotFound }
        return try P256.KeyAgreement.PublicKey(x963Representation: x963)
        #endif
    }

    static func deleteSEKeyIfExists(profile: String) {
        #if !targetEnvironment(simulator)
        let q: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrApplicationTag as String: Data(Keystore.profileScopedSEKeyTag(profile: profile).utf8)
        ]
        SecItemDelete(q as CFDictionary)
        #endif
    }

    #if targetEnvironment(simulator)
    private static func simulatorKeypair(account: String) throws -> WrappingKeypair {
        // Reuse the simulator wrap key across launches.
        let pk: P256.KeyAgreement.PrivateKey
        if let raw = Keystore.keychainRead(account: account) {
            pk = try P256.KeyAgreement.PrivateKey(rawRepresentation: raw)
        } else {
            pk = P256.KeyAgreement.PrivateKey()
            try? Keystore.keychainWrite(account: account, data: pk.rawRepresentation)
        }
        return WrappingKeypair(_ecdh: { peer in
            let secret = try pk.sharedSecretFromKeyAgreement(with: peer)
            return secret.withUnsafeBytes { Data($0) }
        })
    }
    #else
    private static func secureEnclaveKeypair(context: LAContext, tag: Data) throws -> WrappingKeypair {

        let lookup: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrApplicationTag as String: tag,
            kSecReturnRef as String: true,
            kSecUseAuthenticationContext as String: context
        ]
        var existing: AnyObject?
        let lookupStatus = SecItemCopyMatching(lookup as CFDictionary, &existing)

        let secKey: SecKey
        if lookupStatus == errSecSuccess, let key = existing {
            secKey = key as! SecKey
        } else {
            // `.userPresence` accepts ANY device unlock — Face ID / Touch ID OR
            // the device passcode — so a phone with a passcode but no enrolled
            // biometric can still authorize. (Trade vs the old
            // `.biometryCurrentSet`: that invalidated the key when biometrics
            // changed; `.userPresence` does not, but adds the passcode path —
            // the accepted A trade-off, and it matches Android's
            // BIOMETRIC_STRONG|DEVICE_CREDENTIAL.)
            let access = SecAccessControlCreateWithFlags(
                kCFAllocatorDefault,
                kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                [.privateKeyUsage, .userPresence],
                nil
            )!
            let attrs: [String: Any] = [
                kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
                kSecAttrKeySizeInBits as String: 256,
                kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
                kSecPrivateKeyAttrs as String: [
                    kSecAttrIsPermanent as String: true,
                    kSecAttrApplicationTag as String: tag,
                    kSecAttrAccessControl as String: access
                ]
            ]
            var error: Unmanaged<CFError>?
            guard let key = SecKeyCreateRandomKey(attrs as CFDictionary, &error) else {
                throw error!.takeRetainedValue() as Error
            }
            secKey = key
        }

        return WrappingKeypair(_ecdh: { ephemeralPub in
            var err: Unmanaged<CFError>?
            let peer: SecKey
            do {
                var e: Unmanaged<CFError>?
                guard let pk = SecKeyCreateWithData(
                    ephemeralPub.x963Representation as CFData,
                    [
                        kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom,
                        kSecAttrKeyClass: kSecAttrKeyClassPublic
                    ] as CFDictionary,
                    &e
                ) else {
                    throw e!.takeRetainedValue() as Error
                }
                peer = pk
            }
            guard let agreement = SecKeyCopyKeyExchangeResult(
                secKey,
                .ecdhKeyExchangeStandard,
                peer,
                [:] as CFDictionary,
                &err
            ) else {
                throw err!.takeRetainedValue() as Error
            }
            return agreement as Data
        })
    }
    #endif
}
