import Foundation
import CryptoKit
import LocalAuthentication
import Security
import FlagshipCore
import FlagshipAPI

/// The iPhone's ML-DSA-65 keys for its identities (architecture v2; docs/architecture-v2/
/// pq-suites.md §9). Each key is made here, fresh from the OS RNG, and never leaves the device, except the
/// account key's (IRK's), which is derived from the IRK's own seed (§25) so every device of the account holds it.
///
/// - The `device` role on iOS 26+ (a Secure Enclave and an app-lock context at hand) gets a
///   `SecureEnclave.MLDSA65` key: non-exportable, used only with the context the user
///   authenticated, labelled "hardware PQ".
/// - Everything else (the account IRK, the admin root, and the device role on iOS 18–25 or when
///   no app-lock context exists) is a software ML-DSA-65 seed sealed to the Secure Enclave
///   wrapping key that also seals the UMK (Face ID or the passcode opens it), labelled
///   "PQ, hardware-wrapped". Sealing needs only that key's public half, so making a key never
///   prompts; the seed stays in memory for the rest of the unlocked session only.
///
/// Nothing here prompts: a key it cannot use without a prompt is reported as unavailable and
/// the caller defers to a later unlock.
public final class PqKeyStore: PqIdentityKeyStore, @unchecked Sendable {
    public static let shared = PqKeyStore()

    struct Record: Codable, Equatable {
        var role: String
        var subjectId: String
        var ed25519PubHex: String
        var mldsaPubHex: String
        var custody: PqCustody
        var sealedSeed: Data?
        var ephemeralPub: Data?
        var enclaveKey: Data?
        var status: PqBindingStatus?
        var createdAt: Int64
    }

    private let lock = NSLock()
    private var sessionSeeds: [String: Data] = [:]

    public init() {}

    private func slot(_ id: PqIdentity) -> String {
        "com.flagship.pq-identity.\(id.role.rawValue).\(id.subjectId).\(id.edPubHex.prefix(16))"
    }

    private func aad(_ id: PqIdentity) -> Data {
        Data(["flagship/pq-seed-wrap/v1", id.role.rawValue, id.subjectId, id.edPubHex].joined(separator: "|").utf8)
    }

    private func load(_ id: PqIdentity) -> Record? {
        guard let raw = Keystore.pqRecordRead(slot(id)), let r = try? JSONDecoder().decode(Record.self, from: raw),
              r.ed25519PubHex == id.edPubHex else { return nil }
        return r
    }

    private func save(_ r: Record, _ id: PqIdentity) {
        if let data = try? JSONEncoder().encode(r) { try? Keystore.pqRecordWrite(slot(id), data) }
    }

    /// The device IDs this profile made `device` keys for, with whether `.com` bound each one.
    public func deviceSubjects() -> [(id: String, bound: Bool)] {
        Keystore.pqRecords(prefix: "com.flagship.pq-identity.\(PqBindingRole.device.rawValue).")
            .compactMap { try? JSONDecoder().decode(Record.self, from: $0) }
            .filter { $0.role == PqBindingRole.device.rawValue }
            .map { ($0.subjectId, $0.status == .bound) }
    }

    /// The custody of this identity's key, when one exists.
    public func custody(for id: PqIdentity) -> PqCustody? { load(id)?.custody }

    public func key(for id: PqIdentity) async -> PqHeldKey? { keySync(id) }

    private func keySync(_ id: PqIdentity) -> PqHeldKey? {
        if id.role == .accountIrk { return accountIrkRecord(id).flatMap { held($0, id) } }
        if let r = load(id) { return held(r, id) }
        let ctx = Keystore.sessionAuthContext
        if id.role == .device, let ctx, let r = makeEnclaveKey(id, ctx) {
            save(r, id)
            return held(r, id)
        }
        let seed = Data(PqHybrid.randomSeed())
        guard let pub = try? PqHybrid.mldsa65PublicKey(seed: Array(seed)),
              let sealed = try? Keystore.pqSealSeed(seed, aad: aad(id)) else { return nil }
        let r = Record(role: id.role.rawValue, subjectId: id.subjectId, ed25519PubHex: id.edPubHex,
                       mldsaPubHex: HexUtil.encode(Data(pub)), custody: .hardwareWrapped, sealedSeed: sealed.sealed,
                       ephemeralPub: sealed.ephemeralPub, enclaveKey: nil, status: .pending,
                       createdAt: Int64(Date().timeIntervalSince1970 * 1000))
        save(r, id)
        remember(seed, id)
        return held(r, id)
    }

    /// The account key's ML-DSA half is derived from the IRK's seed (pq-suites.md §25, Q-B1-1 (c)), so every device
    /// that holds the IRK holds the same key. A random key from before 0.5 is kept only while `.com` holds it (bound);
    /// an unbound one is replaced by the derived key. When another device's key is bound for this IRK (a pre-0.5
    /// random key) nothing is returned: a signature under the derived key would be refused, until the account's next
    /// IRK (an account-key change) is bound to its derived key.
    private func accountIrkRecord(_ id: PqIdentity) -> Record? {
        let existing = load(id)
        guard let ml = try? AccountIrkPq.mldsaSeed(irkSeed: [UInt8](id.edKey.rawRepresentation)),
              let pub = try? PqHybrid.mldsa65PublicKey(seed: ml) else { return existing }
        let pubHex = HexUtil.encode(Data(pub))
        if let r = existing, r.mldsaPubHex == pubHex || r.status == .bound { return r }
        if existing == nil, status(for: id) == .boundElsewhere { return nil }
        let seed = Data(ml)
        guard let sealed = try? Keystore.pqSealSeed(seed, aad: aad(id)) else { return nil }
        let r = Record(role: id.role.rawValue, subjectId: id.subjectId, ed25519PubHex: id.edPubHex,
                       mldsaPubHex: pubHex, custody: .hardwareWrapped, sealedSeed: sealed.sealed,
                       ephemeralPub: sealed.ephemeralPub, enclaveKey: nil, status: .pending,
                       createdAt: Int64(Date().timeIntervalSince1970 * 1000))
        save(r, id)
        remember(seed, id)
        return r
    }

    private func makeEnclaveKey(_ id: PqIdentity, _ ctx: LAContext) -> Record? {
        #if targetEnvironment(simulator)
        return nil
        #else
        guard #available(iOS 26.0, macOS 26.0, *), SecureEnclave.isAvailable,
              let access = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, [.privateKeyUsage, .userPresence], nil),
              let key = try? SecureEnclave.MLDSA65.PrivateKey(accessControl: access, authenticationContext: ctx)
        else { return nil }
        return Record(role: id.role.rawValue, subjectId: id.subjectId, ed25519PubHex: id.edPubHex,
                      mldsaPubHex: HexUtil.encode(key.publicKey.rawRepresentation), custody: .hardware, sealedSeed: nil,
                      ephemeralPub: nil, enclaveKey: key.dataRepresentation, status: .pending,
                      createdAt: Int64(Date().timeIntervalSince1970 * 1000))
        #endif
    }

    private func held(_ r: Record, _ id: PqIdentity) -> PqHeldKey? {
        switch r.custody {
        case .hardware:
            #if targetEnvironment(simulator)
            return nil
            #else
            guard #available(iOS 26.0, macOS 26.0, *), let blob = r.enclaveKey, let ctx = Keystore.sessionAuthContext,
                  let key = try? SecureEnclave.MLDSA65.PrivateKey(dataRepresentation: blob, authenticationContext: ctx)
            else { return nil }
            return PqHeldKey(mldsaPubHex: r.mldsaPubHex, custody: .hardware) { m, c in
                [UInt8](try key.signature(for: Data(m), context: Data(c)))
            }
            #endif
        case .hardwareWrapped:
            guard let seed = seed(r, id) else { return nil }
            return PqHeldKey(mldsaPubHex: r.mldsaPubHex, custody: .hardwareWrapped) { m, c in
                try PqHybrid.mldsa65Sign(seed: Array(seed), message: m, context: c)
            }
        }
    }

    private func seed(_ r: Record, _ id: PqIdentity) -> Data? {
        lock.lock()
        let cached = sessionSeeds[slot(id)]
        lock.unlock()
        if let cached { return cached }
        guard let sealed = r.sealedSeed, let eph = r.ephemeralPub, let ctx = Keystore.sessionAuthContext,
              let seed = try? Keystore.pqOpenSeed(sealed, ephemeralPub: eph, aad: aad(id), context: ctx) else { return nil }
        remember(seed, id)
        return seed
    }

    private func remember(_ seed: Data, _ id: PqIdentity) {
        lock.lock(); defer { lock.unlock() }
        sessionSeeds[slot(id)] = seed
    }

    /// Drops the session's opened seeds (wired to the session key cache).
    public func clearSession() {
        lock.lock(); defer { lock.unlock() }
        sessionSeeds.removeAll()
    }

    public func status(for id: PqIdentity) -> PqBindingStatus? {
        if let r = load(id) { return r.status }
        return UserDefaults.standard.string(forKey: "flagship.pq.status.\(slot(id))").flatMap(PqBindingStatus.init(rawValue:))
    }

    public func setStatus(_ status: PqBindingStatus, for id: PqIdentity) {
        if var r = load(id) {
            r.status = status
            save(r, id)
        } else {
            UserDefaults.standard.set(status.rawValue, forKey: "flagship.pq.status.\(slot(id))")
        }
    }

    // MARK: Recovery

    /// A recovery restored this account's roots classically on this device. The IRK and admin
    /// root it holds at the next unlock are then never bound from here (a rotated root, a new
    /// key, is): a classical-only recovery must not install strict authority.
    public func markRecovered(username: String) {
        UserDefaults.standard.set(true, forKey: "flagship.pq.recovered.\(username.lowercased())")
    }

    /// Drops recovered roots from `ids`, pinning which keys they were on first sight.
    func withoutRecoveredRoots(_ ids: [PqIdentity], username: String) -> [PqIdentity] {
        let u = username.lowercased()
        let flagKey = "flagship.pq.recovered.\(u)", keysKey = "flagship.pq.recoveredKeys.\(u)"
        let d = UserDefaults.standard
        var keys = Set(d.stringArray(forKey: keysKey) ?? [])
        if d.bool(forKey: flagKey) {
            for id in ids where id.role == .accountIrk || id.role == .adminRoot { keys.insert(id.edPubHex) }
            d.set(Array(keys), forKey: keysKey)
            d.removeObject(forKey: flagKey)
        }
        return ids.filter { !(($0.role == .accountIrk || $0.role == .adminRoot) && keys.contains($0.edPubHex)) }
    }

    // MARK: Rename

    private static let pendingMovesKey = "flagship.pq.renameMoves"

    /// After an account rename (naming doc §5): the account-irk and admin-root keys, whose binding names the account,
    /// move to the new name with the same ML-DSA key, sealed again under the new subject (needs the unlocked session)
    /// and pending, so the next binding pass signs their binding for the new name (`.com` refuses another key). A
    /// device key's binding names only the device and stays as it is. A move that can't open its seed now waits for the
    /// next unlock (`finishPendingMoves`).
    @discardableResult
    public func moveAccount(old: String, new: String) -> Int {
        let o = old.lowercased(), n = new.lowercased()
        guard o != n else { return 0 }
        var moved = 0
        var left = false
        for role in [PqBindingRole.accountIrk, .adminRoot] {
            let prefix = "com.flagship.pq-identity.\(role.rawValue).\(o)."
            for raw in Keystore.pqRecords(prefix: prefix) {
                guard let r = try? JSONDecoder().decode(Record.self, from: raw), r.role == role.rawValue, r.subjectId == o else { continue }
                if move(r, to: n) { moved += 1 } else { left = true }
            }
        }
        var pending = UserDefaults.standard.array(forKey: Self.pendingMovesKey) as? [[String]] ?? []
        pending.removeAll { $0 == [o, n] }
        if left { pending.append([o, n]) }
        UserDefaults.standard.set(pending, forKey: Self.pendingMovesKey)
        return moved
    }

    /// Finishes renames whose keys could not be sealed again at the time (run at unlock).
    public func finishPendingMoves() {
        for pair in UserDefaults.standard.array(forKey: Self.pendingMovesKey) as? [[String]] ?? [] where pair.count == 2 {
            moveAccount(old: pair[0], new: pair[1])
        }
    }

    private func move(_ r: Record, to subject: String) -> Bool {
        let oldSlot = "com.flagship.pq-identity.\(r.role).\(r.subjectId).\(r.ed25519PubHex.prefix(16))"
        let newSlot = "com.flagship.pq-identity.\(r.role).\(subject).\(r.ed25519PubHex.prefix(16))"
        let oldAad = Data(["flagship/pq-seed-wrap/v1", r.role, r.subjectId, r.ed25519PubHex].joined(separator: "|").utf8)
        let newAad = Data(["flagship/pq-seed-wrap/v1", r.role, subject, r.ed25519PubHex].joined(separator: "|").utf8)
        if Keystore.pqRecordRead(newSlot) != nil {
            Keystore.pqRecordDelete(oldSlot)
            return true
        }
        guard r.custody == .hardwareWrapped, let sealed = r.sealedSeed, let eph = r.ephemeralPub else { return false }
        lock.lock()
        let cached = sessionSeeds[oldSlot]
        lock.unlock()
        let seed: Data
        if let cached {
            seed = cached
        } else if let ctx = Keystore.sessionAuthContext, let opened = try? Keystore.pqOpenSeed(sealed, ephemeralPub: eph, aad: oldAad, context: ctx) {
            seed = opened
        } else {
            return false
        }
        guard let again = try? Keystore.pqSealSeed(seed, aad: newAad) else { return false }
        var next = r
        next.subjectId = subject
        next.sealedSeed = again.sealed
        next.ephemeralPub = again.ephemeralPub
        next.status = .pending
        guard let data = try? JSONEncoder().encode(next), (try? Keystore.pqRecordWrite(newSlot, data)) != nil else { return false }
        Keystore.pqRecordDelete(oldSlot)
        lock.lock()
        sessionSeeds[oldSlot] = nil
        sessionSeeds[newSlot] = seed
        lock.unlock()
        return true
    }

    public func discard(_ id: PqIdentity) {
        Keystore.pqRecordDelete(slot(id))
        lock.lock(); defer { lock.unlock() }
        sessionSeeds[slot(id)] = nil
    }
}

/// Runs the identity bindings in the background (architecture v2, milestone 2): right after an
/// account is opened or joined, and at every unlock for accounts made before PQ keys. It only
/// ever uses keys already at hand and never prompts; whatever it cannot finish waits for the
/// next unlock.
public enum PqIdentityBindingService {
    private static let lock = NSLock()
    private nonisolated(unsafe) static var _binder: PqIdentityBinder?
    private nonisolated(unsafe) static var _client: LivePqKeyBindingClient?
    private nonisolated(unsafe) static var _afterUpgrade: (@Sendable (String) async -> Void)?

    /// Runs after each at-unlock pass, while the session is still unlocked: strict by default
    /// (pq-suites.md §21) signs only once this device's keys are bound.
    public static func setAfterUpgrade(_ hook: (@Sendable (String) async -> Void)?) {
        lock.lock(); defer { lock.unlock() }
        _afterUpgrade = hook
    }

    private static var afterUpgrade: (@Sendable (String) async -> Void)? {
        lock.lock(); defer { lock.unlock() }
        return _afterUpgrade
    }

    /// Installed once at launch with the live `.com` client; unset (nothing runs) in the mock gym.
    public static func configure(client: LivePqKeyBindingClient) {
        lock.lock(); defer { lock.unlock() }
        _client = client
        _binder = PqIdentityBinder(store: PqKeyStore.shared, client: client)
    }

    /// The live `.com` client, when configured (the strict opt-in screen reads and posts with it).
    public static var client: LivePqKeyBindingClient? {
        lock.lock(); defer { lock.unlock() }
        return _client
    }

    private static var current: (PqIdentityBinder, LivePqKeyBindingClient)? {
        lock.lock(); defer { lock.unlock() }
        guard let b = _binder, let c = _client else { return nil }
        return (b, c)
    }

    /// The identities this session can bind without a prompt.
    public static func sessionIdentities(username: String, deviceId: String?) -> [PqIdentity] {
        let u = username.lowercased()
        var out: [PqIdentity] = []
        if let irk = Keystore.sessionIRKIfCached() { out.append(PqIdentity(role: .accountIrk, subjectId: u, edKey: irk)) }
        if let admin = Keystore.sessionAdminRoot() { out.append(PqIdentity(role: .adminRoot, subjectId: u, edKey: admin)) }
        if let deviceId, let dev = Keystore.sessionAccountDeviceKey(accountId: u, deviceId: deviceId) {
            out.append(PqIdentity(role: .device, subjectId: deviceId.lowercased(), edKey: dev))
        }
        return out
    }

    /// Binds `identities` in a detached task; returns at once.
    public static func bindInBackground(username: String, identities all: [PqIdentity]) {
        let identities = PqKeyStore.shared.withoutRecoveredRoots(all, username: username)
        guard let (binder, client) = current, !identities.isEmpty else { return }
        Task.detached(priority: .utility) {
            let remote = try? await client.fetch(username: username)
            await binder.run(username: username, identities: identities, remote: remote)
        }
    }

    /// The at-unlock upgrade: everything this unlocked session holds.
    public static func upgradeAtUnlock(username: String, deviceId: String?) {
        PqKeyStore.shared.finishPendingMoves()
        let identities = PqKeyStore.shared.withoutRecoveredRoots(sessionIdentities(username: username, deviceId: deviceId), username: username)
        guard let (binder, client) = current else { return }
        let after = afterUpgrade
        Task.detached(priority: .utility) {
            if !identities.isEmpty {
                let remote = try? await client.fetch(username: username)
                await binder.run(username: username, identities: identities, remote: remote)
            }
            await after?(username)
        }
    }
}
