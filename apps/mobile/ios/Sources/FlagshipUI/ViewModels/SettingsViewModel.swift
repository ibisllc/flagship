import Foundation
#if canImport(UIKit)
import UIKit
#endif
import Observation
import CryptoKit
import Flagship
import FlagshipAPI
import FlagshipCore

@Observable
@MainActor
public final class SettingsViewModel {
    public struct DirectoryDevice: Equatable, Sendable, Identifiable {
        public let deviceId: String
        public let displayName: String
        public let platformClass: String?
        public let supportCode: String
        public let createdAt: Int64
        public let lastSeenAt: Int64
        public let isCurrent: Bool
        public let isAdministrator: Bool
        public let isRestricted: Bool
        public let isManaged: Bool
        public let isLocked: Bool
        /// A 0.5 credential of the verified head (Q01 P15/P28): its kind, custody and permissions as the head says.
        public var kind: String = ""
        public var custody: String = ""
        public var permissions: [String] = []
        public var isCredential: Bool = false
        /// The credential's person's level ("admin" | "member"), which bounds what Edit permissions may add.
        public var personLevel: String? = nil
        public var id: String { deviceId }
    }

    /// After removing a device that held the account key (O-1, pq-suites §33.1): "required" or "recommended", for the
    /// account-key offer; nil otherwise. The rotation itself is P27's (`umk-rotate`); the screen shows the advice.
    public var rotationOffer: String?

    public private(set) var trustedDevices: LoadingState<[DirectoryDevice]> = .idle
    /// The list waits for Face ID (the system could not show the prompt): the screen offers it, and
    /// the shell retries once the app is frontmost again.
    public private(set) var trustedDevicesNeedUnlock = false

    static let unlockToShowDevices = String(localized: "Unlock with Face ID or your passcode to see your trusted devices.")

    static func canPromptNow() -> Bool {
        #if canImport(UIKit)
        return UIApplication.shared.applicationState == .active
        #else
        return true
        #endif
    }
    public private(set) var accountDisplayName: String?
    public private(set) var devicesEtag: String?
    /// v1.2 Phase 4 — account-type badge state read from
    /// `GET /api/users/:u`. Nil while loading or on failure;
    /// "single" / "multi" otherwise.
    public private(set) var accountType: String?
    /// Per-pod browser sessions on the user's daemon. Kept around for
    /// the existing "Browser sessions" surface; a separate section
    /// from the peer trusted devices.
    public private(set) var browserSessions: LoadingState<[PairedSessionSummary]> = .idle
    /// M4 — the pending re-pair snapshot (GET /api/users/:u/re-pair),
    /// mirroring the webapp. Drives the Trusted-devices "Replace pending"
    /// banner so a device replacement started on ANY device surfaces here
    /// with a grace countdown + a "Finalize now" entry into the existing
    /// finalize screen. nil while loading / when nothing is pending /
    /// when the endpoint is unavailable (older Worker).
    public private(set) var pendingRePair: PendingRePairSnapshot?
    /// A takeover this phone's key started that `.com` still holds pending (webapp `keyfileTakeoverPending`, Android
    /// `TrustedDevicesViewModel.keyfileTakeover`): its card reopens the countdown, in place of the review and Replace
    /// cards. Needs the open account key; never prompts.
    public private(set) var keyfileTakeover: KeyfileSignIn.OwnTakeover?
    /// Seam: which pending re-pair is this phone's own takeover.
    var ownTakeover: @MainActor (String, PendingRePairSnapshot?) -> KeyfileSignIn.OwnTakeover? = { user, snap in
        guard let pending = snap?.pending, let umk = Keystore.sessionUMKIfCached() else { return nil }
        return KeyfileSignIn.ownTakeover(username: user, umk: SymmetricKey(data: umk), pending: pending,
                                         localPendingVersion: Keystore.pendingIrkRotationVersion())
    }

    private let screens: any ScreensClient
    private let server: any FlagshipServerClient
    /// Closure rather than a stored String so the VM picks up
    /// AppState.currentUser changes (e.g. after sign-out + sign-in)
    /// without a re-init.
    private let currentUsername: @MainActor () -> String?
    private let currentProfile: @MainActor () -> Profile?
    private let cacheNames: @MainActor (String, String?) -> Void
    private let now: () -> Int64
    private var directorySnapshot: AccountDirectoryResponse?
    /// On a 0.5 credential profile (Q01 P15): the directory read and written as credential commands; nil otherwise.
    private let credentialDirectory: @MainActor (_ reason: String) -> CredentialDirectory?
    /// Whether reading the credential's sub-roots needs no prompt now.
    private let credentialRootsOpen: @MainActor () -> Bool
    private var profileRevision: Int64 = 0
    /// Keeps the credential's chain after a published `change` (the phone's store; a no-op in tests).
    private let persistChain: @MainActor (CredentialChainRecord) -> Void

    public init(
        client: any ScreensClient,
        server: any FlagshipServerClient,
        username: @MainActor @escaping () -> String?,
        profile: @MainActor @escaping () -> Profile? = { nil },
        cacheNames: @MainActor @escaping (String, String?) -> Void = { _, _ in },
        credentialDirectory: (@MainActor (String) -> CredentialDirectory?)? = nil,
        credentialRootsOpen: @MainActor @escaping () -> Bool = { PhoneCredentialStore.shared.subRootsOpen },
        persistChain: @MainActor @escaping (CredentialChainRecord) -> Void = { try? PhoneCredentialStore.shared.saveChain($0) },
        now: @escaping () -> Int64 = { Int64(Date().timeIntervalSince1970 * 1000) }
    ) {
        self.persistChain = persistChain
        self.credentialDirectory = credentialDirectory ?? { reason in PhoneCredentialStore.shared.directory(reason: reason) }
        self.credentialRootsOpen = credentialRootsOpen
        self.screens = client
        self.server = server
        self.currentUsername = username
        self.currentProfile = profile
        self.cacheNames = cacheNames
        self.now = now
    }

    public func load() async {
        browserSessions = .loading
        trustedDevices = .loading
        trustedDevicesNeedUnlock = false
        do {
            let ss = try await screens.pairedSessionsList()
            // The box also lists the session this phone (and every other
            // device of the account) paired itself with: those belong under
            // Trusted devices, not Browser sessions.
            browserSessions = .loaded(ss.sessions.filter(\.isBrowserSession))
        } catch {
            browserSessions = .failed(UserErrorText.of(error))
        }
        await loadTrustedDevices()
        await loadAccountType()
    }

    /// v1.2 Phase 4 — read the account-type badge state. Non-fatal:
    /// failures leave the badge as nil and the Settings row falls
    /// back to the "Single-device" default copy.
    public func loadAccountType() async {
        guard let username = currentUsername(), !username.isEmpty else {
            accountType = nil
            return
        }
        do {
            let rec = try await server.getUsernameRecord(username: username)
            accountType = rec.accountType
        } catch {
            accountType = nil
        }
    }

    /// Refresh just the trusted-devices section. Used by pull-to-
    /// refresh + after a Disconnect/Replace settles to pick up the
    /// new ETag.
    public func loadTrustedDevices() async {
        trustedDevicesNeedUnlock = false
        guard let username = currentUsername(), !username.isEmpty else {
            trustedDevices = .loaded([])
            pendingRePair = nil
            return
        }
        if let dir = credentialDirectory(String(localized: "View trusted devices")) {
            await loadCredentialDevices(dir, username: username)
            return
        }
        guard let profile = currentProfile(), profile.deviceId.count == 32 else {
            trustedDevices = .failed(String(localized: "This device has no account-scoped identity."))
            return
        }
        // The names need the account key. Outside an unlocked session that is a Face ID prompt, which the
        // system refuses while the app is not frontmost (launch, return from the background, another prompt
        // up): wait for the owner instead of showing that refusal as a failure.
        if Keystore.sessionUMKIfCached() == nil, !Self.canPromptNow() {
            trustedDevicesNeedUnlock = true
            trustedDevices = .failed(Self.unlockToShowDevices)
            return
        }
        do {
            let umk = try await Keystore.currentUMK(reason: String(localized: "View trusted devices"))
            let umkData = umk.withUnsafeBytes { Data($0) }
            let deviceKey = try Keystore.accountDeviceSigningKey(
                umk: umkData,
                accountId: username,
                deviceId: profile.deviceId
            )
            let signerPubHex = HexUtil.encode(deviceKey.publicKey.rawRepresentation)
            let requestId = try AccountMetadata.generateDeviceId()
            let issuedAt = now()
            let path = "/api/accounts/\(username.lowercased())/directory"
            let canonical = AccountMetadata.canonicalDirectoryRequest(
                accountId: username,
                deviceId: profile.deviceId,
                signerPubHex: signerPubHex,
                method: "GET",
                path: path,
                requestId: requestId,
                issuedAt: issuedAt
            )
            let signature = try deviceKey.signature(for: canonical)
            let directory = try await server.accountDirectory(
                accountId: username,
                authorization: AccountDirectoryAuthorization(
                    deviceId: profile.deviceId,
                    signerPubHex: signerPubHex,
                    requestId: requestId,
                    issuedAt: issuedAt,
                    signatureHex: HexUtil.encode(Data(signature))
                )
            )
            directorySnapshot = directory
            let accountKey = try AccountMetadata.deriveAccountProfileKey(umk: umkData)
            let directoryKey = try AccountMetadata.deriveDeviceDirectoryKey(umk: umkData)
            let decryptedAccountName = directory.accountProfile.flatMap { record in
                try? AccountMetadata.decrypt(
                    ciphertext: .init(nonceHex: record.nonceHex, ciphertextHex: record.ciphertextHex),
                    keyBytes: accountKey,
                    coordinates: .init(
                        accountId: username,
                        recordType: .accountProfile,
                        revision: record.revision,
                        keyVersion: record.keyVersion
                    )
                )
            }
            accountDisplayName = decryptedAccountName

            let managedProfiles = Dictionary(uniqueKeysWithValues: directory.managedProfiles.map { ($0.deviceId, $0) })
            let grants = Dictionary(grouping: directory.grants, by: \.deviceId)
            let presentations = directory.devices.filter { $0.revokedAt == nil }.map { device in
                let managed = managedProfiles[device.deviceId]
                let deviceGrants = grants[device.deviceId] ?? []
                let scopeSet = deviceGrants.reduce(into: Set<String>()) { $0.formUnion($1.scopes) }
                return DirectoryDevice(
                    deviceId: device.deviceId,
                    displayName: AccountDeviceNames.displayName(
                        of: device, in: directory, accountId: username, directoryKey: directoryKey),
                    platformClass: device.platformClass,
                    supportCode: device.supportCode,
                    createdAt: device.createdAt,
                    lastSeenAt: device.lastSeenAt,
                    isCurrent: device.deviceId == profile.deviceId,
                    isAdministrator: scopeSet.contains("admin"),
                    isRestricted: !scopeSet.contains("view-directory"),
                    isManaged: managed != nil,
                    isLocked: managed?.locked == true
                )
            }
            trustedDevices = .loaded(presentations.sorted { $0.createdAt < $1.createdAt })
            cacheNames(decryptedAccountName ?? username, presentations.first(where: { $0.isCurrent })?.displayName)
        } catch Keystore.KeystoreError.keyNotFound {
            // A passwordless demo session holds no account keys, so there is
            // no directory to read — that is the expected state, not a failure.
            trustedDevices = .loaded([])
        } catch where Keystore.isPromptUnavailable(error) {
            trustedDevicesNeedUnlock = true
            trustedDevices = .failed(Self.unlockToShowDevices)
            return
        } catch {
            trustedDevices = .failed(UserErrorText.of(error))
        }
        await loadPendingRePair()
    }

    /// The credential's view (Q01 P15): the display name sealed under the directory key, and the verified head's
    /// credentials with their labels (the entry's own label first, else the one the credential keeps at `.com`).
    private func loadCredentialDevices(_ dir: CredentialDirectory, username: String) async {
        if !credentialRootsOpen(), !Self.canPromptNow() {
            trustedDevicesNeedUnlock = true
            trustedDevices = .failed(Self.unlockToShowDevices)
            return
        }
        do {
            let profile = try await dir.readDisplayName()
            profileRevision = profile.revision
            accountDisplayName = profile.displayName
            let devices = await dir.devices().map { d in
                DirectoryDevice(deviceId: d.credId, displayName: d.displayName ?? EnrolText.kind(d.kind), platformClass: d.kind,
                                supportCode: "", createdAt: 0, lastSeenAt: 0, isCurrent: d.isCurrent,
                                isAdministrator: d.permissions.contains("admin"), isRestricted: !d.permissions.contains("use:directory"),
                                isManaged: d.managed, isLocked: false, kind: d.kind, custody: d.custody, permissions: d.permissions,
                                isCredential: true, personLevel: d.personLevel)
            }
            trustedDevices = .loaded(devices.sorted { $0.isCurrent && !$1.isCurrent })
            cacheNames(profile.displayName ?? username, devices.first(where: { $0.isCurrent })?.displayName)
        } catch where Keystore.isPromptUnavailable(error) {
            trustedDevicesNeedUnlock = true
            trustedDevices = .failed(Self.unlockToShowDevices)
        } catch {
            trustedDevices = .failed(HumanError.humanize(error))
        }
    }

    /// M4 — read the pending re-pair snapshot. Best-effort: a network /
    /// decode failure (or an older Worker, surfaced as `unavailable`)
    /// just leaves the banner hidden rather than erroring the whole
    /// section. Mirrors the webapp's try/catch-to-null.
    public func loadPendingRePair() async {
        guard let username = currentUsername(), !username.isEmpty else {
            pendingRePair = nil
            keyfileTakeover = nil
            return
        }
        do {
            pendingRePair = try await server.fetchPendingRePair(username: username)
        } catch {
            pendingRePair = nil
        }
        keyfileTakeover = ownTakeover(username, pendingRePair)
    }

    /// What a rejection of a pending recovery came to.
    public enum RecoveryVetoOutcome: Equatable, Sendable {
        case rejected
        /// It was already cancelled or finished; nothing to do.
        case alreadyOver
        case failed(String)
    }

    /// N04: an active admin rejects the pending recovery. Asks for the device's biometric
    /// (the admin root), signs the exact attempt and posts it. The caller shows the
    /// confirmation first; this is only the signing step.
    public func vetoPendingRecovery(
        adminRootKey: (String) async throws -> Curve25519.Signing.PrivateKey = { reason in
            try await Keystore.adminSigningKey(reason: reason)
        }
    ) async -> RecoveryVetoOutcome {
        guard let username = currentUsername(), !username.isEmpty,
              let pending = pendingRePair?.pending, pending.objectedAt == nil else { return .alreadyOver }
        do {
            let key = try await adminRootKey(String(localized: "Reject the account recovery"))
            let vetoerPub = key.publicKey.rawRepresentation.map { String(format: "%02x", $0) }.joined()
            let veto = RePairVeto(
                username: username, newIrkPubHex: pending.newIrkPub, initiatedAt: pending.initiatedAt,
                completesAt: pending.completesAt, vetoerPubHex: vetoerPub, issuedAt: now())
            let sig = try veto.sign(with: key).map { String(format: "%02x", $0) }.joined()
            try await server.vetoRePair(
                username: username,
                body: RePairVetoRequest(
                    request: .init(username: username, newIrkPub: pending.newIrkPub, initiatedAt: pending.initiatedAt,
                                   completesAt: pending.completesAt, vetoerPub: vetoerPub, issuedAt: veto.issuedAt),
                    signature: sig))
            await loadPendingRePair()
            return .rejected
        } catch ScreensClientError.http(let status, _) where status == 409 {
            await loadPendingRePair()
            return .alreadyOver
        } catch {
            return .failed(UserErrorText.of(error))
        }
    }

    public func revoke(_ session: PairedSessionSummary) async {
        do {
            try await screens.revokePairedSession(tokenPrefix: session.tokenPrefix)
            if case .loaded(var sessions) = browserSessions {
                sessions.removeAll { $0.tokenPrefix == session.tokenPrefix }
                browserSessions = .loaded(sessions)
            }
        } catch {
            // ignore — UI shows the unchanged list until next refresh
        }
    }

    /// "Remove from account" (pq-suites §33.1, Q01 P28): an admin-signed `change` without the credential. `.com` then
    /// drops its push tokens and name, the servers rotate their start-up keys from the new state, and a device that
    /// held the account key leaves `rotationOffer` set (O-1). Returns nil once removed, else the sentence to show; a
    /// declined unlock shows nothing ("").
    @discardableResult
    public func removeFromAccount(_ device: DirectoryDevice) async -> String? {
        rotationOffer = nil
        guard !device.isCurrent else { return UserErrorText.refused }
        return await editCredential(.revoke(credId: device.deviceId), reason: String(localized: "Remove a device from your account")) { report in
            if let r = report?.rotation, r == "required" || r == "recommended" { self.rotationOffer = r }
        }
    }

    /// "Remove this device from account" (§28.3 self-removal, P28 follow-up): this device signs the `change` that removes
    /// its own credential, admin or not, before its keys are wiped. Nil once removed, else the sentence (the last admin
    /// device is refused: `no-admin-left`).
    @discardableResult
    public func removeThisDeviceFromAccount() async -> String? {
        await editCredential(.removeSelf, reason: String(localized: "Remove this device from your account"))
    }

    /// "Edit permissions": narrows (or, from an admin phone, changes within the kind's limits) what a credential may
    /// do, as one `change`. Nil once saved, else the sentence.
    @discardableResult
    public func setPermissions(_ device: DirectoryDevice, keep: [String]) async -> String? {
        await editCredential(.permissions(credId: device.deviceId, keep: keep), reason: String(localized: "Change what a device can do"))
    }

    private func editCredential(_ request: CredentialDirectory.EditRequest, reason: String, then: (Revocation.Report?) -> Void = { _ in }) async -> String? {
        guard let dir = credentialDirectory(reason) else { return UserErrorText.refused }
        do {
            let persist = persistChain
            let out = try await dir.edit(request, persist: { record in await MainActor.run { persist(record) } })
            then(out.report)
            await loadTrustedDevices()
            return nil
        } catch {
            if BiometricGate.GateError.from(error).isSilent || Keystore.isPromptUnavailable(error) { return "" }
            return Self.editFailure(error)
        }
    }

    /// The sentence for a refused credential edit.
    static func editFailure(_ error: Error) -> String {
        let code = (error as? Revocation.Failure)?.code ?? (error as? CredentialSessionError)?.code ?? (error as? AuthStateClient.Refused)?.code
        switch code {
        case "no-admin-left": return String(localized: "This is the last admin device. Add another admin device first. Nothing was changed.")
        case "needs-admin-device", "permission-denied": return String(localized: "Only an admin device of this account can change other devices.")
        case "signer-unknown", "auth-state-conflict": return String(localized: "The device list changed meanwhile. Nothing was changed. Try again.")
        case "auth-state-stale": return String(localized: "Waiting for the latest account state. Check your connection and try again.")
        default: return UserErrorText.of(error, fallback: String(localized: "Check your connection and try again."))
        }
    }

    @discardableResult
    public func renameAccount(_ displayName: String) async -> Bool {
        if let dir = credentialDirectory(String(localized: "Rename this account")) {
            do {
                profileRevision = try await dir.writeDisplayName(displayName, revision: profileRevision)
                accountDisplayName = displayName
                await loadTrustedDevices()
                return true
            } catch { return false }
        }
        guard let username = currentUsername(), let snapshot = directorySnapshot else { return false }
        let expected = snapshot.accountProfile?.revision ?? 0
        let revision = expected + 1
        let path = "/api/accounts/\(username.lowercased())/profile"
        do {
            let context = try await directoryContext(method: "PUT", path: path, reason: String(localized: "Rename this account"))
            let admin = try await Keystore.adminSigningKey(reason: String(localized: "Rename this account"))
            let signerPub = HexUtil.encode(admin.publicKey.rawRepresentation)
            let ciphertext = try AccountMetadata.encrypt(
                displayName: displayName,
                keyBytes: AccountMetadata.deriveAccountProfileKey(umk: context.umk),
                coordinates: .init(accountId: username, recordType: .accountProfile, revision: revision, keyVersion: 1)
            )
            let issuedAt = now()
            let signature = try admin.signature(for: AccountMetadata.canonicalAccountProfile(
                accountId: username, revision: revision, keyVersion: 1,
                ciphertext: ciphertext, issuedAt: issuedAt, signerPubHex: signerPub
            ))
            try await server.putAccountProfile(
                accountId: username,
                authorization: context.authorization,
                body: .init(profile: .init(
                    accountId: username, revision: revision, keyVersion: 1,
                    nonceHex: ciphertext.nonceHex, ciphertextHex: ciphertext.ciphertextHex,
                    issuedAt: issuedAt, signerPubHex: signerPub,
                    signatureHex: HexUtil.encode(Data(signature))
                ), expectedRevision: expected)
            )
            await loadTrustedDevices()
            return true
        } catch { return false }
    }

    @discardableResult
    public func renameCurrentDevice(_ displayName: String) async -> Bool {
        if let dir = credentialDirectory(String(localized: "Rename this device")) {
            do {
                try await dir.writeOwnDeviceLabel(displayName)
                await loadTrustedDevices()
                return true
            } catch { return false }
        }
        guard let username = currentUsername(), let profile = currentProfile(), let snapshot = directorySnapshot else { return false }
        let expected = snapshot.selfProfiles.first(where: { $0.deviceId == profile.deviceId })?.revision ?? 0
        let revision = expected + 1
        let path = "/api/accounts/\(username.lowercased())/devices/\(profile.deviceId)/profile"
        do {
            let context = try await directoryContext(method: "PUT", path: path, reason: String(localized: "Rename this device"))
            let deviceKey = try Keystore.accountDeviceSigningKey(umk: context.umk, accountId: username, deviceId: profile.deviceId)
            let signerPub = HexUtil.encode(deviceKey.publicKey.rawRepresentation)
            let ciphertext = try AccountMetadata.encrypt(
                displayName: displayName,
                keyBytes: AccountMetadata.deriveDeviceDirectoryKey(umk: context.umk),
                coordinates: .init(accountId: username, deviceId: profile.deviceId, recordType: .deviceSelfProfile, revision: revision, keyVersion: 1)
            )
            let issuedAt = now()
            let signature = try deviceKey.signature(for: AccountMetadata.canonicalDeviceSelfProfile(
                accountId: username, deviceId: profile.deviceId, revision: revision, keyVersion: 1,
                ciphertext: ciphertext, issuedAt: issuedAt, signerPubHex: signerPub
            ))
            try await server.putDeviceSelfProfile(
                accountId: username, deviceId: profile.deviceId,
                authorization: context.authorization,
                body: .init(profile: .init(
                    accountId: username, deviceId: profile.deviceId, revision: revision, keyVersion: 1,
                    nonceHex: ciphertext.nonceHex, ciphertextHex: ciphertext.ciphertextHex,
                    issuedAt: issuedAt, signerPubHex: signerPub,
                    signatureHex: HexUtil.encode(Data(signature))
                ), expectedRevision: expected)
            )
            await loadTrustedDevices()
            return true
        } catch { return false }
    }

    /// The managed name: the entry's own label in the state, written by an admin in a `change` (§28.1.1); it wins over
    /// the device's own name. `locked` is gone with the legacy managed profiles.
    @discardableResult
    public func setManagedName(for deviceId: String, displayName: String) async -> Bool {
        await editCredential(.label(credId: deviceId, name: displayName), reason: String(localized: "Manage this device name")) == nil
    }

    @discardableResult
    public func removeManagedName(for deviceId: String) async -> Bool {
        await editCredential(.label(credId: deviceId, name: nil), reason: String(localized: "Remove the managed device name")) == nil
    }

    private func directoryContext(method: String, path: String, reason: String) async throws -> (umk: Data, authorization: AccountDirectoryAuthorization) {
        guard let username = currentUsername(), let profile = currentProfile() else { throw Keystore.KeystoreError.keyNotFound }
        let umkKey = try await Keystore.currentUMK(reason: reason)
        let umk = umkKey.withUnsafeBytes { Data($0) }
        let deviceKey = try Keystore.accountDeviceSigningKey(umk: umk, accountId: username, deviceId: profile.deviceId)
        let signerPub = HexUtil.encode(deviceKey.publicKey.rawRepresentation)
        let requestId = try AccountMetadata.generateDeviceId()
        let issuedAt = now()
        let signature = try deviceKey.signature(for: AccountMetadata.canonicalDirectoryRequest(
            accountId: username, deviceId: profile.deviceId, signerPubHex: signerPub,
            method: method, path: path, requestId: requestId, issuedAt: issuedAt
        ))
        return (umk, AccountDirectoryAuthorization(
            deviceId: profile.deviceId, signerPubHex: signerPub, requestId: requestId,
            issuedAt: issuedAt, signatureHex: HexUtil.encode(Data(signature))
        ))
    }

    // Legacy alias — older call sites read .controlDevices. Kept so
    // SettingsScreen + tests build until B5's renames land.
    public var controlDevices: LoadingState<[PairedSessionSummary]> { browserSessions }
}
