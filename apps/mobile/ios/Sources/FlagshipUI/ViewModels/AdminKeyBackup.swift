import Foundation
import Observation
import CryptoKit
import Flagship
import FlagshipAPI
import FlagshipCore

/// What this device knows about the admin key's copy in cloud recovery (docs/account-key-rotation.md "Admin key in
/// cloud recovery"): a recovery whose record holds the admin key but couldn't put it on this device
/// (`restoreNeeded`), and a setup that backed up the account key but not the admin key (`backupMissing`). Kept per
/// account on this device; both clear once fixed. Never silent: Account security and Home show them.
public struct AdminKeyBackupState: Sendable {
    public var defaults: @Sendable () -> UserDefaults

    public init(defaults: @escaping @Sendable () -> UserDefaults = { .standard }) {
        self.defaults = defaults
    }

    public static let shared = AdminKeyBackupState()

    private func key(_ kind: String, _ username: String) -> String { "flagship.admin-key-\(kind).\(username.lowercased())" }

    public func restoreNeeded(_ username: String) -> Bool { defaults().bool(forKey: key("restore", username)) }
    public func setRestoreNeeded(_ username: String, _ on: Bool) { defaults().set(on, forKey: key("restore", username)) }
    public func backupMissing(_ username: String) -> Bool { defaults().bool(forKey: key("backup", username)) }
    public func setBackupMissing(_ username: String, _ on: Bool) { defaults().set(on, forKey: key("backup", username)) }

    /// What to show for `username` on a device that does (or doesn't) hold the admin key now.
    public func notice(_ username: String, holdsAdminKey: Bool) -> AdminKeyBackupNotice? {
        if !holdsAdminKey, restoreNeeded(username) { return .restore }
        if holdsAdminKey, backupMissing(username) { return .backUp }
        return nil
    }
}

public enum AdminKeyBackupNotice: Equatable, Sendable {
    /// Cloud recovery holds the admin key but this device doesn't: "Restore admin key from cloud recovery".
    case restore
    /// This device holds the admin key but cloud recovery doesn't: "Back up admin key".
    case backUp

    public var title: String {
        switch self {
        case .restore: return String(localized: "Your admin key wasn't restored")
        case .backUp: return String(localized: "Your admin key isn't backed up")
        }
    }

    public var detail: String {
        switch self {
        case .restore:
            return String(localized: "Your account is back, but this device couldn't take your admin key from cloud recovery. Until it does, it can't add devices or servers or change admin settings.")
        case .backUp:
            return String(localized: "Cloud recovery holds your account key but not your admin key. If you lose this device, recovery can't make another one an admin.")
        }
    }

    public var action: String {
        switch self {
        case .restore: return String(localized: "Restore admin key from cloud recovery")
        case .backUp: return String(localized: "Back up admin key")
        }
    }
}

/// Takes the admin key back from cloud recovery onto this device: the recovery passphrase, the existing passkey (one
/// sheet, the gated fetch), then the unlock that seals the key here. Never registers a new passkey. The key must be
/// the account's current admin key (`.com` pins it), or nothing is stored.
public struct AdminRootRestore: Sendable {
    public enum RestoreError: Error, LocalizedError, Equatable {
        case wrongPassphrase
        case noAdminKeyInBackup
        case heldBack
        case staleAdminKey

        public var errorDescription: String? {
            switch self {
            case .wrongPassphrase: return String(localized: "That passphrase didn't match.")
            case .noAdminKeyInBackup: return String(localized: "Your cloud recovery doesn't hold an admin key.")
            case .heldBack: return String(localized: "Your admin key comes back after the waiting period. Trusted devices shows when.")
            case .staleAdminKey: return String(localized: "Your cloud recovery holds an older admin key. Ask another admin device to add this device as an admin.")
            }
        }
    }

    private let client: any FlagshipServerClient
    private let webAuthn: any WebAuthnProvider
    private let importRoot: @Sendable (Data) async throws -> String

    public init(client: any FlagshipServerClient, webAuthn: any WebAuthnProvider,
                importRoot: @escaping @Sendable (Data) async throws -> String = { seed in
                    try await Keystore.importAdminRoot(seed: seed, reason: String(localized: "Restore your admin key"))
                }) {
        self.client = client
        self.webAuthn = webAuthn
        self.importRoot = importRoot
    }

    /// `totpCode`: the admin's authenticator code, needed while the code check is on.
    public func run(username: String, passphrase: String, totpCode: String? = nil) async throws {
        let u = username.lowercased()
        let state = try await RecoveryGatedFetch.state(client: client, username: u, totpCode: totpCode)
        let secrets = try RecoveryDerivation.derivePassphraseSecrets(passphrase, u)
        let gated = try await RecoveryGatedFetch.run(client: client, webAuthn: webAuthn, username: u, secrets: secrets,
                                                     totpCode: totpCode, knownState: state)
        // A wrong passphrase selects another PRF salt: the account key's own wrap fails to open (`.com`
        // holds nothing that could tell).
        do {
            _ = try Recovery.unwrap(wrappedUmkBase64: gated.fetched.wrappedUmk, prfSecret: gated.prfSecret)
        } catch {
            throw RestoreError.wrongPassphrase
        }
        if gated.fetched.adminRootHeldBack == true { throw RestoreError.heldBack }
        guard let wrapped = gated.fetched.wrappedAdminRoot else { throw RestoreError.noAdminKeyInBackup }
        let seed = try AdminRootEscrow.unwrapFromEscrow(base64: wrapped, prfSecret: gated.prfSecret)
        let pub = HexUtil.encode(try Curve25519.Signing.PrivateKey(rawRepresentation: seed).publicKey.rawRepresentation)
        if let pinned = try? await client.pinnedAdminRoot(username: u), !pinned.isEmpty, pinned != "none",
           pinned.lowercased() != pub {
            throw RestoreError.staleAdminKey
        }
        _ = try await importRoot(seed)
    }
}

/// Account security's admin-key-in-cloud-recovery card: restore it here, or back it up, with the recovery
/// passphrase and the existing passkey.
@Observable
@MainActor
public final class AdminKeyBackupViewModel {
    public enum Phase: Equatable, Sendable { case idle, working, done, failed(String) }

    public private(set) var phase: Phase = .idle
    public private(set) var notice: AdminKeyBackupNotice?

    private let username: () -> String?
    private let holdsAdminKey: () -> Bool
    private let state: AdminKeyBackupState
    /// (username, passphrase, authenticator code or nil).
    private let restore: (String, String, String?) async throws -> Void
    private let backUp: (String, String, String?) async throws -> Void
    /// The last run stopped for the admin's authenticator code (missing or wrong): the card shows the code field.
    public private(set) var needsRecoveryCode = false

    public init(username: @escaping () -> String?, holdsAdminKey: @escaping () -> Bool = { Keystore.hasAdminRoot },
                state: AdminKeyBackupState = .shared,
                restore: @escaping (String, String, String?) async throws -> Void,
                backUp: @escaping (String, String, String?) async throws -> Void) {
        self.username = username
        self.holdsAdminKey = holdsAdminKey
        self.state = state
        self.restore = restore
        self.backUp = backUp
        refresh()
    }

    public static func live(server: any FlagshipServerClient, username: @escaping () -> String?) -> AdminKeyBackupViewModel {
        AdminKeyBackupViewModel(
            username: username,
            restore: { u, p, code in try await AdminRootRestore(client: server, webAuthn: PlatformWebAuthnProvider()).run(username: u, passphrase: p, totpCode: code) },
            backUp: { u, p, code in try await AdminRootReEscrow(client: server, webAuthn: PlatformWebAuthnProvider()).run(username: u, passphrase: p, totpCode: code) }
        )
    }

    public func refresh() {
        guard let u = username(), !u.isEmpty else { notice = nil; return }
        notice = state.notice(u, holdsAdminKey: holdsAdminKey())
    }

    public func run(passphrase: String, totpCode: String? = nil) async {
        guard let u = username(), !u.isEmpty, let notice else { return }
        phase = .working
        do {
            switch notice {
            case .restore:
                try await restore(u, passphrase, totpCode)
                state.setRestoreNeeded(u, false)
            case .backUp:
                try await backUp(u, passphrase, totpCode)
                state.setBackupMissing(u, false)
            }
            needsRecoveryCode = false
            phase = .done
        } catch {
            if RecoveryGatedFetch.needsCode(error) { needsRecoveryCode = true }
            phase = .failed(RecoveryGatedFetch.refusalSentence(error) ?? UserErrorText.of(error))
        }
        refresh()
    }
}
