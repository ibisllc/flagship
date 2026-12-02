import Foundation
import Observation
import CryptoKit
import Flagship
import FlagshipAPI
import FlagshipCore

/// Drives "Import backup file": sign this device in to an account with its `.flagshipkey` backup (webapp
/// views/recovery.js runKeyfileImport, Android KeyfileImportViewModel):
///
///   1. The host hands us the picked file's text + the user's passphrase.
///   2. `Keyfile.unwrapAccount` decrypts the UMK seed (argon2id + AES-256-GCM) and, in a v2 file, the admin root
///      and the servers.
///   3. Find the key the account holds now (IrkLineage: any client's derivation, any version). A file that holds
///      it signs this device in at once, as one more device of the account: no re-pair, no wait, nothing changes
///      for the other devices (docs/multi-device.md "A recovered device"; the device settle at unlock registers it,
///      and `.com` tells the other devices). A file that doesn't is refused; nothing is stored or sent.
///   4. The file's admin root is kept only when it is the account's (the one `.com` serves, and this device's pin
///      if it has one); otherwise it is dropped, and a screen says so before the app opens.
///
/// A takeover an older build started from a key file is finished or cancelled from Trusted devices
/// (KeyfileTakeoverViewModel).
@MainActor
@Observable
public final class KeyfileImportViewModel {
    public enum Phase: Equatable, Sendable {
        case idle
        case working
        /// Signed in, but the file's admin root isn't the account's, so it was not kept: said before the app opens.
        case adminRootNotKept(username: String)
        /// Signed in: the host flips AppState to paired on this.
        case finalized(username: String)
        case failed(String)
    }

    public private(set) var phase: Phase = .idle
    public var passphrase: String = ""

    private let server: any FlagshipServerClient
    /// Seam so tests can assert the imported UMK is installed without
    /// piercing the Secure Enclave. Defaults to the real Keystore write.
    private let installUMK: @MainActor (SymmetricKey, String) async throws -> Void

    public init(
        server: any FlagshipServerClient,
        installUMK: @escaping @MainActor (SymmetricKey, String) async throws -> Void = { seed, reason in
            try await Keystore.installUMK(seed, reason: reason)
        }
    ) {
        self.server = server
        self.installUMK = installUMK
    }

    /// Seam for tests: put the admin root seed into this device's keychain.
    var installAdminRoot: @MainActor (Data) async throws -> Void = { seed in
        _ = try await Keystore.importAdminRoot(seed: seed)
    }
    /// Seam: make the found registered key the current IRK (the real Keystore by default).
    var adoptIrk: @MainActor (IrkLineage.Key) throws -> Void = { try Keystore.adoptRegisteredIrk($0) }
    /// Seam: the admin root this device pins for the active profile, and pinning one.
    var adminRootPin: @MainActor () -> String? = { Keystore.accountKeyAdminRootPin() }
    var pinAdminRoot: @MainActor (String) -> Void = { Keystore.setAccountKeyAdminRootPin($0) }
    /// Seam: whether this device already holds an admin root (kept as it is).
    var holdsAdminRoot: @MainActor () -> Bool = { Keystore.hasAdminRoot }

    public var canImport: Bool {
        !passphrase.isEmpty
    }

    /// Unwrap the keyfile and, when it holds the account's current key, sign this device in. `fileText` is the raw
    /// `.flagshipkey` contents the host read from the picked file.
    public func importBackup(fileText: String) async {
        guard canImport else {
            phase = .failed(String(localized: "Enter the passphrase for this backup file."))
            return
        }
        phase = .working

        // 1 — Decrypt the keyfile.
        let account: Keyfile.Account
        do {
            account = try Keyfile.unwrapAccount(fileText: fileText, passphrase: passphrase)
        } catch let e as Keyfile.KeyfileError {
            phase = .failed(humanizedKeyfileError(e))
            return
        } catch {
            phase = .failed(String(localized: "This isn't a Flagship key file."))
            return
        }
        let seed = account.umkSeed
        let username = account.meta.username

        // 2 — Which key does the account hold now, and which admin root does it pin? Only keys derived from the
        // file's own seed are tried; no match means the file isn't this account's current key, and nothing is sent
        // or installed.
        let registered: IrkLineage.Key
        let accountAdminRoot: String?
        do {
            if let pub = try await server.registeredIrkPub(username: username), pub.count == 64 {
                guard let k = IrkLineage.findRegistered(umk: seed, registeredPubHex: pub) else {
                    phase = .failed(String(localized: "This key file doesn't open \(username) any more. It belongs to another account, or the account's key was replaced after the file was made."))
                    return
                }
                registered = k
            } else {
                // This client can't tell (a test harness): the lineage installUMK starts.
                registered = try IrkLineage.key(umk: seed, scheme: IrkLineage.own, version: 1)
            }
            accountAdminRoot = account.adminRootSeed == nil ? nil : try await server.pinnedAdminRoot(username: username)
        } catch ScreensClientError.http(let status, _) where status == 404 {
            phase = .failed(String(localized: "There is no account named \(username). Check that this is the right key file."))
            return
        } catch {
            phase = .failed(RateLimitedRefusal.from(error)?.message
                            ?? String(localized: "Couldn't reach Flagship to check this key file. Nothing was changed on this device. Check your connection and try again."))
            return
        }

        // 3 — Install into THIS account's slot (an imported second account never clobbers another profile) and
        // sign with the key the account holds, whichever client made it.
        Keystore.setActiveProfile(username)
        do {
            try await installUMK(seed, String(localized: "Bring this device into your Flagship account"))
            try adoptIrk(registered)
        } catch {
            phase = .failed(String(localized: "Couldn't install your account key. \(HumanError.humanize(error))"))
            return
        }
        // A v2 file also carries the servers (docs/data-sovereignty.md 4.11): put them back so this device can
        // reach and save its servers even with `.com` gone.
        KeyfileAccountServers.restore(account.servers)

        // 4 — The admin root, only when it is the account's.
        if account.adminRootSeed != nil {
            let root = KeyfileSignIn.matchingAdminRoot(seed: account.adminRootSeed, accountAdminRootPub: accountAdminRoot,
                                                       localPin: adminRootPin())
            guard let root else {
                phase = .adminRootNotKept(username: username)
                return
            }
            if !holdsAdminRoot() {
                do {
                    try await installAdminRoot(root.seed)
                } catch {
                    phase = .adminRootNotKept(username: username)
                    return
                }
            }
            pinAdminRoot(root.pubHex)
        }
        phase = .finalized(username: username)
    }

    /// After `.adminRootNotKept` was read: open the account.
    public func continueAfterNotice() {
        guard case .adminRootNotKept(let username) = phase else { return }
        phase = .finalized(username: username)
    }

    public func reset() {
        phase = .idle
    }

    private func humanizedKeyfileError(_ e: Keyfile.KeyfileError) -> String {
        switch e {
        case .badPassphrase: return String(localized: "That passphrase didn't open the file.")
        case .malformed:     return String(localized: "This isn't a Flagship key file.")
        case .version:       return String(localized: "This backup was made by a newer version of Flagship. Update the app and try again.")
        }
    }
}
