import Foundation
import Observation
import CryptoKit
import Flagship
import FlagshipAPI
import FlagshipCore

/// Drives "Import backup file" — bring this device into an account using
/// its `.flagshipkey` backup. The flow mirrors the credentialed takeover
/// in `RealAccountLoginViewModel`, swapping the WebAuthn-PRF unwrap for a
/// passphrase-decrypt of the keyfile:
///
///   1. The host hands us the picked file's text + the user's passphrase.
///   2. `Keyfile.unwrap` decrypts the UMK seed (argon2id + AES-256-GCM).
///   3. Point the Keystore at this account's slot + `installUMK`.
///   4. Initiate the takeover re-pair, ROTATING the IRK (old = the
///      registered key, new = a fresh rotated device key — the re-pair
///      handler rejects old==new), then complete it. On `.finalized` the
///      host flips AppState.
///
/// Errors map to the approved copy: wrong passphrase → "That passphrase
/// didn't open the file."; not a keyfile → "This isn't a Flagship key
/// file."
@MainActor
@Observable
public final class KeyfileImportViewModel {
    public enum Phase: Equatable, Sendable {
        case idle
        case working
        /// Re-pair initiated — the takeover grace is running server-side.
        case completed(username: String, completesAt: Int64)
        /// Re-pair complete — the host flips AppState to paired on this.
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

    private func restoreAccount(_ a: Keyfile.Account) async {
        KeyfileAccountServers.restore(a.servers)
        guard let admin = a.adminRootSeed, !Keystore.hasAdminRoot else { return }
        try? await installAdminRoot(admin)
    }

    public var canImport: Bool {
        !passphrase.isEmpty
    }

    /// Unwrap the keyfile, install the UMK, and initiate the takeover
    /// re-pair. `fileText` is the raw `.flagshipkey` contents the host
    /// read from the picked file.
    public func importBackup(fileText: String) async {
        guard canImport else {
            phase = .failed(String(localized: "Enter the passphrase for this backup file."))
            return
        }
        phase = .working

        // 1 — Decrypt the keyfile.
        let seed: SymmetricKey
        let meta: Keyfile.Meta
        let account: Keyfile.Account
        do {
            account = try Keyfile.unwrapAccount(fileText: fileText, passphrase: passphrase)
            (seed, meta) = (account.umkSeed, account.meta)
        } catch let e as Keyfile.KeyfileError {
            phase = .failed(humanizedKeyfileError(e))
            return
        } catch {
            phase = .failed(String(localized: "This isn't a Flagship key file."))
            return
        }

        let username = meta.username

        // 2 — Which key does the account hold now? An account made on the
        // webapp or Android (or re-paired anywhere) does not hold this app's
        // v1, so `.com` would refuse "oldIrkPub does not match the current
        // registered IRK". Only keys derived from the file's own seed are
        // tried; no match means the file isn't this account's current key,
        // and nothing is sent or installed.
        let registered: IrkLineage.Key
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
        } catch ScreensClientError.http(let status, _) where status == 404 {
            phase = .failed(String(localized: "There is no account named \(username). Check that this is the right key file."))
            return
        } catch {
            phase = .failed(String(localized: "Couldn't reach Flagship to check this key file. Nothing was changed on this device. Check your connection and try again."))
            return
        }

        // 3 — Initiate the takeover re-pair on the seed in memory: NEW = this
        // app's scheme one version past the registered key (the .com handler
        // rejects new == current), OLD = the registered key, which signs the
        // same bytes as the credential. The key is installed only once `.com`
        // accepted, so a refusal leaves this device as it was.
        let newVersion = IrkLineage.nextVersion(after: registered)
        do {
            let resp = try await initiateTakeoverRePair(username: username, seed: seed, registered: registered, newVersion: newVersion)
            // 4 — Accepted: install the recovered UMK into THIS account's slot
            // (a second imported cloud never clobbers another profile; this
            // resets the lineage to v1) and stage the rotation the completion
            // finalizes.
            Keystore.setActiveProfile(username)
            do {
                try await installUMK(seed, String(localized: "Bring this device into your Flagship account"))
            } catch {
                phase = .failed(String(localized: "Couldn't install your account key. \(HumanError.humanize(error))"))
                return
            }
            try? Keystore.setPendingIrkRotationVersion(newVersion)
            // A v2 file also carries the admin key and the servers (docs/data-sovereignty.md 4.11):
            // put them back so this device can reach and save its servers even with `.com` gone.
            await restoreAccount(account)
            phase = .completed(username: username, completesAt: resp.completesAt)
        } catch let e where RePairRefusalText.refusal(e) != nil {
            phase = .failed(RePairRefusalText.refusal(e)!)
        } catch ScreensClientError.http(let status, let message) where status == 401 && message.contains("totpProof") {
            // #52 — the account has a second factor enrolled, which the
            // cloud now requires at initiate even for single-device
            // accounts. The keyfile sheet has no second-factor field
            // (yet); route the user to the sign-in flow, which prompts
            // for it.
            phase = .failed(String(localized: "This account has a second factor enrolled. Choose \"Connect to an existing account\" and sign in with your account name — it will ask for your authenticator or recovery code."))
        } catch ScreensClientError.http(let status, _) where status != 429 {
            phase = .failed(String(localized: "Flagship didn't accept this key file for \(username). Nothing was changed on this device. Try again in a few minutes."))
        } catch {
            phase = .failed(String(localized: "Couldn't start bringing this device in. \(HumanError.humanize(error))"))
        }
    }

    /// Finalize the takeover once its grace has elapsed. Signed by the
    /// rotated key the pending row installs (`.com` refuses an unsigned
    /// finalization); otherwise an idempotent CAS-swap. 404 == already
    /// swapped (success); 425 == too early (stay in grace); 403/409 ==
    /// objected (cancelled).
    public func completeTakeover() async {
        guard case .completed(let username, let completesAt) = phase else { return }
        phase = .working
        do {
            let body = try await signedCompleteBody(username: username)
            _ = try await server.completeRePair(username: username, body: body)
            finalizeRotation()
            phase = .finalized(username: username)
        } catch ScreensClientError.http(let status, _) where status == 404 {
            // Already swapped server-side — the rotation took; persist it.
            finalizeRotation()
            phase = .finalized(username: username)
        } catch ScreensClientError.http(let status, _) where status == 425 {
            phase = .completed(username: username, completesAt: completesAt)
        } catch ScreensClientError.http(let status, _) where status == 403 || status == 409 {
            phase = .failed(String(localized: "This was cancelled. If it's still you, try again."))
        } catch ScreensClientError.http(let status, _) where status == 410 {
            // #52 — completion window elapsed; the cloud swept the row.
            phase = .failed(String(localized: "This expired before it was completed. Start again."))
        } catch {
            phase = .failed(String(localized: "Couldn't finish bringing this device in. \(HumanError.humanize(error))"))
        }
    }

    /// The re-pair ROTATED the IRK to the staged version; once the swap has
    /// landed server-side, promote it locally so subsequent signing (push,
    /// orders, …) uses the rotated device key — mirrors ReplaceDeviceViewModel
    /// + Android's finishTakeover. Best-effort: the swap already succeeded.
    /// Build the `RePairComplete` envelope for the staged rotation. The
    /// signing key is the PENDING version — the one the swap installs —
    /// not the version this device is still signing everything else
    /// with.
    private func signedCompleteBody(username: String) async throws -> RePairCompleteRequest {
        let version = Keystore.pendingIrkRotationVersion() ?? Keystore.currentIrkVersion()
        let key = try await Keystore.deriveIRK(reason: String(localized: "Finish bringing this device in"), version: version)
        let pubHex = HexUtil.encode(key.publicKey.rawRepresentation)
        let issuedAt = Int64(Date().timeIntervalSince1970 * 1000)
        let canonical = RePairComplete.canonicalBytes(
            username: username,
            newIrkPubHex: pubHex,
            issuedAt: issuedAt
        )
        let signature = try key.signature(for: canonical)
        return RePairCompleteRequest(
            request: .init(username: username, newIrkPub: pubHex, issuedAt: issuedAt),
            signature: HexUtil.encode(signature)
        )
    }

    private func finalizeRotation() {
        guard let pending = Keystore.pendingIrkRotationVersion() else { return }
        try? Keystore.setCurrentIrkVersion(pending)
        try? Keystore.setPendingIrkRotationVersion(nil)
    }

    private func initiateTakeoverRePair(
        username: String, seed: SymmetricKey, registered: IrkLineage.Key, newVersion: Int
    ) async throws -> RePairInitiateResponse {
        // ROTATE the IRK: OLD = the registered key, NEW = this app's scheme at
        // the next version, both from the file's seed in memory. The new
        // version is persisted only after a successful complete, exactly like
        // ReplaceDeviceViewModel.
        let oldKey = registered.privateKey
        let newKey = try IrkLineage.key(umk: seed, scheme: IrkLineage.own, version: newVersion).privateKey
        let oldPubHex = HexUtil.encode(oldKey.publicKey.rawRepresentation)
        let newPubHex = HexUtil.encode(newKey.publicKey.rawRepresentation)
        let issuedAt = Int64(Date().timeIntervalSince1970 * 1000)
        let canonical = RePairInitiate.canonicalBytes(
            username: username,
            newIrkPubHex: newPubHex,
            oldIrkPubHex: oldPubHex,
            issuedAt: issuedAt
        )
        // The NEW (rotated) IRK signs — it proves possession of the
        // recovered+rotated key (the .com handler verifies against newIrkPub).
        let signature = try newKey.signature(for: canonical)
        // …and the OLD (currently registered) IRK signs the SAME bytes.
        // That second signature is the CREDENTIAL: the first one is made
        // by the key we're asking .com to install and `oldIrkPub` is
        // public, so neither proves account ownership. The key file gave
        // us the seed, so we can derive the registered key and prove it
        // outright — without this the initiate is refused.
        let oldSignature = try oldKey.signature(for: canonical)
        return try await server.initiateRePair(
            username: username,
            body: RePairInitiateRequest(
                request: .init(
                    username: username,
                    newIrkPub: newPubHex,
                    oldIrkPub: oldPubHex,
                    issuedAt: issuedAt
                ),
                signature: HexUtil.encode(signature),
                totpProof: nil,
                oldIrkSignature: HexUtil.encode(oldSignature),
                adminSignature: Keystore.isAdminDevice
                    ? (try? await Keystore.adminSigningKey(reason: String(localized: "Authorize an admin action")).signature(for: canonical)).map { HexUtil.encode($0) }
                    : nil
            ),
            ifMatch: nil
        )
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
