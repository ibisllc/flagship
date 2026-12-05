import Foundation
import Observation
import CryptoKit
import Flagship
import FlagshipAPI
import FlagshipCore

/// E2 — Wipe & restart orchestrator. Rotates everything the user can
/// rotate, in one atomic ceremony:
///
///   1. Generate a fresh UMK seed locally.
///   2. Run WebAuthn passkey REGISTER (RP ID `recovery.<apex>`) → new credentialID.
///   3. PRF-assert against the new credential with the PRF salt the
///      recovery passphrase derives (RecoveryDerivation, as cloud-recovery
///      setup does; Q01 P11 removed the fixed salt) → 32-byte secret.
///   4. AES-GCM wrap the NEW UMK under the new PRF secret →
///      new wrappedUmk + nonce.
///   5. Compute SHA-256 of the new wrappedUmk so the canonical bytes
///      stay small (the protocol signs the HASH of the ciphertext,
///      not the ciphertext itself).
///   6. Derive OLD IRK (from current UMK) — this device's existing
///      authority. The OLD IRK signs the WipeRestart envelope, which
///      is the trust basis that lets .com swap the registered IRK.
///   7. Derive NEW IRK from the NEW UMK at v1 — what the device will
///      use going forward.
///   8. Sign canonical flagship/wipe-restart/v1 bytes with the OLD IRK.
///   9. POST /api/users/:u/wipe-restart with body + 16-byte
///      idempotencyKey. Server CAS-swaps IRK + envelope + appends
///      audit row atomically.
///  10. On 200: install the NEW UMK into Keystore (which resets the
///      IRK version slot). Local state now matches what .com just
///      committed.
///
/// Failure handling is conservative: until step 10 succeeds, Keystore
/// retains the OLD UMK — so a network blip on the POST doesn't strand
/// the user with mismatched local + server keys.
@Observable
@MainActor
public final class WipeRestartViewModel {

    public enum Phase: Equatable, Sendable {
        case idle
        case preparingKeys
        case registeringPasskey
        case wrappingNewUmk
        case signing
        case posting
        case installingLocally
        case completed
        case failed(String)
    }

    public private(set) var phase: Phase = .idle

    private let server: FlagshipServerClient
    private let webAuthn: WebAuthnProvider
    private let username: () -> String?
    private let hasAdminRoot: () -> Bool
    private let adminRoot: (String) async throws -> Curve25519.Signing.PrivateKey

    public init(
        server: FlagshipServerClient,
        webAuthn: WebAuthnProvider? = nil,
        username: @escaping () -> String?,
        hasAdminRoot: @escaping () -> Bool = { Keystore.hasAdminRoot },
        adminRoot: @escaping (String) async throws -> Curve25519.Signing.PrivateKey = { reason in
            if let held = Keystore.sessionAdminRoot() { return held }
            return try await Keystore.adminRootKey(reason: reason)
        }
    ) {
        self.server = server
        self.webAuthn = webAuthn ?? DefaultClients.webAuthn()
        self.username = username
        self.hasAdminRoot = hasAdminRoot
        self.adminRoot = adminRoot
    }

    /// Run the ceremony. `currentEtag` is the value the caller
    /// captured from its most recent `listDevices` call — passed as
    /// `If-Match` to fence the device-list-shifted race. Pass nil
    /// to skip the fence (the rate limit + signature gate still apply).
    public func run(currentEtag: String?, passphrase: String) async {
        guard let user = username(), !user.isEmpty else {
            phase = .failed(String(localized: "No active account on this device."))
            return
        }
        guard passphrase.count >= 8 else {
            phase = .failed(String(localized: "Enter your recovery passphrase (at least 8 characters)."))
            return
        }

        // 1 — Materialize the NEW UMK. We still force-resolve the CURRENT
        // UMK first so the biometric/Keychain unlock prompt gates the wipe;
        // the value itself is unused now that `Recovery.wrap` derives the
        // wrapping key from the fresh PRF secret.
        phase = .preparingKeys
        do {
            _ = try await Keystore.currentUMK(reason: String(localized: "Reset account keys"))
        } catch {
            phase = .failed(String(localized: "Couldn't access your current account key: \(UserErrorText.of(error))"))
            return
        }
        let newUmk = SymmetricKey(size: .bits256)
        let prfSalt: Data
        do {
            prfSalt = try RecoveryDerivation.derivePassphraseSecrets(passphrase, user).prfSalt
        } catch {
            phase = .failed(UserErrorText.of(error))
            return
        }

        // 2 — Register a fresh passkey.
        phase = .registeringPasskey
        let registration: WebAuthnRegistration
        do {
            registration = try await webAuthn.register(prfSalt: prfSalt)
        } catch {
            phase = .failed(String(localized: "Passkey registration failed: \(UserErrorText.of(error))"))
            return
        }
        // 3 — PRF assert against the new credential.
        let prfSecret: Data
        do {
            if let fromCreation = registration.prfSecret {
                prfSecret = fromCreation
            } else {
                prfSecret = try await webAuthn.prfAssert(credentialId: registration.credentialId, prfSalt: prfSalt)
            }
        } catch {
            phase = .failed(String(localized: "PRF assertion failed: \(UserErrorText.of(error))"))
            return
        }

        // 4 — Wrap the NEW UMK under the new PRF secret. `Recovery.wrap`
        // returns a SINGLE self-contained base64 blob (nonce‖ct‖tag) — the
        // exact value the Worker stores as wrappedUmk and SHA-256s.
        phase = .wrappingNewUmk
        let newWrappedUmkB64: String
        do {
            newWrappedUmkB64 = try Recovery.wrap(umkSeed: newUmk, prfSecret: prfSecret)
        } catch {
            phase = .failed(String(localized: "Couldn't wrap new key: \(UserErrorText.of(error))"))
            return
        }
        // The Worker's canonical bytes SHA-256 the DECODED ciphertext bytes
        // (NOT base64 chars), so we hash the raw bytes of the same blob.
        guard let combined = Data(base64Encoded: newWrappedUmkB64) else {
            phase = .failed(String(localized: "Local base64 round-trip failed"))
            return
        }
        let wrappedHashHex = sha256Hex(combined)

        // 5 — Derive OLD + NEW IRK pub keys.
        phase = .signing
        let oldIrk: Curve25519.Signing.PrivateKey
        let newIrkPubHex: String
        do {
            oldIrk = try await Keystore.deriveIRK(
                reason: String(localized: "Reset account keys"),
                version: Keystore.currentIrkVersion()
            )
            // The NEW IRK derives from the NEW UMK at v1. We don't
            // persist it until step 7 (post-success install), but we
            // need its pub to put in the WipeRestart envelope.
            let newIrkSeed = HKDF<SHA256>.deriveKey(
                inputKeyMaterial: newUmk,
                info: Data("flagship/irk/v1".utf8),
                outputByteCount: 32,
            )
            let newIrkKey = try Curve25519.Signing.PrivateKey(
                rawRepresentation: newIrkSeed.withUnsafeBytes { Data($0) }
            )
            newIrkPubHex = HexUtil.encode(newIrkKey.publicKey.rawRepresentation)
        } catch {
            phase = .failed(String(localized: "Couldn't derive identity keys: \(UserErrorText.of(error))"))
            return
        }
        let oldIrkPubHex = HexUtil.encode(oldIrk.publicKey.rawRepresentation)
        let issuedAt = Int64(Date().timeIntervalSince1970 * 1000)
        let canonical = WipeRestartClaim.canonicalBytes(
            username: user,
            oldIrkPubHex: oldIrkPubHex,
            newIrkPubHex: newIrkPubHex,
            newCredentialIdHex: registration.credentialId,
            newWrappedUmkHashHex: wrappedHashHex,
            issuedAt: issuedAt,
        )
        let signature: Data
        var adminSignature: String?
        do {
            signature = try oldIrk.signature(for: canonical)
            // An account with an admin root needs it over the same bytes (the old IRK alone is any device's).
            if hasAdminRoot() {
                adminSignature = HexUtil.encode(try await adminRoot(String(localized: "Reset account keys")).signature(for: canonical))
            }
        } catch {
            phase = .failed(String(localized: "Couldn't sign: \(UserErrorText.of(error))"))
            return
        }

        // 6 — POST.
        phase = .posting
        let idempotencyKey = randomIdempotencyKey()
        do {
            _ = try await server.wipeRestart(
                username: user,
                body: WipeRestartRequest(
                    request: .init(
                        username: user,
                        oldIrkPub: oldIrkPubHex,
                        newIrkPub: newIrkPubHex,
                        newCredentialId: registration.credentialId,
                        newWrappedUmk: newWrappedUmkB64,
                        issuedAt: issuedAt,
                    ),
                    signature: HexUtil.encode(signature),
                    idempotencyKey: idempotencyKey,
                    // SEC-REPAIR-001: the new passkey's public key, so the new record keeps `.com`'s check.
                    newPasskeyAttestationObject: registration.attestationObject.map(RecoveryPasskey.attestationField),
                    adminRootSignature: adminSignature
                ),
                ifMatch: currentEtag,
            )
        } catch ScreensClientError.http(let status, _) where status == 412 {
            phase = .failed(String(localized: "Your device list changed in the background. Refresh and try again."))
            return
        } catch ScreensClientError.http(let status, _) where status == 429 {
            phase = .failed(String(localized: "You can reset the account keys once an hour. Try again later."))
            return
        } catch ScreensClientError.http(let status, _) where status == 409 {
            phase = .failed(String(localized: "Another rotation completed first. Your account is fine — refresh and check Activity for the audit trail."))
            return
        } catch {
            phase = .failed(UserErrorText.of(error))
            return
        }

        // 7 — Atomic local install. From this point the device's
        // Keystore matches what .com just committed.
        phase = .installingLocally
        do {
            try await Keystore.installUMK(newUmk, reason: String(localized: "Activate new account key"))
        } catch {
            // Worst case here: server committed but local install
            // failed. The peer-detection mechanism (E7) will catch
            // it on next foreground via /api/users/:u/devices, and
            // the user will be prompted to sign in again — which
            // is the right recovery path.
            phase = .failed(String(localized: "Server committed but local install failed: \(UserErrorText.of(error)). Open the app fresh to recover."))
            return
        }
        // Bonus on success: forget OUR push token so we don't try
        // to push-relay to a now-invalid identity. Re-registration
        // happens on next launch via PushRegistrar.
        try? Keystore.setPushTokenId(nil)
        // The account key was just replaced — drop any watch-delegate key
        // (the new IRK won't attest the old delegate, so .com already stops
        // honoring it; this clears the orphaned local key).
        Keystore.clearWatchDelegate()
        phase = .completed
    }

    // MARK: - helpers

    private func sha256Hex(_ data: Data) -> String {
        let digest = SHA256.hash(data: data)
        return digest.map { String(format: "%02x", $0) }.joined()
    }

    private func randomIdempotencyKey() -> String {
        var bytes = [UInt8](repeating: 0, count: 16)
        _ = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)
        return bytes.map { String(format: "%02x", $0) }.joined()
    }
}
