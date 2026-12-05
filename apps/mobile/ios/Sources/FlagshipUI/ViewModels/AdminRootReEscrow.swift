import Foundation
import CryptoKit
import Flagship
import FlagshipAPI
import FlagshipCore

/// Slice D §5.3 (D-3) / §8.4 — re-wrap the CURRENT admin master root under the
/// EXISTING WebAuthn-PRF recovery credential after a rotation.
///
/// A rotation replaces the account's authority root, but the recovery envelope
/// still escrows the OLD (dead) root — a later credential recovery would
/// restore a key no box accepts. This re-derives the wrap key from the user's
/// recovery passphrase (Argon2id → prfSalt → PRF assert against the SAME
/// credential; NO new passkey is registered) and replaces ONLY
/// `wrappedAdminRoot` in the stored record, passing the wrapped UMK and ACME
/// key through byte-unchanged. Same credentialId ⇒ the Worker upserts the
/// record in place, so a later restore transparently yields the rotated root.
///
/// Consent-as-crypto: the passphrase + WebAuthn UV EMIT the wrap key, and the
/// biometric-gated IRK derive EMITS the upload signature — no step here is a
/// cosmetic boolean.
///
/// Ordering invariant: the wrap key is PROVEN right (the fetched wrappedUmk
/// must unwrap under the asserted PRF secret) BEFORE anything is uploaded, so
/// a wrong credential / tampered salt / PRF drift can never overwrite a
/// working escrow with an undecryptable one.
public struct AdminRootReEscrow: Sendable {

    public enum ReEscrowError: Error, LocalizedError, Equatable {
        /// The fetched wrappedUmk did NOT unwrap under the asserted PRF secret: the passphrase
        /// selected another PRF salt (or the passkey is another one), so uploading would brick
        /// recovery. `.com` holds nothing that could tell, so this is the only check.
        case wrongPassphrase
        /// The fetched envelope's wrappedUmk isn't valid base64.
        case malformedEnvelope

        public var errorDescription: String? {
            switch self {
            case .wrongPassphrase:
                return String(localized: "That passphrase didn't match.")
            case .malformedEnvelope:
                return String(localized: "Your stored recovery backup looks corrupted — re-run recovery setup.")
            }
        }
    }

    private let client: any FlagshipServerClient
    private let webAuthn: any WebAuthnProvider
    private let loadAdminRoot: @Sendable (String) async throws -> Curve25519.Signing.PrivateKey
    private let deriveIRK: @Sendable (String) async throws -> Curve25519.Signing.PrivateKey

    public init(
        client: any FlagshipServerClient,
        webAuthn: any WebAuthnProvider,
        loadAdminRoot: @escaping @Sendable (String) async throws -> Curve25519.Signing.PrivateKey = { reason in
            try await Keystore.adminRootKey(reason: reason)
        },
        deriveIRK: @escaping @Sendable (String) async throws -> Curve25519.Signing.PrivateKey = { reason in
            try await Keystore.deriveIRK(reason: reason)
        }
    ) {
        self.client = client
        self.webAuthn = webAuthn
        self.loadAdminRoot = loadAdminRoot
        self.deriveIRK = deriveIRK
    }

    /// `totpCode`: the admin's authenticator code, needed while the code check is on
    /// (`RecoveryGatedFetch.Failure.codeNeeded` otherwise, before any passkey sheet).
    public func run(username: String, passphrase: String, totpCode: String? = nil) async throws {
        let state = try await RecoveryGatedFetch.state(client: client, username: username, totpCode: totpCode)
        // Argon2id (~1-2s). `run` is nonisolated-async, so the hashing executes
        // on the concurrency pool, off the main actor. The salt never leaves this device.
        let secrets = try RecoveryDerivation.derivePassphraseSecrets(passphrase, username)

        // The gate: the passkey signs `.com`'s challenge in the same sheet that gives the PRF.
        let gated = try await RecoveryGatedFetch.run(client: client, webAuthn: webAuthn, username: username,
                                                     secrets: secrets, totpCode: totpCode, knownState: state)
        let fetched = gated.fetched
        let prfSecret = gated.prfSecret

        // Prove the wrap key is right BEFORE overwriting the stored record: the fetched wrappedUmk must
        // unwrap under it. A wrong passphrase fails here (nothing else can tell).
        do {
            _ = try Recovery.unwrap(wrappedUmkBase64: fetched.wrappedUmk, prfSecret: prfSecret)
        } catch {
            throw ReEscrowError.wrongPassphrase
        }

        // The CURRENT (post-rotation) admin root, re-wrapped for escrow.
        let adminKey = try await loadAdminRoot(String(localized: "Update your recovery backup"))
        let wrappedAdminRoot = try AdminRootEscrow.wrapForEscrow(
            seed: adminKey.rawRepresentation,
            prfSecret: prfSecret
        )

        // N03 — chain a new signed record onto the stored one: the UMK and ACME escrows are
        // `keep:<digest>` (passed through unchanged), the admin root is `replace:<digest>`.
        guard Data(base64Encoded: fetched.wrappedUmk) != nil else {
            throw ReEscrowError.malformedEnvelope
        }
        let irk = try await deriveIRK(String(localized: "Update your recovery backup"))
        let current = try await client.recoveryRecordState(username: username)
        let adminRootPub = try await client.pinnedAdminRoot(username: username)
        let claim = try RecoveryRecordChain.next(
            username: username,
            irkPubHex: HexUtil.encode(irk.publicKey.rawRepresentation),
            adminRootPubHex: adminRootPub,
            current: current,
            credentialIdHex: fetched.credentialId,
            wrappedUmk: fetched.wrappedUmk,
            wrappedAdminRoot: wrappedAdminRoot,
            wrappedAcmeAccountKey: nil,
            issuedAt: Int64(Date().timeIntervalSince1970 * 1000)
        )
        var adminSignature: String?
        if Keystore.isAdminDevice, let admin = try? await Keystore.adminSigningKey(reason: String(localized: "Back up your Flagship account")) {
            adminSignature = try claim.sign(with: admin)
        }
        _ = try await client.registerRecoveryEnvelope(.init(
            claim: claim,
            signature: try claim.sign(with: irk),
            wrappedUmk: fetched.wrappedUmk,
            wrappedAdminRoot: wrappedAdminRoot,
            wrappedAcmeAccountKey: nil,
            adminSignature: adminSignature
        ))
    }
}
