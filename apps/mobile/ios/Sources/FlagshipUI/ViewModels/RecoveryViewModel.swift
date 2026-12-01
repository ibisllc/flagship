import Foundation
import Observation
import CryptoKit
import Flagship
import FlagshipCore
import FlagshipAPI

/// Owns the WebAuthn-PRF cloud-recovery flow.
///
/// Setup phase calls into Recovery.wrap(...) using a passkey-derived
/// PRF secret, then ships the envelope via FlagshipServerClient. The
/// recover phase reverses it.
///
/// PRF assertion against a real passkey lives behind the
/// `webAuthnProvider` injection seam — UI/test code can stub it. The
/// production provider will be a thin wrapper around
/// ASAuthorizationController + the PRF extension.
@Observable
@MainActor
public final class RecoveryViewModel {
    public enum Phase: Sendable {
        case idle
        case settingUp
        case registered(credentialId: String)
        case recovering
        case recovered
        case failed(String)
    }

    public var phase: Phase = .idle

    /// Recovery Phase B — the account's currently registered IRK pubkey (hex),
    /// captured from the wrapped-UMK fetch. nil before a fetch, or when talking
    /// to a pre-Phase-B Worker that doesn't return it. The post-recovery flow
    /// compares this against the IRK derived from the recovered UMK to decide
    /// instant-pair (key unchanged) vs re-pair-with-grace (key rotated).
    public private(set) var registeredIrkPubHex: String?
    /// `.com`'s attestation that the gated fetch below cleared the
    /// passphrase gate. The rotated-account re-pair carries it as its
    /// credential — `.com` refuses to schedule an identity-key swap
    /// without one (the initiate's own signature is made by the key
    /// being installed, and `oldIrkPub` is public).
    public private(set) var recoveryProofToken: String?

    private let client: any FlagshipServerClient
    private let webAuthn: WebAuthnProvider
    /// The account whose UMK is being escrowed. The Worker REQUIRES it in
    /// the signed upload (it fetches the IRK pubkey by username + verifies
    /// the signature under it). The recover path doesn't need it — a fresh
    /// phone has no username yet — so it defaults to nil.
    private let username: () -> String?

    public init(
        client: any FlagshipServerClient,
        webAuthn: WebAuthnProvider? = nil,
        username: @escaping () -> String? = { nil },
        importAdminRoot: ((Data) async throws -> String)? = nil,
        adminKeyState: AdminKeyBackupState = .shared
    ) {
        self.client = client
        self.webAuthn = webAuthn ?? DefaultClients.webAuthn()
        self.username = username
        self.importAdminRoot = importAdminRoot ?? { seed in
            try await Keystore.importAdminRoot(seed: seed, reason: String(localized: "Restore your admin key"))
        }
        self.adminKeyState = adminKeyState
    }

    /// Register the user's authenticator + ship a recovery envelope for
    /// the current Keystore-held UMK, gated behind a recovery PASSPHRASE
    /// (Task #4). Caller is expected to have already generated the UMK
    /// (`Keystore.generateUMK(...)` once).
    ///
    /// The passphrase (entered twice in the UI, min 8 chars) is
    /// Argon2id-hardened into `{fetchToken, prfSalt}` exactly as
    /// recovery.js does. `prfSalt` feeds WebAuthn's PRF so the wrap key is
    /// bound to the passphrase; `SHA-256(fetchToken)` + `SHA-256(prfSalt)`
    /// are shipped in the signed `/api/recovery` request so a later device
    /// can gate-fetch the ciphertext and verify the salt.
    public func setup(umkSeed: SymmetricKey, passphrase: String) async {
        phase = .settingUp
        guard let user = username(), !user.isEmpty else {
            phase = .failed(String(localized: "No active account on this device."))
            return
        }
        guard passphrase.count >= 8 else {
            phase = .failed(RecoveryPasskeyCopy.passphraseTooShort)
            return
        }
        do {
            // Argon2id (~1-2s) → fetchToken + prfSalt. Mirrors recovery.js.
            let secrets = try RecoveryDerivation.derivePassphraseSecrets(passphrase, user)

            // Create the passkey with PRF input = prfSalt, then PRF-assert
            // to get the 32-byte secret. credentialId is lowercase hex of
            // the raw credential-ID bytes (Worker requires ^[0-9a-fA-F]+$).
            let registration = try await webAuthn.register(prfSalt: secrets.prfSalt)
            let credentialIdHex = Self.credentialIdHex(registration.credentialId)
            // A creation that already returned the PRF needs no second sheet.
            let prfSecret: Data
            if let fromCreation = registration.prfSecret {
                prfSecret = fromCreation
            } else {
                prfSecret = try await webAuthn.prfAssert(
                    credentialId: registration.credentialId,
                    prfSalt: secrets.prfSalt
                )
            }
            // Single self-contained AES-GCM blob (nonce‖ct‖tag). The Worker
            // base64-decodes it and SHA-256s the bytes; we hash the same
            // bytes to put into the signed canonical.
            let wrappedUmk = try Recovery.wrap(umkSeed: umkSeed, prfSecret: prfSecret)
            guard let wrappedUmkBytes = Data(base64Encoded: wrappedUmk) else {
                phase = .failed(String(localized: "Local base64 round-trip failed"))
                return
            }
            _ = wrappedUmkBytes

            // #28 — also escrow the ACME account key (cert-minting authority)
            // under the SAME PRF secret so a fully device-less recovery can
            // restore issuance. UMK escrow is primary: a failure to mint or
            // wrap the account key must NOT fail recovery setup, so this is a
            // best-effort do/catch that simply omits the field on error. The
            // account key uses its OWN wrap (salt flagship/recovery-acme-wrap/v1).
            var wrappedAcme: String? = nil
            do {
                let acme = try Keystore.loadOrCreateAcmeAccountKey()
                wrappedAcme = try AcmeAccountKey.wrapForEscrow(
                    scalar: acme.rawRepresentation,
                    prfSecret: prfSecret
                )
            } catch {
                // Non-fatal: continue without the escrowed account key.
            }

            // Slice D (D-3) — also escrow the ADMIN MASTER ROOT under the SAME PRF
            // secret (distinct wrap salt) so credential recovery can later
            // re-establish it (the root is NOT UMK-derived, so a UMK backup can't
            // reconstruct it). Best-effort like the ACME escrow: a device with no
            // admin root, or a wrap failure, simply omits the field — it must
            // NEVER fail recovery setup. (The recovery-rotation SIGNING that
            // consumes this is a later phase; here we only include it.)
            var wrappedAdminRoot: String? = nil
            adminRootBackupFailed = false
            if Keystore.hasAdminRoot {
                // The unlock right after the passkey sheet can be refused by the system (the sheet is still closing):
                // try once more before saying the admin key isn't backed up. Never silent.
                for attempt in 0..<2 where wrappedAdminRoot == nil {
                    if attempt > 0 { try? await Task.sleep(nanoseconds: 700_000_000) }
                    if let adminKey = try? await Keystore.adminRootKey(reason: String(localized: "Back up your admin key")) {
                        wrappedAdminRoot = try? AdminRootEscrow.wrapForEscrow(seed: adminKey.rawRepresentation, prfSecret: prfSecret)
                    }
                }
                adminRootBackupFailed = wrappedAdminRoot == nil
            }

            // N03 — sign the COMPLETE record under the account IRK: every ciphertext digest, the
            // fetchToken/prfSalt hashes, the versions and policy, the record's generation and the
            // digest of the record it replaces. An escrow not re-sent is `keep:<held digest>` (or
            // `none`), never silently inherited.
            let irk = try await Keystore.deriveIRK(reason: String(localized: "Back up your Flagship account"))
            let current = try await client.recoveryRecordState(username: user)
            let adminRootPub = try await client.pinnedAdminRoot(username: user)
            let claim = try RecoveryRecordChain.next(
                username: user,
                irkPubHex: HexUtil.encode(irk.publicKey.rawRepresentation),
                adminRootPubHex: adminRootPub,
                current: current,
                credentialIdHex: credentialIdHex,
                wrappedUmk: wrappedUmk,
                wrappedAdminRoot: wrappedAdminRoot,
                wrappedAcmeAccountKey: wrappedAcme,
                fetchTokenHashHex: RecoveryDerivation.sha256Hex(secrets.fetchToken),
                prfSaltHashHex: RecoveryDerivation.sha256Hex(secrets.prfSalt),
                issuedAt: Int64(Date().timeIntervalSince1970 * 1000)
            )
            // An account that pins an admin root also needs an admin's signature over the same record.
            var adminSignature: String?
            if Keystore.isAdminDevice, let admin = try? await Keystore.adminSigningKey(reason: String(localized: "Back up your Flagship account")) {
                adminSignature = try claim.sign(with: admin)
            }
            _ = try await client.registerRecoveryEnvelope(.init(
                claim: claim,
                signature: try claim.sign(with: irk),
                wrappedUmk: wrappedUmk,
                wrappedAdminRoot: wrappedAdminRoot,
                wrappedAcmeAccountKey: wrappedAcme,
                // SEC-REPAIR-001: `.com` keeps the passkey's public key and checks it at recovery.
                passkeyAttestationObject: registration.attestationObject.map(RecoveryPasskey.attestationField),
                adminSignature: adminSignature
            ))
            recoveredRecordNeedsPasskeyUpdate = false
            adminKeyState.setBackupMissing(user, adminRootBackupFailed)
            phase = .registered(credentialId: credentialIdHex)
        } catch {
            phase = .failed(UserErrorText.of(error))
        }
    }

    /// Recover the UMK on a fresh phone from a username + recovery
    /// passphrase (Task #4 — the gated fetch). Returns the recovered seed
    /// (the caller installs it via `Keystore.installUMK`).
    ///
    /// Flow (mirrors recovery.js `recover`):
    ///   1. Argon2id(passphrase, username) → fetchToken + prfSalt.
    ///   2. `POST /api/recovery/by-username/<u>/fetch` with the fetchToken;
    ///      `.com` releases the ciphertext only on a matching SHA-256.
    ///   3. Verify `SHA-256(local prfSalt) == response.prfSaltHash` —
    ///      refuse on mismatch (anti-coercion).
    ///   4. PRF get() with input = prfSalt → unwrap the UMK (+ #28 ACME key).
    public func recover(username user: String, passphrase: String) async -> SymmetricKey? {
        phase = .recovering
        let normalizedUser = user.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !normalizedUser.isEmpty else {
            phase = .failed(String(localized: "Enter your account name."))
            return nil
        }
        guard passphrase.count >= 8 else {
            phase = .failed(RecoveryPasskeyCopy.passphraseTooShort)
            return nil
        }
        do {
            let secrets = try RecoveryDerivation.derivePassphraseSecrets(passphrase, normalizedUser)

            // SEC-REPAIR-001: `.com`'s challenge, then ONE passkey sheet (PRF + signature), then the
            // gated fetch carrying the signature; a wrong passphrase → 403.
            let gated = try await RecoveryGatedFetch.run(client: client, webAuthn: webAuthn,
                                                         username: normalizedUser, secrets: secrets)
            let fetched = gated.fetched
            // Recovery Phase B — remember the registered IRK so the
            // post-recovery flow can detect a rotated key.
            registeredIrkPubHex = fetched.registeredIrkPubHex
            // …and the proof that this unwrap was credentialed, for the
            // re-pair that follows a rotated-key recovery.
            recoveryProofToken = fetched.recoveryProof?.token

            // Anti-coercion: confirm the server returned the same prfSalt we
            // derived locally. A tampered `.com` feeding a different salt
            // would otherwise surface only as an opaque AES-GCM tag mismatch.
            if let serverPrfSaltHash = fetched.prfSaltHash {
                let localPrfSaltHash = RecoveryDerivation.sha256Hex(secrets.prfSalt)
                guard localPrfSaltHash == serverPrfSaltHash.lowercased() else {
                    phase = .failed(String(localized: "Server returned a stale prfSaltHash — refusing to proceed."))
                    return nil
                }
            }

            // N03 — a signed record names the digest of every ciphertext it covers. Refuse before any
            // unwrap if `.com` returned a different one (swapped, dropped or added). A legacy record
            // has no such signature; it is recovered but remembered as carrying unsigned extras.
            if let signed = fetched.signed {
                if let bad = signed.claim.ciphertextMismatch(
                    wrappedUmk: fetched.wrappedUmk,
                    wrappedAdminRoot: fetched.wrappedAdminRoot,
                    wrappedAcmeAccountKey: fetched.wrappedAcmeAccountKey,
                    adminRootHeldBack: fetched.adminRootHeldBack == true
                ) {
                    phase = .failed(String(localized: "The stored recovery record does not match its signed digest (\(bad)); refusing to unwrap it."))
                    return nil
                }
            }
            recoveredRecordWasLegacy = fetched.signed == nil
            recoveredRecordNeedsPasskeyUpdate = fetched.passkeyLegacy == true

            let prfSecret = gated.prfSecret
            let seed = try Recovery.unwrap(
                wrappedUmkBase64: fetched.wrappedUmk,
                prfSecret: prfSecret
            )
            // …and the signature itself, now that the recovered key can verify it.
            if let signed = fetched.signed, !Self.recoveredKeySigned(seed: seed, signed: signed) {
                phase = .failed(String(localized: "The stored recovery record was not signed by this account's key; refusing to use it."))
                return nil
            }
            // #28 — if the envelope carries the escrowed ACME account key,
            // unwrap it under the same PRF secret and import it so this
            // recovered device regains cert-minting authority. Non-fatal:
            // UMK recovery is primary, and accounts that never minted an
            // account key simply won't carry this field.
            if let wrappedAcme = fetched.wrappedAcmeAccountKey {
                do {
                    let scalar = try AcmeAccountKey.unwrapFromEscrow(
                        base64: wrappedAcme,
                        prfSecret: prfSecret
                    )
                    try Keystore.importAcmeAccountKey(scalar: scalar)
                } catch {
                    // Non-fatal: the UMK is recovered; account-key restore
                    // can be retried (re-mint + re-escrow) later.
                }
            }
            // Slice D §5.2 (restore side) — if the envelope carries the escrowed
            // ADMIN MASTER ROOT (D-3), unwrap it under the SAME PRF secret and
            // seal it device-local so a credential-recovered device comes back
            // AS an admin (the escrow enroll side wrote it in Phase 2; this
            // completes the round-trip). The root is NOT UMK-derived, so only
            // this escrow can re-establish it. Non-fatal + mirrors the ACME
            // path exactly: UMK recovery is primary, and accounts with no
            // escrowed admin root simply won't carry the field.
            adminRootRestoreFailed = false
            if let wrappedAdmin = fetched.wrappedAdminRoot {
                // The unlock that seals the admin key here comes right after the passkey sheet and can be refused
                // by the system while that sheet closes: try once more, then say so (Account security and Home offer
                // "Restore admin key from cloud recovery"). Never silent.
                var imported = false
                if let adminSeed = try? AdminRootEscrow.unwrapFromEscrow(base64: wrappedAdmin, prfSecret: prfSecret) {
                    for attempt in 0..<2 where !imported {
                        if attempt > 0 { try? await Task.sleep(nanoseconds: 700_000_000) }
                        imported = (try? await importAdminRoot(adminSeed)) != nil
                    }
                }
                adminRootRestoreFailed = !imported
                adminKeyState.setRestoreNeeded(normalizedUser, !imported)
            }
            // `.com` held the admin-root escrow back for its wait (docs/account-key-rotation.md "Lost the device that
            // held the admin key"): keep this passkey's wrap key for it, so the request goes out once the account is in.
            if fetched.adminRootHeldBack == true {
                adminRootWrapKey = AdminRootEscrow.wrapKey(prfSecret: prfSecret)
                adminRootDigestHex = fetched.signed?.claim.adminRoot.digest
            }
            // A classically recovered root must not gain a PQ binding from this device
            // (architecture v2): its IRK and admin root are skipped until they rotate.
            PqKeyStore.shared.markRecovered(username: normalizedUser)
            phase = .recovered
            return seed
        } catch {
            if RecoveryGatedFetch.isPasskeyRefusal(error), case ScreensClientError.http(_, let sentence) = error {
                phase = .failed(sentence)
            } else {
                phase = .failed(UserErrorText.of(error))
            }
            return nil
        }
    }

    /// The account this view model backs up.
    public var currentUsername: String? { username() }
    /// Setup backed up the account key but couldn't back up the admin key (the unlock was refused).
    public private(set) var adminRootBackupFailed = false
    /// Recovery brought the account key back but couldn't put the admin key the record holds on this device.
    public private(set) var adminRootRestoreFailed = false
    private let importAdminRoot: (Data) async throws -> String
    private let adminKeyState: AdminKeyBackupState

    /// The passkey's wrap key for the admin-root escrow `.com` held back, and the digest the record names.
    public private(set) var adminRootWrapKey: Data?
    public private(set) var adminRootDigestHex: String?

    /// True when the last recovery came from a v1 record whose escrow extras carry no signature.
    public private(set) var recoveredRecordWasLegacy = false
    /// True when the last recovery came from a record `.com` released on the passphrase alone
    /// (`passkeyLegacy`): the app offers once to update it.
    public private(set) var recoveredRecordNeedsPasskeyUpdate = false

    /// Does a key derived from the recovered UMK verify the owner's signed record? The record was
    /// signed by the key in force when it was written, by whichever client wrote it (IrkLineage:
    /// every client's derivation, any version).
    static func recoveredKeySigned(seed: SymmetricKey, signed: SignedRecoveryRecord) -> Bool {
        guard let key = IrkLineage.findRegistered(umk: seed, registeredPubHex: signed.claim.irkPubHex) else { return false }
        return signed.claim.verify(signatureHex: signed.signatureHex, publicKey: key.privateKey.publicKey)
    }

    /// Recovery Phase B — decide the post-recovery path. Given the IRK pubkey
    /// derived from the just-recovered UMK, returns true when it matches the
    /// account's currently registered IRK (the key never moved ⇒ instant pair,
    /// the existing Phase A path). A `false` means the key was rotated since the
    /// recovery envelope was written, so this device must re-pair with
    /// `oldIrkPub = registeredIrkPubHex` and wait out the grace window. When we
    /// have no registered value (pre-Phase-B Worker), we stay on the instant
    /// path rather than force a needless re-pair.
    public func recoveredKeyMatchesRegistered(recoveredIrkPubHex: String) -> Bool {
        guard let registered = registeredIrkPubHex else { return true }
        return registered.lowercased() == recoveredIrkPubHex.lowercased()
    }

    /// Normalize a credentialId to lowercase hex of its raw bytes — the
    /// WIRE form the Worker requires (`^[0-9a-fA-F]{16,512}$`). The real
    /// `ASAuthorization` provider yields raw credential-ID bytes; we
    /// expect those already hex-encoded. Anything already-hex passes
    /// through (lower-cased); a non-hex dev stand-in id is UTF-8→hex
    /// encoded so it still satisfies the regex deterministically.
    static func credentialIdHex(_ credentialId: String) -> String {
        let lower = credentialId.lowercased()
        let isHex = !lower.isEmpty
            && lower.count % 2 == 0
            && lower.allSatisfy { $0.isHexDigit }
        if isHex { return lower }
        return HexUtil.encode(Data(credentialId.utf8))
    }
}

/// Abstraction over the platform's WebAuthn + PRF assertion API. Live
/// impl wraps ASAuthorizationController; tests + previews use the
/// mock which generates deterministic credentialIds + PRF secrets.
///
/// The `prfSalt:` parameters carry the passphrase-derived PRF salt (Task
/// #4) into WebAuthn's `prf.eval.first`, binding the PRF output to the
/// user's passphrase exactly as recovery.js does. Callers that don't run
/// the passphrase flow (the Mock-only takeover VMs) use the no-salt
/// convenience shims below, which default the salt to a fixed value.
public protocol WebAuthnProvider: Sendable {
    func register(prfSalt: Data) async throws -> WebAuthnRegistration
    func assertAny() async throws -> WebAuthnRegistration
    func prfAssert(credentialId: String, prfSalt: Data) async throws -> Data
    /// SEC-REPAIR-001: ONE passkey sheet that both evaluates the PRF (input = `prfSalt`) and signs
    /// `.com`'s `challenge`, so recovery asks for the passkey once.
    func recoveryAssert(credentialId: String, prfSalt: Data, challenge: Data) async throws -> WebAuthnRecoveryAssertion
}

/// The default PRF salt used by the no-salt convenience overloads — keeps
/// the legacy takeover flows (RealAccountLogin / WipeRestart) deriving a
/// stable secret without threading a passphrase through them.
public let defaultWebAuthnPrfSalt = Data("flagship/recovery/v1".utf8)

public extension WebAuthnProvider {
    /// Back-compat shim: register without an explicit PRF salt.
    func register() async throws -> WebAuthnRegistration {
        try await register(prfSalt: defaultWebAuthnPrfSalt)
    }
    /// Back-compat shim: PRF-assert with the default salt.
    func prfAssert(credentialId: String) async throws -> Data {
        try await prfAssert(credentialId: credentialId, prfSalt: defaultWebAuthnPrfSalt)
    }
}

public struct WebAuthnRegistration: Sendable {
    public let credentialId: String
    /// The platform's attestation object from the creation, which `.com` reads the passkey's public
    /// key from (SEC-REPAIR-001). Nil from a provider that can't give one.
    public let attestationObject: Data?
    /// The PRF output when the creation already returned it, so setup needs no second sheet.
    public let prfSecret: Data?
    public init(credentialId: String, attestationObject: Data? = nil, prfSecret: Data? = nil) {
        self.credentialId = credentialId
        self.attestationObject = attestationObject
        self.prfSecret = prfSecret
    }
}

/// The PRF output and the signature over `.com`'s challenge, from one passkey sheet.
public struct WebAuthnRecoveryAssertion: Sendable {
    public let prfSecret: Data
    public let credentialId: Data
    public let authenticatorData: Data
    public let clientDataJSON: Data
    public let signature: Data
    public init(prfSecret: Data, credentialId: Data, authenticatorData: Data, clientDataJSON: Data, signature: Data) {
        self.prfSecret = prfSecret
        self.credentialId = credentialId
        self.authenticatorData = authenticatorData
        self.clientDataJSON = clientDataJSON
        self.signature = signature
    }

    /// The `/fetch` body's `passkey` field (wire parity: FlagshipCore `RecoveryPasskey.fetchPasskeyField`).
    public func fetchField(challenge: String) -> RecoveryPasskeyAssertion {
        RecoveryPasskeyAssertion(challenge: challenge, assertion: .init(
            credentialId: RecoveryPasskey.base64url(credentialId),
            authenticatorData: RecoveryPasskey.base64url(authenticatorData),
            clientDataJSON: RecoveryPasskey.base64url(clientDataJSON),
            signature: RecoveryPasskey.base64url(signature)))
    }
}

#if DEBUG
/// Mock provider — deterministic PRF secret keyed on the PRF salt so a
/// passphrase-bound setup + recover round-trip works in tests. A real
/// authenticator keys its hmac-secret output by the salt (NOT the
/// credentialId), so we mirror that: the same passphrase derives the same
/// salt on both enroll and recover, yielding the same unwrap key even
/// when the two ceremonies surface different credentialIds.
public final class MockWebAuthnProvider: WebAuthnProvider, @unchecked Sendable {
    public init() {}
    public func register(prfSalt: Data) async throws -> WebAuthnRegistration {
        // Hex credentialId so it satisfies the Worker's ^[0-9a-fA-F]{16,512}$
        // and survives a hex→bytes→hex round-trip in tests.
        WebAuthnRegistration(
            credentialId: "aabbccdd" + UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased(),
            attestationObject: Data("mock-attestation".utf8)
        )
    }
    public func assertAny() async throws -> WebAuthnRegistration {
        // Stable id for the legacy takeover flows (RealAccountLogin /
        // WipeRestart) whose Mock recovery store is keyed by it. The new
        // passphrase-gated recover path does NOT use assertAny — it fetches
        // by username — so this value is unrelated to the gated fetch.
        WebAuthnRegistration(credentialId: "mock-cred-existing")
    }
    public func prfAssert(credentialId: String, prfSalt: Data) async throws -> Data {
        // HKDF a stable secret keyed on the PRF salt.
        let key = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: prfSalt),
            salt: Data("flagship/mock-prf/v1".utf8),
            info: Data(),
            outputByteCount: 32
        )
        return key.withUnsafeBytes { Data($0) }
    }

    /// Challenges signed so far, oldest first (tests check the sheet signed `.com`'s challenge).
    public private(set) var signedChallenges: [Data] = []

    public func recoveryAssert(credentialId: String, prfSalt: Data, challenge: Data) async throws -> WebAuthnRecoveryAssertion {
        signedChallenges.append(challenge)
        return WebAuthnRecoveryAssertion(
            prfSecret: try await prfAssert(credentialId: credentialId, prfSalt: prfSalt),
            credentialId: Data(credentialId.utf8), authenticatorData: Data(repeating: 1, count: 37),
            clientDataJSON: Data(#"{"type":"webauthn.get"}"#.utf8), signature: Data(repeating: 2, count: 64))
    }
}
#endif
