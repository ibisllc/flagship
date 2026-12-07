import Foundation
import SwiftUI
import UIKit
import CryptoKit
import Flagship
import FlagshipAPI
import FlagshipCore

/// Minimum surface SwiftUI views need to invoke push-registration
/// cleanup (revoke + wipe). Separate from the concrete `PushRegistrar`
/// so the environment-key default can be a no-op without forcing
/// every preview to instantiate the real one.
@MainActor
public protocol PushRegistrarHandle: AnyObject {
    func revoke() async
}

private struct PushRegistrarKey: EnvironmentKey {
    static let defaultValue: PushRegistrarHandle? = nil
}

public extension EnvironmentValues {
    var pushRegistrar: PushRegistrarHandle? {
        get { self[PushRegistrarKey.self] }
        set { self[PushRegistrarKey.self] = newValue }
    }
}

/// Pairs an OS-supplied APNs device token with the user's IRK + a
/// per-device X25519 push key and POSTs the result to .com so the
/// Worker has somewhere to relay encrypted push payloads.
///
/// The canonical-bytes shape is identical to the verifier in
/// packages/protocol/src/push.ts (`flagship/push-token-register/v2|...`)
/// so the Worker's `verifyPushTokenRegister` accepts the signature we
/// produce here.
///
/// Sign-on path:
///   1. ContentView wires `push.onDeviceTokenChange = { [weak self] in
///         await self?.registrar.handle(deviceToken: $0)
///      }`
///   2. iOS hands us the raw token bytes via AppDelegate.
///   3. We derive IRK, load-or-create the device's X25519 keypair, build
///      canonical bytes, sign them, POST. The returned tokenId is
///      stashed in the Keychain so we can revoke on sign-out.
@MainActor
public final class PushRegistrar: PushRegistrarHandle {
    private let appState: AppState
    private let client: any FlagshipServerClient
    /// Surfaced for callers (and tests) that want to know "did the last
    /// registration succeed?" without observing the keychain directly.
    public private(set) var lastRegisteredTokenId: String?
    public private(set) var lastError: Error?
    /// The owner's push switch (Settings → Privacy). Off: tokens from APNs
    /// are ignored and nothing is registered.
    private let isEnabled: @MainActor () -> Bool
    /// On a 0.5 credential profile (Q01 P15) the token is registered for the credential with `com.push-token`.
    private let credentialDirectory: @MainActor () -> CredentialDirectory?
    private let defaults: UserDefaults
    private var lastToken: Data?

    /// The app's registrar, so a phone that just joined can register its token at once.
    public static weak var current: PushRegistrar?

    public init(appState: AppState, client: any FlagshipServerClient,
                isEnabled: @escaping @MainActor () -> Bool = { true },
                credentialDirectory: (@MainActor () -> CredentialDirectory?)? = nil,
                defaults: UserDefaults = .standard) {
        self.appState = appState
        self.client = client
        self.isEnabled = isEnabled
        self.credentialDirectory = credentialDirectory ?? {
            PhoneCredentialStore.shared.directory(reason: String(localized: "Register push token with Flagship"))
        }
        self.defaults = defaults
    }

    private var sealRegistrationKey: String { "\(credentialTokenKey).xwing" }
    private var credentialTokenKey: String { "flagship.q01.pushToken.\(Keystore.activeProfileId)" }

    /// Whether `.com` may still hold a registration for this device.
    public var isRegistered: Bool { Keystore.pushTokenId() != nil || defaults.string(forKey: credentialTokenKey) != nil }

    /// Registers the last token iOS gave again (a phone that just joined an account: its credential is new).
    public func registerAgain() async {
        defaults.removeObject(forKey: credentialTokenKey)
        defaults.removeObject(forKey: sealRegistrationKey)
        await handle(deviceToken: lastToken)
    }

    /// Push switched off: drop this device's registration on `.com`. Unlike
    /// `revoke()` the token id is kept when `.com` can't be reached, so the
    /// next start tries again instead of leaving a live registration behind.
    @discardableResult
    public func unregister() async -> Bool {
        await revokeRegistration(forgetOnFailure: false)
    }

    /// Drop the last-registered push token on .com and wipe the
    /// Keychain entry. Called from the sign-out flow before AppState
    /// clears the username (we need it to remain readable so the
    /// canonical-bytes invariants on the server's verifier still
    /// make sense if we ever decide to add an IRK signature to
    /// revoke). Tolerates the no-token case + any transport error
    /// (sign-out shouldn't fail because the device was offline).
    public func revoke() async {
        _ = await revokeRegistration(forgetOnFailure: true)
    }

    private func revokeRegistration(forgetOnFailure: Bool) async -> Bool {
        let profile = Keystore.activeProfileId
        let tokenKey = credentialTokenKey
        let sealKey = sealRegistrationKey
        if let token = defaults.string(forKey: tokenKey), let dir = credentialDirectory() {
            do {
                try await dir.setPushToken(change: "revoke", platform: "apns", providerToken: token, pushKeyHex: nil)
            } catch {
                if Keystore.activeProfileId == profile { self.lastError = error }
                if !forgetOnFailure { return false }
            }
            guard Keystore.activeProfileId == profile else { return false }
            defaults.removeObject(forKey: tokenKey)
            defaults.removeObject(forKey: sealKey)
            try? Keystore.setSealedPushTokenId(nil, profile: profile)
            if Keystore.activeProfileId == profile { lastRegisteredTokenId = nil }
            return true
        }
        guard let tokenId = Keystore.pushTokenId() else { return true }
        do {
            // Revoke is now IRK-signed (SEC): .com verifies the envelope
            // against the token owner's registered IRK before deleting the
            // tether. We sign behind the biometric, exactly like register.
            let irk = try await Keystore.deriveIRK(reason: String(localized: "Revoke push token from Flagship"))
            guard Keystore.activeProfileId == profile else { return false }
            let issuedAt = Int64(Date().timeIntervalSince1970 * 1000)
            let bytes = PushTokenRevoke.canonicalBytes(tokenId: tokenId, issuedAt: issuedAt)
            let sig = try irk.signature(for: bytes)
            try await client.revokePushToken(
                PushTokenRevokeRequest(
                    request: .init(tokenId: tokenId, issuedAt: issuedAt),
                    signature: HexUtil.encode(Data(sig))
                )
            )
        } catch {
            // Network blip (or a declined biometric) during sign-out is
            // non-fatal — the daemon can garbage-collect stale tokens on
            // its own schedule.
            if Keystore.activeProfileId == profile { self.lastError = error }
            if !forgetOnFailure { return false }
        }
        guard Keystore.activeProfileId == profile else { return false }
        try? Keystore.setPushTokenId(nil)
        self.lastRegisteredTokenId = nil
        return true
    }

    public func handle(deviceToken: Data?) async {
        guard let token = deviceToken, !token.isEmpty else {
            // OS revoked the token — leave the previous tokenId on file
            // until the user explicitly signs out, since a brief
            // permission flip shouldn't drop us off the relay.
            return
        }
        lastToken = token
        guard isEnabled() else { return }
        let profile = Keystore.activeProfileId
        if let dir = credentialDirectory() {
            await registerCredential(dir, token: HexUtil.encode(token))
            return
        }
        guard let username = appState.currentUser, !username.isEmpty else {
            // Pre-pairing — silently skip; ContentView re-fires once
            // the user finishes onboarding.
            return
        }
        guard let deviceId = appState.activeProfile?.deviceId, !deviceId.isEmpty else { return }
        do {
            let providerTokenHex = HexUtil.encode(token)
            let irk = try await Keystore.deriveIRK(
                reason: String(localized: "Register push token with Flagship")
            )
            guard Keystore.activeProfileId == profile else { return }
            let pushPubHex = CanonicalJson.hex(try PushSeal.publicKey(seed: Keystore.loadOrCreatePushSealSeed(profile: profile)))
            let issuedAt = Int64(Date().timeIntervalSince1970 * 1000)
            let bytes = PushTokenRegister.canonicalBytes(
                username: username,
                deviceId: deviceId,
                platform: "apns",
                providerToken: providerTokenHex,
                pushX25519PubHex: pushPubHex,
                issuedAt: issuedAt
            )
            let sig = try irk.signature(for: bytes)
            let req = PushTokenRegisterRequest(
                request: .init(
                    username: username,
                    deviceId: deviceId,
                    platform: "apns",
                    providerToken: providerTokenHex,
                    pushX25519Pub: pushPubHex,
                    issuedAt: issuedAt
                ),
                signature: HexUtil.encode(Data(sig))
            )
            let resp = try await client.registerPushToken(req)
            guard Keystore.activeProfileId == profile else { return }
            try? Keystore.setPushTokenId(resp.tokenId)
            self.lastRegisteredTokenId = resp.tokenId
            self.lastError = nil
            // Switched off while this was in flight: take it back.
            if !isEnabled() { await unregister() }
        } catch {
            if Keystore.activeProfileId == profile { self.lastError = error }
        }
    }

    /// `com.push-token` for this credential, once per token: a new token from iOS registers again.
    private func registerCredential(_ dir: CredentialDirectory, token: String) async {
        let profile = Keystore.activeProfileId
        let tokenKey = credentialTokenKey
        let sealKey = sealRegistrationKey
        let old = defaults.string(forKey: tokenKey)
        if old == token && defaults.bool(forKey: sealKey)
            && Keystore.sealedPushTokenId(profile: profile) != nil && Keystore.pushSealSeed(profile: profile) != nil { return }
        do {
            if let old, old != token { _ = try? await dir.setPushToken(change: "revoke", platform: "apns", providerToken: old, pushKeyHex: nil) }
            guard Keystore.activeProfileId == profile else { return }
            let pub = CanonicalJson.hex(try PushSeal.publicKey(seed: Keystore.loadOrCreatePushSealSeed(profile: profile)))
            guard let tokenId = try await dir.setPushToken(platform: "apns", providerToken: token, pushKeyHex: pub) else {
                throw AccountMetadataError.malformed
            }
            guard Keystore.activeProfileId == profile else { return }
            try Keystore.setSealedPushTokenId(tokenId, profile: profile)
            defaults.set(token, forKey: tokenKey)
            defaults.set(true, forKey: sealKey)
            guard Keystore.activeProfileId == profile else { return }
            lastRegisteredTokenId = tokenId
            lastError = nil
            if !isEnabled() { await unregister() }
        } catch {
            if Keystore.activeProfileId == profile { lastError = error }
        }
    }
}
