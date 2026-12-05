import Foundation
import Observation
import CryptoKit
import Flagship
import FlagshipAPI
import FlagshipCore

/// Account security → "Ask for a code when recovering": the admin's optional code check on the
/// cloud-recovery download (docs/recovery-passkey-gate.md). On: `.com` mints a secret shown once, the owner
/// adds it to an authenticator app and types one code, and the admin signs `flagship/recovery-totp/v1`
/// naming that secret's digest. Off: the admin signs the same order with `none`. `.com` keeps the secret;
/// it only gates the download and never decrypts anything.
@Observable
@MainActor
public final class RecoveryCodeCheckViewModel {
    public enum Phase: Equatable, Sendable {
        case idle
        case working
        /// The secret `.com` minted, shown once, waiting for one code from it.
        case staged(RecoveryTotpBeginResponse)
        case failed(String)
    }

    public private(set) var phase: Phase = .idle
    /// The account has a cloud recovery record (the row shows only then).
    public private(set) var hasRecord = false
    /// The check is on (`totpRequired` on the record's state).
    public private(set) var isOn = false
    /// The code typed from the authenticator app while setting it up.
    public var code = ""

    private let server: any FlagshipServerClient
    private let username: () -> String?
    private let signer: @MainActor (String) async throws -> Curve25519.Signing.PrivateKey
    private let pqSigner: @MainActor (Data, Curve25519.Signing.PrivateKey, String) async -> PqSignatureWire?
    private let now: () -> Int64

    public init(
        server: any FlagshipServerClient,
        username: @escaping () -> String?,
        signer: @escaping @MainActor (String) async throws -> Curve25519.Signing.PrivateKey = { reason in
            try await Keystore.adminSigningKey(reason: reason)
        },
        pqSigner: @escaping @MainActor (Data, Curve25519.Signing.PrivateKey, String) async -> PqSignatureWire? = { canonical, key, user in
            await QuantumSafetyService.orderPqSignature(canonical: canonical, edKey: key, username: user)
        },
        now: @escaping () -> Int64 = { Int64(Date().timeIntervalSince1970 * 1000) }
    ) {
        self.server = server
        self.username = username
        self.signer = signer
        self.pqSigner = pqSigner
        self.now = now
    }

    /// The record's state, read at most once per session (`RecoveryStatusCache`); a failed read changes nothing.
    public func load() async {
        guard let user = username(), !user.isEmpty else { hasRecord = false; return }
        let read: RecoveryRecordState?
        do { read = try await RecoveryStatusCache.shared.state(username: user, client: server) } catch { return }
        hasRecord = read != nil
        isOn = read?.asksForCode == true
    }

    /// Turning it on, step 1: a fresh secret from `.com`, shown once. Nothing is stored yet.
    public func beginEnable() async {
        guard let user = username(), !user.isEmpty else { return }
        code = ""
        phase = .working
        do {
            phase = .staged(try await server.recoveryTotpBegin(username: user))
        } catch {
            phase = .failed(Self.message(for: error))
        }
    }

    /// Turning it on, step 2: the admin signs the change naming the shown secret, sent with one current code.
    public func confirmEnable() async {
        guard case .staged(let staged) = phase, let user = username(), !user.isEmpty else { return }
        guard let typed = RecoveryGatedFetch.normalisedCode(code) else { return }
        let change = RecoveryTotpChange.make(username: user, enabled: true, secretBase32: staged.secret, issuedAt: now())
        phase = .working
        do {
            _ = try await send(change, user: user, pending: staged.pending, code: typed)
            isOn = true
            code = ""
            phase = .idle
        } catch {
            if BiometricGate.GateError.from(error).isSilent { phase = .staged(staged); return }
            phase = .failed(Self.message(for: error))
        }
    }

    /// Turning it off: the admin signs the change naming no secret.
    public func disable() async {
        guard let user = username(), !user.isEmpty else { return }
        let change = RecoveryTotpChange.make(username: user, enabled: false, secretBase32: nil, issuedAt: now())
        phase = .working
        do {
            _ = try await send(change, user: user, pending: nil, code: nil)
            isOn = false
            phase = .idle
        } catch {
            if BiometricGate.GateError.from(error).isSilent { phase = .idle; return }
            phase = .failed(Self.message(for: error))
        }
    }

    /// Leave set-up: the shown secret was never turned on, so nothing changes.
    public func cancel() {
        code = ""
        phase = .idle
    }

    private func send(_ change: RecoveryTotpChange, user: String, pending: String?, code: String?) async throws -> RecoveryTotpChangeResponse {
        let canonical = try change.canonicalBytes()
        let key = try await signer(String(localized: "Change the code check on cloud recovery"))
        let signature = try key.signature(for: canonical).map { String(format: "%02x", $0) }.joined()
        let pq = await pqSigner(canonical, key, user)
        return try await server.setRecoveryTotp(username: user, body: RecoveryTotpChangeRequest(
            change: change, signature: signature, pqSignature: pq, pending: pending, code: code))
    }

    static func message(for error: Error) -> String {
        // A device that holds neither the admin root nor an admin grant has no key to sign with.
        if case Keystore.KeystoreError.keyNotFound = error { return RecoveryTotpCopy.adminOnly }
        // `.com`'s refusals arrive already in the owner's words (a 503 included, which the generic mapping hides).
        if case ScreensClientError.http(_, let message) = error, RecoveryTotpCopy.isRefusalSentence(message) { return message }
        return UserErrorText.of(error)
    }
}
