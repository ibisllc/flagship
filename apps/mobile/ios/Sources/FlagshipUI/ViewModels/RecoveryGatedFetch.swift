import Foundation
import Flagship
import FlagshipAPI
import FlagshipCore

/// The gated recovery fetch: the passphrase is already derived into the PRF salt (on this device only),
/// then `.com`'s challenge, then ONE passkey sheet that both evaluates the PRF and signs the challenge,
/// then the fetch carrying that signature (and the admin's authenticator code when the record asks for
/// one). Nothing derived from the passphrase leaves the device: a wrong passphrase shows up only when
/// the caller's unwrap fails. Shared by recovery on a new device and by the admin-root re-escrow and
/// restore, which read the same record.
public enum RecoveryGatedFetch {
    public struct Result: Sendable {
        public let fetched: RecoveryFetchResponse
        public let prfSecret: Data
    }

    public enum Failure: Error, Equatable, LocalizedError {
        case noRecord
        /// The record is from before the passkey check: `.com` never releases it.
        case setUpAgain
        /// The admin's code check is on and no 6-digit code was given (asked before any passkey sheet).
        case codeNeeded
        public var errorDescription: String? {
            switch self {
            case .noRecord: return String(localized: "No cloud recovery for that account name.")
            case .setUpAgain: return RecoveryPasskeyCopy.setUpAgain
            case .codeNeeded: return RecoveryPasskeyCopy.codeNeeded
            }
        }
    }

    /// The record's state (this session's read when there is one), checked before any passphrase work
    /// or passkey sheet: a record that can't be fetched, or one that needs a code nobody typed, stops here.
    public static func state(client: any FlagshipServerClient, username: String, totpCode: String?) async throws -> RecoveryRecordState {
        let read: RecoveryRecordState?
        if let known = RecoveryStatusCache.shared.known(username: username) {
            read = known
        } else {
            read = try await client.recoveryRecordState(username: username)
        }
        guard let state = read else { throw Failure.noRecord }
        try precheck(state: state, totpCode: totpCode)
        return state
    }

    public static func precheck(state: RecoveryRecordState, totpCode: String?) throws {
        if state.needsSetUpAgain { throw Failure.setUpAgain }
        if state.asksForCode && normalisedCode(totpCode) == nil { throw Failure.codeNeeded }
    }

    /// Six ASCII digits with spaces removed, or nil.
    public static func normalisedCode(_ raw: String?) -> String? {
        let code = (raw ?? "").filter { !$0.isWhitespace }
        return code.count == 6 && code.allSatisfy({ $0.isASCII && $0.isNumber }) ? code : nil
    }

    public static func run(
        client: any FlagshipServerClient,
        webAuthn: any WebAuthnProvider,
        username: String,
        secrets: RecoveryDerivation.Secrets,
        totpCode: String? = nil,
        knownState: RecoveryRecordState? = nil
    ) async throws -> Result {
        // A state this session already read (Home's check) saves a second GET; the credential check below
        // still catches a record that changed since.
        if let known = knownState ?? RecoveryStatusCache.shared.known(username: username) {
            try precheck(state: known, totpCode: totpCode)
            do {
                return try await gated(client: client, webAuthn: webAuthn, username: username, secrets: secrets,
                                       totpCode: totpCode, state: known)
            } catch {
                // A refused passkey, code or rate limit says nothing about the record; anything else may be a stale read.
                if case ScreensClientError.http(let status, _) = error, status == 403 || status == 429 { throw error }
                RecoveryStatusCache.shared.invalidate(username: username)
                throw error
            }
        }
        guard let state = try await client.recoveryRecordState(username: username) else { throw Failure.noRecord }
        try precheck(state: state, totpCode: totpCode)
        return try await gated(client: client, webAuthn: webAuthn, username: username, secrets: secrets,
                               totpCode: totpCode, state: state)
    }

    private static func gated(
        client: any FlagshipServerClient,
        webAuthn: any WebAuthnProvider,
        username: String,
        secrets: RecoveryDerivation.Secrets,
        totpCode: String?,
        state: RecoveryRecordState
    ) async throws -> Result {
        let challenge: String
        do {
            challenge = try await client.recoveryChallenge(username: username).challenge
        } catch ScreensClientError.http(let status, let body) where RecoveryPasskeyCopy.message(forBody: Data(body.utf8)) != nil {
            throw ScreensClientError.http(status: status, message: RecoveryPasskeyCopy.message(forBody: Data(body.utf8))!)
        }
        guard let challengeBytes = RecoveryPasskey.challengeBytes(challenge) else {
            throw ScreensClientError.http(status: 403, message: RecoveryPasskeyCopy.message(forCode: "passkey-challenge")!)
        }
        let asserted = try await webAuthn.recoveryAssert(credentialId: state.credentialId, prfSalt: secrets.prfSalt,
                                                         challenge: challengeBytes)
        let fetched = try await client.fetchWrappedUmk(
            username: username,
            passkey: asserted.fetchField(challenge: challenge),
            totpCode: state.asksForCode ? normalisedCode(totpCode) : nil
        )
        // The stored credential changed between the two reads: the PRF came from the wrong passkey.
        guard fetched.credentialId.lowercased() == state.credentialId.lowercased() else {
            RecoveryStatusCache.shared.invalidate(username: username)
            throw ScreensClientError.http(status: 409, message: String(localized: "Your account recovery changed while this ran. Try again."))
        }
        return Result(fetched: fetched, prfSecret: asserted.prfSecret)
    }

    /// One of `.com`'s cloud-recovery refusals (already in the owner's words), or this flow's own
    /// stop before the passkey sheet.
    public static func isPasskeyRefusal(_ error: Error) -> Bool {
        if error is Failure { return true }
        guard case let ScreensClientError.http(_, message) = error else { return false }
        return RecoveryPasskeyCopy.isRefusalSentence(message)
    }

    /// The fetch was refused for a missing or wrong authenticator code: the caller shows the code field.
    public static func needsCode(_ error: Error) -> Bool {
        if case Failure.codeNeeded = error { return true }
        guard case let ScreensClientError.http(_, message) = error else { return false }
        return ["recovery-totp-required", "recovery-totp-invalid"].compactMap(RecoveryPasskeyCopy.message(forCode:)).contains(message)
    }

    /// The owner's sentence for a failed run: `.com`'s refusal or this flow's stop as is, else nil.
    public static func refusalSentence(_ error: Error) -> String? {
        if let failure = error as? Failure { return failure.errorDescription }
        if case let ScreensClientError.http(_, message) = error, RecoveryPasskeyCopy.isRefusalSentence(message) { return message }
        return nil
    }
}
