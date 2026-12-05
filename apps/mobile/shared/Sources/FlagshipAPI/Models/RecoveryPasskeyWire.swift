import Foundation

/// SEC-REPAIR-001 wire shapes: `.com` checks the recovery passkey's own signature before it releases a
/// recovery record. Wire parity with packages/control-plane/src/webauthnRecovery.ts.

/// `POST /api/recovery/by-username/<u>/challenge` → what the passkey signs (base64url).
public struct RecoveryChallenge: Codable, Equatable, Sendable {
    public let challenge: String
    public let expiresAt: Int64?
    public init(challenge: String, expiresAt: Int64? = nil) {
        self.challenge = challenge
        self.expiresAt = expiresAt
    }
}

/// The `/fetch` body's `passkey` field: the challenge and the assertion over it, every byte field
/// base64url (FlagshipCore `RecoveryPasskey.fetchPasskeyField` builds the same object).
public struct RecoveryPasskeyAssertion: Codable, Equatable, Sendable {
    public struct Assertion: Codable, Equatable, Sendable {
        public let credentialId: String
        public let authenticatorData: String
        public let clientDataJSON: String
        public let signature: String
        public init(credentialId: String, authenticatorData: String, clientDataJSON: String, signature: String) {
            self.credentialId = credentialId
            self.authenticatorData = authenticatorData
            self.clientDataJSON = clientDataJSON
            self.signature = signature
        }
    }
    public let challenge: String
    public let assertion: Assertion
    public init(challenge: String, assertion: Assertion) {
        self.challenge = challenge
        self.assertion = assertion
    }
}

/// `POST /api/recovery/by-username/<u>/fetch` body: the recovery passkey's assertion over `.com`'s
/// challenge, and the authenticator code when the admin turned the code check on. Nothing derived from
/// the recovery passphrase is ever sent: it only selects the PRF salt on this device.
public struct RecoveryGatedFetchBody: Encodable, Equatable, Sendable {
    public let issuedAt: Int64
    public let passkey: RecoveryPasskeyAssertion
    public let totpCode: String?
    public init(issuedAt: Int64, passkey: RecoveryPasskeyAssertion, totpCode: String? = nil) {
        self.issuedAt = issuedAt
        self.passkey = passkey
        self.totpCode = totpCode
    }
}

/// The sentences for `.com`'s cloud-recovery refusals (`code` in the error body), the same on every client.
public enum RecoveryPasskeyCopy {
    /// Every refusal code with a sentence below.
    public static let codes = [
        "passkey-required", "passkey-challenge", "passkey-invalid", "passkey-unavailable",
        "recovery-set-up-again", "recovery-totp-required", "recovery-totp-invalid", "recovery-totp-unavailable",
    ]

    public static func message(forCode code: String) -> String? {
        switch code {
        case "passkey-required": return String(localized: "This recovery needs your passkey. Try again and choose your Flagship passkey.")
        case "passkey-challenge": return String(localized: "The passkey check expired. Try again.")
        case "passkey-invalid": return String(localized: "That passkey isn't the one your account recovery uses.")
        case "passkey-unavailable": return String(localized: "Passkey recovery isn't available right now. Try again later.")
        case "recovery-set-up-again": return setUpAgain
        case "recovery-totp-required": return codeNeeded
        case "recovery-totp-invalid": return String(localized: "That code isn't right. Check the time on your phone and try again.")
        case "recovery-totp-unavailable": return String(localized: "The code check isn't available right now. Try again later.")
        default: return nil
        }
    }

    /// A record set up before the passkey check (`passkeyMissing`, or the fetch's 409).
    public static let setUpAgain = String(localized: "This cloud recovery was set up before the passkey check and can't be used. Set up cloud recovery again from a device that is still signed in.")
    /// The admin's code check is on and no code was given.
    public static let codeNeeded = String(localized: "Enter the 6-digit code from your authenticator app.")
    /// A wrong recovery passphrase: the passkey's PRF over the wrong salt fails the AES-GCM unwrap on the device.
    public static let wrongPassphrase = String(localized: "That passphrase didn't match. Check it and try again.")

    /// True when `message` is one of the sentences above (a `.com` refusal already in the owner's words).
    public static func isRefusalSentence(_ message: String) -> Bool {
        codes.compactMap(message(forCode:)).contains(message)
    }

    /// The `code` of a `.com` error body, if it is one of the passkey refusals.
    public static func code(inBody data: Data) -> String? {
        struct Body: Decodable { let code: String? }
        guard let code = (try? JSONDecoder().decode(Body.self, from: data))?.code,
              message(forCode: code) != nil else { return nil }
        return code
    }

    public static func message(forBody data: Data) -> String? {
        code(inBody: data).flatMap(message(forCode:))
    }

    /// A refused challenge request that only means "this deployment has no passkey check".
    public static func isUnavailable(_ error: Error) -> Bool {
        guard case let ScreensClientError.http(status, message) = error, status == 503 else { return false }
        return code(inBody: Data(message.utf8)) == "passkey-unavailable"
    }

    public static let passphraseHint = String(localized: "Longer is stronger and there is no upper limit: a whole sentence you will remember works well")
    public static let passphraseTooShort = String(localized: "Use at least 8 characters.")
}
