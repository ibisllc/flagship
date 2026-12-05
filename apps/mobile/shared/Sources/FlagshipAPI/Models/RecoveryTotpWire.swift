import Foundation
import CryptoKit

/// The admin's optional code check on the cloud-recovery download (docs/recovery-passkey-gate.md). Wire parity
/// with packages/protocol/src/recoveryTotp.ts and packages/control-plane/src/recoveryTotp.ts; shared vectors
/// `packages/protocol/test-vectors/recovery-totp/vectors.json`.

/// `POST /api/users/<u>/recovery-totp/begin` → a fresh authenticator secret, shown once. `.com` stores nothing
/// until the signed change below names it.
public struct RecoveryTotpBeginResponse: Decodable, Equatable, Sendable {
    public let secret: String
    public let otpauthUrl: String
    /// PNG of the QR, base64 without a data-URL prefix ("" when `.com` could not draw one).
    public let qrPngBase64: String
    public let issuer: String
    /// The same secret sealed for the confirm; sent back as `pending`.
    public let pending: String
    public let expiresAt: Int64?
    public init(secret: String, otpauthUrl: String, qrPngBase64: String, issuer: String, pending: String, expiresAt: Int64? = nil) {
        self.secret = secret; self.otpauthUrl = otpauthUrl; self.qrPngBase64 = qrPngBase64
        self.issuer = issuer; self.pending = pending; self.expiresAt = expiresAt
    }
}

/// `flagship/recovery-totp/v1`: the admin order that turns the code check on or off.
public struct RecoveryTotpChange: Codable, Equatable, Sendable {
    public static let canonicalTag = "flagship/recovery-totp/v1"

    public let username: String
    public let enabled: Bool
    /// SHA-256 (hex) of the authenticator secret's base32 text when on; "none" when off.
    public let secretDigestHex: String
    public let issuedAt: Int64
    public let nonceHex: String

    public enum ChangeError: Error, Equatable { case badField(String) }

    public init(username: String, enabled: Bool, secretDigestHex: String, issuedAt: Int64, nonceHex: String) {
        self.username = username; self.enabled = enabled; self.secretDigestHex = secretDigestHex
        self.issuedAt = issuedAt; self.nonceHex = nonceHex
    }

    /// A change with a fresh nonce: on names `secretBase32`'s digest, off names none.
    public static func make(username: String, enabled: Bool, secretBase32: String?, issuedAt: Int64,
                            nonce: Data = Data((0..<16).map { _ in UInt8.random(in: 0...255) })) -> RecoveryTotpChange {
        RecoveryTotpChange(
            username: username.lowercased(), enabled: enabled,
            secretDigestHex: enabled ? secretDigestHex(secretBase32 ?? "") : "none",
            issuedAt: issuedAt, nonceHex: nonce.map { String(format: "%02x", $0) }.joined())
    }

    /// SHA-256 (hex) of the base32 text, upper case, with spaces and '=' removed.
    public static func secretDigestHex(_ secretBase32: String) -> String {
        let normalised = secretBase32.filter { !$0.isWhitespace && $0 != "=" }.uppercased()
        return SHA256.hash(data: Data(normalised.utf8)).map { String(format: "%02x", $0) }.joined()
    }

    private static func isLowerHex(_ s: String, count: Int) -> Bool {
        s.count == count && s.allSatisfy { $0.isHexDigit && !$0.isUppercase }
    }

    public func canonicalBytes() throws -> Data {
        guard !username.isEmpty, username.count <= 64,
              username.unicodeScalars.allSatisfy({ CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-").contains($0) })
        else { throw ChangeError.badField("username") }
        if enabled ? !Self.isLowerHex(secretDigestHex, count: 64) : secretDigestHex != "none" {
            throw ChangeError.badField("secretDigestHex")
        }
        guard issuedAt >= 0 else { throw ChangeError.badField("issuedAt") }
        guard Self.isLowerHex(nonceHex, count: 32) else { throw ChangeError.badField("nonceHex") }
        let fields = [Self.canonicalTag, username.lowercased(), enabled ? "on" : "off", secretDigestHex, String(issuedAt), nonceHex]
        return Data(fields.joined(separator: "|").utf8)
    }
}

/// `POST /api/users/<u>/recovery-totp`: the signed change; on also carries `pending` and one current `code`.
public struct RecoveryTotpChangeRequest: Encodable, Equatable, Sendable {
    public let change: RecoveryTotpChange
    /// Ed25519 hex by the admin root or an admin device.
    public let signature: String
    /// The hybrid companion over the same bytes, when the signer has an ML-DSA half.
    public let pqSignature: PqSignatureWire?
    public let pending: String?
    public let code: String?
    public init(change: RecoveryTotpChange, signature: String, pqSignature: PqSignatureWire? = nil, pending: String? = nil, code: String? = nil) {
        self.change = change; self.signature = signature; self.pqSignature = pqSignature
        self.pending = pending; self.code = code
    }
}

public struct RecoveryTotpChangeResponse: Decodable, Equatable, Sendable {
    public let ok: Bool
    public let totpRequired: Bool
    public init(ok: Bool, totpRequired: Bool) { self.ok = ok; self.totpRequired = totpRequired }
}

/// The sentences for `.com`'s refusals of the change (`code` in the error body).
public enum RecoveryTotpCopy {
    public static let adminOnly = String(localized: "Only an admin device of this account can change the code check on cloud recovery.")

    public static func message(forCode code: String) -> String? {
        switch code {
        case "recovery-totp-admin-only": return adminOnly
        case "invalid-totp-code": return String(localized: "That code isn't right. Check the time on your phone and try again.")
        case "recovery-totp-pending-expired": return String(localized: "Set-up expired. Start again.")
        case "recovery-totp-stale", "recovery-totp-secret-mismatch", "stale-request":
            return String(localized: "Something changed while you were setting this up. Start again.")
        case "strict-requires-hybrid": return String(localized: "This device's post-quantum key isn't registered yet. Unlock the app once while online, then try again.")
        case "totp-not-configured": return String(localized: "The code check isn't available right now. Try again later.")
        default: return nil
        }
    }

    /// True when `message` is one of the sentences above (a `.com` refusal already in the owner's words).
    public static func isRefusalSentence(_ message: String) -> Bool {
        ["recovery-totp-admin-only", "invalid-totp-code", "recovery-totp-pending-expired", "recovery-totp-stale",
         "strict-requires-hybrid", "totp-not-configured"].compactMap(Self.message(forCode:)).contains(message)
    }

    public static func message(forBody data: Data) -> String? {
        struct Body: Decodable { let code: String? }
        return (try? JSONDecoder().decode(Body.self, from: data))?.code.flatMap(message(forCode:))
    }
}
