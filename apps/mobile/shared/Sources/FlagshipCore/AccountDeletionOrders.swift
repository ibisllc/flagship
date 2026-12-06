import Foundation
import CryptoKit

/// The account-deletion order — the Swift mirror of the `account-self-delete`
/// envelope in `packages/protocol/src/legacyEnvelopes.ts`.
///
/// It is OWNER-IRK-signed and issued ONLY inside the last-device deletion
/// ceremony (typed-username + biometric). `.com` verifies it against the
/// username's registered IRK.
///
/// - `account-self-delete` is the last-device account-death order: `.com`
///   enforces "no other active device", then HARD-DELETES the username row
///   (the name frees immediately) + tears down every server the account owns.
/// The opt-in "ask all my servers to delete their content" order is a
/// `server.self-delete` command v1 now (`BoxCommand.swift`). It is NEVER a
/// standalone command: `.com` accepts it ONLY when atomically bundled with a
/// valid account-self-delete (docs/account-deletion-and-name-reclaim.md §5).
///
/// The canonical bytes + `|`-joined field order MUST stay byte-identical to the
/// TS generators and the Kotlin mirror:
///
///   flagship/account-self-delete/v1|<username>|<issuedAt>
///
/// `username` is lowercased into the canonical bytes (matching the TS
/// `.toLowerCase()`), so the signing UI need not normalize first.
public struct AccountSelfDeleteOrder: Equatable, Sendable {
    public static let canonicalTag = "flagship/account-self-delete/v1"

    public let username: String
    public let issuedAt: Int64

    public init(username: String, issuedAt: Int64) {
        self.username = username
        self.issuedAt = issuedAt
    }

    public func canonicalBytes() -> Data {
        Data(
            [Self.canonicalTag, username.lowercased(), String(issuedAt)]
                .joined(separator: "|").utf8
        )
    }

    public func sign(with irk: Curve25519.Signing.PrivateKey) throws -> Data {
        try irk.signature(for: canonicalBytes())
    }

    /// The `{ request, signature }` JSON `.com` expects on the deletion-bundle
    /// endpoint (the `request` shape mirrors the TS handler body).
    public func request() -> [String: Any] {
        ["username": username.lowercased(), "issuedAt": issuedAt]
    }
}
