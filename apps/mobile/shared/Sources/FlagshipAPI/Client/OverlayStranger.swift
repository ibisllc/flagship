import Foundation
import CryptoKit

/// The owner's opt-in for showing strangers a direct path (docs/overlay-network.md §10). A path other than the relay
/// shows each side the other's network address; people outside the account get one only while this is on. One
/// sensitive order per server, signed by an admin device behind a fresh biometric:
///
///     flagship/overlay-stranger-direct/v1|<serverDomain>|<on|off>|<issuedAt>
///
/// Swift mirror of `packages/protocol/src/overlayPunch.ts` (the order only); pinned by
/// `packages/protocol/test-vectors/overlay/punch.json` (`strangerOrder`).
public enum OverlayStranger {
    public static let tag = "flagship/overlay-stranger-direct/v1"
    public static let path = "/api/screens/overlay/stranger-direct"

    public struct Order: Codable, Equatable, Sendable {
        public let serverDomain: String
        public let enabled: Bool
        public let issuedAt: Int64
        public init(serverDomain: String, enabled: Bool, issuedAt: Int64) {
            self.serverDomain = serverDomain; self.enabled = enabled; self.issuedAt = issuedAt
        }
    }

    public struct SignedOrder: Codable, Equatable, Sendable {
        public let order: Order
        public let signatureHex: String
        public init(order: Order, signatureHex: String) { self.order = order; self.signatureHex = signatureHex }
    }

    /// `GET /api/screens/overlay/stranger-direct`.
    public struct View: Codable, Equatable, Sendable {
        public let on: Bool
        public let issuedAt: Int64?
        public init(on: Bool, issuedAt: Int64? = nil) { self.on = on; self.issuedAt = issuedAt }
    }

    /// `POST /api/screens/overlay/stranger-direct` answer.
    public struct Change: Codable, Equatable, Sendable {
        public let ok: Bool
        public let change: String
        public let strangerDirect: View
    }

    public enum Refused: Error { case badField }

    public static func canonical(_ o: Order) throws -> Data {
        guard !o.serverDomain.isEmpty, !o.serverDomain.contains("|"), o.issuedAt > 0 else { throw Refused.badField }
        return Data([tag, o.serverDomain, o.enabled ? "on" : "off", String(o.issuedAt)].joined(separator: "|").utf8)
    }

    /// Sign with the sensitive-order key (admin root; the IRK only where none is pinned). Callers gate it behind biometrics.
    public static func sign(_ o: Order, key: Curve25519.Signing.PrivateKey) throws -> String {
        try key.signature(for: canonical(o)).map { String(format: "%02x", $0) }.joined()
    }

    public static func verify(_ o: Order, signatureHex: String, pub: Data) -> Bool {
        guard let sig = LanHint.hexDecode(signatureHex), sig.count == 64, let msg = try? canonical(o),
              let key = try? Curve25519.Signing.PublicKey(rawRepresentation: pub) else { return false }
        return key.isValidSignature(sig, for: msg)
    }
}
