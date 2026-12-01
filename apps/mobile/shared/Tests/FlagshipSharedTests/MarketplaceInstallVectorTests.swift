import XCTest
import CryptoKit
@testable import FlagshipCore
import FlagshipAPI

/// The owner's marketplace install order (docs/marketplace.md) matches
/// `packages/protocol/test-vectors/marketplace-install/vectors.json`: the canonical bytes, the pinned signature,
/// and the refusals. CryptoKit's Ed25519 signatures are randomized, so a pinned signature is checked by verifying it.
final class MarketplaceInstallVectorTests: XCTestCase {
    private func vectors() throws -> [String: Any] {
        var dir = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        for _ in 0..<14 {
            let url = dir.appendingPathComponent("packages/protocol/test-vectors/marketplace-install/vectors.json")
            if FileManager.default.fileExists(atPath: url.path) {
                return try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any])
            }
            dir = dir.deletingLastPathComponent()
        }
        throw XCTSkip("vectors.json not found above \(#filePath)")
    }

    private func order(_ o: [String: Any]) throws -> MarketplaceInstallOrder {
        MarketplaceInstallOrder(
            serverId: try XCTUnwrap(o["serverId"] as? String),
            creator: try XCTUnwrap(o["creator"] as? String),
            slug: try XCTUnwrap(o["slug"] as? String),
            bundleSha256Hex: try XCTUnwrap(o["bundleSha256Hex"] as? String),
            issuedAt: try XCTUnwrap((o["issuedAt"] as? NSNumber)?.int64Value)
        )
    }

    func testCanonicalBytesAndSignatures() throws {
        let v = try vectors()
        let pub = try Curve25519.Signing.PublicKey(rawRepresentation: try XCTUnwrap(HexUtil.decode(try XCTUnwrap(v["publicKeyHex"] as? String))))
        let seed = try XCTUnwrap(HexUtil.decode(try XCTUnwrap(v["seedHex"] as? String)))
        let key = try Curve25519.Signing.PrivateKey(rawRepresentation: seed)
        for case let c as [String: Any] in try XCTUnwrap(v["vectors"] as? [Any]) {
            let o = try order(try XCTUnwrap(c["order"] as? [String: Any]))
            let bytes = try marketplaceInstallCanonicalBytes(o)
            XCTAssertEqual(String(data: bytes, encoding: .utf8), c["canonicalUtf8"] as? String)
            let sig = try XCTUnwrap(HexUtil.decode(try XCTUnwrap(c["signatureHex"] as? String)))
            XCTAssertTrue(pub.isValidSignature(sig, for: bytes))
            XCTAssertTrue(pub.isValidSignature(try key.signature(for: bytes), for: bytes))
        }
    }

    func testRefusesABadField() throws {
        let v = try vectors()
        for case let c as [String: Any] in try XCTUnwrap(v["refused"] as? [Any]) {
            let o = try XCTUnwrap(c["order"] as? [String: Any])
            // issuedAt that is not an integer can't become an Int64 at all; a separator in a field is refused.
            guard let issued = o["issuedAt"] as? NSNumber, issued.doubleValue == issued.doubleValue.rounded() else { continue }
            XCTAssertThrowsError(try marketplaceInstallCanonicalBytes(try order(o)))
        }
    }
}
