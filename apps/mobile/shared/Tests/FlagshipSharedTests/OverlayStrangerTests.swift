import XCTest
import CryptoKit
@testable import FlagshipAPI

/// The owner's opt-in for strangers (docs/overlay-network.md §10) against the shared vectors.
final class OverlayStrangerTests: XCTestCase {
    private func punch() throws -> [String: Any] {
        var dir = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        for _ in 0..<12 {
            let f = dir.appendingPathComponent("packages/protocol/test-vectors/overlay/punch.json")
            if FileManager.default.fileExists(atPath: f.path) {
                return try JSONSerialization.jsonObject(with: Data(contentsOf: f)) as! [String: Any]
            }
            dir.deleteLastPathComponent()
        }
        throw XCTSkip("vectors not found")
    }

    func testOrdersMatchTheVectors() throws {
        let orders = (try punch()["strangerOrder"] as! [String: Any])["orders"] as! [[String: Any]]
        for e in orders {
            let o = e["order"] as! [String: Any]
            let order = OverlayStranger.Order(serverDomain: o["serverDomain"] as! String, enabled: o["enabled"] as! Bool,
                                              issuedAt: (o["issuedAt"] as! NSNumber).int64Value)
            XCTAssertEqual(String(decoding: try OverlayStranger.canonical(order), as: UTF8.self), e["canonical"] as! String)
            let pub = LanHint.hexDecode(e["signerPubHex"] as! String)!
            XCTAssertTrue(OverlayStranger.verify(order, signatureHex: e["signatureHex"] as! String, pub: pub))
            XCTAssertFalse(OverlayStranger.verify(OverlayStranger.Order(serverDomain: order.serverDomain, enabled: !order.enabled, issuedAt: order.issuedAt),
                                                  signatureHex: e["signatureHex"] as! String, pub: pub))
            let key = try Curve25519.Signing.PrivateKey(rawRepresentation: Data(repeating: 0x55, count: 32))
            XCTAssertEqual(key.publicKey.rawRepresentation, pub)
            XCTAssertTrue(OverlayStranger.verify(order, signatureHex: try OverlayStranger.sign(order, key: key), pub: pub))
        }
    }
}
