import XCTest
import CryptoKit
@testable import FlagshipCore

/// The Swift half of packages/protocol/test-vectors/rescue/ (vectors.json, offline-control.json and
/// pq-vectors.json): the hello and session bytes, the phone's hello check, the discovery id, the
/// offline-control orders and the post-quantum gate over all three.
final class RescueVectorTests: XCTestCase {
    private func load(_ name: String) throws -> [String: Any] {
        var dir = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        for _ in 0..<14 {
            let url = dir.appendingPathComponent("packages/protocol/test-vectors/rescue/\(name)")
            if FileManager.default.fileExists(atPath: url.path) {
                return try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any])
            }
            dir = dir.deletingLastPathComponent()
        }
        throw XCTSkip("test-vectors/rescue/\(name) not found above \(#filePath)")
    }

    private func d(_ v: Any?) -> Data { HexUtil.decode((v as? String) ?? "") ?? Data() }
    private func i64(_ v: Any?) -> Int64 { (v as? NSNumber)?.int64Value ?? -1 }

    private func exchange(_ c: [String: Any]) -> Rescue.Exchange {
        Rescue.Exchange(serverDomain: c["serverDomain"] as! String, clientNonce: c["clientNonce"] as! String,
                        boxNonce: c["boxNonce"] as! String, certSha256: c["certSha256"] as! String, issuedAt: i64(c["issuedAt"]))
    }

    func testHistoryRequestSignsTheSameBytesAsEveryPort() throws {
        let h = try XCTUnwrap(try load("vectors.json")["history"] as? [String: Any])
        let payload = Rescue.historyBytes(helloDigest: h["helloDigest"] as! String, after: (h["after"] as! NSNumber).intValue)
        XCTAssertEqual(String(decoding: payload, as: UTF8.self), h["canonical"] as? String)
        let sk = [UInt8](d(h["edSeedHex"])) + [UInt8](d(h["mldsaSeedHex"]))
        let sig = try PqHybrid.hybridSign(secretKey: sk, purpose: Rescue.historyTag, payload: payload, deterministic: true)
        XCTAssertEqual(PqBin.hex(sig), h["signature"] as? String)
    }

    func testHelloSessionAndDiscovery() throws {
        let v = try load("vectors.json")
        for c in v["cases"] as! [[String: Any]] {
            let x = exchange(c)
            let hello = try x.helloCanonical()
            XCTAssertEqual(String(decoding: hello, as: UTF8.self), c["helloCanonical"] as? String)
            XCTAssertEqual(try x.helloDigest(), c["helloDigest"] as? String)
            let stk = try Curve25519.Signing.PublicKey(rawRepresentation: d(c["stkPub"]))
            XCTAssertTrue(stk.isValidSignature(d(c["helloSignature"]), for: hello))
            XCTAssertEqual(Rescue.discoveryId(stkPub: d(c["stkPub"]), serverDomain: c["serverDomain"] as! String), c["discoveryId"] as? String)
            XCTAssertEqual(Rescue.discoveryId(stkPub: d(c["stkPub"]), serverDomain: (c["serverDomain"] as! String).uppercased()), c["discoveryId"] as? String)
            // The phone's own checks.
            let seen = c["certSha256"] as! String
            let now = i64(c["issuedAt"]) + 1000
            XCTAssertNil(Rescue.checkHello(x, signature: d(c["helloSignature"]), stkPub: d(c["stkPub"]), serverDomain: x.serverDomain,
                                           clientNonce: x.clientNonce, seenCertSha256: seen, now: now))
            XCTAssertEqual(Rescue.checkHello(x, signature: d(c["helloSignature"]), stkPub: d(c["stkPub"]), serverDomain: x.serverDomain,
                                             clientNonce: x.clientNonce, seenCertSha256: String(repeating: "cd", count: 32), now: now), "cert-mismatch")
            XCTAssertEqual(Rescue.checkHello(x, signature: d(c["helloSignature"]), stkPub: d(String(repeating: "11", count: 32)), serverDomain: x.serverDomain,
                                             clientNonce: x.clientNonce, seenCertSha256: seen, now: now), "bad-signature")
            XCTAssertEqual(Rescue.checkHello(x, signature: d(c["helloSignature"]), stkPub: d(c["stkPub"]), serverDomain: "x.other.flagship.services",
                                             clientNonce: x.clientNonce, seenCertSha256: seen, now: now), "wrong-server")
            XCTAssertEqual(Rescue.checkHello(x, signature: d(c["helloSignature"]), stkPub: d(c["stkPub"]), serverDomain: x.serverDomain,
                                             clientNonce: String(repeating: "9", count: 32), seenCertSha256: seen, now: now), "wrong-nonce")
            XCTAssertEqual(Rescue.checkHello(x, signature: d(c["helloSignature"]), stkPub: d(c["stkPub"]), serverDomain: x.serverDomain,
                                             clientNonce: x.clientNonce, seenCertSha256: seen, now: now + Rescue.helloTtlMs), "expired")
            XCTAssertEqual(Rescue.checkHello(x, signature: d(c["helloSignature"]), stkPub: d(c["stkPub"]), serverDomain: x.serverDomain,
                                             clientNonce: x.clientNonce, seenCertSha256: seen, now: now - 10 * 60_000), "not-yet-valid")
        }
        for c in v["invalid"] as! [[String: Any]] {
            XCTAssertThrowsError(try exchange(c).helloCanonical())
        }
    }

    func testOrderHelpers() throws {
        XCTAssertTrue(Rescue.isServiceId("alice--notes"))
        XCTAssertTrue(Rescue.isServiceId("notes"))
        XCTAssertFalse(Rescue.isServiceId("a--b--c"))
        XCTAssertFalse(Rescue.isServiceId("Notes"))
        XCTAssertEqual(Rescue.newNonce().count, 32)
        XCTAssertTrue(OfflineControlAction.serverRestart.isServerAction)
        XCTAssertFalse(OfflineControlAction.appStop.isServerAction)
        XCTAssertEqual(OfflineControlAction.allCases.map(\.rawValue), ["app-start", "app-stop", "app-restart", "server-restart", "server-shutdown"])
    }

    func testAHelloWithoutAHybridHalfIsRefusedOnlyWhenStrict() throws {
        let v = try load("vectors.json")
        let x = exchange((v["cases"] as! [[String: Any]])[0])
        XCTAssertNil(Rescue.checkHelloPq(x, pqSignature: nil, stkHex: "00", pinnedMldsaHex: nil, strict: false))
        XCTAssertEqual(Rescue.checkHelloPq(x, pqSignature: nil, stkHex: "00", pinnedMldsaHex: nil, strict: true), "strict-requires-hybrid")
    }
}
