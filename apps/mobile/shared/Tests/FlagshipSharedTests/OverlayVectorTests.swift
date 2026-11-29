import XCTest
@testable import FlagshipAPI

/// Pins `OverlayAddress` and `PeerPathPicker` to `packages/protocol/test-vectors/overlay` (docs/overlay-network.md).
final class OverlayVectorTests: XCTestCase {
    private func load(_ name: String) throws -> [String: Any] {
        var dir = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        for _ in 0..<14 {
            let url = dir.appendingPathComponent("packages/protocol/test-vectors/overlay/\(name)")
            if FileManager.default.fileExists(atPath: url.path) {
                return try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any])
            }
            dir = dir.deletingLastPathComponent()
        }
        throw XCTSkip("\(name) not found above \(#filePath)")
    }

    private func hex(_ s: Any?) throws -> Data { try XCTUnwrap(LanHint.hexDecode(try XCTUnwrap(s as? String))) }
    private func hexOf(_ d: Data) -> String { d.map { String(format: "%02x", $0) }.joined() }
    private func rows(_ v: Any?) -> [[String: Any]] { v as? [[String: Any]] ?? [] }

    func testPrefixAndDerivations() throws {
        let v = try load("addresses.json")
        XCTAssertEqual(v["prefix"] as? String, OverlayAddress.prefix)
        for d in rows(v["derive"]) {
            let role = try XCTUnwrap(OverlayAddress.Role(rawValue: d["role"] as! String))
            let key = try hex(d["publicKeyHex"])
            XCTAssertEqual(OverlayAddress.bytes(role: role, publicKey: key).map(hexOf), d["bytesHex"] as? String)
            XCTAssertEqual(OverlayAddress.address(role: role, publicKey: key), d["address"] as? String)
        }
    }

    func testFormatAndParse() throws {
        let v = try load("addresses.json")
        for f in rows(v["format"]) {
            XCTAssertEqual(OverlayAddress.format(try hex(f["hex"])), f["text"] as? String)
        }
        for p in rows(v["parse"]) {
            let text = p["text"] as! String
            XCTAssertEqual(OverlayAddress.parse(text).map(hexOf), p["hex"] as? String, text)
        }
    }

    func testChecksAndLan() throws {
        let v = try load("addresses.json")
        for c in rows(v["check"]) {
            let got = OverlayAddress.check(c["address"] as! String, role: OverlayAddress.Role(rawValue: c["role"] as! String),
                                           publicKey: try hex(c["publicKeyHex"])) ?? "ok"
            XCTAssertEqual(got, c["result"] as? String, "\(c)")
        }
        for l in rows(v["lan"]) {
            let a = l["address"] as! String
            XCTAssertEqual(OverlayAddress.isOverlay(a), l["overlay"] as? Bool, a)
            XCTAssertEqual(LanHint.isLanAddress(a), l["lan"] as? Bool, a)
        }
    }

    func testPicker() throws {
        for c in rows(try load("paths.json")["cases"]) {
            let paths = rows(c["paths"]).map {
                PeerPathPicker.Path(id: $0["id"] as! String, kind: PeerPathKind(rawValue: $0["kind"] as! String)!,
                                    state: PeerPathState(rawValue: $0["state"] as! String)!)
            }
            let pol = c["policy"] as! [String: Any]
            let policy = PeerPathPicker.Policy(trust: PeerTrust(rawValue: pol["trust"] as! String)!,
                                               strangerDirectOptIn: pol["strangerDirectOptIn"] as? Bool ?? false,
                                               tryUnproven: pol["tryUnproven"] as? Bool ?? false)
            let e = c["expect"] as! [String: Any]
            let want = PeerPathPicker.Pick(use: e["use"] as! [String], probe: e["probe"] as! [String],
                                           refused: rows(e["refused"]).map { $0["id"] as! String }, skipped: e["skipped"] as! [String])
            XCTAssertEqual(PeerPathPicker.pick(paths, policy: policy), want, c["name"] as! String)
        }
    }
}
