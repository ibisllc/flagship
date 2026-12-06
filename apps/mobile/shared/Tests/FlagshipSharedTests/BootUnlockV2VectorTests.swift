import XCTest
@testable import FlagshipCore

/// The phone side of the box's boot material against packages/protocol/test-vectors/boot-unlock-v2/vectors.json (the
/// reply, lease and request halves moved to unlock v3, `BootUnlockV3VectorTests`).
final class BootUnlockV2VectorTests: XCTestCase {
    private var v: [String: Any] = [:]

    override func setUpWithError() throws {
        var dir = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        for _ in 0..<14 {
            if FileManager.default.fileExists(atPath: dir.appendingPathComponent("packages/protocol").path) { break }
            dir = dir.deletingLastPathComponent()
        }
        let url = dir.appendingPathComponent("packages/protocol/test-vectors/boot-unlock-v2/vectors.json")
        guard FileManager.default.fileExists(atPath: url.path) else { throw XCTSkip("vectors not found") }
        v = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any])
    }

    private func key(_ k: String, _ f: String) -> String { ((v["keys"] as! [String: Any])[k] as! [String: Any])[f] as! String }
    private var domain: String { v["serverDomain"] as! String }
    private var now: Int64 { (v["now"] as! NSNumber).int64Value }
    private func hex(_ s: String) -> [UInt8] { PqBin.unhex(s)! }
    private func stkBinding() throws -> VerifiedPqKeyBinding {
        try PqTrust.verifyPqKeyBinding(v["stkBinding"], PqBindingExpectation(role: "box-stk", subjectId: domain,
                                                                              ed25519PubHex: String(key("stk", "publicKey").prefix(64)), now: now))
    }
    private func code(_ f: () throws -> Void) -> String {
        do { try f(); return "ok" } catch let e as BootUnlockV2.Failure { return e.code } catch { return "other: \(error)" }
    }

    func testMaterialCases() throws {
        let stk = try stkBinding()
        let m = v["material"] as! [String: Any]
        for c in m["cases"] as! [[String: Any]] {
            let got = code { _ = try BootUnlockV2.verifyMaterial(c["wire"], serverDomain: domain, bootPubHex: c["bootPubHex"] as! String, stkBinding: stk, now: now) }
            XCTAssertEqual(got, c["expect"] as? String, c["name"] as! String)
        }
    }

    private func assertOpens(_ sealed: [UInt8], expected: String, seed: String, purpose: String, context: [[UInt8]], statement: [String]) throws {
        let (header, headerBytes, _) = try PqHybrid.decodeEnvelope(sealed)
        let prefix = 2 * (headerBytes.count + PqHybrid.sealEncLen)
        XCTAssertEqual(String(PqBin.hex(sealed).prefix(prefix)), String(expected.prefix(prefix)), "header and encapsulation")
        let opened = try PqHybrid.hybridOpen(recipientSecretKey: hex(seed), expectedPurpose: purpose, context: context, sealed: sealed)
        XCTAssertEqual(opened.header, header)
        let p = opened.plaintext
        let n = Int(p[0]) << 8 | Int(p[1])
        XCTAssertEqual(PqBin.hex(Array(p[2..<(2 + n)])), v["diskKey"] as? String)
        try PqHybrid.hybridVerify(publicKey: hex(key("owner", "publicKey")), purpose: purpose,
                                  payload: PqBin.utf8(statement.joined(separator: "|")), signature: Array(p[(2 + n)...]))
    }

}
