import XCTest
@testable import FlagshipCore

/// Q01 P48: Swift's pin payload is the bytes the box verifies (the shared TS vector).
final class RecipeAuthPinTests: XCTestCase {
    func test_theSharedVectorVerifiesOverSwiftsBytes() throws {
        var dir = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        var found: URL?
        while dir.path != "/" {
            let url = dir.appendingPathComponent("packages/protocol/test-vectors/recipe-auth-pin/vectors.json")
            if FileManager.default.fileExists(atPath: url.path) { found = url; break }
            dir.deleteLastPathComponent()
        }
        let v = try XCTUnwrap(JSONValue.parse(String(contentsOf: try XCTUnwrap(found), encoding: .utf8)))
        let pin = try JSONDecoder().decode(RecipeAuthPin.self, from: Data(CanonicalJson.canonicalJson(try XCTUnwrap(v["pin"])).utf8))
        let bytes = try RecipeAuthPin.payload(accountId: pin.accountId, genesisHash: pin.genesisHash, headVersion: pin.headVersion,
                                              headHash: pin.headHash, serverDomain: pin.serverDomain, serial: pin.serial, joinKeyId: pin.joinKeyId, issuedAt: pin.issuedAt)
        XCTAssertEqual(AuthState.verifyCredentialSignature(
            edPub: v["record"]?["edPub"]?.string ?? "", mldsaPub: v["record"]?["mldsaPub"]?.string ?? "",
            purpose: RecipeAuthPin.tag, payload: bytes, sig: v["pin"]?["sig"]), "ok")
        // The reserved slot's key derives from the recipe's enrolment secret as in the box's TypeScript (§28.12).
        let secret = try CanonicalJson.hexToBytes(v["joinKey"]?["enrolmentSecretHex"]?.string ?? "")
        let key = try ServerSlot.joinKey(enrolmentSecret: secret)
        XCTAssertEqual(key["id"]?.string, v["joinKey"]?["id"]?.string)
        XCTAssertEqual(key["edPub"]?.string, v["joinKey"]?["edPub"]?.string)
        XCTAssertEqual(key["mldsaPub"]?.string, v["joinKey"]?["mldsaPub"]?.string)
        XCTAssertEqual(pin.joinKeyId, key["id"]?.string)
    }
}
