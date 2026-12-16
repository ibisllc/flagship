import XCTest
@testable import FlagshipBuilderCore

/// Resources/recipe-chain.json: a browser-made recipe under test roots
/// (packages/flagship-builder/tests/loadBlobChain.test.ts writes it); Windows Studio pins the same file.
final class RecipeChainTests: XCTestCase {
    private func fixture() throws -> (json: String, pins: String, now: Int64) {
        let url = try XCTUnwrap(Bundle.module.url(forResource: "recipe-chain", withExtension: "json"))
        let o = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any])
        let pins = try JSONSerialization.data(withJSONObject: try XCTUnwrap(o["pins"]))
        return (try XCTUnwrap(o["recipe"] as? String), String(decoding: pins, as: UTF8.self), (o["now"] as! NSNumber).int64Value)
    }

    func testABrowserRecipeLoadsThroughItsChainAndAsksForTheAccount() throws {
        let f = try fixture()
        let r = try RecipeLoader.load(data: Data(f.json.utf8), now: Date(timeIntervalSince1970: Double(f.now) / 1000), trustPins: f.pins)
        XCTAssertTrue(r.needsAccountConfirmation)
        XCTAssertEqual(r.username, "alice")
    }

    func testItIsRefusedUnderTheAppsOwnRootsOrWhenAltered() throws {
        let f = try fixture()
        XCTAssertNotNil(RecipeChain.verify(recipeJSON: f.json, nowMs: f.now))
        let altered = f.json.replacingOccurrences(of: String(repeating: "a", count: 40), with: String(repeating: "b", count: 40))
        XCTAssertNotNil(RecipeChain.verify(recipeJSON: altered, nowMs: f.now, trustPins: f.pins))
        XCTAssertThrowsError(try RecipeLoader.load(data: Data(f.json.utf8), now: Date(timeIntervalSince1970: Double(f.now) / 1000))) {
            XCTAssertEqual(($0 as? RecipeError).map { if case .chainRefused = $0 { return true } else { return false } }, true)
        }
    }

    func testTheShippedVerifierIsTheEnginesCopy() throws {
        let here = URL(fileURLWithPath: #filePath)
        var dir = here.deletingLastPathComponent()
        for _ in 0..<8 where !FileManager.default.fileExists(atPath: dir.appendingPathComponent("packages/flagship-builder/engine/recipe-verify.js").path) {
            dir.deleteLastPathComponent()
        }
        let canon = dir.appendingPathComponent("packages/flagship-builder/engine/recipe-verify.js")
        guard FileManager.default.fileExists(atPath: canon.path) else { throw XCTSkip("repo root not found") }
        let shipped = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("Sources/FlagshipBuilderCore/Resources/recipe-verify.js")
        XCTAssertEqual(try Data(contentsOf: shipped), try Data(contentsOf: canon), "copy it again: cp packages/flagship-builder/engine/recipe-verify.js apps/builder-mac/Sources/FlagshipBuilderCore/Resources/")
    }
}
