import XCTest
@testable import Flagship

/// The Swift half of packages/protocol/test-vectors/passphrase-strength.json.
final class PassphraseStrengthTests: XCTestCase {
    private func load() throws -> [String: Any] {
        var dir = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        for _ in 0..<14 {
            let url = dir.appendingPathComponent("packages/protocol/test-vectors/passphrase-strength.json")
            if FileManager.default.fileExists(atPath: url.path) {
                return try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any])
            }
            dir = dir.deletingLastPathComponent()
        }
        throw XCTSkip("passphrase vectors not found above \(#filePath)")
    }

    func testMatchesSharedVectors() throws {
        for c in try load()["cases"] as! [[String: Any]] {
            let p = c["passphrase"] as! String
            let a = PassphraseStrength.assess(p)
            XCTAssertEqual(a.weak, c["weak"] as? Bool, p)
            XCTAssertEqual(a.reasons, c["reasons"] as? [String], p)
        }
    }
}
