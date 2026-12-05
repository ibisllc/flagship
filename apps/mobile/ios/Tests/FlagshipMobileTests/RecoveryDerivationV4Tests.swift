import XCTest
import FlagshipCore
@testable import Flagship

/// Record v4's Argon2id step against packages/protocol/test-vectors/recovery-record-v4 (kind `derive`, pq-suites.md
/// §32.1); the shared package's RecoveryRecordV4VectorTests checks everything after it.
final class RecoveryDerivationV4Tests: XCTestCase {
    func testDeriveCasesOfTheRecoveryRecordV4Vectors() throws {
        var dir = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        var vectors: JSONValue?
        for _ in 0..<14 {
            let url = dir.appendingPathComponent("packages/protocol/test-vectors/recovery-record-v4/vectors.json")
            if let data = try? Data(contentsOf: url) { vectors = JSONValue.parse(utf8: Array(data)); break }
            dir = dir.deletingLastPathComponent()
        }
        guard let v = vectors else { throw XCTSkip("recovery-record-v4 vectors not found") }
        for c in v["cases"]!.array! where c["kind"]!.string == "derive" {
            let i = c["input"]!
            let name = c["name"]!.string!
            if c["expect"]!.string == "ok" {
                let master = try RecoveryDerivation.recordV4Master(i["passphrase"]!.string!, accountId: i["accountId"]!.string!, personId: i["personId"]!.string!)
                XCTAssertEqual(CanonicalJson.hex(master), c["output"]!["master"]!.string, name)
                XCTAssertEqual(CanonicalJson.hex(try RecoveryRecordV4.prfSalt(master: master)), c["output"]!["prfSalt"]!.string, name)
            } else {
                XCTAssertThrowsError(try RecoveryDerivation.recordV4Master(i["passphrase"]!.string!, accountId: i["accountId"]!.string!, personId: i["personId"]!.string!), name)
            }
        }
    }
}
