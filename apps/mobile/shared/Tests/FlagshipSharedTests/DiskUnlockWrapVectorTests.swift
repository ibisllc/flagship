import XCTest
@testable import FlagshipCore

/// The phone's side of `packages/protocol/test-vectors/disk-unlock-wrap` (Q01 P19; pq-suites.md §30.1-§30.2): the open
/// cases, run as the app runs them. The box side (shares, holders, rotation, the deposit) is `.com`'s and the daemon's.
final class DiskUnlockWrapVectorTests: XCTestCase {
    func testOpenCases() throws {
        var dir = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        for _ in 0..<14 {
            if FileManager.default.fileExists(atPath: dir.appendingPathComponent("packages/protocol").path) { break }
            dir = dir.deletingLastPathComponent()
        }
        let url = dir.appendingPathComponent("packages/protocol/test-vectors/disk-unlock-wrap/vectors.json")
        guard FileManager.default.fileExists(atPath: url.path) else { throw XCTSkip("vectors not found") }
        let v = try XCTUnwrap(JSONValue.parse(utf8: [UInt8](Data(contentsOf: url))))
        var checked = 0
        for c in v["cases"]?.array ?? [] where c["kind"]?.string == "open" {
            let i = try XCTUnwrap(c["input"])
            let e = try XCTUnwrap(i["expect"])
            let seed = try XCTUnwrap(PqBin.unhex(i["kemUnlockSeed"]?.string ?? ""))
            let name = c["name"]?.string ?? ""
            do {
                let opened = try BootUnlockV3.openUnlockWrap(kemUnlockSeed: seed, wire: i["wire"], accountId: e["accountId"]?.string ?? "",
                                                             serverId: e["serverId"]?.string ?? "", credId: e["credId"]?.string ?? "")
                XCTAssertEqual(c["expect"]?.string, "ok", name)
                XCTAssertEqual(PqBin.hex(opened.share), c["output"]?["share"]?.string, name)
            } catch let f as BootUnlockV3.Failure {
                XCTAssertEqual(f.code, c["expect"]?.string, name)
            }
            checked += 1
        }
        XCTAssertEqual(checked, 11)
    }
}
