import XCTest
@testable import FlagshipCore

final class VaultOwnerV3VectorTests: XCTestCase {
    private func vectors() throws -> [[String: Any]] {
        var dir = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        for _ in 0..<14 {
            let url = dir.appendingPathComponent("packages/protocol/test-vectors/vault-owner-v3/vectors.json")
            if FileManager.default.fileExists(atPath: url.path) {
                let value = try JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any]
                return try XCTUnwrap(value?["cases"] as? [[String: Any]])
            }
            dir = dir.deletingLastPathComponent()
        }
        throw VaultError("vector-file-not-found")
    }
    func testMatchesSharedKeysAndIndependentComponentSeeds() throws {
        var ed = Set<String>(), ml = Set<String>(), pubs = Set<String>()
        let cases = try vectors()
        for row in cases {
            let seedHex = try XCTUnwrap(row["umkSeedHex"] as? String)
            let seed = try CanonicalJson.hexToBytes(seedHex)
            var key = try VaultOwnerV3.derive(umk: seed, vaultId: XCTUnwrap(row["vaultId"] as? String), generation: XCTUnwrap(row["generation"] as? NSNumber).int64Value)
            XCTAssertEqual(CanonicalJson.hex(key.publicKey), row["publicKeyHex"] as? String)
            XCTAssertEqual(CanonicalJson.hex(key.secretKey), row["secretKeyHex"] as? String)
            XCTAssertEqual(CanonicalJson.hex(Array(key.secretKey.prefix(32))), row["edSeedHex"] as? String)
            XCTAssertEqual(CanonicalJson.hex(Array(key.secretKey.suffix(32))), row["mlDsaSeedHex"] as? String)
            XCTAssertEqual(CanonicalJson.hex(seed), seedHex)
            ed.insert(CanonicalJson.hex(Array(key.secretKey.prefix(32))))
            ml.insert(CanonicalJson.hex(Array(key.secretKey.suffix(32))))
            pubs.insert(CanonicalJson.hex(key.publicKey))
            for i in key.secretKey.indices { key.secretKey[i] = 0 }
        }
        XCTAssertEqual(ed.count, cases.count); XCTAssertEqual(ml.count, cases.count); XCTAssertEqual(pubs.count, cases.count)
    }
    func testRejectsMalformedInputsAndUnsafeWireGenerations() {
        let seed = [UInt8](repeating: 1, count: 32), vault = String(repeating: "a1", count: 16)
        for count in [0, 31, 33] { XCTAssertThrowsError(try VaultOwnerV3.derive(umk: [UInt8](repeating: 1, count: count), vaultId: vault, generation: 0)) }
        for bad in ["", String(repeating: "AA", count: 16), String(repeating: "é", count: 16), vault + "00"] {
            XCTAssertThrowsError(try VaultOwnerV3.derive(umk: seed, vaultId: bad, generation: 0))
        }
        for generation in [Int64(-1), 9_007_199_254_740_992, Int64.max] { XCTAssertThrowsError(try VaultOwnerV3.derive(umk: seed, vaultId: vault, generation: generation)) }
    }
}
