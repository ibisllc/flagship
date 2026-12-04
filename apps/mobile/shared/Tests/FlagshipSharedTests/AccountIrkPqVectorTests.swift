import XCTest
import CryptoKit
@testable import FlagshipCore

/// Pins the Swift `AccountIrkPq` (the account key's derived ML-DSA half, pq-suites.md §25) to
/// packages/protocol/test-vectors/account-irk-pq (tools/account-irk-pq-vectors.ts).
final class AccountIrkPqVectorTests: XCTestCase {
    private func vectors() throws -> [String: Any] {
        var dir = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        for _ in 0..<8 {
            let url = dir.appendingPathComponent("packages/protocol/test-vectors/account-irk-pq/vectors.json")
            if let data = try? Data(contentsOf: url) { return try JSONSerialization.jsonObject(with: data) as! [String: Any] }
            dir = dir.deletingLastPathComponent()
        }
        throw XCTSkip("account-irk-pq vectors not found above \(#filePath)")
    }
    private func o(_ v: Any?) -> [String: Any] { v as! [String: Any] }
    private func s(_ v: Any?) -> String { v as! String }
    private func b(_ v: Any?) -> [UInt8] { PqBin.unhex(v as! String)! }

    func testDerivationMatchesVectors() throws {
        let v = try vectors()
        for c in v["derivation"] as! [[String: Any]] {
            XCTAssertEqual(PqBin.hex(try AccountIrkPq.mldsaSeed(irkSeed: b(c["irkSeedHex"]))), s(c["mldsaSeedHex"]))
            XCTAssertEqual(try AccountIrkPq.mldsaPubHex(irkSeed: b(c["irkSeedHex"])), s(c["mldsaPubHex"]))
        }
        for c in o(v["chain"])["cases"] as! [[String: Any]] {
            XCTAssertEqual(PqBin.hex(try AccountIrkPq.mldsaSeed(irkSeed: b(c["irkSeedHex"]))), s(c["mldsaSeedHex"]))
        }
        XCTAssertThrowsError(try AccountIrkPq.mldsaSeed(irkSeed: [UInt8](repeating: 1, count: 31)))
    }

    func testVectorBindingVerifiesAndOursToo() throws {
        let v = try vectors()
        let bnd = o(v["binding"])
        let irkSeed = b(bnd["irkSeedHex"])
        let irk = try Curve25519.Signing.PrivateKey(rawRepresentation: Data(irkSeed))
        let edPub = PqBin.hex([UInt8](irk.publicKey.rawRepresentation))
        let now = (bnd["issuedAt"] as! NSNumber).int64Value
        let expect = PqBindingExpectation(role: "account-irk", subjectId: "alice", ed25519PubHex: edPub, now: now)
        XCTAssertEqual(try PqTrust.verifyPqKeyBinding(bnd["wire"], expect).mldsaPubHex, try AccountIrkPq.mldsaPubHex(irkSeed: irkSeed))
        // Ours, from the same IRK seed, through the store's signer path.
        let ml = try AccountIrkPq.mldsaSeed(irkSeed: irkSeed)
        let held = PqHeldKey(mldsaPubHex: try AccountIrkPq.mldsaPubHex(irkSeed: irkSeed), custody: .hardwareWrapped) { m, c in
            try PqHybrid.mldsa65Sign(seed: ml, message: m, context: c)
        }
        let wire = try PqIdentityBinder.sign(PqIdentity(role: .accountIrk, subjectId: "alice", edKey: irk), held, issuedAt: now)
        XCTAssertEqual(wire.mldsaPubHex, s(o(bnd["wire"])["mldsaPubHex"]))
    }
}
