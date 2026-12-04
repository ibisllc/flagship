import XCTest
import CryptoKit
@testable import FlagshipCore

/// Pins the Swift port to packages/protocol/test-vectors/server-rekey/vectors.json (tools/server-rekey-vectors.ts):
/// the SWK commitment and each re-key carrier with its canonical bytes and seal, byte for byte. CryptoKit signs
/// randomized, so the vectors' admin-root signatures are verified and ours round-trip.
final class ServerRekeyVectorTests: XCTestCase {
    private typealias A = AccountKeyRotation

    private func vectors() throws -> [String: Any] {
        var dir = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        for _ in 0..<8 {
            let url = dir.appendingPathComponent("packages/protocol/test-vectors/server-rekey/vectors.json")
            if let data = try? Data(contentsOf: url) { return try JSONSerialization.jsonObject(with: data) as! [String: Any] }
            dir = dir.deletingLastPathComponent()
        }
        throw XCTSkip("server-rekey vectors not found above \(#filePath)")
    }
    private func o(_ v: Any?) -> [String: Any] { v as! [String: Any] }
    private func s(_ v: Any?) -> String { v as! String }
    private func i64(_ v: Any?) -> Int64 { (v as! NSNumber).int64Value }
    private func b(_ v: Any?) -> [UInt8] { PqBin.unhex(v as! String)! }

    func testSwkCommitments() throws {
        for c in (try vectors()["swkCommit"] as! [[String: Any]]) {
            XCTAssertEqual(try A.swkCommitHex(b(c["swkHex"])), s(c["commitHex"]))
        }
    }

    func testCarriersByteForByte() throws {
        let v = try vectors()
        let keys = o(v["keys"])
        let root = try Curve25519.Signing.PrivateKey(rawRepresentation: Data(b(keys["adminRootSeedHex"])))
        let sign: A.Signer = { Array(try root.signature(for: Data($0))) }
        for c in (v["carriers"] as! [[String: Any]]) {
            let want = o(c["carrier"]), r = o(want["rekey"]), seal = o(c["seal"])
            let built: [String: Any]
            if s(want["kind"]) == "cgk-rekey" {
                built = try A.cgkRekeyCarrier(serverDomain: s(r["serverDomain"]), toEpoch: i64(r["toEpoch"]), cgk: b(seal["plainHex"]),
                                              boxKemPub: b(keys["boxKemPubHex"]), issuedAt: i64(r["issuedAt"]), adminRoot: sign,
                                              eseed: b(seal["eseedHex"]))
            } else {
                built = try A.swkRekeyCarrier(serverDomain: s(r["serverDomain"]), toEpoch: i64(r["toEpoch"]), oldSwk: b(c["oldSwkHex"]),
                                              newSwk: b(seal["plainHex"]), boxKemPub: b(keys["boxKemPubHex"]), issuedAt: i64(r["issuedAt"]),
                                              adminRoot: sign, eseed: b(seal["eseedHex"]))
            }
            XCTAssertEqual(s(built["kind"]), s(want["kind"]))
            XCTAssertEqual(NSDictionary(dictionary: o(built["rekey"])), NSDictionary(dictionary: r))
            let canonical: () throws -> [UInt8] = {
                self.s(want["kind"]) == "cgk-rekey"
                    ? try A.canonicalCgkRekey(serverDomain: self.s(r["serverDomain"]), toEpoch: self.i64(r["toEpoch"]), sealedHex: self.s(r["sealedHex"]), issuedAt: self.i64(r["issuedAt"]))
                    : try A.canonicalSwkRekey(serverDomain: self.s(r["serverDomain"]), toEpoch: self.i64(r["toEpoch"]), oldSwkCommitHex: self.s(r["oldSwkCommitHex"]),
                                              sealedHex: self.s(r["sealedHex"]), issuedAt: self.i64(r["issuedAt"]))
            }
            XCTAssertEqual(String(decoding: try canonical(), as: UTF8.self), s(c["canonical"]))
            XCTAssertTrue(A.verifyRekey(canonical, signatureHex: s(want["signatureHex"]), signerPubHex: s(keys["adminRootPubHex"])))
            XCTAssertTrue(A.verifyRekey(canonical, signatureHex: s(built["signatureHex"]), signerPubHex: s(keys["adminRootPubHex"])))
            XCTAssertNil(built["pqSignature"])
            // keyd opens it with the receive key (purpose, server and epoch in the context).
            XCTAssertEqual(try BoxKem.openAtBox(kemSeed: b(keys["boxKemSeedHex"]), purpose: s(seal["purpose"]), serverDomain: s(r["serverDomain"]),
                                                toEpoch: i64(seal["toEpoch"]), sealed: b(r["sealedHex"])), b(seal["plainHex"]))
        }
    }

    func testDiskCarrierByteForByte() throws {
        let v = try vectors()
        let keys = o(v["keys"])
        let root = try Curve25519.Signing.PrivateKey(rawRepresentation: Data(b(keys["adminRootSeedHex"])))
        let irk = try Curve25519.Signing.PrivateKey(rawRepresentation: Data(b(keys["newIrkSeedHex"])))
        for c in (v["diskCarriers"] as! [[String: Any]]) {
            let want = o(c["carrier"]), r = o(want["rekey"]), seal = o(c["seal"])
            XCTAssertEqual(try A.diskRekeyKeyPlain(serverDomain: s(r["serverDomain"]), toEpoch: i64(r["toEpoch"]), diskKey: b(c["diskKeyHex"])), b(seal["plainHex"]))
            let built = try A.diskRekeyCarrier(serverDomain: s(r["serverDomain"]), toEpoch: i64(r["toEpoch"]), diskKey: b(c["diskKeyHex"]),
                                               boxKemPub: b(keys["boxKemPubHex"]), issuedAt: i64(r["issuedAt"]),
                                               adminRoot: { Array(try root.signature(for: Data($0))) }, newIrk: { Array(try irk.signature(for: Data($0))) },
                                               eseed: b(seal["eseedHex"]))
            XCTAssertEqual(s(built["kind"]), "disk-rekey")
            XCTAssertEqual(NSDictionary(dictionary: o(built["rekey"])), NSDictionary(dictionary: r))
            let canonical = { try A.canonicalDiskRekey(serverDomain: self.s(r["serverDomain"]), toEpoch: self.i64(r["toEpoch"]), sealedHex: self.s(r["sealedHex"]), issuedAt: self.i64(r["issuedAt"])) }
            XCTAssertEqual(String(decoding: try canonical(), as: UTF8.self), s(c["canonical"]))
            XCTAssertTrue(A.verifyRekey(canonical, signatureHex: s(want["signatureHex"]), signerPubHex: s(keys["adminRootPubHex"])))
            XCTAssertTrue(A.verifyRekey(canonical, signatureHex: s(want["confirmHex"]), signerPubHex: s(keys["newIrkPubHex"])))
            XCTAssertTrue(A.verifyRekey(canonical, signatureHex: s(built["confirmHex"]), signerPubHex: s(keys["newIrkPubHex"])))
        }
    }

    func testHybridHalfRidesAlong() throws {
        let root = Curve25519.Signing.PrivateKey()
        let c = try A.cgkRekeyCarrier(serverDomain: "home.alice.flagship.services", toEpoch: 2, cgk: [UInt8](repeating: 7, count: 32),
                                      boxKemPub: try PqHybrid.hybridSealKeygen(seed: [UInt8](repeating: 3, count: 32)).publicKey, issuedAt: 1,
                                      adminRoot: { Array(try root.signature(for: Data($0))) }, hybrid: { purpose, _ in Array(purpose.utf8) })
        let pq = o(c["pqSignature"])
        XCTAssertEqual(s(pq["suite"]), "hybrid-ed25519-mldsa65/v1")
        XCTAssertEqual(s(pq["signature"]), PqBin.hex(Array("flagship/cgk-rekey/v1".utf8)))
    }
}
