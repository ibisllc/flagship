import XCTest
import CryptoKit
@testable import FlagshipCore

/// Pins the Swift `DiskDeposit` (the disk key's copy on `.com`, pq-suites.md §24) to
/// packages/protocol/test-vectors/disk-deposit (tools/disk-deposit-vectors.ts). CryptoKit signs randomized, so the
/// vectors' Ed25519 signatures are verified over our canonical bytes and ours round-trip.
final class DiskDepositVectorTests: XCTestCase {
    private func vectors() throws -> [String: Any] {
        var dir = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        for _ in 0..<8 {
            let url = dir.appendingPathComponent("packages/protocol/test-vectors/disk-deposit/vectors.json")
            if let data = try? Data(contentsOf: url) { return try JSONSerialization.jsonObject(with: data) as! [String: Any] }
            dir = dir.deletingLastPathComponent()
        }
        throw XCTSkip("disk-deposit vectors not found above \(#filePath)")
    }
    private func o(_ v: Any?) -> [String: Any] { v as! [String: Any] }
    private func s(_ v: Any?) -> String { v as! String }
    private func i64(_ v: Any?) -> Int64 { (v as! NSNumber).int64Value }
    private func b(_ v: Any?) -> [UInt8] { PqBin.unhex(v as! String)! }

    func testAccountReceiveKeyAndBinding() throws {
        let v = try vectors()
        let kem = o(v["accountKem"]), wire = o(o(v["binding"])["wire"])
        let seed = try DiskDeposit.accountKemSeed(umk: b(v["umkHex"]))
        XCTAssertEqual(PqBin.hex(seed), s(kem["seedHex"]))
        XCTAssertEqual(PqBin.hex(try DiskDeposit.accountKemPublicKey(kemSeed: seed)), s(kem["pubHex"]))
        XCTAssertEqual(DiskDeposit.keyIdHex(b(kem["pubHex"])), s(kem["keyIdHex"]))
        let canonical = try DiskDeposit.canonicalBinding(username: s(wire["username"]), irkPubHex: s(wire["irkPubHex"]),
                                                         kemPubHex: s(wire["kemPubHex"]), issuedAt: i64(wire["issuedAt"]))
        XCTAssertEqual(String(decoding: canonical, as: UTF8.self), s(o(v["binding"])["canonical"]))
        let irkPub = try Curve25519.Signing.PublicKey(rawRepresentation: Data(b(v["irkPubHex"])))
        XCTAssertTrue(irkPub.isValidSignature(Data(b(wire["signature"])), for: Data(canonical)))
        // Ours: the same statement, a signature that verifies.
        let irk = try Curve25519.Signing.PrivateKey(rawRepresentation: Data(b(v["irkSeedHex"])))
        let ours = try JSONSerialization.jsonObject(with: try DiskDeposit.bindingJson(username: s(v["username"]), kemSeed: seed, irk: irk,
                                                                                         issuedAt: i64(wire["issuedAt"]))) as! [String: Any]
        XCTAssertEqual(s(ours["kemPubHex"]), s(wire["kemPubHex"]))
        XCTAssertTrue(irkPub.isValidSignature(Data(b(ours["signature"])), for: Data(canonical)))
    }

    func testDepositByteForByteAndRefusals() throws {
        let v = try vectors()
        let d = o(v["deposit"]), domain = s(v["serverDomain"])
        let sealed = try DiskDeposit.seal(accountKemPub: b(o(v["accountKem"])["pubHex"]), serverDomain: domain, diskKey: b(d["diskKeyHex"]),
                                          issuedAt: i64(d["issuedAt"]), eseed: b(d["eseedHex"]))
        XCTAssertEqual(PqBin.hex(sealed), s(d["sealedHex"]))
        XCTAssertTrue(DiskDeposit.isHybrid(sealed))
        XCTAssertFalse(DiskDeposit.isHybrid(b(o(v["migration"])["classicalHex"])))
        let seed = try DiskDeposit.accountKemSeed(umk: b(v["umkHex"]))
        XCTAssertEqual(try DiskDeposit.open(kemSeed: seed, serverDomain: domain, sealed: sealed), b(d["diskKeyHex"]))
        for r in v["openRefusals"] as! [[String: Any]] {
            let k = try (r["umkHex"] as? String).map { try DiskDeposit.accountKemSeed(umk: PqBin.unhex($0)!) } ?? seed
            XCTAssertThrowsError(try DiskDeposit.open(kemSeed: k, serverDomain: (r["serverDomain"] as? String) ?? domain, sealed: sealed), s(r["name"])) {
                XCTAssertEqual(($0 as? PqHybridError)?.code, self.s(r["code"]), self.s(r["name"]))
            }
        }
    }

    func testMigrationOfAClassicalCopy() throws {
        let v = try vectors()
        let m = o(v["migration"]), st = o(m["statement"]), domain = s(v["serverDomain"])
        let canonical = DiskDeposit.canonicalMigration(serverDomain: s(st["serverDomain"]), sealedKeyDigestHex: s(st["sealedKeyDigestHex"]),
                                                       replacesDigestHex: s(st["replacesDigestHex"]), issuedAt: i64(st["issuedAt"]))
        XCTAssertEqual(String(decoding: canonical, as: UTF8.self), s(m["canonical"]))
        let irkPub = try Curve25519.Signing.PublicKey(rawRepresentation: Data(b(v["irkPubHex"])))
        XCTAssertTrue(irkPub.isValidSignature(Data(b(m["signatureHex"])), for: Data(canonical)))
        let irk = try Curve25519.Signing.PrivateKey(rawRepresentation: Data(b(v["irkSeedHex"])))
        let seed = try DiskDeposit.accountKemSeed(umk: b(v["umkHex"]))
        let body = try JSONSerialization.jsonObject(with: try DiskDeposit.migrationBody(
            serverDomain: domain, diskKey: b(o(v["deposit"])["diskKeyHex"]), classicalSealed: b(m["classicalHex"]), kemSeed: seed,
            irk: irk, issuedAt: i64(st["issuedAt"]), eseed: b(m["resealEseedHex"]))) as! [String: Any]
        XCTAssertEqual(s(body["sealedKey"]), s(m["resealedHex"]))
        XCTAssertEqual(NSDictionary(dictionary: o(body["migration"])), NSDictionary(dictionary: st))
        XCTAssertTrue(irkPub.isValidSignature(Data(b(body["signatureHex"])), for: Data(canonical)))
    }
}
