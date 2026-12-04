import XCTest
@testable import FlagshipCore

/// Pins the Swift `BoxKem` (the box's receive key, pq-suites.md §23) to packages/protocol/test-vectors/box-kem
/// (tools/box-kem-vectors.ts): the binding under the STK binding, every seal byte for byte, every refusal.
final class BoxKemVectorTests: XCTestCase {
    private func vectors() throws -> [String: Any] {
        var dir = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        for _ in 0..<8 {
            let url = dir.appendingPathComponent("packages/protocol/test-vectors/box-kem/vectors.json")
            if let data = try? Data(contentsOf: url) { return try JSONSerialization.jsonObject(with: data) as! [String: Any] }
            dir = dir.deletingLastPathComponent()
        }
        throw XCTSkip("box-kem vectors not found above \(#filePath)")
    }
    private func o(_ v: Any?) -> [String: Any] { v as! [String: Any] }
    private func s(_ v: Any?) -> String { v as! String }
    private func b(_ v: Any?) -> [UInt8] { PqBin.unhex(v as! String)! }

    private func stkBinding(_ v: [String: Any]) throws -> VerifiedPqKeyBinding {
        let stk = o(v["stk"]), wire = o(o(v["binding"])["wire"])
        return try PqTrust.verifyPqKeyBinding(stk["binding"], PqBindingExpectation(
            role: "box-stk", subjectId: s(v["serverDomain"]), ed25519PubHex: s(stk["pubHex"]), now: (wire["issuedAt"] as! NSNumber).int64Value))
    }

    func testBindingVerifiesAndRefusals() throws {
        let v = try vectors()
        let kem = o(v["kem"]), binding = o(v["binding"]), domain = s(v["serverDomain"])
        XCTAssertEqual(BoxKem.keyIdHex(b(kem["pubHex"])), s(kem["keyIdHex"]))
        let sb = try stkBinding(v)
        XCTAssertEqual(PqBin.hex(try BoxKem.verifyBinding(binding["wire"], serverDomain: domain, stkBinding: sb)), s(kem["pubHex"]))
        let w = o(binding["wire"])
        XCTAssertEqual(String(decoding: try BoxKem.canonicalBinding(serverDomain: s(w["serverDomain"]), stkPubHex: s(w["stkPubHex"]),
                                                                    kemPubHex: s(w["kemPubHex"]), issuedAt: (w["issuedAt"] as! NSNumber).int64Value),
                              as: UTF8.self), s(binding["canonical"]))
        for r in v["bindingRefusals"] as! [[String: Any]] where r["useOtherStkBinding"] == nil {
            XCTAssertThrowsError(try BoxKem.verifyBinding(r["wire"], serverDomain: (r["serverDomain"] as? String) ?? domain, stkBinding: sb), s(r["name"])) {
                XCTAssertEqual(($0 as? BoxKem.Failure)?.code, self.s(r["code"]), self.s(r["name"]))
            }
        }
    }

    func testSealsByteForByteAndRefusals() throws {
        let v = try vectors()
        let kem = o(v["kem"]), domain = s(v["serverDomain"])
        for c in v["seals"] as! [[String: Any]] {
            let epoch = (c["toEpoch"] as? NSNumber)?.int64Value
            let sealed = try BoxKem.sealToBox(boxKemPub: b(kem["pubHex"]), purpose: s(c["purpose"]), serverDomain: domain, toEpoch: epoch,
                                              plaintext: b(c["plaintextHex"]), issuedAt: (c["issuedAt"] as! NSNumber).int64Value, eseed: b(c["eseedHex"]))
            XCTAssertEqual(PqBin.hex(sealed), s(c["sealedHex"]), s(c["name"]))
            XCTAssertEqual(try BoxKem.openAtBox(kemSeed: b(kem["seedHex"]), purpose: s(c["purpose"]), serverDomain: domain, toEpoch: epoch, sealed: sealed),
                           b(c["plaintextHex"]))
        }
        for r in v["sealRefusals"] as! [[String: Any]] {
            XCTAssertThrowsError(try BoxKem.openAtBox(kemSeed: b(r["kemSeedHex"] ?? kem["seedHex"]), purpose: s(r["purpose"]),
                                                      serverDomain: (r["serverDomain"] as? String) ?? domain,
                                                      toEpoch: (r["toEpoch"] as? NSNumber)?.int64Value, sealed: b(r["sealedHex"])), s(r["name"])) {
                XCTAssertEqual(($0 as? PqHybridError)?.code, self.s(r["code"]), self.s(r["name"]))
            }
        }
    }

    func testSwkDeliveryCarrierCanonical() throws {
        let v = try vectors()
        let d = o(v["swkDelivery"]), domain = s(v["serverDomain"])
        let carrier = s(d["carrierHex"])
        let obj = try JSONSerialization.jsonObject(with: Data(b(carrier))) as! [String: Any]
        let delivery = SwkDelivery.Delivery(serverDomain: s(obj["serverDomain"]), sealed: Data(b(obj["sealed"])), issuedAt: (obj["issuedAt"] as! NSNumber).int64Value)
        XCTAssertEqual(String(decoding: try SwkDelivery.canonicalBytes(delivery), as: UTF8.self), s(d["canonical"]))
        let opened = try BoxKem.openAtBox(kemSeed: b(o(v["kem"])["seedHex"]), purpose: BoxKem.purposeSwkDelivery, serverDomain: domain, sealed: [UInt8](delivery.sealed))
        XCTAssertEqual(opened, b((v["seals"] as! [[String: Any]])[0]["plaintextHex"]))
    }
}
