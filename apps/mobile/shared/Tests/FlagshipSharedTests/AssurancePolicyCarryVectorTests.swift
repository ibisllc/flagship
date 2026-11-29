import XCTest
import CryptoKit
@testable import FlagshipAPI
@testable import FlagshipCore

/// test-vectors/assurance-policy/carry.json: the carry that continues a policy chain under an account's new name.
final class AssurancePolicyCarryVectorTests: XCTestCase {
    private func load() throws -> [String: Any] {
        var dir = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        for _ in 0..<14 {
            let url = dir.appendingPathComponent("packages/protocol/test-vectors/assurance-policy/carry.json")
            if FileManager.default.fileExists(atPath: url.path) {
                return try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any])
            }
            dir = dir.deletingLastPathComponent()
        }
        throw XCTSkip("carry.json not found above \(#filePath)")
    }

    private func decode<T: Decodable>(_ t: T.Type, _ o: Any?) throws -> T {
        try JSONDecoder().decode(T.self, from: JSONSerialization.data(withJSONObject: try XCTUnwrap(o)))
    }

    private let yes: AssurancePolicyCarry.SignatureCheck = { _, _ in (true, true) }

    func testCanonicalBytesDigestsAndScopeIds() throws {
        let v = try load()
        let c = v["carry"] as! [String: Any]
        let carry = try decode(AssurancePolicyCarry.self, c["carry"])
        XCTAssertEqual(String(decoding: try AssurancePolicyCarry.canonical(carry), as: UTF8.self), c["canonical"] as? String)
        XCTAssertEqual(try AssurancePolicyCarry.digest(carry), c["digest"] as? String)
        let first = (v["cases"] as! [[String: Any]])[0]
        XCTAssertEqual(AssurancePolicyCarry.renameOrderDigest(try decode(CarriedRenameOrder.self, first["renameOrder"])), v["renameOrderDigest"] as? String)
        for s in v["renamedScopeIds"] as! [[String: Any]] {
            let kind = try XCTUnwrap(PolicyScopeKind(rawValue: s["kind"] as! String))
            XCTAssertEqual(AssurancePolicyCarry.renamedScopeId(kind: kind, id: s["id"] as! String, oldName: s["oldName"] as! String, newName: s["newName"] as! String),
                           s["expected"] as? String)
        }
    }

    func testBuildsTheCarryASigningDeviceSends() throws {
        let v = try load()
        for c in v["forRename"] as! [[String: Any]] {
            let name = c["name"] as! String
            let order = try decode(CarriedRenameOrder.self, c["renameOrder"])
            let got = AssurancePolicyCarry.forRename(state: try decode(PolicyState.self, c["state"]), order: order.request,
                                                     signerKind: try XCTUnwrap(PolicySignerKind(rawValue: c["signerKind"] as! String)),
                                                     signerKeyId: c["signerKeyId"] as! String,
                                                     suite: try XCTUnwrap(SignatureSuite(rawValue: c["suite"] as! String)),
                                                     issuedAt: (c["issuedAt"] as! NSNumber).int64Value)
            guard let expected = c["expected"] as? [String: Any] else { XCTAssertNil(got, name); continue }
            XCTAssertEqual(got, try decode(AssurancePolicyCarry.self, expected["carry"]), name)
            XCTAssertEqual(String(decoding: try AssurancePolicyCarry.canonical(try XCTUnwrap(got)), as: UTF8.self), expected["canonical"] as? String, name)
        }
    }

    func testEveryCaseDecidesAsTheVectorsSay() throws {
        let v = try load()
        let authority = try Curve25519.Signing.PublicKey(rawRepresentation: HexUtil.decode(v["authorityPubHex"] as! String)!)
        for c in v["cases"] as! [[String: Any]] {
            let name = c["name"] as! String
            let order = c["renameOrder"] is NSNull ? nil : try decode(CarriedRenameOrder.self, c["renameOrder"])
            if let order { XCTAssertTrue(authority.isValidSignature(HexUtil.decode(order.signatureHex)!, for: Data(order.canonical)), name) }
            let state = try decode(PolicyState.self, c["state"])
            let carry = try decode(AssurancePolicyCarry.self, c["carry"])
            let expect = c["expect"] as! [String: Any]
            do {
                let got = try AssurancePolicyCarry.apply(state, carry, account: c["account"] as! String, renameOrder: order, check: yes)
                XCTAssertEqual(expect["ok"] as? Bool, true, name)
                XCTAssertEqual(got, try decode(PolicyState.self, expect["state"]), name)
            } catch let e as PolicyError {
                XCTAssertEqual(e.code, expect["error"] as? String, name)
            }
        }
    }

    func testAServedChainWithACarryDecodes() throws {
        let v = try load()
        let c = v["carry"] as! [String: Any]
        let first = (v["cases"] as! [[String: Any]])[0]
        let body: [String: Any] = ["chain": [["carry": c["carry"]!, "renameOrder": first["renameOrder"]!, "signature": ["suite": "hybrid-ed25519-mldsa65/v1", "signature": "00"]]]]
        struct Body: Decodable { let chain: [AssurancePolicyEntry] }
        let entries = try JSONDecoder().decode(Body.self, from: JSONSerialization.data(withJSONObject: body)).chain
        guard case .carry(let carry, let order, _) = entries[0] else { return XCTFail("not a carry") }
        XCTAssertEqual(carry.generation, 3)
        XCTAssertNotNil(order)
        XCTAssertNil(entries[0].signedChange)
    }
}
