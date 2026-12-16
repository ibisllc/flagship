import XCTest
@testable import FlagshipCore
import FlagshipAPI

/// The phone's recipe producer matches packages/protocol/test-vectors/recipe-producer (pq-suites.md §31.9).
final class RecipeProducerVectorTests: XCTestCase {
    private func vectors() throws -> [String: Any] {
        var dir = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        for _ in 0..<14 {
            let url = dir.appendingPathComponent("packages/protocol/test-vectors/recipe-producer/vectors.json")
            if FileManager.default.fileExists(atPath: url.path) {
                return try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any])
            }
            dir = dir.deletingLastPathComponent()
        }
        throw XCTSkip("vectors not found above \(#filePath)")
    }

    private func hex(_ v: Any?) -> Data { HexUtil.decode(v as! String)! }
    private func i64(_ v: Any?) -> Int64 { (v as! NSNumber).int64Value }

    func testDigestsEachInstallBlob() throws {
        for b in try vectors()["blobs"] as! [[String: Any]] {
            let o = b["blob"] as! [String: Any]
            let a = o["authCode"] as! [String: Any]
            let code = AuthCode(version: a["version"] as! Int, serial: a["serial"] as! String, username: a["username"] as! String,
                                serverName: a["serverName"] as! String, serverDomain: a["serverDomain"] as! String,
                                delegatedPubKey: hex(a["delegatedPubKey"]), userPubKey: hex(a["userPubKey"]),
                                issuedAt: i64(a["issuedAt"]), expiresAt: i64(a["expiresAt"]),
                                adminRootPubKey: (a["adminRootPubKey"] as? String).flatMap(HexUtil.decode))
            let blob = InstallBlob(version: o["version"] as! Int, serverDomain: o["serverDomain"] as! String, username: o["username"] as! String,
                                   serverName: o["serverName"] as! String, phoneDelegatedPubKey: hex(o["phoneDelegatedPubKey"]),
                                   registrationUrl: o["registrationUrl"] as! String, authCode: code,
                                   authCodeUserSignature: hex(o["authCodeUserSignature"]), installerGitRef: o["installerGitRef"] as! String,
                                   rckPubKey: hex(o["rckPubKey"]), bootUnlockMode: o["bootUnlockMode"] as? String,
                                   diskEncryption: o["diskEncryption"] as? String)
            XCTAssertEqual(blob.digestHex(), b["digest"] as? String)
        }
    }

    func testSignsTheAccountKeysDelegation() throws {
        let v = try vectors()
        let rec = try Credential.parseRecord(v["credential"])
        XCTAssertEqual(rec.recordHashHex, v["recordHash"] as? String)
        XCTAssertEqual(rec.credIdHex, v["credId"] as? String)
        let want = v["delegation"] as! [String: Any]
        let ak = v["accountKey"] as! [String: Any]
        let made = try RecipeSigner.make(umk: [UInt8](hex(v["umkHex"])), accountId: want["accountId"] as! String, headKeyId: ak["id"] as? String,
                                         credId: v["credId"] as! String, record: rec, now: i64(v["now"]))
        let got = try XCTUnwrap(made.delegation.object)
        for (k, x) in want where k != "sig" {
            let g = try XCTUnwrap(got[k], k)
            if let s = x as? String { XCTAssertEqual(g.string, s, k) } else { XCTAssertEqual(g.safeInt, i64(x), k) }
        }
        // CryptoKit's Ed25519 is not deterministic, so check the signature instead of comparing it: both ours and the
        // vector's verify over the same bytes under the account key.
        var body = got
        let sig = try XCTUnwrap(body.removeValue(forKey: "sig")?.object)
        let pub = try XCTUnwrap(PqBin.unhex((ak["edPub"] as! String) + (ak["mldsaPub"] as! String)))
        let bytes = [UInt8](try CanonicalJson.canonicalJsonBytes(.object(body)))
        func verifies(_ s: [String: Any]) -> Bool {
            guard let sg = PqBin.unhex((s["ed"] as! String) + (s["mldsa"] as! String)) else { return false }
            return (try? PqHybrid.hybridVerify(publicKey: pub, purpose: RecipeSigner.tag, payload: bytes, signature: sg)) != nil
        }
        XCTAssertTrue(verifies(["ed": sig["ed"]!.string!, "mldsa": sig["mldsa"]!.string!]), "ours")
        XCTAssertTrue(verifies(want["sig"] as! [String: Any]), "the vector's")
        // Another key than the head names refuses.
        XCTAssertThrowsError(try RecipeSigner.make(umk: [UInt8](repeating: 1, count: 32), accountId: "ab", headKeyId: ak["id"] as? String,
                                                   credId: v["credId"] as! String, record: rec, now: 1))
        // `.com`'s attestation is completed with the delegation and this phone's record.
        let trust = made.trust(.object(["recipeAccount": .string("x")]))
        XCTAssertNotNil(trust.object?["delegation"])
        XCTAssertNotNil(trust.object?["credential"])
    }
}
