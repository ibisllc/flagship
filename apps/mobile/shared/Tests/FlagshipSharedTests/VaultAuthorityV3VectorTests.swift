import XCTest
@testable import FlagshipCore

final class VaultAuthorityV3VectorTests: XCTestCase {
    private func vectors() throws -> [String: Any] {
        var dir = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        for _ in 0..<14 {
            let url = dir.appendingPathComponent("packages/protocol/test-vectors/vault-authority-v3/vectors.json")
            if FileManager.default.fileExists(atPath: url.path) { return try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any]) }
            dir = dir.deletingLastPathComponent()
        }
        throw VaultError("vector-file-not-found")
    }
    private func changed(_ s: String) -> String { (s.first == "0" ? "1" : "0") + s.dropFirst() }
    func testGenesisCanonicalSignaturesAndTampering() throws {
        let v = try vectors(), rows = try XCTUnwrap(v["genesis"] as? [[String: Any]])
        let secret = try CanonicalJson.hexToBytes(XCTUnwrap(v["ownerSecretKeyHex"] as? String))
        for row in rows {
            let r = try XCTUnwrap(row["record"] as? [String: Any])
            func text(_ n: String) throws -> String { try XCTUnwrap(r[n] as? String) }
            let g = try VaultGenesisV3(vaultId: text("vaultId"), ownerPub: text("ownerPub"), ownerGeneration: XCTUnwrap(r["ownerGeneration"] as? NSNumber).int64Value, policyDigest: text("policyDigest"), recoveryPub: text("recoveryPub"))
            let sig = try XCTUnwrap(row["signature"] as? String)
            XCTAssertEqual(String(decoding: try VaultAuthorityV3.genesisCanonical(g), as: UTF8.self), row["canonical"] as? String)
            XCTAssertEqual(try VaultAuthorityV3.genesisDigest(g), row["digest"] as? String)
            XCTAssertTrue(VaultAuthorityV3.verifyGenesis(g, signature: sig))
            XCTAssertTrue(VaultAuthorityV3.verifyGenesis(g, signature: try VaultAuthorityV3.signGenesis(g, ownerSecret: secret)))
            var variants = [VaultGenesisV3]()
            var x = g; x.vaultId = changed(x.vaultId); variants.append(x)
            x = g; x.ownerPub = changed(x.ownerPub); variants.append(x)
            x = g; x.policyDigest = changed(x.policyDigest); variants.append(x)
            x = g; x.ownerGeneration += 1; variants.append(x)
            x = g; x.recoveryPub = x.recoveryPub.isEmpty ? x.ownerPub : changed(x.recoveryPub); variants.append(x)
            for variant in variants { XCTAssertFalse(VaultAuthorityV3.verifyGenesis(variant, signature: sig)) }
            XCTAssertFalse(VaultAuthorityV3.verifyGenesis(g, signature: String(sig.prefix(128))))
            for offset in [0, 128] {
                let i = sig.index(sig.startIndex, offsetBy: offset)
                let altered = String(sig[..<i]) + changed(String(sig[i...]))
                XCTAssertFalse(VaultAuthorityV3.verifyGenesis(g, signature: altered))
            }
            for n in [Int64(-1), 9_007_199_254_740_992] { x = g; x.ownerGeneration = n; XCTAssertThrowsError(try VaultAuthorityV3.genesisCanonical(x)) }
        }
    }
    func testEnrollmentBindsEveryField() throws {
        let v = try vectors(), row = try XCTUnwrap(v["enrollment"] as? [String: Any]), r = try XCTUnwrap(row["record"] as? [String: String])
        func enrollment(_ r: [String: String]) -> VaultWriterEnrollmentV3 {
            VaultWriterEnrollmentV3(vaultId: r["vaultId"]!, genesisDigest: r["genesisDigest"]!, stateDigest: r["stateDigest"]!, grantId: r["grantId"]!, writerPub: r["writerPub"]!, permissionsDigest: r["permissionsDigest"]!, pairingSession: r["pairingSession"]!, challenge: r["challenge"]!)
        }
        let e = enrollment(r), sig = try XCTUnwrap(row["signature"] as? String)
        XCTAssertEqual(String(decoding: try VaultAuthorityV3.enrollmentCanonical(e), as: UTF8.self), row["canonical"] as? String)
        XCTAssertTrue(VaultAuthorityV3.verifyWriterPossession(e, signature: sig))
        for (field, old) in r { var modified = r; modified[field] = changed(old); XCTAssertFalse(VaultAuthorityV3.verifyWriterPossession(enrollment(modified), signature: sig)) }
        XCTAssertFalse(VaultAuthorityV3.verifyWriterPossession(e, signature: String(sig.prefix(128))))
        var bad = e; bad.challenge = ""; XCTAssertThrowsError(try VaultAuthorityV3.enrollmentCanonical(bad))
    }
}
