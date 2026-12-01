import XCTest
import CryptoKit
@testable import FlagshipCore
import FlagshipAPI

/// Flagship Vault on iOS against packages/protocol/test-vectors/vault (ids, owner key, slots, the signed bytes, the
/// block prices) and the owner calls against the mock `.com`. Mirrors Android's FlagshipVaultTest.
final class FlagshipVaultVectorTests: XCTestCase {
    private func vectors() throws -> [String: Any] {
        var dir = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        for _ in 0..<14 {
            let url = dir.appendingPathComponent("packages/protocol/test-vectors/vault/vectors.json")
            if FileManager.default.fileExists(atPath: url.path) {
                return try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any])
            }
            dir = dir.deletingLastPathComponent()
        }
        throw XCTSkip("vault/vectors.json not found above \(#filePath)")
    }

    private func int64(_ v: Any?) -> Int64 { (v as? NSNumber)?.int64Value ?? -999 }
    private func bytes(_ h: String) throws -> [UInt8] { try CanonicalJson.hexToBytes(h) }

    func testDerivesTheVaultIdOwnerKeyAndSlots() throws {
        let v = try vectors()
        let umk = try bytes(v["umkSeedHex"] as! String)
        let k = try FlagshipVault.keys(umk: umk)
        XCTAssertEqual(k.vaultId, v["vaultId"] as? String)
        XCTAssertEqual(k.ownerPub, v["ownerPub"] as? String)
        for s in try XCTUnwrap(v["slots"] as? [[String: String]]) {
            XCTAssertEqual(FlagshipVault.slot(umk: umk, serverDomain: s["serverDomain"]!), s["slot"])
        }
    }

    func testBuildsTheSignedBytesAndSignsThemUnderTheVectorsKeys() throws {
        let v = try vectors()
        let umk = try bytes(v["umkSeedHex"] as! String)
        let owner = try FlagshipVault.keys(umk: umk)
        let open = try XCTUnwrap(v["open"] as? [String: Any])
        let ob = FlagshipVault.openCanonical(vaultId: open["vaultId"] as! String, ownerPub: open["ownerPub"] as! String, issuedAt: int64(open["issuedAt"]))
        XCTAssertEqual(String(decoding: ob, as: UTF8.self), open["canonical"] as? String)
        // CryptoKit's Ed25519 signatures are randomized: the vectors' signature must verify, and ours too.
        XCTAssertTrue(owner.signer.publicKey.isValidSignature(try bytes(open["signature"] as! String), for: ob))
        XCTAssertTrue(owner.signer.publicKey.isValidSignature(try bytes(try FlagshipVault.sign(owner.signer, ob)), for: ob))
        let w = try XCTUnwrap(v["writer"] as? [String: Any])
        let wb = FlagshipVault.writerCanonical(vaultId: w["vaultId"] as! String, slot: w["slot"] as! String, writerPub: w["writerPub"] as! String,
                                               issuedAt: int64(w["issuedAt"]))
        XCTAssertEqual(String(decoding: wb, as: UTF8.self), w["canonical"] as? String)
        XCTAssertTrue(owner.signer.publicKey.isValidSignature(try bytes(w["signature"] as! String), for: wb))
        let writer = try Curve25519.Signing.PrivateKey(rawRepresentation: try bytes(v["writerSeedHex"] as! String))
        XCTAssertEqual(CanonicalJson.hex(Array(writer.publicKey.rawRepresentation)), v["writerPub"] as? String)
        for r in try XCTUnwrap(v["requests"] as? [[String: Any]]) {
            let req = VaultRequest(vaultId: r["vaultId"] as! String, signerPub: r["signerPub"] as! String, op: r["op"] as! String,
                                   slot: r["slot"] as! String, object: r["object"] as! String, arg: r["arg"] as! String, issuedAt: int64(r["issuedAt"]))
            let b = FlagshipVault.requestCanonical(req)
            XCTAssertEqual(String(decoding: b, as: UTF8.self), r["canonical"] as? String)
            let pub = (r["by"] as? String) == "owner" ? owner.signer.publicKey : writer.publicKey
            XCTAssertTrue(pub.isValidSignature(try bytes(r["signature"] as! String), for: b))
        }
    }

    func testPricesBlocksLikeTheProtocol() throws {
        for p in try XCTUnwrap(try vectors()["pricing"] as? [[String: Any]]) {
            XCTAssertEqual(VaultNumbers.defaults.unitsPerMonth(int64(p["blocks"])), int64(p["unitsPerMonth"]))
        }
        XCTAssertEqual(VaultNumbers.parse(nil), .defaults)
        XCTAssertEqual(VaultNumbers.parse(["blockGb": 25, "includedBlocks": ["pro": 2]]).blockGb, 25)
        XCTAssertEqual(VaultNumbers.parse(["readOnlyDays": 90, "deleteAfterDays": 10]), .defaults, "an impossible lapse keeps the defaults")
    }

    func testOwnerCallsAreSignedNameNoAccountAndListByServer() async throws {
        let com = MockVaultComClient()
        let s = VaultService(com: com, now: { 1_800_000_000_000 })
        let umk = [UInt8](repeating: 9, count: 32)
        let keys = try FlagshipVault.keys(umk: umk, serverDomain: "home.harry.flagship.services")
        try await s.openFor(keys, slot: keys.slot!, writerPub: String(repeating: "EA", count: 32))
        XCTAssertEqual(com.writers[keys.slot!], String(repeating: "ea", count: 32))
        com.view = VaultView(capacityBytes: 50 << 30, paidBlocks: 1, paidUntil: 1_900_000_000_000)
        let view = try await s.status(umk: umk)
        XCTAssertEqual(view.paidBlocks, 1)
        com.objects = [(keys.slot!, String(repeating: "aa", count: 16), 1, 5), (String(repeating: "ff", count: 16), String(repeating: "bb", count: 16), 2, 9)]
        let list = try await s.list(umk: umk, servers: ["Home.harry.flagship.services"])
        XCTAssertEqual(list.map(\.object), [String(repeating: "bb", count: 16), String(repeating: "aa", count: 16)])
        XCTAssertNil(list[0].server)
        XCTAssertEqual(list[1].server, "Home.harry.flagship.services")
        let d = try await s.download(umk: umk, slot: keys.slot!, object: String(repeating: "aa", count: 16))
        XCTAssertEqual(d.url, com.downloadURL)
        // Another key can't open the same vault.
        let other = try FlagshipVault.keys(umk: [UInt8](repeating: 1, count: 32))
        com.ownerPub = String(repeating: "00", count: 32)
        do {
            try await s.openFor(other, slot: "x", writerPub: "y")
            XCTFail("opened under another key")
        } catch let e as VaultError {
            XCTAssertEqual(e.code, "vault-taken")
        }
    }
}
