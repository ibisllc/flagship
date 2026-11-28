import XCTest
import CryptoKit
@testable import FlagshipUI
@testable import FlagshipCore

/// The phone's side of the per-server re-keys (ServerRekeys.swift): both carriers per server from the new
/// account key, and the disk key sealed again to the new account key under its confirmation.
final class ServerRekeysTests: XCTestCase {
    func testBuildsBothReKeysFromTheNewAccountKey() throws {
        let root = Curve25519.Signing.PrivateKey()
        let box = Curve25519.Signing.PrivateKey()
        let oldUmk = [UInt8](repeating: 1, count: 32), newUmk = [UInt8](repeating: 2, count: 32)
        let items = try ServerRekeys.build(targets: [.init(serverDomain: "home.alice.flagship.services", boxPub: Array(box.publicKey.rawRepresentation))],
                                           toEpoch: 3, oldUmk: oldUmk, newUmk: newUmk, issuedAt: 9, adminRoot: root, hybrid: nil)
        XCTAssertEqual(items.compactMap { ($0["carrier"] as? [String: Any])?["kind"] as? String }, ["cgk-rekey", "swk-rekey"])
        for item in items {
            let c = item["carrier"] as! [String: Any], r = c["rekey"] as! [String: Any]
            let sealed = HexUtil.decode(r["sealedHex"] as! String)!
            let opened = try SecretSeal.openWithEd25519Seed(blob: sealed, recipientEd25519Seed: box.rawRepresentation)
            if c["kind"] as? String == "cgk-rekey" {
                XCTAssertEqual(opened, CloudGossip.deriveCGK(umkSeed: Data(newUmk)))
            } else {
                XCTAssertEqual(opened, ServerKeys.deriveSwk(umkSeed: Data(newUmk), serverId: "home.alice.flagship.services"))
                XCTAssertEqual(r["oldSwkCommitHex"] as? String,
                               try AccountKeyRotation.swkCommitHex(Array(ServerKeys.deriveSwk(umkSeed: Data(oldUmk), serverId: "home.alice.flagship.services")!)))
            }
        }
    }

    func testSealsTheDiskKeyAgainUnderTheNewKey() throws {
        let oldIrk = Curve25519.Signing.PrivateKey(), newIrk = Curve25519.Signing.PrivateKey()
        let diskKey = Data(repeating: 7, count: 32)
        let onFile = try SecretSeal.sealForEd25519Recipient(plaintext: diskKey, recipientEd25519Pub: oldIrk.publicKey.rawRepresentation)
        let body = try XCTUnwrap(try ServerRekeys.resealBody(serverDomain: "Home.alice.flagship.services", sealedOnFile: onFile, oldIrk: oldIrk,
                                                             newIrk: newIrk, toEpoch: 2, issuedAt: 5))
        let again = HexUtil.decode(body["sealedKey"] as! String)!
        XCTAssertEqual(try SecretSeal.openWithEd25519Seed(blob: again, recipientEd25519Seed: newIrk.rawRepresentation), diskKey)
        let c = body["confirm"] as! [String: Any]
        XCTAssertEqual(c["sealedKeyDigestHex"] as? String, HexUtil.encode(Data(SHA256.hash(data: again))))
        XCTAssertTrue(AccountKeyRotation.verifyRekey({
            try AccountKeyRotation.canonicalLuksRekeyConfirm(serverDomain: "home.alice.flagship.services", toEpoch: 2,
                                                             sealedKeyDigestHex: c["sealedKeyDigestHex"] as! String, issuedAt: 5)
        }, signatureHex: body["signatureHex"] as! String, signerPubHex: HexUtil.encode(newIrk.publicKey.rawRepresentation)))
        // Already sealed to the new key: left alone.
        XCTAssertNil(try ServerRekeys.resealBody(serverDomain: "home.alice.flagship.services", sealedOnFile: again, oldIrk: oldIrk,
                                                 newIrk: newIrk, toEpoch: 2, issuedAt: 5))
    }
}
