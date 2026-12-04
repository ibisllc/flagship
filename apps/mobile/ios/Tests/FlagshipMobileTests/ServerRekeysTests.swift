import XCTest
import CryptoKit
@testable import FlagshipUI
@testable import FlagshipCore
import FlagshipAPI

/// The phone's side of the per-server re-keys (ServerRekeys.swift): both carriers per server from the new
/// account key, and the disk key sealed again to the new account key under its confirmation.
final class ServerRekeysTests: XCTestCase {
    /// The box's receive key (pq-suites.md §23): re-keys are hybrid-sealed to it.
    private let kemSeed = [UInt8](repeating: 0x4b, count: 32)
    private var kemPub: [UInt8] { try! PqHybrid.hybridSealKeygen(seed: kemSeed).publicKey }

    func testBuildsBothReKeysFromTheNewAccountKey() throws {
        let root = Curve25519.Signing.PrivateKey()
        let box = Curve25519.Signing.PrivateKey()
        let oldUmk = [UInt8](repeating: 1, count: 32), newUmk = [UInt8](repeating: 2, count: 32)
        let items = try ServerRekeys.build(targets: [.init(serverDomain: "home.alice.flagship.services", boxPub: Array(box.publicKey.rawRepresentation), boxKemPub: kemPub)],
                                           toEpoch: 3, oldUmk: oldUmk, newUmk: newUmk, issuedAt: 9, adminRoot: root, hybrid: nil)
        XCTAssertEqual(items.compactMap { ($0["carrier"] as? [String: Any])?["kind"] as? String }, ["cgk-rekey", "swk-rekey"])
        for item in items {
            let c = item["carrier"] as! [String: Any], r = c["rekey"] as! [String: Any]
            let sealed = [UInt8](HexUtil.decode(r["sealedHex"] as! String)!)
            let cgkKind = c["kind"] as? String == "cgk-rekey"
            let opened = Data(try BoxKem.openAtBox(kemSeed: kemSeed, purpose: cgkKind ? BoxKem.purposeCgkRekey : BoxKem.purposeSwkRekey,
                                                   serverDomain: "home.alice.flagship.services", toEpoch: 3, sealed: sealed))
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
        let oldUmk = [UInt8](repeating: 0x21, count: 32), newUmk = [UInt8](repeating: 0x22, count: 32)
        let diskKey = Data(repeating: 7, count: 32)
        // A pre-0.5 copy (X25519 to the old account key) and a hybrid one under the old account root both move to the
        // new account root (pq-suites.md §24).
        let classical = try SecretSeal.sealForEd25519Recipient(plaintext: diskKey, recipientEd25519Pub: oldIrk.publicKey.rawRepresentation)
        let hybridOld = Data(try DiskDeposit.seal(accountKemPub: try DiskDeposit.accountKemPublicKey(kemSeed: try DiskDeposit.accountKemSeed(umk: oldUmk)),
                                                  serverDomain: "home.alice.flagship.services", diskKey: [UInt8](diskKey), issuedAt: 1))
        for onFile in [classical, hybridOld] {
            let body = try XCTUnwrap(try ServerRekeys.resealBody(serverDomain: "Home.alice.flagship.services", sealedOnFile: onFile, oldIrk: oldIrk,
                                                                 oldUmk: oldUmk, newIrk: newIrk, newUmk: newUmk, toEpoch: 2, issuedAt: 5))
            let again = HexUtil.decode(body["sealedKey"] as! String)!
            XCTAssertTrue(DiskDeposit.isHybrid([UInt8](again)))
            XCTAssertEqual(try DiskDeposit.open(kemSeed: try DiskDeposit.accountKemSeed(umk: newUmk), serverDomain: "home.alice.flagship.services",
                                                sealed: [UInt8](again)), [UInt8](diskKey))
            let c = body["confirm"] as! [String: Any]
            XCTAssertEqual(c["sealedKeyDigestHex"] as? String, HexUtil.encode(Data(SHA256.hash(data: again))))
            XCTAssertTrue(AccountKeyRotation.verifyRekey({
                try AccountKeyRotation.canonicalLuksRekeyConfirm(serverDomain: "home.alice.flagship.services", toEpoch: 2,
                                                                 sealedKeyDigestHex: c["sealedKeyDigestHex"] as! String, issuedAt: 5)
            }, signatureHex: body["signatureHex"] as! String, signerPubHex: HexUtil.encode(newIrk.publicKey.rawRepresentation)))
            // Already sealed to the new account root: left alone.
            XCTAssertNil(try ServerRekeys.resealBody(serverDomain: "home.alice.flagship.services", sealedOnFile: again, oldIrk: oldIrk,
                                                     oldUmk: oldUmk, newIrk: newIrk, newUmk: newUmk, toEpoch: 2, issuedAt: 5))
        }
    }

    func testBuildsTheDiskReKeyAndOnlyTheFamiliesDue() throws {
        let root = Curve25519.Signing.PrivateKey(), box = Curve25519.Signing.PrivateKey(), irk = Curve25519.Signing.PrivateKey()
        let d = "home.alice.flagship.services"
        let diskKey = [UInt8](repeating: 0x44, count: 64)
        let items = try ServerRekeys.build(targets: [.init(serverDomain: d, boxPub: Array(box.publicKey.rawRepresentation), boxKemPub: kemPub)], toEpoch: 3,
                                           oldUmk: nil, newUmk: [UInt8](repeating: 2, count: 32), issuedAt: 9, adminRoot: root, hybrid: nil,
                                           families: [d: ["disk"]], diskKeys: [d: diskKey], newIrk: irk)
        XCTAssertEqual(items.count, 1)
        let c = items[0]["carrier"] as! [String: Any], r = c["rekey"] as! [String: Any]
        XCTAssertEqual(c["kind"] as? String, "disk-rekey")
        let plain = Data(try BoxKem.openAtBox(kemSeed: kemSeed, purpose: BoxKem.purposeDiskRekey, serverDomain: d,
                                              sealed: [UInt8](HexUtil.decode(r["sealedHex"] as! String)!)))
        XCTAssertEqual(String(decoding: plain, as: UTF8.self), "flagship/disk-rekey-key/v1|\(d)|3|\(HexUtil.encode(Data(diskKey)))")
        let canonical = { try AccountKeyRotation.canonicalDiskRekey(serverDomain: d, toEpoch: 3, sealedHex: r["sealedHex"] as! String, issuedAt: 9) }
        XCTAssertTrue(AccountKeyRotation.verifyRekey(canonical, signatureHex: c["signatureHex"] as! String, signerPubHex: HexUtil.encode(root.publicKey.rawRepresentation)))
        XCTAssertTrue(AccountKeyRotation.verifyRekey(canonical, signatureHex: c["confirmHex"] as! String, signerPubHex: HexUtil.encode(irk.publicKey.rawRepresentation)))
        // An SWK re-key needs the retired account key; without it none is built.
        let swk = try ServerRekeys.build(targets: [.init(serverDomain: d, boxPub: Array(box.publicKey.rawRepresentation), boxKemPub: kemPub)], toEpoch: 3,
                                         oldUmk: nil, newUmk: [UInt8](repeating: 2, count: 32), issuedAt: 9, adminRoot: root, hybrid: nil,
                                         families: [d: ["swk"]])
        XCTAssertTrue(swk.isEmpty)
    }

    func testResendsOnlyWhatAServerStillListsForThisChange() {
        let st = { (epoch: Int64?, due: [String]) in
            AccountKeyBoxStatus(trustedEpoch: epoch, hintedEpoch: nil, holdingOwnerKey: true, rekeyDue: due, lastError: nil, capability: AccountKeyBoxStatus.capabilityV1)
        }
        ServerRekeys.setOutbox([])
        let due = ServerRekeys.dueFamilies(statuses: ["a.x": st(3, ["cgk", "disk"]), "b.x": st(2, ["cgk"]), "c.x": st(3, [])], keyEpoch: 3)
        XCTAssertEqual(due, ["a.x": ["cgk", "disk"]])
        // Something for that server still waits in the outbox: it goes on its own.
        ServerRekeys.setOutbox([["serverDomain": "a.x", "carrier": ["kind": "cgk-rekey"]]])
        XCTAssertTrue(ServerRekeys.dueFamilies(statuses: ["a.x": st(3, ["cgk"])], keyEpoch: 3).isEmpty)
        ServerRekeys.setOutbox([])
    }
}

extension ServerRekeysTests {
    func testAServerWithoutAVerifiedReceiveKeyGetsNoReKey() throws {
        let items = try ServerRekeys.build(targets: [.init(serverDomain: "home.alice.flagship.services", boxPub: [UInt8](repeating: 9, count: 32), boxKemPub: nil)],
                                           toEpoch: 3, oldUmk: [UInt8](repeating: 1, count: 32), newUmk: [UInt8](repeating: 2, count: 32),
                                           issuedAt: 9, adminRoot: Curve25519.Signing.PrivateKey(), hybrid: nil)
        XCTAssertTrue(items.isEmpty)
    }
}
