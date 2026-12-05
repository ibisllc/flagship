import XCTest
@testable import FlagshipCore

/// Pins the Swift `DiskBackupManifest` (pq-suites.md §31.2 R2) to packages/protocol/test-vectors/disk-backup-manifest.
/// CryptoKit's Ed25519 is hedged, so sign cases check the statement and that the vector's signature verifies under
/// the STK from the seeds; every verify/open outcome is checked.
final class DiskBackupManifestVectorTests: XCTestCase {
    private func vectors() throws -> [String: Any] {
        var dir = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        for _ in 0..<8 {
            let url = dir.appendingPathComponent("packages/protocol/test-vectors/disk-backup-manifest/vectors.json")
            if let data = try? Data(contentsOf: url) { return try JSONSerialization.jsonObject(with: data) as! [String: Any] }
            dir = dir.deletingLastPathComponent()
        }
        throw XCTSkip("disk-backup-manifest vectors not found above \(#filePath)")
    }
    private func o(_ v: Any?) -> [String: Any] { v as! [String: Any] }
    private func s(_ v: Any?) -> String { v as! String }
    private func b(_ v: Any?) -> [UInt8] { PqBin.unhex(v as! String)! }
    private func code(_ f: () throws -> Void) -> String {
        do {
            try f()
            return "ok"
        } catch let e as AccountBackupRecipient.Failure {
            return e.code
        } catch {
            return "unexpected \(error)"
        }
    }

    func testEveryCase() throws {
        let cases = try vectors()["cases"] as! [[String: Any]]
        XCTAssertFalse(cases.isEmpty)
        for c in cases {
            let name = "\(s(c["kind"])): \(s(c["name"]))", expect = s(c["expect"]), input = o(c["input"])
            switch s(c["kind"]) {
            case "pcommit":
                let got = try DiskBackupManifest.pCommit(serverId: s(input["serverId"]), keyslotGen: (input["keyslotGen"] as! NSNumber).int64Value,
                                                         passphrase: b(input["passphrase"]))
                XCTAssertEqual(got, s(o(c["output"])["pCommit"]), name)
            case "sign":
                let out = o(c["output"])
                let m = try DiskBackupManifest.parse(out["manifest"])
                XCTAssertEqual(String(decoding: DiskBackupManifest.statement(m), as: UTF8.self), s(out["statement"]), name)
                let pub = try PqHybrid.hybridSigKeygen(edSeed: b(input["stkEdSeed"]), mldsaSeed: b(input["stkMldsaXi"])).publicKey
                XCTAssertNoThrow(try PqHybrid.hybridVerify(publicKey: pub, purpose: DiskBackupManifest.purpose,
                                                           payload: DiskBackupManifest.statement(m), signature: b(m.sig)), name)
            case "verify", "open":
                let ex = o(input["expect"])
                let minGen = (ex["minKeyslotGen"] as? NSNumber)?.int64Value
                var passphrase: [UInt8]?
                let got = code {
                    if c["kind"] as? String == "open" {
                        passphrase = try DiskBackupManifest.openVerified(umk: self.b(input["umk"]), head: self.o(input["head"]), backup: input["backup"],
                                                                         manifest: input["manifest"], expectAccountId: self.s(ex["accountId"]),
                                                                         expectServerId: self.s(ex["serverId"]), minKeyslotGen: minGen).passphrase
                    } else {
                        _ = try DiskBackupManifest.verifyCopy(head: self.o(input["head"]), backup: input["backup"], manifest: input["manifest"],
                                                              expectAccountId: self.s(ex["accountId"]), expectServerId: self.s(ex["serverId"]),
                                                              minKeyslotGen: minGen)
                    }
                }
                XCTAssertEqual(got, expect, name)
                if expect == "ok", let p = passphrase { XCTAssertEqual(PqBin.hex(p), s(o(c["output"])["passphrase"]), name) }
            default:
                XCTFail("unknown kind \(name)")
            }
        }
    }
}
