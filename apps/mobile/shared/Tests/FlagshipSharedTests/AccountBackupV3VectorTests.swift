import XCTest
@testable import FlagshipCore

/// Pins the Swift `AccountBackupRecipient` (pq-suites.md §31.1-§31.2) to
/// packages/protocol/test-vectors/account-backup-v3 (the TS reader is tests/accountBackupV3Vectors.test.ts).
final class AccountBackupV3VectorTests: XCTestCase {
    private func vectors() throws -> [String: Any] {
        var dir = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        for _ in 0..<8 {
            let url = dir.appendingPathComponent("packages/protocol/test-vectors/account-backup-v3/vectors.json")
            if let data = try? Data(contentsOf: url) { return try JSONSerialization.jsonObject(with: data) as! [String: Any] }
            dir = dir.deletingLastPathComponent()
        }
        throw XCTSkip("account-backup-v3 vectors not found above \(#filePath)")
    }
    private func o(_ v: Any?) -> [String: Any] { v as! [String: Any] }
    private func s(_ v: Any?) -> String { v as! String }
    private func i64(_ v: Any?) -> Int64 { (v as! NSNumber).int64Value }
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
        let v = try vectors()
        let cases = v["cases"] as! [[String: Any]]
        XCTAssertFalse(cases.isEmpty)
        for c in cases {
            let name = "\(s(c["kind"])): \(s(c["name"]))", expect = s(c["expect"]), input = o(c["input"])
            switch s(c["kind"]) {
            case "recipient":
                let out = o(c["output"])
                XCTAssertEqual(PqBin.hex(try AccountBackupRecipient.deriveSeed(umk: b(input["umk"]))), s(out["seed"]), name)
                let r = try AccountBackupRecipient.recipient(umk: b(input["umk"]))
                XCTAssertEqual(r, AccountBackupRecipient.Recipient(keyId: s(out["keyId"]), xwingPub: s(out["xwingPub"])), name)
                XCTAssertEqual(PqBin.hex(try AccountBackupRecipient.checkRecipient(r)), s(out["xwingPub"]), name)
            case "seal":
                let rec = o(input["recipient"])
                let seal = {
                    try AccountBackupRecipient.sealDiskBackup(
                        recipient: AccountBackupRecipient.Recipient(keyId: self.s(rec["keyId"]), xwingPub: self.s(rec["xwingPub"])),
                        accountId: self.s(input["accountId"]), serverId: self.s(input["serverId"]), umkEpoch: self.i64(input["umkEpoch"]),
                        issuedAt: self.i64(input["issuedAt"]), passphrase: self.b(input["passphrase"]), eseed: self.b(input["eseed"]))
                }
                if expect == "ok" {
                    let wire = o(o(c["output"])["wire"])
                    let ours = try seal()
                    XCTAssertEqual(NSDictionary(dictionary: ours.jsonObject), NSDictionary(dictionary: wire), name)
                    XCTAssertEqual(try AccountBackupRecipient.parseDiskBackup(wire), ours, name)
                } else {
                    XCTAssertEqual(code { _ = try seal() }, expect, name)
                }
            case "open":
                let ex = o(input["expect"])
                let run = {
                    try AccountBackupRecipient.openDiskBackup(umk: self.b(input["umk"]), wire: input["wire"],
                                                              expectAccountId: self.s(ex["accountId"]), expectServerId: self.s(ex["serverId"]))
                }
                if expect == "ok" {
                    XCTAssertEqual(PqBin.hex(try run()), s(o(c["output"])["passphrase"]), name)
                } else {
                    XCTAssertEqual(code { _ = try run() }, expect, name)
                }
            default:
                XCTFail("unknown kind \(name)")
            }
        }
    }

    func testFreshRandomnessStillOpensAndNeverRepeats() throws {
        let v = try vectors()
        let f = o(v["fixtures"]), umk = b(f["umk"]), home = s(o(f["servers"])["home"]), account = s(f["accountId"])
        let r = try AccountBackupRecipient.recipient(umk: umk)
        let seal = {
            try AccountBackupRecipient.sealDiskBackup(recipient: r, accountId: account, serverId: home, umkEpoch: 1,
                                                      issuedAt: self.i64(v["now"]), passphrase: self.b(f["passphrase"]))
        }
        let a = try seal(), c = try seal()
        XCTAssertNotEqual(a.sealed, c.sealed)
        XCTAssertEqual(PqBin.hex(try AccountBackupRecipient.openDiskBackup(umk: umk, wire: c.jsonObject, expectAccountId: account,
                                                                            expectServerId: home)), s(f["passphrase"]))
    }
}
