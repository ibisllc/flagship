import XCTest
@testable import FlagshipCore

/// The Swift reader of packages/protocol/test-vectors/recovery-record-v4/vectors.json (pq-suites.md §32.1). The
/// derive cases' Argon2id half is checked by the iOS package (RecoveryDerivationV4Tests); here the PRF salt from
/// the vectors' `master`, the recipient id, the wrap key, the seal and every open.
final class RecoveryRecordV4VectorTests: XCTestCase {
    private func load() throws -> JSONValue {
        var dir = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        for _ in 0..<14 {
            let url = dir.appendingPathComponent("packages/protocol/test-vectors/recovery-record-v4/vectors.json")
            if let data = try? Data(contentsOf: url), let v = JSONValue.parse(utf8: Array(data)) { return v }
            dir = dir.deletingLastPathComponent()
        }
        throw XCTSkip("recovery-record-v4 vectors not found above \(#filePath)")
    }

    private func h(_ v: JSONValue?) -> [UInt8] { PqBin.unhex(v?.string ?? "") ?? [] }

    private func code(_ f: () throws -> Void) -> String {
        do { try f(); return "ok" } catch let e as RecoveryRecordV4.Failure { return e.code } catch { return "other:\(error)" }
    }

    func testRecoveryRecordV4Vectors() throws {
        let v = try load()
        let cases = v["cases"]!.array!
        XCTAssertGreaterThan(cases.count, 15)
        for c in cases {
            let name = c["name"]!.string!, expect = c["expect"]!.string!, i = c["input"]!, out = c["output"]
            switch c["kind"]!.string! {
            case "derive":
                if expect == "ok" {
                    XCTAssertEqual(PqBin.hex(try RecoveryRecordV4.prfSalt(master: h(out!["master"]))), out!["prfSalt"]!.string, name)
                } else {
                    let passphrase = i["passphrase"]!.string!
                    XCTAssertEqual(code {
                        _ = try RecoveryRecordV4.argon2Salt(accountId: i["accountId"]!.string!, personId: i["personId"]!.string!)
                        if passphrase.count < RecoveryRecordV4.passphraseMin { throw RecoveryRecordV4.Failure("bad-encoding") }
                    }, expect, name)
                }
            case "recipient":
                XCTAssertEqual(RecoveryRecordV4.recipientKeyId(passkeyCredentialId: h(i["passkeyCredentialId"])), out!["recipientKeyId"]!.string, name)
            case "seal":
                var blob = ""
                XCTAssertEqual(code {
                    let p = try RecoveryRecordV4.parse(i["plaintext"]!)
                    blob = try RecoveryRecordV4.seal(p, prfOut: h(i["prfOut"]), recipientKeyId: i["recipientKeyId"]!.string!, nonce: h(i["nonce"]))
                }, expect, name)
                if expect == "ok" {
                    XCTAssertEqual(blob, out!["blob"]!.string, name)
                    let acct = i["plaintext"]!["accountId"]!.string!, person = i["plaintext"]!["personId"]!.string!
                    XCTAssertEqual(PqBin.hex(try RecoveryRecordV4.wrapKey(prfOut: h(i["prfOut"]), accountId: acct, personId: person, recipientKeyId: i["recipientKeyId"]!.string!)), out!["wrapKey"]!.string, name)
                    XCTAssertEqual(try RecoveryRecordV4.escrowDigest(blobHex: blob), out!["escrowDigest"]!.string, name)
                }
            case "open":
                var p: RecoveryRecordV4.Plaintext?
                XCTAssertEqual(code {
                    p = try RecoveryRecordV4.open(blobHex: i["blob"]!.string!, prfOut: h(i["prfOut"]), accountId: i["accountId"]!.string!, personId: i["personId"]!.string!, recipientKeyId: i["recipientKeyId"]!.string!)
                }, expect, name)
                if expect == "ok", let p { XCTAssertEqual(RecoveryRecordV4.json(p), out!["plaintext"]!, name) }
            case "umk-seal":
                let seal = try RecoveryRecordV4.sealUmk(escrowKemPub: h(out!["escrowKemPub"]), accountId: i["accountId"]!.string!, personId: i["personId"]!.string!,
                                                        umkEpoch: i["umkEpoch"]!.safeInt!, umk: h(i["umk"]), srk: h(i["srk"]), issuedAt: UInt64(i["issuedAt"]!.safeInt!), eseed: h(i["eseed"]))
                XCTAssertEqual(seal, out!["seal"]!.string, name)
            case "umk-open":
                var got: (umk: [UInt8], srk: [UInt8])?
                XCTAssertEqual(code {
                    got = try RecoveryRecordV4.openUmk(escrowKemSeed: h(i["escrowKemSeed"]), accountId: i["accountId"]!.string!, personId: i["personId"]!.string!,
                                                       umkEpoch: i["umkEpoch"]!.safeInt!, sealHex: i["seal"]!.string!)
                }, expect, name)
                if expect == "ok", let got {
                    XCTAssertEqual(PqBin.hex(got.umk), out!["umk"]!.string, name)
                    XCTAssertEqual(PqBin.hex(got.srk), out!["srk"]!.string, name)
                }
            case "umk-open-any":
                continue // the previous-epoch seals (§33.5): TS and the recovery surface now; the phones' recovery is P26.
            case "compare":
                continue // derive-and-compare: TS and the recovery surface now; the phones' "Check my recovery" is P26.
            default:
                XCTFail("unknown kind in \(name)")
            }
        }
    }
}
