import XCTest
import CryptoKit
@testable import FlagshipCore

/// The Swift reader of packages/protocol/test-vectors/umk-migration/vectors.json (pq-suites.md §33.2-§33.4; Q01 P27):
/// the staged rotation's hop, seals and holders, opening a delivery, and the box journal's rules.
final class UmkMigrationVectorTests: XCTestCase {
    private func load(_ set: String) throws -> JSONValue {
        var dir = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        for _ in 0..<14 {
            let url = dir.appendingPathComponent("packages/protocol/test-vectors/\(set)/vectors.json")
            if FileManager.default.fileExists(atPath: url.path) {
                return try XCTUnwrap(JSONValue.parse(String(decoding: try Data(contentsOf: url), as: UTF8.self)))
            }
            dir = dir.deletingLastPathComponent()
        }
        throw XCTSkip("\(set)/vectors.json not found")
    }
    private func fx(_ label: String) -> [UInt8] { Array(SHA256.hash(data: Array("flagship/q01-fixture/v1|\(label)".utf8))) }
    private func states(_ hops: [JSONValue], now: Int64) throws -> [AuthState.State] {
        var out: [AuthState.State] = []
        for h in hops { out.append(try AuthState.verifyHop(out.last, h, now: now)) }
        return out
    }

    func testVectors() throws {
        let v = try load("umk-migration")
        let creds = try load("credential")["fixtures"]!["credentials"]!
        let now = v["now"]!.safeInt!
        let f = v["fixtures"]!
        for c in v["cases"]!.array! {
            let name = c["name"]!.string!, expect = c["expect"]!.string!, i = c["input"]!, out = c["output"]
            switch c["kind"]!.string! {
            case "stage":
                guard expect == "ok" else { continue }
                let st = try states((i["chain"]!.array!) + [out!["hop"]!], now: now)
                XCTAssertEqual(st.last!.stateHash, out!["stateHash"]!.string!, name)
                XCTAssertEqual(UmkRotation.holders(st.last!.body, except: creds[i["initiator"]!.string!]!["credId"]!.string!), out!["holders"]!.array!.compactMap(\.string), name)
                let seeds = [f["personA"]!.string!: fx("ra/escrow-kem"), f["personB"]!.string!: fx("ra2/escrow-kem")]
                for s in out!["umkSeals"]!.array! {
                    let o = try RecoveryRecordV4.openUmk(escrowKemSeed: seeds[s["personId"]!.string!]!, accountId: f["accountId"]!.string!, personId: s["personId"]!.string!,
                                                        umkEpoch: out!["toEpoch"]!.safeInt!, sealHex: s["umkSeal"]!.string!)
                    XCTAssertEqual([PqBin.hex(o.umk), PqBin.hex(o.srk)], [f["umk2"]!.string!, f["newSrk"]!.string!], name)
                }
            case "open":
                let hops = i["hops"]!.array!
                let st = try states(hops, now: now)
                let holder = i["holder"]!.string!
                var got: UmkRotation.Opened?
                var codeSeen = "ok"
                do {
                    got = try UmkRotation.openDelivery(i["delivery"]!, states: st, entries: hops, head: st.last!, credId: creds[holder]!["credId"]!.string!,
                                                       kemBackupSeed: fx("\(holder)/kem-backup"), now: now)
                } catch let e as UmkRotation.Failure { codeSeen = e.code }
                XCTAssertEqual(codeSeen, expect, name)
                if let got {
                    var o: [String: JSONValue] = ["migrationId": .string(got.migrationId), "toEpoch": .int(got.toEpoch), "newUmk": .string(PqBin.hex(got.newUmk)),
                                                  "oldUmk": .string(PqBin.hex(got.oldUmk)), "newSrk": .string(PqBin.hex(got.newSrk))]
                    if let os = got.oldSrk { o["oldSrk"] = .string(PqBin.hex(os)) }
                    XCTAssertEqual(try CanonicalJson.canonicalJson(.object(o)), try CanonicalJson.canonicalJson(out!), name)
                }
            case "journal":
                let r = i["record"]!
                let step = r["step"]!.string!, re = r["reencrypt"]!.string!
                let comp = r["compromise"] == .bool(true)
                XCTAssertEqual(UmkRotation.migrationPath(compromise: comp, reencrypt: re), out!["path"]!.array!.compactMap(\.string), name)
                XCTAssertEqual(UmkRotation.nextStep(step: step, compromise: comp, reencrypt: re), out!["next"]!.string!, name)
                XCTAssertEqual(UmkRotation.diskExposure(step: step, compromise: comp, reencrypt: re), out!["exposure"]!.string!, name)
            case "advance":
                let at = c["at"]?.safeInt ?? now
                if expect == "ok" {
                    XCTAssertEqual(try CanonicalJson.canonicalJson(try UmkRotation.advance(i["record"]!, to: i["to"]!.string!, at: at)),
                                   try CanonicalJson.canonicalJson(out!["record"]!), name)
                } else {
                    XCTAssertThrowsError(try UmkRotation.advance(i["record"]!, to: i["to"]!.string!, at: at), name) { e in
                        XCTAssertEqual((e as? UmkRotation.Failure)?.code, expect, name)
                    }
                }
            case "destroy":
                XCTAssertEqual(UmkRotation.oldMaterialDestroyable(i["records"]!.array!), out!["destroyable"] == .bool(true), name)
            case "archive":
                XCTAssertEqual(try UmkRotation.archiveRewrapStatement(accountId: i["accountId"]!.string!, serverId: i["serverId"]!.string!, migrationId: i["migrationId"]!.string!,
                                                                      archiveId: i["archiveId"]!.string!, newRecipientKeyId: i["newRecipientKeyId"]!.string!,
                                                                      wrapDigest: i["wrapDigest"]!.string!), out!["statement"]!.string!, name)
            default:
                XCTFail("unknown kind in \(name)")
            }
        }
    }
}
