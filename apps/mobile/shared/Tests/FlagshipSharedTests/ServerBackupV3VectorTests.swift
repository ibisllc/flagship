import XCTest
@testable import FlagshipCore

/// The phone's side of `packages/protocol/test-vectors/server-backup-v3` (Q01 P24; pq-suites.md §31.3, §31.4, §31.7): keys,
/// wraps, opening with the UMK or a credential, rewrap, exposure and the restore envelope the phone seals. The passcode
/// cases need Argon2id, which is the iOS package's (`ServerBackupPasscode`): they run there. The box side of the restore
/// envelope (opening it) is the daemon's.
final class ServerBackupV3VectorTests: XCTestCase {
    private var cases: [JSONValue] = []

    override func setUpWithError() throws {
        var dir = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        for _ in 0..<14 {
            if FileManager.default.fileExists(atPath: dir.appendingPathComponent("packages/protocol").path) { break }
            dir = dir.deletingLastPathComponent()
        }
        let url = dir.appendingPathComponent("packages/protocol/test-vectors/server-backup-v3/vectors.json")
        guard FileManager.default.fileExists(atPath: url.path) else { throw XCTSkip("vectors not found") }
        cases = try XCTUnwrap(JSONValue.parse(utf8: [UInt8](Data(contentsOf: url)))?["cases"]?.array)
    }

    private func h(_ s: String?) -> [UInt8] { PqBin.unhex(s ?? "")! }
    private func s(_ o: JSONValue?, _ k: String) -> String { o?[k]?.string ?? "" }
    private func code(_ f: () throws -> Void) -> String {
        do { try f(); return "ok" } catch let e as ServerBackupV3.Failure { return e.code } catch { return "other: \(error)" }
    }

    func testKeys() throws {
        for c in cases where s(c, "kind") == "keys" {
            let i = c["input"]
            XCTAssertEqual(PqBin.hex(try ServerBackupV3.dataKey(contentKey: h(s(i, "contentKey")), archiveId: s(i, "archiveId"))), s(c["output"], "dataKey"))
            XCTAssertEqual(PqBin.hex(try ServerBackupV3.bodyKey(contentKey: h(s(i, "contentKey")), archiveId: s(i, "archiveId"))), s(c["output"], "bodyKey"))
        }
    }

    func testWrapSeal() throws {
        var n = 0
        for c in cases where s(c, "kind") == "wrap-seal" {
            let i = c["input"]!
            let ids = ServerBackupV3.Ids(accountId: s(i, "accountId"), serverId: s(i, "serverId"), archiveId: s(i, "archiveId"))
            let got = code {
                let w = try ServerBackupV3.sealWrap(ids, role: s(i, "role"), recipientId: s(i, "recipientId"), recipientPub: h(s(i, "recipientPub")), contentKey: h(s(i, "contentKey")),
                                                    issuedAt: i["issuedAt"]?.safeInt ?? 0, eseed: h(s(i, "eseed")))
                if s(c, "expect") == "ok" {
                    XCTAssertEqual(w.kind, s(c["output"]?["wrap"], "kind"), s(c, "name"))
                    XCTAssertEqual(w.recipientKeyId, s(c["output"]?["wrap"], "recipientKeyId"), s(c, "name"))
                    XCTAssertEqual(w.sealedHex, s(c["output"]?["wrap"], "sealedHex"), s(c, "name"))
                }
            }
            XCTAssertEqual(got, s(c, "expect"), s(c, "name"))
            n += 1
        }
        XCTAssertGreaterThanOrEqual(n, 6)
    }

    func testOpenCases() throws {
        var n = 0
        for c in cases where s(c, "kind") == "open" && ["umk", "credential"].contains(s(c["input"], "via")) {
            let i = c["input"]!
            let file = Data(s(i, "file").utf8)
            let e = i["expect"]
            var opened: ServerBackupV3.Opened?
            let got = code {
                let f = try ServerBackupV3.parse(file)
                opened = s(i, "via") == "umk"
                    ? try ServerBackupV3.openWithUmk(f, umk: h(s(i, "umk")), accountId: s(e, "accountId"), serverId: e?["serverId"]?.string)
                    : try ServerBackupV3.openWithCredential(f, credId: s(i, "credId"), kemBackupSeed: h(s(i, "kemBackupSeed")), accountId: s(e, "accountId"), serverId: e?["serverId"]?.string)
            }
            XCTAssertEqual(got, s(c, "expect"), s(c, "name"))
            if s(c, "expect") == "ok", let opened {
                XCTAssertEqual(PqBin.hex(opened.contentKey), s(c["output"], "contentKey"), s(c, "name"))
                XCTAssertEqual(opened.via, s(i, "via") == "umk" ? "account" : "credential")
                XCTAssertEqual(opened.body.server.domain, s(c["output"]?["body"]?["server"], "domain"))
                XCTAssertEqual(opened.body.data.sha256, s(c["output"]?["body"]?["data"], "sha256"))
            }
            n += 1
        }
        XCTAssertGreaterThanOrEqual(n, 15)
    }

    func testRestoreSeal() throws {
        for c in cases where s(c, "kind") == "restore-seal" {
            let i = c["input"]!
            let b = ServerBackupV3.RestoreBinding(accountId: s(i, "accountId"), destinationServerId: s(i, "destinationServerId"), archiveId: s(i, "archiveId"), archiveDigest: s(i, "archiveDigest"))
            let env = try ServerBackupV3.sealRestoreEnvelope(b, boxKemPub: h(s(i, "boxKemPub")), senderId: s(i, "senderId"), contentKey: h(s(i, "contentKey")),
                                                             issuedAt: i["issuedAt"]?.safeInt ?? 0, eseed: h(s(i, "eseed")))
            XCTAssertEqual(env, s(c["output"], "envelope"))
            XCTAssertEqual(try ServerBackupV3.restoreEnvelopeDigest(env), s(c["output"], "keyEnvelopeDigest"))
        }
    }

    func testRewrapAndExposure() throws {
        var rewraps = 0, exposures = 0
        for c in cases where s(c, "kind") == "rewrap" && s(c, "expect") == "ok" {
            let i = c["input"]!
            let f = try ServerBackupV3.parse(Data(s(i, "file").utf8))
            let r = i["newRecipient"]!
            let w = try ServerBackupV3.rewrapAccountWrap(f, oldUmk: h(s(i, "oldUmk")), newRecipient: .init(keyId: s(r, "keyId"), xwingPub: s(r, "xwingPub")),
                                                        issuedAt: i["issuedAt"]?.safeInt ?? 0, eseed: h(s(i, "eseed")))
            XCTAssertEqual(w.sealedHex, s(c["output"]?["wrap"], "sealedHex"), s(c, "name"))
            XCTAssertEqual(try ServerBackupV3.wrapDigest(w), s(c["output"], "wrapDigest"), s(c, "name"))
            rewraps += 1
        }
        for c in cases where s(c, "kind") == "exposure" {
            let i = c["input"]!
            let f = try ServerBackupV3.parse(Data(s(i, "file").utf8))
            let x = ServerBackupV3.keyExposure(f, madeAt: i["madeAt"]?.safeInt ?? 0, compromiseCommittedAt: (i["compromiseCommittedAt"]?.array ?? []).compactMap(\.safeInt),
                                               revokedCredIds: (i["revokedCredIds"]?.array ?? []).compactMap(\.string))
            XCTAssertEqual(x.exposed, c["output"]?["exposed"] == .bool(true), s(c, "name"))
            XCTAssertEqual(x.reasons, (c["output"]?["reasons"]?.array ?? []).compactMap(\.string), s(c, "name"))
            exposures += 1
        }
        XCTAssertGreaterThanOrEqual(rewraps, 1)
        XCTAssertGreaterThanOrEqual(exposures, 5)
    }
}
