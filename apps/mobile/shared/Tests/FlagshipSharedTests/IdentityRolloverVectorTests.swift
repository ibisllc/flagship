import XCTest
import CryptoKit
@testable import FlagshipCore

/// Pins the Swift port to packages/protocol/test-vectors/identity-rollover/vectors.json (tools/identity-rollover-vectors.ts):
/// the keys, both statements' canonical bytes and the request's. CryptoKit signs randomized, so the vectors'
/// signatures are verified and ours round-trip. Then the run after an account-key change, over a fake network.
final class IdentityRolloverVectorTests: XCTestCase {
    private typealias R = IdentityRollover

    private func vectors() throws -> [String: Any] {
        var dir = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        for _ in 0..<8 {
            let url = dir.appendingPathComponent("packages/protocol/test-vectors/identity-rollover/vectors.json")
            if let data = try? Data(contentsOf: url) { return try JSONSerialization.jsonObject(with: data) as! [String: Any] }
            dir = dir.deletingLastPathComponent()
        }
        throw XCTSkip("identity-rollover vectors not found above \(#filePath)")
    }
    private func o(_ v: Any?) -> [String: Any] { v as! [String: Any] }
    private func s(_ v: Any?) -> String { v as! String }
    private func i64(_ v: Any?) -> Int64 { (v as! NSNumber).int64Value }
    private func d(_ v: Any?) -> Data { Data(PqBin.unhex(v as! String)!) }
    private func share(_ f: [String: Any]) -> R.ShareMove {
        R.ShareMove(serverDomain: s(f["serverDomain"]), shareId: s(f["shareId"]), oldMemberPubHex: s(f["oldMemberPubHex"]),
                    newMemberPubHex: s(f["newMemberPubHex"]), rolloverKeyPubHex: s(f["rolloverKeyPubHex"]), issuedAt: i64(f["issuedAt"]))
    }
    private func app(_ f: [String: Any]) -> R.AppMove {
        R.AppMove(accountZone: s(f["accountZone"]), appRef: s(f["appRef"]), oldAidPubHex: s(f["oldAidPubHex"]),
                  newAidPubHex: s(f["newAidPubHex"]), rolloverKeyPubHex: s(f["rolloverKeyPubHex"]), issuedAt: i64(f["issuedAt"]))
    }
    private func verifies(_ sigHex: Any?, _ bytes: Data, _ pubHex: String) throws -> Bool {
        try Curve25519.Signing.PublicKey(rawRepresentation: Data(PqBin.unhex(pubHex)!)).isValidSignature(d(sigHex), for: bytes)
    }

    func testKeysAndStatements() throws {
        let v = try vectors()
        let oldUmk = d(o(v["umk"])["oldSeedHex"]), newUmk = d(o(v["umk"])["newSeedHex"])
        let sh = o(v["share"]), sf = o(sh["fields"])
        XCTAssertEqual(try R.pubHex(ServerShare.deriveShareMemberKey(umkSeed: oldUmk, shareId: s(sf["shareId"])).rawRepresentation), s(sf["oldMemberPubHex"]))
        XCTAssertEqual(try R.pubHex(ServerShare.deriveShareMemberKey(umkSeed: newUmk, shareId: s(sf["shareId"])).rawRepresentation), s(sf["newMemberPubHex"]))
        XCTAssertEqual(try R.pubHex(R.shareRolloverSeed(newUmk: newUmk, serverDomain: s(sf["serverDomain"]), shareId: s(sf["shareId"]))), s(sf["rolloverKeyPubHex"]))
        let sb = try R.canonical(share(sf))
        XCTAssertEqual(String(decoding: sb, as: UTF8.self), s(sh["canonical"]))
        XCTAssertTrue(try verifies(sh["oldSignature"], sb, s(sf["oldMemberPubHex"])))
        XCTAssertTrue(try verifies(sh["newSignature"], sb, s(sf["newMemberPubHex"])))
        XCTAssertTrue(try verifies(sh["rolloverSignature"], sb, s(sf["rolloverKeyPubHex"])))
        let keys = o(sh["keys"])
        let ours = try R.sign(share(sf), oldSeed: d(keys["oldMemberSeedHex"]), newSeed: d(keys["newMemberSeedHex"]), rolloverSeed: d(keys["rolloverSeedHex"]), attestation: [:])
        XCTAssertTrue(try verifies(ours["newSignature"], sb, s(sf["newMemberPubHex"])))
        XCTAssertFalse(try verifies(ours["oldSignature"], sb, s(sf["newMemberPubHex"])))

        let ap = o(v["app"]), af = o(ap["fields"])
        XCTAssertEqual(try R.pubHex(ServiceInvite.deriveAppAccountIdSeed(umkSeed: oldUmk, accountZone: s(af["accountZone"]), appRef: s(af["appRef"]))!), s(af["oldAidPubHex"]))
        XCTAssertEqual(try R.pubHex(ServiceInvite.deriveAppAccountIdSeed(umkSeed: newUmk, accountZone: s(af["accountZone"]), appRef: s(af["appRef"]))!), s(af["newAidPubHex"]))
        XCTAssertEqual(try R.pubHex(R.appRolloverSeed(newUmk: newUmk, accountZone: s(af["accountZone"]), appRef: s(af["appRef"]))), s(af["rolloverKeyPubHex"]))
        let ab = try R.canonical(app(af))
        XCTAssertEqual(String(decoding: ab, as: UTF8.self), s(ap["canonical"]))
        XCTAssertTrue(try verifies(ap["oldSignature"], ab, s(af["oldAidPubHex"])))
        XCTAssertTrue(try verifies(ap["rolloverSignature"], ab, s(af["rolloverKeyPubHex"])))

        let rq = o(v["request"]), rf = o(rq["fields"])
        let rb = try R.canonicalAttestationRequest(username: s(rf["username"]), deviceId: s(rf["deviceId"]), keyPubHex: s(rf["keyPubHex"]), issuedAt: i64(rf["issuedAt"]))
        XCTAssertEqual(String(decoding: rb, as: UTF8.self), s(rq["canonical"]))
        XCTAssertTrue(try verifies(rq["signature"], rb, s(rq["devicePubHex"])))
    }

    func testRefusesEveryRefuseCase() throws {
        let cases = try vectors()["refuse"] as! [[String: Any]]
        XCTAssertGreaterThan(cases.count, 5)
        for c in cases {
            let f = o(c["fields"])
            if s(c["kind"]) == "share" {
                XCTAssertThrowsError(try R.canonical(share(f)), s(c["name"]))
            } else {
                XCTAssertThrowsError(try R.canonical(app(f)), s(c["name"]))
            }
        }
    }

    private final class FakeIO: R.IO, @unchecked Sendable {
        var inboxes: [Data: [SharedServerEntry]] = [:]
        var posted: [(String, [String: Any])] = []
        var attested: [String] = []
        let answer: (String, [String: Any]) -> (Int, String?)
        init(answer: @escaping (String, [String: Any]) -> (Int, String?)) { self.answer = answer }
        func inbox(umk: Data) async throws -> [SharedServerEntry] { inboxes[umk] ?? [] }
        func saveInbox(umk: Data, entry: SharedServerEntry) async throws {
            inboxes[umk, default: []].append(SharedServerEntry(entryId: "n1", shareId: entry.shareId, secretHex: entry.secretHex,
                                                               serverDomain: entry.serverDomain, serverName: entry.serverName, acceptedAt: entry.acceptedAt))
        }
        func deleteInbox(umk: Data, entryId: String) async throws { inboxes[umk]?.removeAll { $0.entryId == entryId } }
        func attest(keyPubHex: String) async -> [String: Any]? { attested.append(keyPubHex); return ["keyKind": "rollover"] }
        func post(host: String, path: String, body: [String: Any]) async -> (Int, String?) { posted.append(("https://\(host)\(path)", body)); return answer(path, body) }
        func joinedApps() -> [(host: String, appRef: String)] { [("home.alice.flagship.services", "alice--chess")] }
        func dataApex() -> String { "flagship.services" }
        func now() -> Int64 { 1_795_000_000_000 }
    }

    func testRunMovesSharedWithMeAndEachRelationshipOnce() async throws {
        let v = try vectors()
        let oldUmk = d(o(v["umk"])["oldSeedHex"]), newUmk = d(o(v["umk"])["newSeedHex"])
        let sf = o(o(v["share"])["fields"])
        let entry = SharedServerEntry(entryId: "e1", shareId: s(sf["shareId"]), secretHex: String(repeating: "aa", count: 32),
                                      serverDomain: s(sf["serverDomain"]), serverName: "Home", acceptedAt: 1)
        let io = FakeIO { _, _ in (200, nil) }
        io.inboxes[oldUmk] = [entry]
        let defaults = UserDefaults(suiteName: "identity-rollover-\(UUID().uuidString)")!
        let store = R.DoneStore(defaults: defaults)
        let p = await R.run(newUmk: newUmk, retired: [oldUmk], toEpoch: 1, io: io, store: store)
        XCTAssertEqual(p, R.Progress(moved: 2, total: 2))
        XCTAssertEqual(io.inboxes[newUmk]?.map(\.shareId), [s(sf["shareId"])])
        XCTAssertEqual(io.inboxes[oldUmk]?.count, 0)
        XCTAssertEqual(io.posted.map(\.0), ["https://\(s(sf["serverDomain"]))/api/shares/rollover", "https://home.alice.flagship.services/api/service-access/aid-rollover"])
        let moved = o(o(io.posted[0].1["rollover"])["rollover"])
        XCTAssertEqual(s(moved["oldMemberPubHex"]), s(sf["oldMemberPubHex"]))
        XCTAssertEqual(s(moved["newMemberPubHex"]), s(sf["newMemberPubHex"]))
        XCTAssertEqual(io.attested.first, s(sf["rolloverKeyPubHex"]))
        XCTAssertEqual(Set(io.attested).count, 2)
        _ = await R.run(newUmk: newUmk, retired: [oldUmk], toEpoch: 1, io: io, store: store)
        XCTAssertEqual(io.posted.count, 2)
        XCTAssertNil(store.pending())
    }

    func testRunAsksWithAnOlderKeyAndKeepsAnOfflineServer() async throws {
        let v = try vectors()
        let oldUmk = d(o(v["umk"])["oldSeedHex"]), newUmk = d(o(v["umk"])["newSeedHex"])
        let third = Data(repeating: 0x53, count: 32)
        let sf = o(o(v["share"])["fields"])
        let want = s(sf["oldMemberPubHex"])
        let io = FakeIO { path, body in
            if path.contains("aid-rollover") { return (0, nil) }
            let r = (body["rollover"] as! [String: Any])["rollover"] as! [String: Any]
            return (r["oldMemberPubHex"] as! String) == want ? (200, nil) : (403, "not-this-share")
        }
        io.inboxes[oldUmk] = [SharedServerEntry(entryId: "e1", shareId: s(sf["shareId"]), secretHex: String(repeating: "aa", count: 32),
                                                serverDomain: s(sf["serverDomain"]), serverName: "Home", acceptedAt: 1)]
        let store = R.DoneStore(defaults: UserDefaults(suiteName: "identity-rollover-\(UUID().uuidString)")!)
        let p = await R.run(newUmk: third, retired: [newUmk, oldUmk], toEpoch: 2, io: io, store: store)
        XCTAssertEqual(p, R.Progress(moved: 1, total: 2))
        XCTAssertEqual(io.posted.filter { $0.0.contains("/api/shares/") }.count, 2)
        XCTAssertEqual(store.pending(), 2)
    }
}
