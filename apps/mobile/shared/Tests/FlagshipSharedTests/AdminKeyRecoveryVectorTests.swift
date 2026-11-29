import XCTest
import CryptoKit
@testable import FlagshipCore

/// Pins the Swift port to packages/protocol/test-vectors/admin-root-recovery/vectors.json
/// (tools/admin-root-recovery-vectors.ts), then the ask → wait → release over a stand-in `.com`: the escrow comes back
/// only to the request key, only after the wait, only as the root the account pins.
final class AdminKeyRecoveryVectorTests: XCTestCase {
    private typealias A = AdminKeyRecovery

    private func vectors() throws -> [String: Any] {
        var dir = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        for _ in 0..<8 {
            let url = dir.appendingPathComponent("packages/protocol/test-vectors/admin-root-recovery/vectors.json")
            if let data = try? Data(contentsOf: url) { return try JSONSerialization.jsonObject(with: data) as! [String: Any] }
            dir = dir.deletingLastPathComponent()
        }
        throw XCTSkip("admin-root-recovery vectors not found above \(#filePath)")
    }
    private func o(_ v: Any?) -> [String: Any] { v as! [String: Any] }
    private func s(_ v: Any?) -> String { v as! String }
    private func i64(_ v: Any?) -> Int64 { (v as! NSNumber).int64Value }
    private func d(_ v: Any?) -> Data { Data(PqBin.unhex(v as! String)!) }

    private func canonical(_ kind: String, _ f: [String: Any]) throws -> Data {
        switch kind {
        case "request": return try A.canonicalRequest(username: s(f["username"]), requestPubHex: s(f["requestPubHex"]), adminRootPubHex: s(f["adminRootPubHex"]), issuedAt: i64(f["issuedAt"]))
        case "veto": return try A.canonicalVeto(username: s(f["username"]), requestPubHex: s(f["requestPubHex"]), initiatedAt: i64(f["initiatedAt"]),
                                                completesAt: i64(f["completesAt"]), vetoerPubHex: s(f["vetoerPubHex"]), issuedAt: i64(f["issuedAt"]))
        case "cancel": return try A.canonicalCancel(username: s(f["username"]), requestPubHex: s(f["requestPubHex"]), issuedAt: i64(f["issuedAt"]))
        default: return try A.canonicalRelease(username: s(f["username"]), requestPubHex: s(f["requestPubHex"]), initiatedAt: i64(f["initiatedAt"]), issuedAt: i64(f["issuedAt"]))
        }
    }

    func testStatementsAndRefusals() throws {
        let v = try vectors()
        for st in v["statements"] as! [Any] {
            let st = o(st)
            let bytes = try canonical(s(st["name"]), o(st["fields"]))
            XCTAssertEqual(String(decoding: bytes, as: UTF8.self), s(st["canonical"]))
            let pub = try Curve25519.Signing.PrivateKey(rawRepresentation: d(st["signerSeedHex"])).publicKey
            XCTAssertTrue(pub.isValidSignature(d(st["signature"]), for: bytes))
        }
        for r in v["refuse"] as! [Any] {
            let r = o(r)
            let f = o(r["fields"])
            // A fractional time isn't an Int64 here: the refusal for this port is that it never builds.
            if (f["issuedAt"] as? NSNumber).map({ $0.doubleValue != $0.doubleValue.rounded() }) == true { continue }
            XCTAssertThrowsError(try canonical(s(r["kind"]), f), s(r["name"]))
        }
    }

    private final class MemStore: A.Store, @unchecked Sendable {
        var p: A.Pending?
        func load(_ username: String) -> A.Pending? { p }
        func save(_ username: String, _ p: A.Pending) { self.p = p }
        func forget(_ username: String) { p = nil }
    }

    private final class FakeCom: @unchecked Sendable {
        var clock: Int64 = 1_800_000_000_000
        var request: [String: Any]?
        var initiatedAt: Int64 = 0
        let escrow: [String: Any]
        init(_ escrow: [String: Any]) { self.escrow = escrow }

        func call(_ method: String, _ path: String, _ body: [String: Any]?) throws -> (Int, [String: Any]?) {
            func rec(_ state: String) -> [String: Any] {
                ["recovery": ["requestPubHex": request!["requestPubHex"]!, "adminRootPubHex": escrow["adminRootPubHex"]!,
                              "initiatedAt": NSNumber(value: initiatedAt), "completesAt": NSNumber(value: initiatedAt + 1000), "state": state]]
            }
            if path.hasSuffix("/admin-root-recovery"), method == "POST" {
                request = body!["request"] as? [String: Any]
                initiatedAt = clock
                return (200, rec("waiting"))
            }
            if path.hasSuffix("/release") {
                let r = body!["release"] as! [String: Any]
                guard r["requestPubHex"] as? String == request?["requestPubHex"] as? String else { return (404, nil) }
                guard clock >= initiatedAt + 1000 else { return (425, ["code": "admin-key-recovery-waiting"]) }
                return (200, ["wrappedAdminRoot": escrow["wrappedAdminRoot"]!, "adminRootPubHex": escrow["adminRootPubHex"]!])
            }
            return (404, nil)
        }
    }

    private func unwrap(_ b64: String, _ key: Data) throws -> Data {
        try AES.GCM.open(try AES.GCM.SealedBox(combined: Data(base64Encoded: b64)!), using: SymmetricKey(data: key))
    }

    func testAsksWaitsAndGetsTheRootBack() async throws {
        let e = o(try vectors()["escrow"])
        let fake = FakeCom(e)
        let com: A.Com = { m, p, b in try fake.call(m, p, b) }
        let store = MemStore()
        let st = try await A.begin(username: "alice", adminRootPubHex: s(e["adminRootPubHex"]), wrapKey: d(e["wrapKeyHex"]), proofToken: "tok",
                                   digestHex: nil, com: com, store: store, now: fake.clock)
        XCTAssertEqual(st.state, "waiting")
        XCTAssertEqual(store.p?.requestPubHex, st.requestPubHex)
        do {
            _ = try await A.release(username: "alice", com: com, store: store, now: fake.clock, unwrap: unwrap)
            XCTFail("released before the wait")
        } catch A.Failure.refused(_, let code) {
            XCTAssertEqual(code, "admin-key-recovery-waiting")
        }
        fake.clock += 1000
        let seed = try await A.release(username: "alice", com: com, store: store, now: fake.clock, unwrap: unwrap)
        XCTAssertEqual(HexUtil.encode(seed), s(e["adminRootSeedHex"]))
        XCTAssertNil(store.p)
    }

    func testRefusesAnEscrowTheRecordDoesNotName() async throws {
        let e = o(try vectors()["escrow"])
        let fake = FakeCom(e)
        let com: A.Com = { m, p, b in try fake.call(m, p, b) }
        let store = MemStore()
        _ = try await A.begin(username: "alice", adminRootPubHex: s(e["adminRootPubHex"]), wrapKey: d(e["wrapKeyHex"]), proofToken: "tok",
                              digestHex: String(repeating: "00", count: 32), com: com, store: store, now: fake.clock)
        fake.clock += 1000
        do {
            _ = try await A.release(username: "alice", com: com, store: store, now: fake.clock, unwrap: unwrap)
            XCTFail("took an escrow the record does not name")
        } catch A.Failure.refused(_, let code) {
            XCTAssertEqual(code, "escrow-mismatch")
        }
        XCTAssertNotNil(store.p)
    }
}
