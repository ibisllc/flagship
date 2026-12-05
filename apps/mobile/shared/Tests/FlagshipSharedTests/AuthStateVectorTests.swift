import XCTest
@testable import FlagshipCore

/// Pins the Swift `AuthState` (pq-suites.md §28, §32.3) to packages/protocol/test-vectors/auth-state
/// (scripts/q01-vectors/auth-state.mjs): every hop, freshness, recovery and holder case. The projection cases are
/// the box's (Rust keyd, Go premount) and are skipped here.
final class AuthStateVectorTests: XCTestCase {
    private func vectors() throws -> JSONValue {
        var dir = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        for _ in 0..<8 {
            let url = dir.appendingPathComponent("packages/protocol/test-vectors/auth-state/vectors.json")
            if let data = try? Data(contentsOf: url), let v = JSONValue.parse(utf8: Array(data)) { return v }
            dir = dir.deletingLastPathComponent()
        }
        throw XCTSkip("auth-state vectors not found above \(#filePath)")
    }

    private func hop(_ v: JSONValue, _ h: JSONValue?) -> JSONValue {
        if let name = h?.string { return v["fixtures"]!["hops"]![name]! }
        return h!
    }

    private func chain(_ v: JSONValue, _ names: JSONValue?, now: Int64) throws -> AuthState.State? {
        var st: AuthState.State?
        for n in names?.array ?? [] { st = try AuthState.verifyHop(st, v["fixtures"]!["hops"]![n.string!]!, now: now) }
        return st
    }

    private func code(_ body: () throws -> Void) -> String {
        do { try body(); return "ok" } catch let r as AuthState.Refusal { return r.code } catch { return "\(error)" }
    }

    func testAuthStateVectors() throws {
        let v = try vectors()
        let now = v["now"]!.safeInt!
        for (n, h) in v["fixtures"]!["stateHashes"]!.object! {
            XCTAssertEqual(try AuthState.stateHash(v["fixtures"]!["hops"]![n]!["body"]!), h.string, n)
        }
        var ran = 0
        for c in v["cases"]!.array! where c["kind"]?.string != "projection" {
            let name = c["name"]!.string!, expect = c["expect"]!.string!, input = c["input"]!
            switch c["kind"]!.string! {
            case "hop":
                let prev = try chain(v, input["chain"], now: now)
                var out: JSONValue?
                let got = code {
                    let st = try input["hopJson"].flatMap(\.string).map { try AuthState.verifyHop(prev, text: $0, now: now) }
                        ?? AuthState.verifyHop(prev, hop(v, input["hop"]), now: now)
                    out = ["version": .int(st.body["version"]!.safeInt!), "stateHash": .string(st.stateHash)]
                }
                XCTAssertEqual(got, expect, name)
                if let out { XCTAssertEqual(out, c["output"], name) }
            case "freshness":
                let head = try chain(v, input["head"], now: now)!
                let cmd = input["command"].map { (signer: $0["signer"]!.string!, issuedAt: $0["issuedAt"]!.safeInt!) }
                let cps = input["checkpoints"]!.array!
                let d = AuthState.freshnessDetail(head, checkpoints: cps, now: now, command: cmd)
                XCTAssertEqual(d == "fresh" ? "ok" : d, expect, name)
                XCTAssertEqual(AuthState.freshness(head, checkpoints: cps, now: now, command: cmd),
                               d == "fresh" || d == "needs-fetch" ? d : "auth-state-stale", name)
            case "recovery":
                let head = try chain(v, input["head"], now: now)!
                var rec: AuthState.RecoveryRecord?
                if let r = input["record"], !r.isNull {
                    rec = AuthState.RecoveryRecord(proposalHash: r["proposalHash"]!.string!, baseVersion: r["baseVersion"]!.safeInt!,
                                                   baseHash: r["baseHash"]!.string!, hop: hop(v, r["hop"]), firstSeenAt: r["firstSeenAt"]!.safeInt!,
                                                   cancelBy: r["cancelBy"]!.safeInt!, effectAt: r["effectAt"]!.safeInt!, retry: r["retry"] == .bool(true),
                                                   state: r["state"]!.string!, cancelledAt: r["cancelledAt"]?.safeInt)
                }
                let at = input["now"]?.safeInt ?? now
                let e = input["event"]!
                let qualified = { AuthState.canCancelRecoveryIn(head, e["signer"]!.string!, now: at) }
                let ev: AuthState.RecoveryEvent
                switch e["type"]!.string! {
                case "proposal": ev = .proposal(hop(v, e["hop"]))
                case "cancel": ev = .cancel(proposalHash: e["proposalHash"]!.string!, issuedAt: e["issuedAt"]!.safeInt!, qualified: qualified())
                case "hop": ev = .hop(qualified: qualified())
                default: ev = .tick(comHead: e["comHead"] == .bool(true))
                }
                let holder: AuthState.RecoveryHolder = input["holder"]?.string == "com" ? .com : .box
                var out: JSONValue?
                let got = code {
                    let (r, accept) = try AuthState.recoveryStep(rec, head: head, event: ev, now: at, holder: holder)
                    let record: JSONValue = r.map { r in
                        let name = v["fixtures"]!["hops"]!.object!.first { $0.value == r.hop }?.key ?? "?"
                        var o: [String: JSONValue] = ["proposalHash": .string(r.proposalHash), "baseVersion": .int(r.baseVersion), "baseHash": .string(r.baseHash),
                                                      "hop": .string(name), "firstSeenAt": .int(r.firstSeenAt), "cancelBy": .int(r.cancelBy),
                                                      "effectAt": .int(r.effectAt), "retry": .bool(r.retry), "state": .string(r.state)]
                        if let c = r.cancelledAt { o["cancelledAt"] = .int(c) }
                        return .object(o)
                    } ?? .null
                    out = ["record": record, "accept": .bool(accept)]
                }
                XCTAssertEqual(got, expect, name)
                if let out { XCTAssertEqual(out, c["output"], name) }
            case "holder":
                let f = input["floor"].flatMap { $0.isNull ? nil : (version: $0["version"]!.safeInt!, stateHash: $0["stateHash"]!.string!) }
                let off = (version: input["offered"]!["version"]!.safeInt!, stateHash: input["offered"]!["stateHash"]!.string!)
                var acc: [Int64: String] = [:]
                for (k, x) in input["accepted"]?.object ?? [:] { acc[Int64(k)!] = x.string! }
                var out: JSONValue?
                let got = code { out = ["result": .string(try AuthState.holderCheck(floor: f, offered: off, accepted: acc))] }
                XCTAssertEqual(got, expect, name)
                if let out { XCTAssertEqual(out, c["output"], name) }
            default:
                XCTFail("unknown kind \(c["kind"]!)")
            }
            ran += 1
        }
        XCTAssertGreaterThan(ran, 50)
    }

    func testUnsupportedVersionNamesWhatItGot() throws {
        let v = try vectors()
        guard case .object(var h) = v["fixtures"]!["hops"]!["g1"]!, case .object(var b) = h["body"]! else { return XCTFail("fixture") }
        b["v"] = .int(0)
        h["body"] = .object(b)
        XCTAssertThrowsError(try AuthState.verifyHop(nil, .object(h), now: v["now"]!.safeInt!)) {
            XCTAssertEqual($0 as? AuthState.Refusal, AuthState.Refusal("unsupported-version", got: "0"))
        }
    }
}
