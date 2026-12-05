import XCTest
@testable import FlagshipCore

/// Pins the Swift `AuthState` (pq-suites.md §28 R2, §32) to packages/protocol/test-vectors/auth-state
/// (scripts/q01-vectors/auth-state.mjs): every hop, proposal, effective, cancel, recovery, touches, freshness and holder
/// case. The projection cases are the box's (Rust keyd, Go premount) and are skipped here.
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

    private func nameOf(_ v: JSONValue, _ h: JSONValue) -> String {
        v["fixtures"]!["hops"]!.object!.first { $0.value == h }?.key ?? "?"
    }

    private func chain(_ v: JSONValue, _ names: JSONValue?, now: Int64) throws -> AuthState.State? {
        var st: AuthState.State?
        for n in names?.array ?? [] { st = try AuthState.verifyHop(st, v["fixtures"]!["hops"]![n.string!]!, now: now) }
        return st
    }

    private func code(_ body: () throws -> Void) -> String {
        do { try body(); return "ok" } catch let r as AuthState.Refusal { return r.code } catch { return "\(error)" }
    }

    private func recordJSON(_ v: JSONValue, _ r: AuthState.RecoveryRecord) -> JSONValue {
        var o: [String: JSONValue] = ["proposalHash": .string(r.proposalHash), "person": .string(r.person), "baseVersion": .int(r.baseVersion),
                                      "baseHash": .string(r.baseHash), "hop": .string(nameOf(v, r.hop)), "cancelBy": .int(r.cancelBy),
                                      "firstSeenAt": .int(r.firstSeenAt), "state": .string(r.state)]
        if let e = r.firstSeenElapsed { o["firstSeenElapsed"] = .int(e) }
        if let d = r.decision { o["decision"] = d }
        return .object(o)
    }

    private func proposal(_ v: JSONValue, _ p: JSONValue) -> AuthState.Proposal {
        AuthState.Proposal(hop: hop(v, p["hop"]), proposalHash: p["proposalHash"]!.string!, person: p["person"]!.string!,
                           baseVersion: p["baseVersion"]!.safeInt!, baseHash: p["baseHash"]!.string!, cancelBy: p["cancelBy"]!.safeInt!)
    }

    private func bool(_ v: JSONValue?) -> Bool? { if case .bool(let b)? = v { return b }; return nil }

    func testAuthStateVectors() throws {
        let v = try vectors()
        let now = v["now"]!.safeInt!
        // `effect` names the state an effect entry produces; it has no hop of its own.
        for (n, h) in v["fixtures"]!["stateHashes"]!.object! {
            guard let fixture = v["fixtures"]!["hops"]![n] else { continue }
            XCTAssertEqual(try AuthState.stateHash(fixture["body"]!), h.string, n)
        }
        for (n, h) in v["fixtures"]!["proposalHashes"]!.object! {
            XCTAssertEqual(try AuthState.proposalHash(v["fixtures"]!["hops"]![n]!), h.string, n)
        }
        var ran = 0
        for c in v["cases"]!.array! where c["kind"]?.string != "projection" {
            let name = c["name"]!.string!, expect = c["expect"]!.string!, input = c["input"]!
            var out: JSONValue?
            let got: String
            switch c["kind"]!.string! {
            case "hop":
                let prev = try chain(v, input["chain"], now: now)
                got = code {
                    let st = try input["hopJson"].flatMap(\.string).map { try AuthState.verifyHop(prev, text: $0, now: now) }
                        ?? AuthState.verifyHop(prev, hop(v, input["hop"]), now: now)
                    out = ["version": .int(st.body["version"]!.safeInt!), "stateHash": .string(st.stateHash)]
                }
            case "proposal":
                let base = try chain(v, input["base"], now: now)!
                got = code {
                    let p = try AuthState.verifyProposal(base, hop(v, input["hop"]), now: now)
                    out = ["proposalHash": .string(p.proposalHash), "person": .string(p.person), "cancelBy": .int(p.cancelBy)]
                }
            case "effective":
                let entries = input["entries"]!.array!.map { hop(v, $0) }
                let verify: ((JSONValue?) throws -> JSONValue)? = bool(input["decisions"]) == false ? nil : { try AuthState.decisionFields($0) }
                let holder: AuthState.ChainHolder = input["holder"]?.string == "box" ? .box : input["holder"]?.string == "com" ? .com : .client
                let wait = bool(input["waitPassed"]) == true
                got = code {
                    let r = try AuthState.effectiveHead(entries, now: now, holder: holder, verifyDecision: verify, waitPassed: { _ in wait },
                                                        receiptVersion: input["receiptVersion"]?.safeInt)
                    var o: [String: JSONValue] = ["version": .int(r.head.body["version"]!.safeInt!), "stateHash": .string(r.head.stateHash),
                                                  "at": .int(Int64(r.at)), "pending": .int(Int64(r.pending))]
                    if let s = r.stop { o["stop"] = .string(s) }
                    out = .object(o)
                }
            case "cancel":
                let base = try chain(v, input["base"], now: now)!
                let p = try AuthState.verifyProposal(base, v["fixtures"]!["hops"]![input["proposal"]!.string!]!, now: now)
                let head = input["head"]?.array != nil ? try chain(v, input["head"], now: now) : nil
                got = code {
                    let r = try AuthState.verifyRecoveryCancel(base: base, proposal: p, input["cancel"]!, head: head, now: now)
                    var o: [String: JSONValue] = ["canceller": .string(r.canceller)]
                    if let s = r.retired { o["retiredHash"] = .string(s.stateHash) }
                    out = .object(o)
                }
            case "recovery":
                let head = try chain(v, input["head"], now: now)!
                var rec: AuthState.RecoveryRecord?
                if let r = input["record"], !r.isNull {
                    rec = AuthState.RecoveryRecord(proposalHash: r["proposalHash"]!.string!, person: r["person"]!.string!,
                                                   baseVersion: r["baseVersion"]!.safeInt!, baseHash: r["baseHash"]!.string!, hop: hop(v, r["hop"]),
                                                   cancelBy: r["cancelBy"]!.safeInt!, firstSeenAt: r["firstSeenAt"]!.safeInt!,
                                                   firstSeenElapsed: r["firstSeenElapsed"]?.safeInt, state: r["state"]!.string!,
                                                   decision: r["decision"])
                }
                let at = input["now"]?.safeInt ?? now
                let e = input["event"]!
                let ev: AuthState.RecoveryEvent
                switch e["type"]!.string! {
                case "proposal": ev = .proposal(proposal(v, e["proposal"]!), grant: bool(e["grant"]) == true, elapsed: e["elapsed"]?.safeInt)
                case "cancel": ev = .cancel(proposalHash: e["proposalHash"]!.string!, issuedAt: e["issuedAt"]!.safeInt!,
                                            grant: bool(e["grant"]) == true, decision: e["decision"])
                case "hop": ev = .hop(touches: bool(e["touches"]) == true)
                default: ev = .tick(elapsed: e["elapsed"]?.safeInt, decision: e["decision"], receiptCovers: bool(e["receiptCovers"]) == true)
                }
                let holder: AuthState.RecoveryHolder = input["holder"]?.string == "com" ? .com : .box
                do {
                    let r = try AuthState.recoveryStep(rec, head: head, event: ev, now: at, holder: holder)
                    got = r.record?.state ?? "ok"
                    out = ["record": r.record.map { recordJSON(v, $0) } ?? .null, "effect": .bool(r.effect), "retire": .bool(r.retire)]
                } catch let r as AuthState.Refusal {
                    got = r.code
                }
            case "touches":
                let prev = try chain(v, input["chain"], now: now)!
                let t = AuthState.hopTouchesPerson(prev.body, v["fixtures"]!["hops"]![input["hop"]!.string!]!["body"]!, input["person"]!.string!)
                got = "ok"
                out = ["touches": .bool(t)]
            case "freshness":
                let h = input["head"]!
                let receipts = input["receipts"]!.array!.map {
                    AuthState.VerifiedHeadReceipt(accountId: $0["accountId"]!.string!, version: $0["version"]!.safeInt!, stateHash: $0["stateHash"]!.string!,
                                                  pending: $0["pending"]?.string ?? "none", issuedAt: $0["issuedAt"]!.safeInt!,
                                                  firstVerifiedAt: $0["firstVerifiedAt"]!.safeInt!,
                                                  elapsedSinceVerifyMs: $0["elapsedSinceVerifyMs"]!.safeInt!, verifiedThisBoot: bool($0["verifiedThisBoot"]))
                }
                got = AuthState.receiptFreshness(accountId: h["accountId"]!.string!, version: h["version"]!.safeInt!,
                                                 stateHash: h["stateHash"]!.string!, receipts: receipts)
                out = ["result": .string(got)]
            case "holder":
                let f = input["floor"].flatMap { $0.isNull ? nil : (version: $0["version"]!.safeInt!, stateHash: $0["stateHash"]!.string!) }
                let off = (version: input["offered"]!["version"]!.safeInt!, stateHash: input["offered"]!["stateHash"]!.string!)
                var acc: [Int64: String] = [:]
                for (k, x) in input["accepted"]?.object ?? [:] { acc[Int64(k)!] = x.string! }
                got = code { out = ["result": .string(try AuthState.holderCheck(floor: f, offered: off, accepted: acc))] }
            default:
                XCTFail("unknown kind \(c["kind"]!)")
                continue
            }
            XCTAssertEqual(got, expect, name)
            if let want = c["output"] { XCTAssertEqual(out, want, name) }
            ran += 1
        }
        XCTAssertGreaterThan(ran, 150)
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
