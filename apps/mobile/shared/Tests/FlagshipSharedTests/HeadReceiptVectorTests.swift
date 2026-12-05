import XCTest
@testable import FlagshipCore

/// Pins the Swift `HeadReceipt` (pq-suites.md §26.7, §32.3; Q01 P46) to packages/protocol/test-vectors/head-receipt
/// (scripts/q01-vectors/head-receipt.mjs): every cert, receipt, decision, freshness, crosscheck and proof case.
final class HeadReceiptVectorTests: XCTestCase {
    private func vectors() throws -> JSONValue {
        var dir = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        for _ in 0..<8 {
            let url = dir.appendingPathComponent("packages/protocol/test-vectors/head-receipt/vectors.json")
            if let data = try? Data(contentsOf: url), let v = JSONValue.parse(utf8: Array(data)) { return v }
            dir = dir.deletingLastPathComponent()
        }
        throw XCTSkip("head-receipt vectors not found above \(#filePath)")
    }

    private func code(_ body: () throws -> Void) -> String {
        do { try body(); return "ok" } catch let r as HeadReceipt.Refusal { return r.code } catch { return "\(error)" }
    }

    private func bool(_ v: JSONValue?) -> Bool? { if case .bool(let b)? = v { return b }; return nil }

    private func receiptJSON(_ r: HeadReceipt.Receipt) -> JSONValue {
        ["accountId": .string(r.accountId), "version": .int(r.version), "stateHash": .string(r.stateHash), "pending": .string(r.pending),
         "issuedAt": .int(r.issuedAt)]
    }

    func testHeadReceiptVectors() throws {
        let v = try vectors()
        let now = v["now"]!.safeInt!
        let pin = HeadReceipt.CaPin(keyIds: v["fixtures"]!["caPin"]!["keyIds"]!.array!.map { $0.string! })
        let certs = v["fixtures"]!["certs"]!.array!
        let keys = HeadReceipt.receiptKeysFrom(certs, caPin: pin, now: now)
        XCTAssertEqual(keys.count, 2)
        var kinds = Set<String>()
        for c in v["cases"]!.array! {
            let name = c["name"]!.string!, expect = c["expect"]!.string!, input = c["input"]!, kind = c["kind"]!.string!
            kinds.insert(kind)
            var out: JSONValue?
            var reason: String?
            let got: String
            switch kind {
            case "cert":
                got = code {
                    let k = try HeadReceipt.verifyReceiptKeyCert(input["cert"], caPin: pin, now: input["now"]?.safeInt ?? now)
                    out = ["keyId": .string(k.keyId), "notBefore": .int(k.notBefore), "notAfter": .int(k.notAfter)]
                }
            case "receipt":
                let ks = HeadReceipt.receiptKeysFrom(input["certs"]?.array ?? certs, caPin: pin, now: now)
                got = code { out = try receiptJSON(HeadReceipt.verifyHeadReceipt(input["receipt"], keys: ks)) }
            case "decision":
                got = code { out = try HeadReceipt.verifyRecoveryDecision(input["decision"], keys: keys) }
            case "freshness":
                let h = input["head"]!, clock = input["clock"]!
                let held = input["held"]!.array!.map {
                    HeadReceipt.HeldReceipt(receipt: $0["receipt"]!, firstVerifiedAt: $0["firstVerifiedAt"]!.safeInt!,
                                            firstVerifiedElapsedMs: $0["firstVerifiedElapsedMs"]!.safeInt!, verifiedThisBoot: bool($0["verifiedThisBoot"]))
                }
                got = HeadReceipt.freshness(accountId: h["accountId"]!.string!, version: h["version"]!.safeInt!, stateHash: h["stateHash"]!.string!,
                                            held: held, trustedNow: clock["trustedNow"]?.safeInt, elapsedMs: clock["elapsedMs"]!.safeInt!, keys: keys)
                if got != "auth-state-stale" { out = ["freshness": .string(got)] }
            case "crosscheck":
                do {
                    if let p = try HeadReceipt.crossCheck(input["a"], input["b"], keys: keys) {
                        got = "equivocation"
                        reason = p.reason
                    } else {
                        got = "ok"
                        out = ["consistent": .bool(true)]
                    }
                } catch let r as HeadReceipt.Refusal {
                    got = r.code
                }
            case "proof":
                got = code {
                    let p = try HeadReceipt.verifyEquivocationProof(input["proof"], keys: keys)
                    let id = try HeadReceipt.equivocationProofId(p)
                    out = ["reason": .string(p.reason), "id": .string(id)]
                }
            default:
                XCTFail("unknown kind \(kind)")
                continue
            }
            XCTAssertEqual(got, expect, name)
            if let want = c["output"] { XCTAssertEqual(out, want, name) }
            if let want = c["reason"]?.string { XCTAssertEqual(reason, want, name) }
        }
        XCTAssertEqual(kinds, ["cert", "receipt", "decision", "freshness", "crosscheck", "proof"])
    }

    func testCrossCheckProofVerifiesAndOrdersCanonically() throws {
        let v = try vectors()
        let now = v["now"]!.safeInt!
        let pin = HeadReceipt.CaPin(keyIds: v["fixtures"]!["caPin"]!["keyIds"]!.array!.map { $0.string! })
        let keys = HeadReceipt.receiptKeysFrom(v["fixtures"]!["certs"]!.array!, caPin: pin, now: now)
        let c = v["cases"]!.array!.first { $0["name"]?.string == "cc-same-version-other-hash" }!["input"]!
        let p1 = try XCTUnwrap(HeadReceipt.crossCheck(c["a"], c["b"], keys: keys))
        let p2 = try XCTUnwrap(HeadReceipt.crossCheck(c["b"], c["a"], keys: keys))
        XCTAssertEqual(p1, p2)
        XCTAssertEqual(try HeadReceipt.verifyEquivocationProof(p1.json, keys: keys), p1)
    }

    func testNoReceiptKeyWithoutThePin() throws {
        let v = try vectors()
        XCTAssertTrue(HeadReceipt.receiptKeysFrom(v["fixtures"]!["certs"]!.array!, caPin: HeadReceipt.CaPin(keyIds: []), now: v["now"]!.safeInt!).isEmpty)
    }

    func testDuplicateMemberIsBadEncoding() {
        XCTAssertThrowsError(try HeadReceipt.parse(text: #"{"v":1,"v":1}"#)) { XCTAssertEqual($0 as? HeadReceipt.Refusal, HeadReceipt.Refusal("bad-encoding")) }
    }
}
