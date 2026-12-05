import XCTest
@testable import FlagshipCore

/// The Swift reader of packages/protocol/test-vectors/qr-pipe-v3/vectors.json (pq-suites.md §34.1-§34.3).
final class QrPipeV3VectorTests: XCTestCase {
    private func vectors() throws -> JSONValue {
        var dir = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        for _ in 0..<14 {
            let url = dir.appendingPathComponent("packages/protocol/test-vectors/qr-pipe-v3/vectors.json")
            if let data = try? Data(contentsOf: url), let v = JSONValue.parse(utf8: Array(data)) { return v }
            dir = dir.deletingLastPathComponent()
        }
        throw XCTSkip("qr-pipe-v3 vectors not found above \(#filePath)")
    }

    private func h(_ v: JSONValue?) -> [UInt8] { PqBin.unhex(v?.string ?? "") ?? [] }

    private func code(_ f: () throws -> Void) -> String {
        do { try f(); return "ok" } catch let e as QrPipeError { return e.code } catch { return "other:\(error)" }
    }

    private func keysJson(_ k: QrPipeV3.Keys) -> JSONValue {
        ["T": .string(PqBin.hex(k.T)), "kDS": .string(PqBin.hex(k.kDS)), "kSD": .string(PqBin.hex(k.kSD)), "sas": .string(k.sas)]
    }

    func testQrPipeV3Vectors() throws {
        let v = try vectors()
        let cases = v["cases"]!.array!
        XCTAssertGreaterThan(cases.count, 25)
        for c in cases {
            let name = c["name"]!.string!, expect = c["expect"]!.string!, i = c["input"]!, out = c["output"]
            switch c["kind"]!.string! {
            case "commit":
                let channel = i["channel"]!.string!
                let commit = try QrPipeV3.commit(channel: channel, ekPub: h(i["ekPub"]))
                XCTAssertEqual(PqBin.hex(commit), out?["commit"]?.string, name)
                let qr = QrPipeV3.QrV3(channel: channel, sid: h(i["sid"]), commit: h(out?["commit"]))
                XCTAssertEqual(try QrPipeV3.url(apex: i["apex"]!.string!, path: i["path"]!.string!, qr: qr), out?["url"]?.string, name)
            case "parse":
                var q: QrPipeV3.QrV3?
                XCTAssertEqual(code { q = try QrPipeV3.parse(i["link"]!.string!) }, expect, name)
                if let q {
                    XCTAssertEqual(["channel": .string(q.channel), "sid": .string(PqBin.hex(q.sid)), "commit": .string(PqBin.hex(q.commit))], out, name)
                }
            case "session":
                let o = out!
                let d = try QrDisplayer(channel: i["channel"]!.string!, ekSeed: h(i["ekSeed"]), sid: h(i["sid"]))
                XCTAssertEqual(d.reveal(), o["reveal"], name)
                let s = try QrPipeV3.scannerAccept(qr: QrPipeV3.parse(i["qr"]!.string!), reveal: o["reveal"]!, eseed: h(i["eseed"]))
                XCTAssertEqual(s.encap, o["encap"], name)
                let kd = try d.acceptEncap(s.encap)
                let want: JSONValue = ["T": o["T"]!, "kDS": o["kDS"]!, "kSD": o["kSD"]!, "sas": o["sas"]!]
                XCTAssertEqual(keysJson(kd), want, name)
                XCTAssertEqual(keysJson(s.keys), want, name)
                let k2 = try QrPipeV3.keys(channel: i["channel"]!.string!, sid: h(i["sid"]), ekPub: d.ekPub,
                                           ct: QrPipeV3.unb64u(o["encap"]!["ct"]), ss: h(o["ss"]))
                XCTAssertEqual(PqBin.hex(k2.T), o["T"]?.string, name)
                let D = try QrSecureChannel(keys: kd, role: .displayer), S = try QrSecureChannel(keys: s.keys, role: .scanner)
                for msg in o["messages"]!.array! {
                    let fromD = msg["from"]?.string == "D"
                    XCTAssertEqual(try (fromD ? D : S).seal(msg["object"]!.object!), msg["frame"], name)
                    XCTAssertEqual(try (fromD ? S : D).open(msg["frame"]!), msg["object"]!.object!, name)
                }
            case "reveal":
                XCTAssertEqual(code { _ = try QrPipeV3.scannerAccept(qr: QrPipeV3.parse(i["qr"]!.string!), reveal: i["reveal"]!) }, expect, name)
            case "substitution":
                let o = out!
                let q = try QrPipeV3.parse(i["qr"]!.string!)
                let d = try QrDisplayer(channel: q.channel, ekSeed: h(i["ekSeed"]), sid: q.sid)
                let s = try QrPipeV3.scannerAccept(qr: q, reveal: d.reveal(), eseed: h(i["scannerEseed"]))
                let relay = try QrPipeV3.scannerAccept(qr: q, reveal: d.reveal(), eseed: h(i["relayEseed"]))
                XCTAssertEqual(s.encap, o["scannerEncap"], name)
                XCTAssertEqual(relay.encap, o["relayEncap"], name)
                let kd = try d.acceptEncap(relay.encap)
                XCTAssertEqual(kd.sas, o["sasDisplayer"]?.string, name)
                XCTAssertEqual(s.keys.sas, o["sasScanner"]?.string, name)
                XCTAssertNotEqual(kd.sas, s.keys.sas, name)
            case "open":
                let sess = cases.first { $0["name"]?.string == i["session"]?.string }!["output"]!
                let keys = QrPipeV3.Keys(T: h(sess["T"]), kDS: h(sess["kDS"]), kSD: h(sess["kSD"]), sas: sess["sas"]!.string!)
                let ch = try QrSecureChannel(keys: keys, role: QrSecureChannel.Role(rawValue: i["role"]!.string!)!)
                var got = "ok"
                for f in i["frames"]!.array! {
                    got = code { _ = try ch.open(f) }
                    if got != "ok" { break }
                }
                XCTAssertEqual(got, expect, name)
            case "rule":
                XCTAssertEqual(try runRule(i["rule"]!.string!, cases: cases, now: Int64(v["now"]!.number!)), expect, name)
            case "counter":
                let n = UInt64(i["counter"]!.string!)!
                XCTAssertEqual(code { _ = try QrSecureChannel.nonce(n) }, expect, name)
                if expect == "ok" { XCTAssertEqual(PqBin.hex(try QrSecureChannel.nonce(n)), out?["nonce"]?.string, name) }
            default:
                XCTFail("unknown kind \(c["kind"]?.string ?? "")")
            }
        }
    }

    /// The §34.3 R2 session rules, replayed by name from the session-enrol inputs (QR shown and scanned at `now`).
    private func runRule(_ rule: String, cases: [JSONValue], now: Int64) throws -> String {
        let sess = cases.first { $0["name"]?.string == "session-enrol" }!
        let ekSeed = h(sess["input"]!["ekSeed"]), eseed = h(sess["input"]!["eseed"])
        let qr = try QrPipeV3.parse(sess["input"]!["qr"]!.string!)
        let firstFromS = sess["output"]!["messages"]!.array!.first { $0["from"]?.string == "S" }!["frame"]!
        let ms = QrPipeV3.sessionMs
        func live() throws -> (QrDisplayer, QrScanner, (encap: JSONValue, keys: QrPipeV3.Keys)) {
            let d = try QrDisplayer(channel: "enrol", ekSeed: ekSeed, sid: qr.sid, now: now)
            let sc = QrScanner(qr: d.qr, now: now)
            return (d, sc, try sc.accept(reveal: d.reveal(), now: now, eseed: eseed))
        }
        func channel() throws -> QrSecureChannel {
            let (d, _, s) = try live()
            return try QrSecureChannel(keys: d.acceptEncap(s.encap, now: now), role: .displayer, now: { now })
        }
        return code {
            switch rule {
            case "rule-encap-at-deadline":
                let (d, _, s) = try live(); _ = try d.acceptEncap(s.encap, now: now + ms)
            case "rule-encap-after-deadline":
                let (d, _, s) = try live(); _ = try d.acceptEncap(s.encap, now: now + ms + 1)
            case "rule-scan-after-deadline":
                let d = try QrDisplayer(channel: "enrol", ekSeed: ekSeed, sid: qr.sid, now: now)
                _ = try QrScanner(qr: d.qr, now: now).accept(reveal: d.reveal(), now: now + ms + 1, eseed: eseed)
            case "rule-second-scan":
                let (d, sc, _) = try live(); _ = try sc.accept(reveal: d.reveal(), now: now, eseed: eseed)
            case "rule-scan-after-mismatch":
                let d = try QrDisplayer(channel: "enrol", ekSeed: ekSeed, sid: qr.sid, now: now)
                let other = try QrDisplayer(channel: "enrol", sid: qr.sid, now: now)
                let sc = QrScanner(qr: d.qr, now: now)
                XCTAssertEqual(code { _ = try sc.accept(reveal: other.reveal(), now: now, eseed: eseed) }, "qr-commit-mismatch")
                _ = try sc.accept(reveal: d.reveal(), now: now, eseed: eseed)
            case "rule-encap-abort":
                let (d, _, s) = try live()
                XCTAssertEqual(code { _ = try d.acceptEncap(QrPipeV3.abortFrame, now: now) }, "session-closed")
                _ = try d.acceptEncap(s.encap, now: now)
            case "rule-channel-abort":
                let D = try channel()
                XCTAssertEqual(code { _ = try D.open(QrPipeV3.abortFrame) }, "session-closed")
                _ = try D.open(firstFromS)
            case "rule-after-failed-frame":
                let D = try channel()
                var c = try QrPipeV3.unb64u(firstFromS["c"])
                c[3] ^= 1
                XCTAssertEqual(code { _ = try D.open(["t": "box", "c": .string(QrPipeV3.b64u(c))]) }, "decrypt-failed")
                _ = try D.open(firstFromS)
            case "rule-local-abort":
                let D = try channel(); D.abort(); _ = try D.seal(["t": "hello", "n": 1])
            case "rule-second-channel":
                let (d, _, s) = try live()
                let k = try d.acceptEncap(s.encap, now: now)
                _ = try QrSecureChannel(keys: k, role: .displayer)
                _ = try QrSecureChannel(keys: k, role: .displayer)
            case "rule-channel-after-deadline":
                let (_, _, s) = try live()
                _ = try QrSecureChannel(keys: s.keys, role: .scanner, now: { now + ms + 1 }).seal(["t": "hello", "n": 1])
            default:
                throw QrPipeError("unknown-rule", got: rule)
            }
        }
    }

    func testSasGatedFrameAndCloseErasesKeys() throws {
        let d = try QrDisplayer(channel: "enrol")
        let s = try QrPipeV3.scannerAccept(qr: d.qr, reveal: d.reveal())
        let k = try d.acceptEncap(s.encap)
        let D = try QrSecureChannel(keys: k, role: .displayer)
        XCTAssertEqual(code { _ = try D.seal(["t": "x"], afterSas: true) }, "sas-unconfirmed")
        try D.confirmSas()
        XCTAssertEqual(try D.seal(["t": "x"], afterSas: true)["t"], "box")
        D.close()
        XCTAssertTrue(k.kDS.allSatisfy { $0 == 0 } && k.kSD.allSatisfy { $0 == 0 })
    }

    func testDisplayerKeyDecapsulatesOnce() throws {
        let d = try QrDisplayer(channel: "enrol")
        let s = try QrPipeV3.scannerAccept(qr: d.qr, reveal: d.reveal())
        XCTAssertEqual(try d.acceptEncap(s.encap).sas, s.keys.sas)
        XCTAssertEqual(code { _ = try d.acceptEncap(s.encap) }, "decrypt-failed")
    }
}
