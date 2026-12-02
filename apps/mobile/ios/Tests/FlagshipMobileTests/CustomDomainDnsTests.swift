import XCTest
@testable import FlagshipAPI
@testable import FlagshipCore
@testable import FlagshipUI

private func dnsVectors() throws -> [String: Any] {
    var dir = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
    for _ in 0..<14 {
        let url = dir.appendingPathComponent("packages/protocol/test-vectors/dns-plan/vectors.json")
        if FileManager.default.fileExists(atPath: url.path) {
            return try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any])
        }
        dir = dir.deletingLastPathComponent()
    }
    throw XCTSkip("vectors.json not found above \(#filePath)")
}

private func vecRecord(_ o: Any?) throws -> DnsRecord {
    let r = try XCTUnwrap(o as? [String: Any])
    return DnsRecord(type: r["type"] as! String, name: r["name"] as! String, content: r["content"] as! String,
                     id: r["id"] as? String, proxied: (r["proxied"] as? NSNumber)?.boolValue)
}

private func vecPlan(_ o: Any?) throws -> DnsPlan {
    let p = try XCTUnwrap(o as? [String: Any])
    return DnsPlan(domain: p["domain"] as! String, www: p["www"] as! String,
                   apexMode: try XCTUnwrap(DnsApexMode(rawValue: p["apexMode"] as! String)),
                   records: try (p["records"] as! [Any]).map(vecRecord))
}

/// `DnsSetup` against THE reference, `packages/protocol/test-vectors/dns-plan/vectors.json`.
final class DnsPlanVectorTests: XCTestCase {
    func test_plans() throws {
        let cases = try XCTUnwrap(try dnsVectors()["plans"] as? [[String: Any]])
        XCTAssertGreaterThan(cases.count, 20)
        for c in cases {
            let name = c["name"] as? String ?? ""
            let i = try XCTUnwrap(c["input"] as? [String: Any])
            let relay = try XCTUnwrap(i["relayAddresses"] as? [String: Any])
            let got = DnsSetup.plan(domain: i["domain"] as! String, appTarget: i["appTarget"] as! String,
                                    relayIpv4: relay["ipv4"] as! [String], relayIpv6: relay["ipv6"] as! [String],
                                    apexMode: try XCTUnwrap(DnsApexMode(rawValue: i["apexMode"] as! String)),
                                    domainHasNoCaa: (i["domainHasNoCaa"] as? NSNumber)?.boolValue ?? false)
            let want = try XCTUnwrap(c["result"] as? [String: Any])
            if (want["ok"] as? NSNumber)?.boolValue == true {
                XCTAssertEqual(try? got.get(), try vecPlan(want["plan"]), name)
            } else {
                switch got {
                case .success(let p): XCTFail("\(name): planned \(p)")
                case .failure(let e): XCTAssertEqual(e.rawValue, want["problem"] as? String, name)
                }
            }
        }
    }

    func test_diffs() throws {
        let cases = try XCTUnwrap(try dnsVectors()["diffs"] as? [[String: Any]])
        XCTAssertGreaterThan(cases.count, 10)
        for c in cases {
            let name = c["name"] as? String ?? ""
            let got = DnsSetup.diff(try vecPlan(c["plan"]), existing: try (c["existing"] as! [Any]).map(vecRecord))
            let want = try XCTUnwrap(c["result"] as? [String: Any])
            XCTAssertEqual(got.create, try (want["create"] as! [Any]).map(vecRecord), name)
            XCTAssertEqual(got.update, try (want["update"] as! [[String: Any]]).map { DnsUpdate(from: try vecRecord($0["from"]), to: try vecRecord($0["to"])) }, name)
            XCTAssertEqual(got.conflict.map(\.record), try (want["conflict"] as! [[String: Any]]).map { try vecRecord($0["record"]) }, name)
            XCTAssertEqual(got.conflict.map(\.reason.rawValue), (want["conflict"] as! [[String: Any]]).map { $0["reason"] as! String }, name)
        }
    }

    func test_addressesAndNames() {
        XCTAssertEqual(DnsSetup.canonicalIpv6("2A09:8280:0001:0000:0000:0110:D2B6:0000"), "2a09:8280:1::110:d2b6:0")
        XCTAssertEqual(DnsSetup.canonicalIpv6("::1"), "::1")
        XCTAssertEqual(DnsSetup.canonicalIpv6("1:0:2:0:3:0:4:0"), "1:0:2:0:3:0:4:0")
        XCTAssertEqual(DnsSetup.canonicalIpv6("::ffff:1.2.3.4"), "::ffff:102:304")
        XCTAssertNil(DnsSetup.canonicalIpv6("1::2::3"))
        XCTAssertNil(DnsSetup.canonicalIpv4("1.2.3.256"))
        XCTAssertEqual(DnsSetup.relativeName("www.example.com", domain: "example.com"), "www")
        XCTAssertEqual(DnsSetup.relativeName("example.com", domain: "example.com"), "@")
        XCTAssertEqual(DnsSetup.bareDomainInput(" https://WWW.Example.com/shop "), "example.com")
        XCTAssertEqual(DnsSetup.appMainName(label: "Notes", username: "alice", apex: "flagship.services"), "notes.alice.flagship.services")
    }
}

/// A recorded fake of api.cloudflare.com.
private final class FakeCloudflare: CloudflareHTTP, @unchecked Sendable {
    struct Call: Equatable {
        let method: String
        let url: String
        let auth: String?
        let body: NSDictionary?
    }
    private let lock = NSLock()
    private var _calls: [Call] = []
    var calls: [Call] { lock.withLock { _calls } }
    let answer: (Call, Int) -> (Int, Any)

    init(_ answer: @escaping (Call, Int) -> (Int, Any)) { self.answer = answer }

    func send(method: String, url: URL, headers: [String: String], body: Data?) async throws -> (status: Int, body: Data) {
        let parsed = body.flatMap { try? JSONSerialization.jsonObject(with: $0) as? NSDictionary }
        let c = Call(method: method, url: url.absoluteString, auth: headers["authorization"], body: parsed)
        let n = lock.withLock { () -> Int in _calls.append(c); return _calls.count }
        let (status, json) = answer(c, n)
        return (status, try JSONSerialization.data(withJSONObject: json))
    }
}

private func ok(_ result: Any, _ extra: [String: Any] = [:]) -> (Int, Any) {
    var b: [String: Any] = ["success": true, "errors": [], "result": result]
    for (k, v) in extra { b[k] = v }
    return (200, b)
}

private let base = "https://api.cloudflare.com/client/v4"

private func relayPlan() throws -> DnsPlan {
    try DnsSetup.plan(domain: "example.com", appTarget: "notes.plucky-avocet.flagship.services",
                      relayIpv4: ["149.248.216.86"], relayIpv6: [], apexMode: .relay, domainHasNoCaa: true).get()
}

/// The Cloudflare adapter against a fake HTTP (mirrors packages/protocol/tests/dnsCloudflare.test.ts).
final class CloudflareDnsTests: XCTestCase {
    func test_findsTheZoneAndSendsTheTokenToCloudflareOnly() async throws {
        let f = FakeCloudflare { _, _ in ok([["id": "z1", "name": "example.com"]]) }
        let zone = try await CloudflareDns(token: "t0k", http: f).findZone("example.com")
        XCTAssertEqual(zone, CloudflareDns.Zone(id: "z1", name: "example.com"))
        XCTAssertEqual(f.calls, [.init(method: "GET", url: "\(base)/zones?name=example.com", auth: "Bearer t0k", body: nil)])
    }

    func test_walksUpNeverPastAPublicSuffix() async throws {
        let f = FakeCloudflare { c, _ in c.url.hasSuffix("name=example.co.uk") ? ok([["id": "z2", "name": "example.co.uk"]]) : ok([]) }
        let zone = try await CloudflareDns(token: "t", http: f).findZone("shop.example.co.uk")
        XCTAssertEqual(zone.id, "z2")
        XCTAssertEqual(f.calls.map(\.url), ["\(base)/zones?name=shop.example.co.uk", "\(base)/zones?name=example.co.uk"])
        let g = FakeCloudflare { _, _ in ok([]) }
        do {
            _ = try await CloudflareDns(token: "t", http: g).findZone("example.co.uk")
            XCTFail("no zone")
        } catch let e as CloudflareDnsError {
            XCTAssertEqual(e.code, .zoneNotFound)
        }
        XCTAssertEqual(g.calls.map(\.url), ["\(base)/zones?name=example.co.uk"])
    }

    func test_stopsWithCloudflaresOwnErrorText() async {
        let f = FakeCloudflare { _, _ in (403, ["success": false, "errors": [["code": 9109, "message": "Invalid access token"]]]) }
        do {
            _ = try await CloudflareDns(token: "bad", http: f).findZone("example.com")
            XCTFail("refused")
        } catch let e as CloudflareDnsError {
            XCTAssertEqual(e, CloudflareDnsError(code: .cloudflare, message: "9109: Invalid access token", status: 403))
            XCTAssertFalse(e.message.contains("bad"), "the token never lands in an error")
        } catch { XCTFail("\(error)") }
        XCTAssertEqual(f.calls.count, 1)
        let g = FakeCloudflare { _, _ in (200, ["success": false, "errors": []]) }
        do {
            _ = try await CloudflareDns(token: "t", http: g).findZone("example.com")
            XCTFail("refused")
        } catch let e as CloudflareDnsError {
            XCTAssertEqual(e.message, "HTTP 200")
        } catch { XCTFail("\(error)") }
    }

    func test_listsEachNameFollowsPagesAndReadsCaa() async throws {
        let f = FakeCloudflare { c, _ in
            if c.url.contains("name=www.example.com") {
                return ok([["id": "r1", "type": "CNAME", "name": "www.example.com", "content": "example.netlify.app", "proxied": true]])
            }
            if c.url.hasSuffix("&page=1") {
                return ok([["id": "r2", "type": "A", "name": "example.com", "content": "203.0.113.7", "proxied": false]],
                          ["result_info": ["total_pages": 2]])
            }
            return ok([["id": "r3", "type": "CAA", "name": "example.com", "content": "",
                        "data": ["flags": 0, "tag": "issue", "value": "letsencrypt.org"]]], ["result_info": ["total_pages": 2]])
        }
        let recs = try await CloudflareDns(token: "t", http: f).listRecords(zoneId: "z1", names: ["www.example.com", "example.com"])
        XCTAssertEqual(recs, [
            DnsRecord(type: "CNAME", name: "www.example.com", content: "example.netlify.app", id: "r1", proxied: true),
            DnsRecord(type: "A", name: "example.com", content: "203.0.113.7", id: "r2"),
            DnsRecord(type: "CAA", name: "example.com", content: #"0 issue "letsencrypt.org""#, id: "r3"),
        ])
        XCTAssertEqual(f.calls.map(\.url), [
            "\(base)/zones/z1/dns_records?name=www.example.com&per_page=100&page=1",
            "\(base)/zones/z1/dns_records?name=example.com&per_page=100&page=1",
            "\(base)/zones/z1/dns_records?name=example.com&per_page=100&page=2",
        ])
    }

    func test_createsAndUpdatesNeverProxiedNeverDeleting() async throws {
        let plan = try relayPlan()
        let f = FakeCloudflare { c, n in
            if c.url.contains("/zones?name=") { return ok([["id": "z1", "name": "example.com"]]) }
            if c.method == "GET", c.url.contains("name=www.example.com") {
                return ok([["id": "r1", "type": "CNAME", "name": "www.example.com", "content": "plucky-avocet.flagship.services"]])
            }
            if c.method == "GET" { return ok([]) }
            var r = (c.body as? [String: Any]) ?? [:]
            r["id"] = "new-\(n)"
            return ok(r)
        }
        let cf = CloudflareDns(token: "t", http: f)
        let d = try await cf.diffPlan(plan)
        XCTAssertEqual(d.diff.conflict, [])
        let applied = try await cf.applyDiff(zoneId: d.zone.id, d.diff)
        let writes = f.calls.filter { $0.method != "GET" }
        XCTAssertEqual(writes.map { "\($0.method) \($0.url)" }, [
            "POST \(base)/zones/z1/dns_records",
            "POST \(base)/zones/z1/dns_records",
            "PATCH \(base)/zones/z1/dns_records/r1",
        ])
        XCTAssertEqual(writes.compactMap(\.body), [
            ["type": "A", "name": "example.com", "content": "149.248.216.86", "ttl": 1, "proxied": false],
            ["type": "CAA", "name": "example.com", "ttl": 1, "data": ["flags": 0, "tag": "issue", "value": "letsencrypt.org"]],
            ["type": "CNAME", "name": "www.example.com", "content": "notes.plucky-avocet.flagship.services", "ttl": 1, "proxied": false],
        ] as [NSDictionary])
        XCTAssertFalse(f.calls.contains { $0.method == "DELETE" })
        XCTAssertEqual(applied.created.count, 2)
        XCTAssertEqual(applied.updated.count, 1)
    }

    func test_refusesConflictsAndMissingIdsBeforeAnyCall() async throws {
        let f = FakeCloudflare { _, _ in ok([:]) }
        let plan = try relayPlan()
        let cf = CloudflareDns(token: "t", http: f)
        do {
            try await cf.applyDiff(zoneId: "z1", DnsDiff(create: plan.records, conflict: [
                DnsConflict(record: DnsRecord(type: "A", name: "www.example.com", content: "203.0.113.5", id: "r9"), reason: .wwwHasOtherRecord)]))
            XCTFail("conflicts")
        } catch let e as CloudflareDnsError { XCTAssertEqual(e.code, .conflicts) }
        let r = DnsRecord(type: "CNAME", name: "www.example.com", content: "notes.plucky-avocet.flagship.services")
        var old = r
        old.content = "old.plucky-avocet.flagship.services"
        do {
            try await cf.applyDiff(zoneId: "z1", DnsDiff(update: [DnsUpdate(from: old, to: r)]))
            XCTFail("no id")
        } catch let e as CloudflareDnsError { XCTAssertEqual(e.code, .unexpectedAnswer) }
        XCTAssertEqual(f.calls, [])
    }

    func test_stopsAtTheFirstRefusalWithoutRetrying() async throws {
        let plan = try relayPlan()
        let f = FakeCloudflare { _, n in
            n == 2 ? (400, ["success": false, "errors": [["code": 81057, "message": "Record already exists."]]]) : ok(["id": "x"])
        }
        do {
            try await CloudflareDns(token: "t", http: f).applyDiff(zoneId: "z1", DnsDiff(create: plan.records))
            XCTFail("refused")
        } catch let e as CloudflareDnsError {
            XCTAssertEqual(e, CloudflareDnsError(code: .cloudflare, message: "81057: Record already exists.", status: 400))
        }
        XCTAssertEqual(f.calls.count, 2)
    }

    func test_theLiveSessionTalksOnlyToCloudflare() async {
        do {
            _ = try await CloudflareHTTPSession().send(method: "GET", url: URL(string: "https://home.u.flagship.services/x")!,
                                                       headers: [:], body: nil)
            XCTFail("another host")
        } catch let e as CloudflareDnsError { XCTAssertEqual(e.code, .unexpectedAnswer) } catch { XCTFail("\(error)") }
    }
}

/// The wizard: records, the Cloudflare diff and its conflicts, and a token that is never kept.
@MainActor
final class CustomDomainWizardTests: XCTestCase {
    private let target = "notes.plucky-avocet.flagship.services"
    private let token = "cf-secret-token-123"

    private func wizard(_ f: FakeCloudflare, relay: ([String], [String]) = (["149.248.216.86"], [])) -> CustomDomainWizard {
        CustomDomainWizard(appTarget: target, fetchRelay: { (relay.0, relay.1) },
                           makeCloudflare: { CloudflareDns(token: $0, http: f) })
    }

    private func zoneWith(_ www: [[String: Any]]) -> FakeCloudflare {
        FakeCloudflare { c, n in
            if c.url.contains("/zones?name=") { return ok([["id": "z1", "name": "example.com"]]) }
            if c.method == "GET", c.url.contains("name=www.example.com") { return ok(www) }
            if c.method == "GET" { return ok([]) }
            var r = (c.body as? [String: Any]) ?? [:]
            r["id"] = "new-\(n)"
            return ok(r)
        }
    }

    func test_recordsForTheTypedDomain() async {
        let w = wizard(zoneWith([]))
        w.input = "https://www.Example.com/"
        await w.showRecords()
        XCTAssertNil(w.problem)
        XCTAssertEqual(w.orderFqdn, "www.example.com")
        XCTAssertEqual(w.plan?.records.map(\.type), ["CNAME", "A"])
        XCTAssertEqual(w.plan?.records.first?.content, target)
        w.setApexMode(.forward)
        XCTAssertEqual(w.plan?.records.map(\.type), ["CNAME"])
        w.input = "co.uk"
        await w.showRecords()
        XCTAssertNil(w.plan)
        XCTAssertEqual(w.problem, CustomDomainCopy.problem(.domainPublicSuffix))
    }

    func test_noRelayAddressesFallsBackToForwarding() async {
        let w = wizard(zoneWith([]), relay: ([], []))
        w.input = "example.com"
        await w.showRecords()
        XCTAssertEqual(w.apexMode, .forward)
        w.setApexMode(.relay)
        XCTAssertEqual(w.apexMode, .forward)
    }

    func test_showsTheDiffThenAppliesExactlyIt() async throws {
        let f = zoneWith([["id": "r1", "type": "CNAME", "name": "www.example.com", "content": "plucky-avocet.flagship.services"]])
        let w = wizard(f)
        w.input = "example.com"
        await w.showRecords()
        XCTAssertFalse(w.canPreview, "no token yet")
        w.cloudflareToken = token
        await w.previewCloudflare()
        guard case let .preview(zone, diff) = w.cloudflare else { return XCTFail("\(w.cloudflare)") }
        XCTAssertEqual(zone, "z1")
        XCTAssertEqual(diff.create.map(\.type), ["A"])
        XCTAssertEqual(diff.update.map(\.to.content), [target])
        XCTAssertTrue(f.calls.allSatisfy { $0.method == "GET" }, "a preview changes nothing")
        XCTAssertTrue(f.calls.allSatisfy { $0.url.hasPrefix(base) && $0.auth == "Bearer \(token)" })
        await w.applyCloudflare()
        XCTAssertEqual(w.cloudflare, .done)
        XCTAssertEqual(f.calls.filter { $0.method != "GET" }.map(\.method), ["POST", "PATCH"])
        XCTAssertEqual(w.cloudflareToken, "", "the token is dropped once the records are in")
    }

    func test_conflictsAreListedAndNothingIsApplied() async {
        let f = zoneWith([["id": "r1", "type": "A", "name": "www.example.com", "content": "203.0.113.5"]])
        let w = wizard(f)
        w.input = "example.com"
        await w.showRecords()
        w.cloudflareToken = token
        await w.previewCloudflare()
        guard case let .preview(_, diff) = w.cloudflare else { return XCTFail("\(w.cloudflare)") }
        XCTAssertEqual(diff.conflict.map(\.reason), [.wwwHasOtherRecord])
        XCTAssertTrue(CustomDomainCopy.fixFirst(diff.conflict[0].record).contains("203.0.113.5"))
        await w.applyCloudflare()
        XCTAssertFalse(f.calls.contains { $0.method != "GET" })
    }

    func test_recordsThatMovedAreShownAgainNotApplied() async {
        var www: [[String: Any]] = []
        let f = FakeCloudflare { c, _ in
            if c.url.contains("/zones?name=") { return ok([["id": "z1", "name": "example.com"]]) }
            if c.method == "GET", c.url.contains("name=www.example.com") { return ok(www) }
            if c.method == "GET" { return ok([]) }
            return ok(["id": "x"])
        }
        let w = wizard(f)
        w.input = "example.com"
        await w.showRecords()
        w.cloudflareToken = token
        await w.previewCloudflare()
        www = [["id": "r7", "type": "CNAME", "name": "www.example.com", "content": "someone-else.example.net"]]
        await w.applyCloudflare()
        guard case let .preview(_, diff) = w.cloudflare else { return XCTFail("\(w.cloudflare)") }
        XCTAssertEqual(diff.conflict.count, 1)
        XCTAssertEqual(w.problem, CustomDomainCopy.changedSince)
        XCTAssertFalse(f.calls.contains { $0.method != "GET" })
    }

    func test_theTokenIsNeverPersisted() async throws {
        let f = zoneWith([])
        let w = wizard(f)
        w.input = "example.com"
        await w.showRecords()
        w.cloudflareToken = token
        await w.previewCloudflare()
        let defaults = UserDefaults.standard.dictionaryRepresentation()
        XCTAssertFalse(defaults.values.contains { "\($0)".contains(token) }, "not in UserDefaults")
        let prefs = FileManager.default.urls(for: .libraryDirectory, in: .userDomainMask)[0].appendingPathComponent("Preferences")
        for file in (try? FileManager.default.contentsOfDirectory(at: prefs, includingPropertiesForKeys: nil)) ?? [] {
            let data = (try? Data(contentsOf: file)) ?? Data()
            XCTAssertNil(data.range(of: Data(token.utf8)), file.lastPathComponent)
        }
        XCTAssertFalse(String(describing: w.cloudflare).contains(token))
        w.forgetToken()
        XCTAssertEqual(w.cloudflareToken, "")
        // The wizard holds no stored copy of the token outside the field.
        let mirror = Mirror(reflecting: w)
        for child in mirror.children { XCTAssertFalse("\(child.value)".contains(token), child.label ?? "") }
    }

    func test_cloudflareRefusalInPlainWords() async {
        let f = FakeCloudflare { _, _ in (403, ["success": false, "errors": [["code": 9109, "message": "Invalid access token"]]]) }
        let w = wizard(f)
        w.input = "example.com"
        await w.showRecords()
        w.cloudflareToken = token
        await w.previewCloudflare()
        XCTAssertEqual(w.cloudflare, .failed(CustomDomainCopy.cloudflareSaid("9109: Invalid access token")))
        XCTAssertEqual(CustomDomainCopy.cloudflareError(CloudflareDnsError(code: .zoneNotFound, message: "x")), CustomDomainCopy.zoneNotFound)
    }

    func test_relayAddressesFromEndpoints() {
        let r = CustomDomainWizard.relayAddresses(from: Data(#"{"passthroughIPv4":"149.248.216.86","passthroughIPv6":""}"#.utf8))
        XCTAssertEqual(r.ipv4, ["149.248.216.86"])
        XCTAssertEqual(r.ipv6, [])
    }
}
