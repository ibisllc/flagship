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

/// The wizard: records for any DNS host, then the DNS host's own setup page once the domain is ordered.
@MainActor
final class CustomDomainWizardTests: XCTestCase {
    private let target = "notes.plucky-avocet.flagship.services"
    private let link = DomainConnectLink(provider: "Cloudflare",
                                         applyUrl: URL(string: "https://dash.cloudflare.com/domainconnect/v2/apply?x=1")!)

    private func wizard(relay: ([String], [String]) = (["149.248.216.86"], []),
                        answer: DomainConnectLink? = nil,
                        asked: @escaping (DnsApexMode) -> Void = { _ in }) -> CustomDomainWizard {
        CustomDomainWizard(appTarget: target, fetchRelay: { (relay.0, relay.1) },
                           fetchDomainConnect: { apex in asked(apex); return answer })
    }

    func test_recordsForTheTypedDomain() async {
        let w = wizard()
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
        let w = wizard(relay: ([], []))
        w.input = "example.com"
        await w.showRecords()
        XCTAssertEqual(w.apexMode, .forward)
        w.setApexMode(.relay)
        XCTAssertEqual(w.apexMode, .forward)
    }

    func test_afterTheOrderTheDnsHostsSetupPageIsOffered() async {
        var modes: [DnsApexMode] = []
        let w = wizard(answer: link) { modes.append($0) }
        w.input = "example.com"
        await w.showRecords()
        XCTAssertNil(w.domainConnect, "nothing before the order")
        await w.offerDomainConnect(for: "www.other.com")
        XCTAssertTrue(modes.isEmpty, "only for the domain on screen")
        await w.offerDomainConnect(for: "www.example.com")
        XCTAssertEqual(modes, [.relay])
        XCTAssertEqual(w.domainConnect, link)
        XCTAssertEqual(CustomDomainCopy.setUpAt("Cloudflare"), String(localized: "Set it up at Cloudflare"))
        XCTAssertNotNil(w.plan, "the records stay")
        // A new choice drops the link: it was signed for the old records.
        w.setApexMode(.forward)
        XCTAssertNil(w.domainConnect)
        await w.offerDomainConnect(for: "www.example.com")
        XCTAssertEqual(modes, [.relay, .forward])
    }

    func test_noDomainConnectLeavesTheRecords() async {
        let w = wizard(answer: nil)
        w.input = "example.com"
        await w.showRecords()
        await w.offerDomainConnect(for: "www.example.com")
        XCTAssertNil(w.domainConnect)
        XCTAssertEqual(w.plan?.records.map(\.type), ["CNAME", "A"])
    }

    func test_domainConnectAnswer() {
        XCTAssertEqual(DomainConnectLink.parse(Data(#"{"provider":"Cloudflare","applyUrl":"https://dash.cloudflare.com/x?y=1","keyHost":"_dck1"}"#.utf8)),
                       DomainConnectLink(provider: "Cloudflare", applyUrl: URL(string: "https://dash.cloudflare.com/x?y=1")!))
        XCTAssertNil(DomainConnectLink.parse(Data(#"{"provider":"Evil","applyUrl":"http://x.example/"}"#.utf8)), "https only")
        XCTAssertNil(DomainConnectLink.parse(Data(#"{"provider":"","applyUrl":"https://x.example/"}"#.utf8)))
        XCTAssertNil(DomainConnectLink.parse(Data(#"{"code":"no-domain-connect"}"#.utf8)))
    }

    func test_relayAddressesFromEndpoints() {
        let r = CustomDomainWizard.relayAddresses(from: Data(#"{"passthroughIPv4":"149.248.216.86","passthroughIPv6":""}"#.utf8))
        XCTAssertEqual(r.ipv4, ["149.248.216.86"])
        XCTAssertEqual(r.ipv6, [])
    }
}
