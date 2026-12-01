import XCTest
@testable import FlagshipCore

/// Pins `OhttpCommunity` to packages/protocol/test-vectors/ohttp/community.json, and the client's order:
/// this device's community pick first, then `.com`'s listed relays (docs/outbound-proxy.md "Community relays").
final class OhttpCommunityTests: XCTestCase {
    private func load() throws -> JSONValue {
        var dir = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        for _ in 0..<14 {
            let url = dir.appendingPathComponent("packages/protocol/test-vectors/ohttp/community.json")
            if FileManager.default.fileExists(atPath: url.path) {
                return try XCTUnwrap(JSONValue.parse(utf8: Array(try Data(contentsOf: url))))
            }
            dir = dir.deletingLastPathComponent()
        }
        throw XCTSkip("community.json not found above \(#filePath)")
    }

    private func relays(_ v: JSONValue?) -> [CommunityRelay] {
        (v?.array ?? []).map { CommunityRelay(url: $0["url"]?.string ?? "", operatorKey: $0["operatorKey"]?.string ?? "", weight: Int($0["weight"]?.safeInt ?? 0)) }
    }

    func testListBytesAndChecks() throws {
        let v = try load()
        let apex = try XCTUnwrap(v["controlApex"]?.string)
        let signed = try XCTUnwrap(v["list"]?["signed"])
        let bytes = OhttpCommunity.listBytes(issuedAt: try XCTUnwrap(signed["issuedAt"]?.safeInt), expiresAt: try XCTUnwrap(signed["expiresAt"]?.safeInt),
                                             relays: relays(signed["relays"]))
        XCTAssertEqual(String(decoding: bytes, as: UTF8.self), v["list"]?["bytes"]?.string)
        for c in v["listChecks"]?.array ?? [] {
            let caKeys = (c["caKeys"]?.array ?? []).compactMap(\.string)
            let got = OhttpCommunity.verifyList(c["list"], caKeys: caKeys, now: try XCTUnwrap(c["now"]?.safeInt), controlApex: apex)
            XCTAssertEqual(got != nil, c["ok"] == .bool(true), c["name"]?.string ?? "")
        }
    }

    func testPicks() throws {
        let v = try load()
        let rs = relays(v["picks"]?["relays"])
        for c in v["picks"]?["cases"]?.array ?? [] {
            let got = OhttpCommunity.pick(rs, seedHex: try XCTUnwrap(c["seedHex"]?.string), now: try XCTUnwrap(c["now"]?.safeInt))
            XCTAssertEqual(got, (c["picked"]?.array ?? []).compactMap(\.string))
        }
        XCTAssertEqual(OhttpCommunity.pick(rs, seedHex: "zz", now: 0), [])
    }

    func testUrls() throws {
        let v = try load()
        let apex = try XCTUnwrap(v["controlApex"]?.string)
        for c in v["urls"]?.array ?? [] {
            let url = try XCTUnwrap(c["url"]?.string)
            XCTAssertEqual(OhttpCommunity.relayUrlOk(url, controlApex: apex), c["ok"] == .bool(true), url)
        }
    }

    func testRelayUrlsFallBackToTheListedRelaysOnAnyFailure() throws {
        let v = try load()
        let apex = try XCTUnwrap(v["controlApex"]?.string)
        let caPub = try XCTUnwrap(v["ca"]?["publicKey"]?.string)
        let first = try XCTUnwrap(v["picks"]?["cases"]?.array?.first)
        let now = try XCTUnwrap(first["now"]?.safeInt)
        let config = OhttpPublicConfig(keyConfigHex: nil, relays: [OhttpRelayEntry(url: "https://relay.oblivious.network/flagship", operator: "O", interim: false)],
                                       community: v["list"]?["signed"])
        let want = (first["picked"]?.array ?? []).compactMap(\.string)
        XCTAssertEqual(OhttpCommunity.relayUrls(config, caKeys: [caPub], seedHex: "00" + String(repeating: "00", count: 31), now: now, controlApex: apex), want)
        XCTAssertEqual(OhttpCommunity.relayUrls(config, caKeys: [], seedHex: String(repeating: "00", count: 32), now: now, controlApex: apex), [])
        XCTAssertEqual(OhttpCommunity.relayUrls(config, caKeys: [caPub], seedHex: nil, now: now, controlApex: apex), [])
        var c = config
        c.communityRelays = want
        XCTAssertEqual(c.relayUrls, want + ["https://relay.oblivious.network/flagship"])
        let parsed = OhttpPrivacy.parseConfig(["v": 1, "keyConfigHex": "00", "relays": [], "community": v["list"]?["signed"] ?? .null], controlApex: apex)
        XCTAssertNil(parsed.community, "no key, no relays")
    }

    func testClientTriesTheCommunityPickBeforeTheListedRelay() async throws {
        let gwSecret = [UInt8](repeating: 0x31, count: 32)
        let gw = try Ohttp.GatewayKey(keyId: 3, privateKey: gwSecret)
        var config = OhttpPublicConfig(keyConfigHex: HexUtil.encode(Data(Ohttp.encodeKeyConfig(gw.config))),
                                       relays: [OhttpRelayEntry(url: "https://listed.example/r", operator: "L", interim: false)])
        config.communityRelays = ["https://volunteer.example/"]
        let order = Order()
        let url = URL(string: "https://flagshipserver.com/api/vouchers/redeem")!
        let r = try await OhttpClient.send(url: url, body: Array("{}".utf8), config: config, mayGoDirect: { _ in false }) { req in
            order.add(req.url?.host ?? "")
            if req.url?.host == "volunteer.example" { throw URLError(.cannotConnectToHost) }
            let opened = try Ohttp.decapsulateRequest([gw], Array(req.httpBody ?? Data()))
            let out = try Ohttp.encapsulateResponse(opened.context, try Bhttp.encode(BhttpResponse(status: 200, headers: [], body: [])))
            return (200, "message/ohttp-res", out)
        }
        XCTAssertEqual(order.hosts, ["volunteer.example", "listed.example"])
        XCTAssertEqual(r.path, .relay(url: "https://listed.example/r"))
    }

    private final class Order: @unchecked Sendable {
        let lock = NSLock()
        var hosts: [String] = []
        func add(_ h: String) { lock.lock(); hosts.append(h); lock.unlock() }
    }
}
