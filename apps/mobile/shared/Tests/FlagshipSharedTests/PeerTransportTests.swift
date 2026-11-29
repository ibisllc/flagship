import XCTest
import CryptoKit
@testable import FlagshipAPI
import FlagshipCore

/// The transport layer in front of LAN-direct (docs/overlay-network.md §4.3): the same route as before for
/// the device's own boxes, the relay when nothing is proven, and no address path or probe for a stranger.
final class PeerTransportTests: XCTestCase {
    let box = "home.alice.flagship.services"
    let umk = Data(repeating: 3, count: 32)
    let pin = String(repeating: "cd", count: 32)
    let start: Int64 = 1_000_000

    private actor CountingProber: LanProber {
        let reachable: Set<String>
        var calls = 0
        init(_ r: Set<String>) { reachable = r }
        func probe(sniHost: String, address: String, port: Int, certSha256: String) async -> Bool {
            calls += 1
            return reachable.contains(address)
        }
    }

    private func registry(_ prober: LanProber) -> LanDirectRegistry {
        let t = start
        let r = LanDirectRegistry(prober: prober, clock: { t }, log: { _ in })
        let h = LanHint.Hint(serverDomain: box, certSha256: pin, endpoints: [.init(address: "192.168.1.20", port: 443)],
                             issuedAt: start, expiresAt: start + 3_600_000)
        let key = try! Curve25519.Signing.PrivateKey(rawRepresentation: TestServerKeys.deriveStkSeed(umkSeed: umk, serverId: box)!)
        let sig = try! key.signature(for: LanHint.canonical(h))
        r.accept(box: box, envelope: .init(hint: h, signatureHex: sig.map { String(format: "%02x", $0) }.joined()),
                 stkPub: TestServerKeys.deriveStkPub(umkSeed: umk, serverId: box)!, pinnedCertSha256: pin)
        return r
    }

    func testAnOwnBoxGetsTheRouteLanDirectGave() async {
        let r = registry(CountingProber(["192.168.1.20"]))
        let t = PeerTransport(registry: r)
        XCTAssertEqual(t.pick(host: box).use, ["relay"], "nothing proven yet: the relay, and a probe starts")
        await r.settleProbes()
        XCTAssertEqual(t.pick(host: "photos.\(box)").use, ["192.168.1.20|443", "relay"])
        XCTAssertEqual(r.provenEndpoint(for: box)?.address, "192.168.1.20")
    }

    func testAnAbsentBoxStaysOnTheRelay() async {
        let r = registry(CountingProber([]))
        let t = PeerTransport(registry: r)
        _ = t.pick(host: box)
        await r.settleProbes()
        XCTAssertEqual(t.pick(host: box).use, ["relay"])
        XCTAssertNil(t.directSession(for: box))
    }

    func testAStrangerIsNeverProbedNorGivenAnAddress() async {
        let prober = CountingProber(["192.168.1.20"])
        let r = registry(prober)
        let stranger = PeerTransport(registry: r, trustOf: { _ in .stranger })
        XCTAssertEqual(stranger.pick(host: box).use, ["relay"])
        await r.settleProbes()
        let calls = await prober.calls
        XCTAssertEqual(calls, 0)
        XCTAssertNil(stranger.directSession(for: box))
        let optedIn = PeerTransport(registry: r, trustOf: { _ in .stranger }, strangerDirectOptIn: { true })
        _ = optedIn.pick(host: box)
        await r.settleProbes()
        XCTAssertEqual(optedIn.pick(host: box).use, ["192.168.1.20|443", "relay"])
    }
}
