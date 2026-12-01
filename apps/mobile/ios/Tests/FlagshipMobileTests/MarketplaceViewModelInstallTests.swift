import XCTest
import CryptoKit
@testable import FlagshipCore
@testable import FlagshipUI
@testable import FlagshipAPI

/// The marketplace install (docs/marketplace.md): the view model signs the owner's order for the bundle the listing
/// names and sends it to the server; a listing whose scan failed is refused before anything is sent; reports go to
/// `.com`. Mirrors Android's MarketplaceViewModelTest and the webapp's installService.js.
@MainActor
final class MarketplaceViewModelInstallTests: XCTestCase {
    private func key() -> Curve25519.Signing.PrivateKey {
        try! Curve25519.Signing.PrivateKey(rawRepresentation: Data(repeating: 7, count: 32))
    }

    private func listing(grade: String? = "A", gate: String? = "allow", bundle: String? = String(repeating: "ab", count: 32)) -> MarketplaceListing {
        MarketplaceListing(creator: "trent", slug: "scratchpad", title: "Scratchpad", summary: "", screenshots: [],
                           installCount: 0, requiresLlmKey: false, scanGrade: grade, alreadyInstalled: false,
                           bundleSha256: bundle, installGate: gate)
    }

    func test_install_signsTheOrderForTheListedBundle() async throws {
        let client = MockScreensClient()
        client.simulatedLatency = 0
        let k = key()
        let vm = MarketplaceViewModel(client: client, signer: { _ in k }, now: { 1_700_000_000_000 })
        await vm.install(listing: listing(), serverId: "home.harry.flagship.services")
        XCTAssertEqual(vm.installState, .succeeded(serviceId: "owner--scratchpad"))
        let call = try XCTUnwrap(client.installCalls.first)
        XCTAssertEqual(call.request.bundleSha256Hex, String(repeating: "ab", count: 32))
        XCTAssertEqual(call.request.serverId, "home.harry.flagship.services")
        XCTAssertEqual(call.request.issuedAt, 1_700_000_000_000)
        let sig = try XCTUnwrap(HexUtil.decode(call.signature))
        XCTAssertTrue(k.publicKey.isValidSignature(sig, for: try marketplaceInstallCanonicalBytes(call.request)))
    }

    func test_failedScan_isRefusedWithoutSending() async {
        let client = MockScreensClient()
        client.simulatedLatency = 0
        let vm = MarketplaceViewModel(client: client, signer: { _ in self.key() })
        await vm.install(listing: listing(grade: "F", gate: "block"), serverId: "s")
        XCTAssertEqual(vm.installState, .blockedByScan)
        await vm.install(listing: listing(grade: "D", gate: "block"), serverId: "s")
        XCTAssertEqual(vm.installState, .blockedByScan)
        XCTAssertTrue(client.installCalls.isEmpty)
    }

    func test_listingWithoutBundle_fails() async {
        let client = MockScreensClient()
        client.simulatedLatency = 0
        let vm = MarketplaceViewModel(client: client, signer: { _ in self.key() })
        await vm.install(listing: listing(bundle: nil), serverId: "s")
        guard case .failed = vm.installState else { return XCTFail("expected .failed, got \(vm.installState)") }
        XCTAssertTrue(client.installCalls.isEmpty)
    }

    func test_serverRefusal_showsTheServersSentence() async {
        let client = MockScreensClient()
        client.simulatedLatency = 0
        client.installShouldFail = true
        client.installFailureStatus = 409
        client.installFailureMessage = #"{"error":"This app changed since you looked at it.","code":"listing-changed"}"#
        let vm = MarketplaceViewModel(client: client, signer: { _ in self.key() })
        await vm.install(listing: listing(), serverId: "s")
        XCTAssertEqual(vm.installState, .failed("This app changed since you looked at it."))
    }

    func test_report_sendsTheReason() async {
        let client = MockScreensClient()
        client.simulatedLatency = 0
        let vm = MarketplaceViewModel(client: client)
        await vm.report(creator: "trent", slug: "scratchpad", reason: "scam")
        XCTAssertEqual(vm.reportState, .sent)
        XCTAssertEqual(client.reportCalls, [.init(creator: "trent", slug: "scratchpad", reason: "scam")])
        await vm.report(creator: "trent", slug: "scratchpad", reason: "nonsense")
        XCTAssertEqual(client.reportCalls.count, 1)
    }
}
