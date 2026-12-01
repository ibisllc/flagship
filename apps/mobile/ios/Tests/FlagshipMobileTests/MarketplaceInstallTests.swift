import XCTest
import CryptoKit
@testable import FlagshipAPI
@testable import Flagship
@testable import FlagshipCore

/// The marketplace install order's wire shape (docs/marketplace.md), byte-identical with the webapp's
/// `canonicalMarketplaceInstall` and the protocol's; the mock records it and surfaces refusals.
final class MarketplaceInstallTests: XCTestCase {

    // MARK: - Canonical-bytes parity with the webapp

    func test_marketplaceInstallCanonicalBytes() throws {
        let o = MarketplaceInstallOrder(serverId: "home.alice.flagship.services", creator: "bob", slug: "habits",
                                        bundleSha256Hex: String(repeating: "ab", count: 32), issuedAt: 1764547200000)
        XCTAssertEqual(
            String(data: try marketplaceInstallCanonicalBytes(o), encoding: .utf8),
            "flagship/marketplace-install/v1|home.alice.flagship.services|bob|habits|\(String(repeating: "ab", count: 32))|1764547200000"
        )
        let bad = MarketplaceInstallOrder(serverId: "s", creator: "b", slug: "a|b", bundleSha256Hex: "x", issuedAt: 1)
        XCTAssertThrowsError(try marketplaceInstallCanonicalBytes(bad))
    }

    func test_mockRecordsTheOrderAndSurfacesErrors() async throws {
        let client = MockScreensClient()
        client.simulatedLatency = 0
        let o = MarketplaceInstallOrder(serverId: "s", creator: "trent", slug: "scratchpad",
                                        bundleSha256Hex: String(repeating: "ab", count: 32), issuedAt: 1)
        let resp = try await client.installFromMarketplace(MarketplaceInstallEnvelope(request: o, signature: "00"))
        XCTAssertTrue(resp.ok)
        XCTAssertEqual(client.installCalls.first?.request, o)
        client.installShouldFail = true
        do {
            _ = try await client.installFromMarketplace(MarketplaceInstallEnvelope(request: o, signature: "00"))
            XCTFail("expected a refusal")
        } catch let e as ScreensClientError {
            guard case .http(let status, _) = e else { return XCTFail("expected .http, got \(e)") }
            XCTAssertEqual(status, 400)
        }
    }

}
