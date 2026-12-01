import XCTest
import CryptoKit
@testable import FlagshipAPI

/// A browse listing carries its bundle hash and install gate (docs/marketplace.md), and a failed scan blocks.
final class MarketplaceManifestTests: XCTestCase {

    func test_browseListing_carriesBundleAndGate() async throws {
        let client = MockScreensClient()
        client.simulatedLatency = 0
        let listings = try await client.marketplaceBrowse().listings
        XCTAssertTrue(listings.allSatisfy { $0.bundleSha256?.count == 64 })
        XCTAssertEqual(listings.first(where: { $0.slug == "wishlist" })?.installGate, "caution")
    }

    func test_blockedListing_isRefusedByGateOrGrade() {
        let base = MarketplaceListing(creator: "e", slug: "x", title: "", summary: "", screenshots: [], installCount: 0, requiresLlmKey: false, alreadyInstalled: false)
        XCTAssertFalse(base.installBlocked)
        let f = MarketplaceListing(creator: "e", slug: "x", title: "", summary: "", screenshots: [], installCount: 0, requiresLlmKey: false, scanGrade: "F", alreadyInstalled: false)
        XCTAssertTrue(f.installBlocked)
        let gated = MarketplaceListing(creator: "e", slug: "x", title: "", summary: "", screenshots: [], installCount: 0, requiresLlmKey: false, scanGrade: "D", alreadyInstalled: false, installGate: "block")
        XCTAssertTrue(gated.installBlocked)
    }

}
