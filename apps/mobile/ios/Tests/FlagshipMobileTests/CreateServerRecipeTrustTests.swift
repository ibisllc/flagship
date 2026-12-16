import XCTest
import CryptoKit
@testable import FlagshipCore
@testable import FlagshipUI
@testable import Flagship
@testable import FlagshipAPI

/// A recipe carries the chain an installer checks from the pinned offline root (pq-suites.md §31.9): the account pin
/// names the blob's digest, and `.com`'s `recipeAccount` is completed with this phone's delegation into `recipeTrust`.
@MainActor
final class CreateServerRecipeTrustTests: XCTestCase {
    private var defaults: UserDefaults!

    override func setUp() async throws {
        try await super.setUp()
        defaults = UserDefaults(suiteName: "recipe-trust-\(UUID().uuidString)")
        Keystore.wipe()
        try await Keystore.generateUMK(reason: "test open account")
        try await Keystore.generateAdminRoot(reason: "test open account")
    }

    override func tearDown() async throws {
        Keystore.wipe()
        try? Keystore.setPendingIrkRotationVersion(nil)
        try await super.tearDown()
    }

    private final class Seen: @unchecked Sendable { var digest: String? }

    private func makeVM(_ server: MockFlagshipServerClient, seen: Seen) -> CreateServerViewModel {
        let vm = CreateServerViewModel(
            username: "harry", server: server, relay: MockQrRelayClient(), rckStore: PendingRckStore(defaults: defaults),
            isDemoAccount: false, serverCommands: TestServerCommands.stub)
        vm.name = "Home"
        vm.authPinFor = { _, _, _, digest in
            seen.digest = digest
            return try JSONDecoder().decode(RecipeAuthPin.self, from: Data("""
            {"v":1,"accountId":"ab","genesisHash":"00","headVersion":1,"headHash":"11","serverDomain":"home.harry.flagship.services",
             "serial":"s","joinKeyId":"22","issuedAt":1,"blobDigest":"\(digest)","sig":{"cred":"c","ed":"e","mldsa":"m"}}
            """.utf8))
        }
        vm.recipeSignerFor = { RecipeSigner(delegation: ["scope": "recipe-sign"], credential: ["kind": "phone"]) }
        return vm
    }

    func test_theRecipeNamesItsBlobAndCarriesTheChain() async throws {
        let server = MockFlagshipServerClient()
        server.simulatedLatency = 0
        server.recipeAccountReply = Data(#"{"attestation":"x","expiresAt":1797508800000}"#.utf8)
        let seen = Seen()
        let signed = try await makeVM(server, seen: seen).mintInstallBlob()
        XCTAssertEqual(seen.digest, signed.blob.digestHex())
        XCTAssertEqual(signed.authPin?.blobDigest, signed.blob.digestHex())
        let trust = try XCTUnwrap(signed.recipeTrust?.object)
        XCTAssertEqual(trust["attestation"]?.string, "x")
        XCTAssertEqual(trust["delegation"]?.object?["scope"]?.string, "recipe-sign")
        XCTAssertNotNil(trust["credential"])
    }

    func test_withoutAnAttestationFromComTheRecipeIsNotHandedOver() async throws {
        let server = MockFlagshipServerClient()
        server.simulatedLatency = 0
        do {
            _ = try await makeVM(server, seen: Seen()).mintInstallBlob()
            XCTFail("a recipe without its chain would be refused by every installer")
        } catch {
            XCTAssertEqual(error as? RecipeNotSigned, RecipeNotSigned())
        }
    }

    func test_theChainRidesTheRecipeJsonAsAnIntegerNotAFloat() throws {
        let trust: JSONValue = ["expiresAt": 1_797_508_800_000, "delegation": ["scope": "recipe-sign"]]
        let data = try JSONEncoder().encode(SignedInstallBlob.OnWire.sample(recipeTrust: trust))
        let text = String(decoding: data, as: UTF8.self)
        XCTAssertTrue(text.contains("\"expiresAt\":1797508800000"), text)
        XCTAssertEqual(try JSONDecoder().decode(JSONValue.self, from: Data(#"{"a":[1,"b",null,true]}"#.utf8)),
                       ["a": [1, "b", nil, true]])
    }
}

private extension SignedInstallBlob.OnWire {
    static func sample(recipeTrust: JSONValue) -> SignedInstallBlob.OnWire {
        let blob = InstallBlob(serverDomain: "home.harry.flagship.services", username: "harry", serverName: "home",
                               phoneDelegatedPubKey: Data(repeating: 1, count: 32), registrationUrl: "https://x",
                               authCode: AuthCode(serial: "s", username: "harry", serverName: "home", serverDomain: "home.harry.flagship.services",
                                                  delegatedPubKey: Data(repeating: 1, count: 32), userPubKey: Data(repeating: 2, count: 32),
                                                  issuedAt: 1, expiresAt: 2),
                               authCodeUserSignature: Data(repeating: 0, count: 64), installerGitRef: String(repeating: "a", count: 40),
                               rckPubKey: Data(repeating: 3, count: 32))
        return SignedInstallBlob(blob: blob, signatureHex: "ab", recipeTrust: recipeTrust).onWire()
    }
}
