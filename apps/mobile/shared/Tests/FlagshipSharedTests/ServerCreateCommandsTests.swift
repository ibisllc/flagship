import XCTest
@testable import FlagshipCore

final class ServerCreateCommandsTests: XCTestCase {
    /// Computed by `rckRegisterServerRef` in packages/protocol/src/routing.ts.
    func test_rckServerRefMatchesTheProtocolPackage() {
        XCTAssertEqual(RckRegister.serverRef(subdomain: "home.harry.flagship.services"),
                       "907712c5ce8121d39191e367f9545c37c789279d616579f11814cabf81604b52")
        XCTAssertEqual(RckRegister.serverRef(subdomain: "HOME.Harry.flagship.services"), RckRegister.serverRef(subdomain: "home.harry.flagship.services"))
    }

    func test_serverCreatePayloadCommitsToTheCodesCanonicalBytes() {
        let code = AuthCode(serial: "cmdserial01", username: "harry", serverName: "home", serverDomain: "home.harry.flagship.services",
                            delegatedPubKey: Data(repeating: 1, count: 32), userPubKey: Data(repeating: 2, count: 32), issuedAt: 1, expiresAt: 2)
        let p = ServerCreateCommands.serverCreatePayload(code)
        XCTAssertEqual(p["name"]?.string, "home")
        XCTAssertEqual(p["authCodeDigest"]?.string, CanonicalJson.sha256Hex([UInt8](code.canonicalBytes())))
        XCTAssertEqual(ServerCreateCommands.authCodeMarker, Data(count: 64))
    }
}
