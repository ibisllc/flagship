import XCTest
@testable import FlagshipCore

/// test-vectors/relay-app-links.json: the /join and /remote links carry their
/// relay session in the fragment; links minted before 0.5 carry the query.
final class RelayAppLinkVectorTests: XCTestCase {

    private struct Vectors: Decodable {
        struct Group: Decodable { let build: String; let valid: [String]; let invalid: [String] }
        let sid: String
        let pk: String
        let join: Group
        let remote: Group
    }

    private func load() throws -> Vectors {
        var dir = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        for _ in 0..<12 {
            let candidate = dir.appendingPathComponent("test-vectors").appendingPathComponent("relay-app-links.json")
            if FileManager.default.fileExists(atPath: candidate.path) {
                return try JSONDecoder().decode(Vectors.self, from: Data(contentsOf: candidate))
            }
            dir = dir.deletingLastPathComponent()
        }
        XCTFail("could not locate test-vectors/relay-app-links.json from \(#filePath)")
        throw NSError(domain: "fixture", code: 1)
    }

    func test_join_buildsTheFragmentForm_andParsesBothForms() throws {
        let v = try load()
        let pub = try XCTUnwrap(Base64URL.decode(v.pk))
        XCTAssertEqual(PairingQr.joinUrl(sid: v.sid, adminEphemeralPub: pub), v.join.build)
        for link in v.join.valid {
            let parsed = try PairingQr.parseJoinUrl(link)
            XCTAssertEqual(parsed.sid, v.sid, link)
            XCTAssertEqual(parsed.adminPublicKey, pub, link)
            XCTAssertEqual(DeepLink.parse(try XCTUnwrap(URL(string: link))), .joinAccount(sid: v.sid, pk: v.pk), link)
        }
        for link in v.join.invalid {
            XCTAssertThrowsError(try PairingQr.parseJoinUrl(link), link)
            XCTAssertNil(DeepLink.parse(try XCTUnwrap(URL(string: link))), link)
        }
    }

    func test_remote_parsesBothForms() throws {
        let v = try load()
        let pub = try XCTUnwrap(Base64URL.decode(v.pk))
        for link in v.remote.valid {
            let session = try XCTUnwrap(RemoteApprovalLink.parse(link), link)
            XCTAssertEqual(session.sid, v.sid, link)
            XCTAssertEqual(session.browserPublicKey, pub, link)
            XCTAssertEqual(DeepLink.parse(try XCTUnwrap(URL(string: link))), .companionDockApproval(link: link), link)
        }
        for link in v.remote.invalid {
            XCTAssertNil(RemoteApprovalLink.parse(link), link)
        }
    }
}
