import XCTest
@testable import FlagshipCore

/// The Swift reader of packages/protocol/test-vectors/revocation/vectors.json (pq-suites.md §33.1, §30.7, §34.5;
/// Q01 P28): the credentials edit, the report and the lease re-deposit gate.
final class RevocationVectorTests: XCTestCase {
    private func cases() throws -> [JSONValue] {
        var dir = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        for _ in 0..<14 {
            let url = dir.appendingPathComponent("packages/protocol/test-vectors/revocation/vectors.json")
            if FileManager.default.fileExists(atPath: url.path) {
                let v = try XCTUnwrap(JSONValue.parse(String(decoding: try Data(contentsOf: url), as: UTF8.self)))
                return try XCTUnwrap(v["cases"]?.array)
            }
            dir = dir.deletingLastPathComponent()
        }
        throw XCTSkip("revocation/vectors.json not found above \(#filePath)")
    }

    private func edit(_ e: JSONValue) throws -> Revocation.Edit {
        let id = try XCTUnwrap(e["credId"]?.string)
        switch e["type"]?.string {
        case "revoke": return .revoke(credId: id)
        case "permissions": return .permissions(credId: id, permissions: e["permissions"]?.array?.compactMap(\.string) ?? [])
        default: return .label(credId: id, label: e["label"]?.string)
        }
    }

    func testVectors() throws {
        let all = try cases()
        XCTAssertGreaterThan(all.count, 20)
        for c in all {
            let name = c["name"]?.string ?? "?"
            let input = try XCTUnwrap(c["input"])
            switch c["kind"]?.string {
            case "edit":
                let creds = input["credentials"]?.array ?? []
                if c["expect"]?.string == "ok" {
                    let next = try Revocation.credentialEdit(creds, try edit(try XCTUnwrap(input["edit"])))
                    XCTAssertEqual(try CanonicalJson.canonicalJson(.array(next)), try CanonicalJson.canonicalJson(try XCTUnwrap(c["output"]?["credentials"])), name)
                    XCTAssertEqual(Revocation.revoked(prev: creds, next: next), c["output"]?["revoked"]?.array?.compactMap(\.string), name)
                } else {
                    XCTAssertThrowsError(try Revocation.credentialEdit(creds, try edit(try XCTUnwrap(input["edit"]))), name) { e in
                        XCTAssertEqual((e as? Revocation.Failure)?.code, c["expect"]?.string, name)
                    }
                }
            case "report":
                let e = try XCTUnwrap(input["entry"])
                let r = Revocation.report(kind: e["kind"]?.string ?? "", custody: e["custody"]?.string ?? "", permissions: e["permissions"]?.array?.compactMap(\.string) ?? [],
                                          compromise: input["compromise"] == .bool(true))
                XCTAssertEqual(r.rotation, c["output"]?["rotation"]?.string, name)
                XCTAssertEqual(r.items.map { [$0.item, $0.action] }, c["output"]?["items"]?.array?.map { [$0["item"]?.string ?? "", $0["action"]?.string ?? ""] }, name)
            case "redeposit":
                XCTAssertEqual(Revocation.unattendedRedeposits(body: try XCTUnwrap(input["body"]), credId: input["credId"]?.string ?? "", now: input["now"]?.safeInt ?? 0),
                               c["output"]?["servers"]?.array?.compactMap(\.string), name)
            case "allowed":
                XCTAssertEqual(Revocation.permissionAllowed(kind: input["kind"]?.string ?? "", level: input["level"]?.string, permission: input["permission"]?.string ?? "",
                                                            servers: input["servers"]?.array?.compactMap(\.string) ?? []),
                               c["output"]?["allowed"] == .bool(true), name)
            case "widened":
                XCTAssertEqual(Revocation.widenedSecrets(kind: input["kind"]?.string ?? "", before: input["before"]?.array?.compactMap(\.string) ?? [],
                                                         after: input["after"]?.array?.compactMap(\.string) ?? []),
                               c["output"]?["secrets"]?.array?.compactMap(\.string), name)
            default:
                XCTFail("unknown kind in \(name)")
            }
        }
    }
}
