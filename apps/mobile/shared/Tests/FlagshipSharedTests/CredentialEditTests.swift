import XCTest
@testable import FlagshipCore

/// Q01 P28: removing, narrowing and naming a credential as an admin-signed `change` (pq-suites §33.1) through
/// `CredentialDirectory.edit`, against the in-memory `.com`.
final class CredentialEditTests: XCTestCase {
    private let t0: Int64 = 1_790_000_000_000

    func testAnAdminPhoneNarrowsNamesAndRemovesAnotherCredential() async throws {
        let admin = try SoftwareCredentialSecrets.generate(kind: "phone")
        let record = try admin.record(kind: "phone", custody: .hardwareWrapped, createdAt: t0 - 120_000)
        let g = try MemoryAuthStateCom.genesis(admin: admin, record: record, permissions: ["admin", "order:lifecycle", "use:directory"], issuedAt: t0 - 60_000)
        let com = try MemoryAuthStateCom(genesis: g, now: { self.t0 })
        let gState = try AuthState.verifyHop(nil, g, now: t0)
        let chain = CredentialChainRecord(accountId: g["body"]!["accountId"]!.string!, credId: record.credIdHex, record: record.canonicalJson,
                                          genesisHash: gState.stateHash, hops: [try CanonicalJson.canonicalJson(g)], receipt: nil, enrolSecrets: nil, username: nil)
        let session = try CredentialSession(chain: chain, now: t0)

        // A browser joins (the enrolment change), so there is something to edit.
        let browser = try SoftwareCredentialSecrets.generate(kind: "browser")
        let bRecord = try browser.record(kind: "browser", custody: .software, createdAt: t0 - 30_000)
        let join = try AuthStateHops.enrolChange(prev: session.state, signer: admin, signerCredId: session.credId, added: bRecord,
                                                 addedRecord: try XCTUnwrap(JSONValue.parse(bRecord.canonicalJson)), permissions: ["order:apps", "unlock:*", "use:directory", "wallet"], now: t0 - 20_000)
        _ = try await com.client().postHops(accountId: session.accountId, hops: [join])

        let dir = [SubRoots.directoryKey: PqBin.random(32)]
        let d = CredentialDirectory(session: session, client: com.client(), signer: { admin }, subRoot: { try SubRoots.require(dir, $0) }, now: { self.t0 })
        var persisted = 0
        try await d.edit(.permissions(credId: bRecord.credIdHex, keep: ["unlock:*", "use:directory"]), persist: { _ in persisted += 1 })
        XCTAssertEqual(com.state?.body["credentials"]?.array?.first { $0["id"]?.string == bRecord.credIdHex }?["permissions"], ["unlock:*", "use:directory"])
        XCTAssertGreaterThan(persisted, 0)

        try await d.edit(.label(credId: bRecord.credIdHex, name: "Kitchen laptop"))
        let listed = await d.devices().first { $0.credId == bRecord.credIdHex }
        XCTAssertEqual(listed?.displayName, "Kitchen laptop")
        XCTAssertEqual(listed?.managed, true)

        let out = try await d.edit(.revoke(credId: bRecord.credIdHex))
        XCTAssertEqual(out.report?.rotation, "offered")
        XCTAssertEqual(out.report?.items.map(\.item), ["directory-key", "unlock-wraps"])
        XCTAssertNil(com.state?.body["credentials"]?.array?.first { $0["id"]?.string == bRecord.credIdHex })
        XCTAssertEqual(session.version, com.state?.body["version"]?.safeInt)

        // The last admin cannot remove itself.
        do {
            try await d.edit(.revoke(credId: session.credId))
            XCTFail("removed the last admin")
        } catch let e as Revocation.Failure {
            XCTAssertEqual(e.code, "no-admin-left")
        }
    }
}
