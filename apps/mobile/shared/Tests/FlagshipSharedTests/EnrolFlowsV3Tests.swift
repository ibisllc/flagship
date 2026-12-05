import XCTest
@testable import FlagshipCore

/// Q01 P07: Add a device (D, an admin phone) and Join (S, a new phone) end to end over an in-memory QR pipe v3 relay and
/// an in-memory `.com` that verifies and stores the chain like the auth-state service (no receipt key: the interim).
final class EnrolFlowsV3Tests: XCTestCase {
    private let t0: Int64 = 1_790_000_000_000

    private struct World {
        let com: MemoryAuthStateCom
        let session: CredentialSession
        let admin: SoftwareCredentialSecrets
        let umk: [UInt8], srk: [UInt8]
    }

    private func world(adminPermissions: [String] = ["admin", "order:apps", "order:lifecycle", "unlock:*", "use:apps", "use:directory", "wallet"]) throws -> World {
        let admin = try SoftwareCredentialSecrets.generate(kind: "phone")
        let record = try admin.record(kind: "phone", custody: .hardwareWrapped, createdAt: t0 - 120_000)
        let g = try MemoryAuthStateCom.genesis(admin: admin, record: record, permissions: adminPermissions, issuedAt: t0 - 60_000)
        let com = try MemoryAuthStateCom(genesis: g, now: { self.t0 })
        let accountId = g["body"]!["accountId"]!.string!
        let gState = try AuthState.verifyHop(nil, g, now: t0)
        let chain = CredentialChainRecord(accountId: accountId, credId: record.credIdHex, record: record.canonicalJson, genesisHash: gState.stateHash,
                                          hops: [try CanonicalJson.canonicalJson(g)], receipt: nil, enrolSecrets: nil, username: nil)
        return World(com: com, session: try CredentialSession(chain: chain, now: t0), admin: admin, umk: PqBin.random(32), srk: PqBin.random(32))
    }

    private func secretsFor(_ w: World) -> (String, [String]) async throws -> [String: [UInt8]] {
        { kind, perms in
            var out: [String: [UInt8]] = [:]
            let sub = try EnrolmentV3.deriveSubRoots(srk: w.srk)
            for name in EnrolmentV3.secretsAllowed(kind: kind, permissions: perms) {
                switch name {
                case "umk": out[name] = w.umk
                case "srk": out[name] = w.srk
                case "wallet": out[name] = PqBin.random(32)
                default: out[name] = sub[name]
                }
            }
            return out
        }
    }

    func testAdminPhoneAddsAPhoneThatJoins() async throws {
        let w = try world()
        let (d, s) = await MemoryQrRelayV3.pair()
        let newPhone = try SoftwareCredentialSecrets.generate(kind: "phone")
        let rec = try newPhone.record(kind: "phone", custody: .hardwareWrapped, createdAt: t0 - 1_000)
        let linkBox = AsyncStream<String>.makeStream()
        let shownBox = AsyncStream<EnrolApproveV3.Request>.makeStream()

        async let approved = EnrolApproveV3.run(
            session: w.session, signer: { w.admin }, client: w.com.client(), open: { _, _ in d }, controlHost: "flagshipserver.com",
            showQr: { linkBox.continuation.yield($0); linkBox.continuation.finish() },
            confirm: { req in shownBox.continuation.yield(req); shownBox.continuation.finish(); return req.requested.filter { $0 != "order:lifecycle" } },
            secretsFor: secretsFor(w), now: { self.t0 })
        var link = ""
        for await l in linkBox.stream { link = l }
        XCTAssertTrue(link.hasPrefix("https://flagshipserver.com/join#v=3&c=enrol"))
        var sasSeen = ""
        let joined = try await EnrolJoinV3.join(
            link: link, label: "Harbour iPad", requested: ["admin", "order:apps", "order:lifecycle", "use:apps", "wallet"],
            credential: EnrolCredential(record: rec, signer: newPhone, kemUnlockSeed: newPhone.kemUnlockSeed, kemBackupSeed: newPhone.kemBackupSeed),
            open: { _, _ in s }, receiptKeys: [], onSas: { sasSeen = $0; return true }, now: { self.t0 })
        let out = try await approved
        var shown: EnrolApproveV3.Request?
        for await r in shownBox.stream { shown = r }

        XCTAssertEqual(shown?.sas, sasSeen)
        XCTAssertEqual(shown?.kind, "phone")
        XCTAssertEqual(shown?.fingerprint, try EnrolmentV3.fingerprint(credId: rec.credIdHex))
        XCTAssertEqual(out.credId, rec.credIdHex)
        XCTAssertEqual(out.version, 2)
        XCTAssertEqual(joined.permissions, ["admin", "order:apps", "use:apps", "wallet"])
        XCTAssertEqual(joined.secrets["umk"], w.umk)
        XCTAssertEqual(joined.secrets["srk"], w.srk)
        XCTAssertEqual(Set(joined.secrets.keys), ["srk", "umk", "visitor-root", "wallet"])
        XCTAssertEqual(joined.chain.receipt?.interim, true)
        XCTAssertEqual(w.session.version, 2)

        // The joined phone's session: F ops sign while its interim receipt is fresh; ops it lacks need an admin device.
        let sj = try CredentialSession(chain: joined.chain, now: t0)
        XCTAssertEqual(sj.actionState(op: "app.install", serverId: String(repeating: "a", count: 64), now: t0), .ok)
        XCTAssertEqual(sj.actionState(op: "server.update", serverId: String(repeating: "a", count: 64), now: t0), .needsApproval)
        XCTAssertEqual(sj.actionState(op: "app.install", serverId: String(repeating: "a", count: 64), now: t0 + 25 * 3_600_000), .needsFresh)
        let cmd = try await sj.signCommand(op: "app.install", serverId: String(repeating: "a", count: 64), payload: ["app": "notes"],
                                           now: { self.t0 }, signer: { newPhone })
        XCTAssertNotNil(cmd.command.payload["opId"]?.string)
        XCTAssertEqual(cmd.sig.cred, rec.credIdHex)
        // The stored seals re-verify against the joined chain and open with the kemBackup seed.
        XCTAssertEqual(try sj.openEnrolSecrets(kemBackupSeed: newPhone.kemBackupSeed!, now: t0)["umk"], w.umk)

        // The approver refreshes onto the same head; .com holds two entries.
        XCTAssertEqual(w.com.entries.count, 2)
        try await sj.refresh(client: w.com.client(), signer: { newPhone }, now: { self.t0 })
        XCTAssertEqual(sj.chain.username, "harbour")
    }

    func testANoOnTheNewDeviceEndsTheSessionForBoth() async throws {
        let w = try world()
        let (d, s) = await MemoryQrRelayV3.pair()
        let newPhone = try SoftwareCredentialSecrets.generate(kind: "phone")
        let rec = try newPhone.record(kind: "phone", custody: .software, createdAt: t0 - 1_000)
        let linkBox = AsyncStream<String>.makeStream()
        let approver = Task {
            try await EnrolApproveV3.run(session: w.session, signer: { w.admin }, client: w.com.client(), open: { _, _ in d }, controlHost: "flagshipserver.com",
                                         showQr: { linkBox.continuation.yield($0); linkBox.continuation.finish() }, confirm: { $0.requested },
                                         secretsFor: secretsFor(w), now: { self.t0 })
        }
        var link = ""
        for await l in linkBox.stream { link = l }
        do {
            _ = try await EnrolJoinV3.join(link: link, label: "x", requested: ["use:apps"],
                                           credential: EnrolCredential(record: rec, signer: newPhone, kemUnlockSeed: newPhone.kemUnlockSeed, kemBackupSeed: newPhone.kemBackupSeed),
                                           open: { _, _ in s }, receiptKeys: [], onSas: { _ in false }, now: { self.t0 })
            XCTFail("joined after a No")
        } catch let e as QrPipeError { XCTAssertEqual(e.code, "session-closed") }
        do { _ = try await approver.value; XCTFail("approved after a No") } catch let e as QrPipeError { XCTAssertEqual(e.code, "session-closed") }
        XCTAssertEqual(w.com.entries.count, 1)
    }

    func testANonAdminCannotApprove() async throws {
        let w = try world()
        let (d, _) = await MemoryQrRelayV3.pair()
        var shown = false
        do {
            _ = try await EnrolApproveV3.run(session: try memberSession(w), signer: { w.admin }, client: w.com.client(), open: { _, _ in d },
                                             controlHost: "x", showQr: { _ in shown = true }, confirm: { $0.requested }, secretsFor: secretsFor(w), now: { self.t0 })
            XCTFail("a member approved")
        } catch let e as CredentialSessionError { XCTAssertEqual(e.code, "needs-admin-device") }
        XCTAssertFalse(shown)
    }

    /// The world's chain plus a change adding a member phone (`use:apps`), as that phone's session.
    private func memberSession(_ w: World) throws -> CredentialSession {
        let member = try SoftwareCredentialSecrets.generate(kind: "phone")
        let rec = try member.record(kind: "phone", custody: .software, createdAt: t0 - 1_000)
        let change = try AuthStateHops.enrolChange(prev: w.session.state, signer: w.admin, signerCredId: w.session.credId, added: rec,
                                                   addedRecord: JSONValue(any: rec.json)!, permissions: ["use:apps"], now: t0)
        _ = try AuthState.verifyHop(w.session.state, change, records: w.session.state.records, now: t0)
        let chain = CredentialChainRecord(accountId: w.session.accountId, credId: rec.credIdHex, record: rec.canonicalJson, genesisHash: w.session.chain.genesisHash,
                                          hops: w.session.chain.hops + [try CanonicalJson.canonicalJson(change)], receipt: nil, enrolSecrets: nil, username: nil)
        return try CredentialSession(chain: chain, now: t0)
    }

    func testAConflictingHopIsReFetchedAndSignedAgain() async throws {
        let w = try world()
        let other = try SoftwareCredentialSecrets.generate(kind: "phone")
        let otherRec = try other.record(kind: "phone", custody: .software, createdAt: t0 - 1_000)
        w.com.raceBeforeNextPost = try AuthStateHops.enrolChange(prev: w.session.state, signer: w.admin, signerCredId: w.session.credId,
                                                                 added: otherRec, addedRecord: JSONValue(any: otherRec.json)!, permissions: ["use:apps"], now: t0)
        let (d, s) = await MemoryQrRelayV3.pair()
        let newPhone = try SoftwareCredentialSecrets.generate(kind: "phone")
        let rec = try newPhone.record(kind: "phone", custody: .software, createdAt: t0 - 1_000)
        let linkBox = AsyncStream<String>.makeStream()
        async let approved = EnrolApproveV3.run(
            session: w.session, signer: { w.admin }, client: w.com.client(), open: { _, _ in d }, controlHost: "flagshipserver.com",
            showQr: { linkBox.continuation.yield($0); linkBox.continuation.finish() }, confirm: { $0.requested },
            secretsFor: secretsFor(w), now: { self.t0 })
        var link = ""
        for await l in linkBox.stream { link = l }
        let joined = try await EnrolJoinV3.join(
            link: link, label: "Second", requested: ["use:apps"],
            credential: EnrolCredential(record: rec, signer: newPhone, kemUnlockSeed: newPhone.kemUnlockSeed, kemBackupSeed: newPhone.kemBackupSeed),
            open: { _, _ in s }, receiptKeys: [], onSas: { _ in true }, now: { self.t0 })
        let out = try await approved
        XCTAssertEqual(out.version, 3, "the change was signed again on the head that won")
        XCTAssertEqual(joined.state.body["version"]?.safeInt, 3)
        XCTAssertEqual(w.com.entries.count, 3)
    }

    func testJoinLinkParsing() {
        XCTAssertNil(EnrolJoinV3.parseLink("https://flagshipserver.com/other#v=3&c=enrol&s=AAAAAAAAAAAAAAAAAAAAAA&k=" + String(repeating: "A", count: 43)))
        XCTAssertNil(EnrolJoinV3.parseLink("hello"))
        let d = try! QrDisplayer(channel: "enrol", now: t0)
        let url = try! d.url(apex: "flagshipserver.com")
        XCTAssertEqual(EnrolJoinV3.parseLink(url)?.sid, d.sid)
        XCTAssertEqual(EnrolJoinV3.parseLink(String(url[url.firstIndex(of: "#")!...]))?.sid, d.sid)
    }

    func testCommandRulesMatchTheFreshTable() {
        XCTAssertEqual(Set(CommandV1.rules.keys), CommandV1.ops)
        XCTAssertTrue(CommandV1.permissionMatches(["unlock:*"], "unlock:" + String(repeating: "b", count: 64)))
        XCTAssertFalse(CommandV1.permissionMatches(["unlock:*"], "unlock:xyz"))
        XCTAssertTrue(CommandV1.maySign([], op: "com.read-token", serverId: "*", payload: [:]))
        XCTAssertTrue(CommandV1.maySign(["order:members"], op: "members.invite", serverId: "*", payload: ["rank": "member"]))
        XCTAssertFalse(CommandV1.maySign(["order:members"], op: "members.invite", serverId: "*", payload: ["rank": "manager"]))
    }
}
