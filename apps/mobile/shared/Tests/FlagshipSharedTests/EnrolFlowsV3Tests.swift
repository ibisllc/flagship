import XCTest
@testable import FlagshipCore

/// Q01 P07: Add a device (D, an admin phone) and Join (S, a new phone) end to end over an in-memory QR pipe v3 relay and
/// an in-memory `.com` that verifies and stores the chain like the auth-state service (no receipt key: the interim).
final class EnrolFlowsV3Tests: XCTestCase {
    private let t0: Int64 = 1_790_000_000_000

    /// A minimal `.com`: read tokens for any command, the chain after a version, compare-and-set intake.
    final class MemoryCom: @unchecked Sendable {
        var entries: [JSONValue] = []
        var state: AuthState.State?
        var tokens = 0
        let lock = NSLock()
        let now: () -> Int64
        init(genesis: JSONValue, now: @escaping () -> Int64) throws {
            self.now = now
            state = try AuthState.verifyHop(nil, genesis, now: now())
            entries = [genesis]
        }

        func client() -> AuthStateClient {
            AuthStateClient(baseUrl: { URL(string: "https://com.test")! }, transport: { req in try self.handle(req) })
        }

        func respond(_ status: Int, _ body: JSONValue, _ req: URLRequest) -> (Data, HTTPURLResponse) {
            (Data((try? CanonicalJson.canonicalJsonBytes(body)) ?? []), HTTPURLResponse(url: req.url!, statusCode: status, httpVersion: nil, headerFields: nil)!)
        }

        func handle(_ req: URLRequest) throws -> (Data, HTTPURLResponse) {
            lock.lock(); defer { lock.unlock() }
            let path = req.url!.path
            let body = req.httpBody.flatMap { JSONValue.parse(utf8: [UInt8]($0)) }
            let head: JSONValue = ["version": .int(state!.body["version"]!.safeInt!), "stateHash": .string(state!.stateHash)]
            if path == "/api/receipt-keys" { return respond(200, ["certs": []], req) }
            if path.hasSuffix("/read-token") {
                guard let cmd = body?["command"], cmd["op"]?.string == "com.read-token",
                      cmd["signer"]?.string.flatMap({ AuthState.credentialIn(state!.body, $0, now: now()) }) != nil else {
                    return respond(403, ["code": "signer-unknown"], req)
                }
                tokens += 1
                return respond(200, ["token": .string("tok\(tokens)"), "expiresAt": .int(now() + 86_400_000), "username": "harbour"], req)
            }
            if path.hasSuffix("/auth-state"), req.httpMethod == "GET" {
                guard req.value(forHTTPHeaderField: "authorization")?.hasPrefix("Bearer tok") == true else { return respond(401, ["code": "read-token"], req) }
                let after = Int(URLComponents(url: req.url!, resolvingAgainstBaseURL: false)?.queryItems?.first { $0.name == "after" }?.value ?? "0") ?? 0
                return respond(200, ["head": head, "hops": .array(Array(entries.dropFirst(after))), "receipt": .null], req)
            }
            if path.hasSuffix("/auth-state"), req.httpMethod == "POST" {
                for hop in body?["hops"]?.array ?? [] {
                    guard hop["body"]?["version"]?.safeInt == state!.body["version"]!.safeInt! + 1 else { return respond(409, ["code": "auth-state-conflict"], req) }
                    do { state = try AuthState.verifyHop(state, hop, records: state!.records, now: now()) } catch let r as AuthState.Refusal {
                        return respond(400, ["code": .string(r.code)], req)
                    }
                    entries.append(hop)
                }
                return respond(200, ["ok": true, "head": ["version": .int(state!.body["version"]!.safeInt!), "stateHash": .string(state!.stateHash)], "receipt": .null], req)
            }
            return respond(404, ["code": "not-found"], req)
        }
    }

    private func signerKey(_ k: SoftwareHybridKey) -> JSONValue {
        ["id": .string(PqBin.hex(Credential.credentialId(edPub: k.edPub, mldsaPub: k.mldsaPub))), "edPub": .string(PqBin.hex(k.edPub)), "mldsaPub": .string(PqBin.hex(k.mldsaPub))]
    }

    /// A genesis founded by an admin phone (`permissions`) with its person's recovery authority.
    private func genesis(admin: SoftwareCredentialSecrets, record: CredentialRecord, permissions: [String]) throws -> JSONValue {
        let accountId = PqBin.hex(PqBin.random(16)), person = PqBin.hex(PqBin.random(16))
        let ra = try SoftwareHybridKey(edSeed: PqBin.random(32), mldsaSeed: PqBin.random(32))
        let proof = try SoftwareHybridKey(edSeed: PqBin.random(32), mldsaSeed: PqBin.random(32))
        let escrow = PqPrim.xwingPublicKey(PqBin.random(32))!
        let xwing = PqPrim.xwingPublicKey(PqBin.random(32))!
        var set = signerKey(ra).object!
        set["escrowKemPub"] = .string(PqBin.hex(escrow))
        set["escrowKemKeyId"] = .string(PqBin.hex(PqHybrid.pqKeyId(suite: 1, publicKey: escrow)))
        set["escrowDigest"] = .string(PqBin.hex(PqBin.random(32)))
        let body: JSONValue = [
            "v": 1, "accountId": .string(accountId), "version": 1, "prevHash": .string(String(repeating: "0", count: 64)),
            "transition": "genesis", "issuedAt": .int(t0 - 60_000), "umkEpoch": 1, "umkProofKey": signerKey(proof),
            "accountBackupRecipient": ["keyId": .string(PqBin.hex(PqHybrid.pqKeyId(suite: 1, publicKey: xwing))), "xwingPub": .string(PqBin.hex(xwing))],
            "people": [["id": .string(person), "level": "admin", "recovery": .object(set)]],
            "recoveryDelaySec": .int(AuthState.recoveryDelaySec), "servers": [],
            "credentials": [["id": .string(record.credIdHex), "kind": "phone", "recordHash": .string(record.recordHashHex),
                             "custody": .string(record.custody.rawValue), "permissions": .array(permissions.sorted().map { .string($0) }), "person": .string(person)]],
        ]
        let bytes = try CanonicalJson.canonicalJsonBytes(body)
        let c = try Credential.sign(admin, purpose: AuthState.tagAuthState, payload: bytes)
        let r = try Credential.sign(ra, purpose: AuthState.tagAuthState, payload: bytes)
        return [
            "body": body,
            "sigs": [["role": "credential", "cred": .string(c.cred), "ed": .string(c.ed), "mldsa": .string(c.mldsa)],
                     ["role": "recovery-authority", "person": .string(person), "ed": .string(r.ed), "mldsa": .string(r.mldsa)]],
            "records": [JSONValue(any: record.json)!],
        ]
    }

    private struct World {
        let com: MemoryCom
        let session: CredentialSession
        let admin: SoftwareCredentialSecrets
        let umk: [UInt8], srk: [UInt8]
    }

    private func world(adminPermissions: [String] = ["admin", "order:apps", "order:lifecycle", "unlock:*", "use:apps", "use:directory", "wallet"]) throws -> World {
        let admin = try SoftwareCredentialSecrets.generate(kind: "phone")
        let record = try admin.record(kind: "phone", custody: .hardwareWrapped, createdAt: t0 - 120_000)
        let g = try genesis(admin: admin, record: record, permissions: adminPermissions)
        let com = try MemoryCom(genesis: g, now: { self.t0 })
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
