import XCTest
import FlagshipAPI
@testable import FlagshipCore

/// Q01 P31: owner orders as `flagship/command/v1` commands through `BoxCommander`, against the in-memory `.com`
/// and a recording transport. The head has no server (a join is the box's), so the account-wide ops run end to end
/// and the server-bound ones are refused as the phone would refuse them.
final class BoxCommandTests: XCTestCase {
    private let t0: Int64 = 1_790_000_000_000

    private final class Transport: BoxCommandTransport, @unchecked Sendable {
        var boxPosts: [(String, JSONValue)] = []
        var deposits: [(String, JSONValue)] = []
        var failNext = false
        var reply: BoxCommandReply = (200, ["ok": true, "state": "done", "outcome": ["adopted": true]])
        func postToBox(serverDomain: String, body: JSONValue) async throws -> BoxCommandReply {
            if failNext { failNext = false; throw URLError(.notConnectedToInternet) }
            boxPosts.append((serverDomain, body)); return reply
        }
        func deposit(accountId: String, body: JSONValue) async throws -> BoxCommandReply {
            if failNext { failNext = false; throw URLError(.notConnectedToInternet) }
            deposits.append((accountId, body)); return reply
        }
    }

    private struct World {
        let commander: BoxCommander
        let transport: Transport
        let admin: SoftwareCredentialSecrets
        let record: CredentialRecord
        let session: CredentialSession
        var persisted: Int { box.value }
        let box: Counter
    }
    private final class Counter: @unchecked Sendable { var value = 0 }

    private func world(permissions: [String] = ["admin", "order:lifecycle", "use:directory"]) throws -> World {
        let admin = try SoftwareCredentialSecrets.generate(kind: "phone")
        let record = try admin.record(kind: "phone", custody: .hardwareWrapped, createdAt: t0 - 120_000)
        let g = try MemoryAuthStateCom.genesis(admin: admin, record: record, permissions: permissions, issuedAt: t0 - 60_000)
        let com = try MemoryAuthStateCom(genesis: g, now: { self.t0 })
        let gState = try AuthState.verifyHop(nil, g, now: t0)
        var chain = CredentialChainRecord(accountId: g["body"]!["accountId"]!.string!, credId: record.credIdHex, record: record.canonicalJson,
                                          genesisHash: gState.stateHash, hops: [try CanonicalJson.canonicalJson(g)], receipt: nil, enrolSecrets: nil, username: nil)
        let counter = Counter()
        let transport = Transport()
        let session = try CredentialSession(chain: chain, now: t0)
        let commander = BoxCommander(
            session: { try CredentialSession(chain: chain, now: self.t0) }, signer: { _ in admin }, client: com.client(),
            transport: transport, persist: { chain = $0; counter.value += 1 }, now: { self.t0 })
        return World(commander: commander, transport: transport, admin: admin, record: record, session: session, box: counter)
    }

    private func order(_ w: World, ids: [String] = [String(repeating: "ab", count: 16)]) -> BoxCommandRequest {
        BoxCommandRequest(op: "server.order", payload: ["order": .array(ids.map { .string($0) })], delivery: .lane, reason: "test")
    }

    func testAnAccountWideOrderIsSignedWithTheCredentialAndDepositedInTheLane() async throws {
        let w = try world()
        let answer = try await w.commander.send(order(w))
        XCTAssertEqual(answer.via, .lane)
        XCTAssertEqual(w.transport.deposits.count, 1)
        XCTAssertTrue(w.transport.boxPosts.isEmpty)
        XCTAssertEqual(w.transport.deposits[0].0, w.session.accountId)
        let cmd = try XCTUnwrap(w.transport.deposits[0].1["command"])
        XCTAssertEqual(cmd["op"]?.string, "server.order")
        XCTAssertEqual(cmd["serverId"]?.string, "*")
        XCTAssertEqual(cmd["signer"]?.string, w.record.credIdHex)
        XCTAssertEqual(cmd["issuedAt"]?.safeInt, t0)
        XCTAssertEqual(cmd["expiresAt"]?.safeInt, t0 + CommandV1.destructiveWindowMs)
        XCTAssertNotNil(cmd["payload"]?["opId"]?.string)
        XCTAssertGreaterThan(w.persisted, 0, "the refreshed chain is kept")

        // The signature verifies under the credential's keys over the §29.1 canonical bytes.
        let unsigned = CommandV1.Unsigned(
            op: "server.order", accountId: cmd["accountId"]!.string!, serverId: "*", signer: w.record.credIdHex,
            authVersion: cmd["authVersion"]!.safeInt!, stateHash: cmd["stateHash"]!.string!, payload: cmd["payload"]!.object!,
            nonce: cmd["nonce"]!.string!, issuedAt: t0, expiresAt: t0 + CommandV1.destructiveWindowMs)
        let sig: [String: Any] = ["cred": cmd["sig"]!["cred"]!.string!, "ed": cmd["sig"]!["ed"]!.string!, "mldsa": cmd["sig"]!["mldsa"]!.string!]
        XCTAssertNoThrow(try Credential.verifySignature(among: [w.record], purpose: CommandV1.tag, payload: Array(try CommandV1.canonical(unsigned).utf8), sig: sig))
    }

    func testACredentialWithoutThePermissionSignsNothing() async throws {
        let w = try world(permissions: ["admin"])
        XCTAssertEqual(w.commander.gate(op: "server.order", serverDomain: nil), .needsApproval)
        do {
            _ = try await w.commander.send(order(w))
            XCTFail("signed without order:lifecycle")
        } catch let e as BoxCommandRefusal {
            XCTAssertEqual(e.code, "permission-denied")
            XCTAssertEqual(e.errorDescription, "This device isn't allowed to do that. Ask an admin device.")
        }
        XCTAssertTrue(w.transport.deposits.isEmpty)
    }

    func testAServerTheHeadDoesNotListIsRefusedBeforeAnythingIsSigned() async throws {
        let w = try world()
        XCTAssertEqual(w.commander.gate(op: "server.power", serverDomain: "home.alice.flagship.services"), .notInAccount)
        do {
            _ = try await w.commander.send(BoxCommandRequest(op: "server.power", serverDomain: "home.alice.flagship.services", payload: ["action": "restart"], delivery: .box, reason: "test"))
            XCTFail("signed for a server the account does not list")
        } catch let e as BoxCommandRefusal {
            XCTAssertEqual(e.code, "not-in-account")
        }
        XCTAssertTrue(w.transport.boxPosts.isEmpty)
    }

    func testAnOrderWithNoAnswerRetriesAsTheSameOperation() async throws {
        let w = try world()
        w.transport.failNext = true
        do { _ = try await w.commander.send(order(w)); XCTFail("expected the transport error") } catch is URLError {}
        _ = try await w.commander.send(order(w))
        _ = try await w.commander.send(order(w))
        let ids = w.transport.deposits.map { $0.1["command"]!["payload"]!["opId"]!.string! }
        XCTAssertEqual(ids.count, 2)
        // The first send never got an answer, so the retry names the same opId; its answer settled the intent, so a new
        // order of the same shape is a new operation.
        XCTAssertNotEqual(ids[0], ids[1])
        let w2 = try world()
        w2.transport.failNext = true
        do { _ = try await w2.commander.send(order(w2)) } catch {}
        let first = try await w2.commander.sign(order(w2))
        let retry = try await w2.commander.sign(order(w2))
        XCTAssertEqual(first["payload"]?["opId"]?.string, retry["payload"]?["opId"]?.string)
    }

    func testAnAlreadySignedCommandGoesToTheBoxWithItsReceipt() async throws {
        let w = try world()
        let command: JSONValue = ["op": "server.order", "issuedAt": .int(t0)]
        let answer = try await w.commander.deliver(command: command, serverDomain: "home.alice.flagship.services")
        XCTAssertEqual(answer.via, .box)
        XCTAssertEqual(w.transport.boxPosts[0].0, "home.alice.flagship.services")
        XCTAssertEqual(w.transport.boxPosts[0].1["command"]?["op"]?.string, "server.order")
        XCTAssertEqual(answer.outcome?["adopted"], true)
    }

    func testRefusalsCarryTheirCodeAndSentence() throws {
        func refuse(_ status: Int, _ body: JSONValue) -> BoxCommandRefusal? {
            do { _ = try BoxCommander.accept((status, body), via: .box, command: [:]); return nil } catch { return error as? BoxCommandRefusal }
        }
        let stale = try XCTUnwrap(refuse(409, ["ok": false, "code": "auth-state-stale"]))
        XCTAssertTrue(stale.isStale)
        XCTAssertEqual(stale.errorDescription, "The server is waiting for the latest account state. Try again in a minute.")
        let denied = try XCTUnwrap(refuse(403, ["ok": false, "code": "permission-denied"]))
        XCTAssertEqual(denied.status, 403)
        let backup = try XCTUnwrap(refuse(422, ["ok": false, "code": "over-backup-limit", "detail": "this server holds 5 GB, more than 4 GB"]))
        XCTAssertEqual(backup.errorDescription, "This server holds 5 GB, more than 4 GB.", "the box's own sentence, capitalised")
        let other = try XCTUnwrap(refuse(400, ["ok": false, "code": "bad-encoding"]))
        XCTAssertEqual(other.errorDescription, "The server refused this (bad-encoding).")
        XCTAssertNil(refuse(200, ["ok": true, "state": "done"]))
        XCTAssertNotNil(refuse(200, ["ok": true, "state": "failed"]), "a failed operation is a refusal")
    }

    func testTheOrderMapsServersByIdAndKey() {
        let c = UnavailableBoxCommander()
        XCTAssertEqual(c.serverIds(ofStks: ["ab"]), [])
        XCTAssertEqual(c.stks(ofServerIds: ["cd"]), [])
    }
}
