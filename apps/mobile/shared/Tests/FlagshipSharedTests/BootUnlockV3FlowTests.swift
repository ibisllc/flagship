import CryptoKit
import XCTest
import FlagshipAPI
@testable import FlagshipCore

/// Q01 P19: the phone answers a start-up request on unlock v3 with its own credential: the share comes from its own wrap,
/// the reply is sealed to the request's reply key and signed by the credential, and under `lease` mode a lease is kept
/// deposited. The head, the credential and the box side are real; `.com` is the in-memory one and the mailbox is scripted.
final class BootUnlockV3FlowTests: XCTestCase {
    private let t0: Int64 = 1_790_000_000_000
    private let domain = "home.alice.flagship.services"
    private let share = (0..<64).map { UInt8($0 + 1) }

    private func hkdf(_ secret: [UInt8], _ info: String) -> [UInt8] {
        let k = HKDF<SHA256>.deriveKey(inputKeyMaterial: SymmetricKey(data: secret), salt: Data(count: 32), info: Data(info.utf8), outputByteCount: 32)
        return k.withUnsafeBytes { Array($0) }
    }

    private final class Box: @unchecked Sendable { var chain: CredentialChainRecord; init(_ c: CredentialChainRecord) { chain = c } }

    private struct World {
        let flow: BootUnlockV3Flow
        let mailbox: MockSecretMailboxClient
        let secrets: SoftwareCredentialSecrets
        let serverId: String, accountId: String
        let replySeed: [UInt8], leaseSeed: [UInt8]
        let request: JSONValue
        let bootPub: [UInt8]
        let boot: SoftwareHybridKey
        let head: () -> AuthState.State
    }

    private func requestBody(_ w: [JSONValue], mailbox: MockSecretMailboxClient) {
        mailbox.bootRequestsV3 = Data(try! CanonicalJson.canonicalJsonBytes(.object(["requests": .array(w)])))
    }
    private func row(_ serverId: String, _ request: JSONValue) -> JSONValue {
        .object(["serverDomain": .string(domain), "serverId": .string(serverId), "request": request])
    }

    private func signedRequest(boot: SoftwareHybridKey, bootPub: [UInt8], replySeed: [UInt8], projHash: String, projVersion: Int64, shareGen: Int64) throws -> JSONValue {
        let replyPub = try PqHybrid.hybridSealKeygen(seed: replySeed).publicKey
        let r = BootUnlockV3.Request(serverDomain: domain, bootPubHex: PqBin.hex(boot.edPub), bootKeyId: BootUnlockV3.sigKeyId(bootPub), nonce: String(repeating: "4e", count: 32),
                                     replyKemPub: PqBin.hex(replyPub), issuedAt: t0 - 1000, expiresAt: t0 - 1000 + BootUnlockV3.requestLifetimeMs,
                                     projVersion: projVersion, projHash: projHash, shareGen: shareGen, sig: "")
        let sig = try PqHybrid.hybridSign(secretKey: boot.edSeed + boot.mldsaSeed, purpose: BootUnlockV3.tagUnlockRequest,
                                          payload: try BootUnlockV3.canonicalSecretRequest(r), deterministic: true)
        return .object(["v": .int(3), "purpose": "unlock-key", "serverDomain": .string(r.serverDomain), "bootPubHex": .string(r.bootPubHex), "bootKeyId": .string(r.bootKeyId),
                        "nonce": .string(r.nonce), "replyKemPub": .string(r.replyKemPub), "issuedAt": .int(r.issuedAt), "expiresAt": .int(r.expiresAt),
                        "projVersion": .int(r.projVersion), "projHash": .string(r.projHash), "shareGen": .int(r.shareGen), "sig": .string(PqBin.hex(sig))])
    }

    private func world(unlockMode: String = "approve", permissions: [String] = ["admin", "order:lifecycle", "use:directory", "unlock:*"], wrapShareGen: Int64 = 1) async throws -> World {
        let secrets = try SoftwareCredentialSecrets(edSeed: [UInt8](repeating: 1, count: 32), mldsaSeed: [UInt8](repeating: 2, count: 32),
                                                   kemUnlockSeed: [UInt8](repeating: 3, count: 32), kemBackupSeed: [UInt8](repeating: 4, count: 32))
        let record = try secrets.record(kind: "phone", custody: .hardwareWrapped, createdAt: t0 - 120_000)
        let g = try MemoryAuthStateCom.genesis(admin: secrets, record: record, permissions: permissions, issuedAt: t0 - 60_000)
        let com = try MemoryAuthStateCom(genesis: g, now: { self.t0 })
        let gState = try AuthState.verifyHop(nil, g, now: t0)
        let accountId = g["body"]!["accountId"]!.string!
        let box = Box(CredentialChainRecord(accountId: accountId, credId: record.credIdHex, record: record.canonicalJson, genesisHash: gState.stateHash,
                                            hops: [try CanonicalJson.canonicalJson(g)], receipt: nil, enrolSecrets: nil, username: "alice"))
        // The server joins through a reserved slot (§28.12).
        let stk = try SoftwareHybridKey(edSeed: [UInt8](repeating: 21, count: 32), mldsaSeed: [UInt8](repeating: 22, count: 32))
        let serverId = PqBin.hex(PqHybrid.pqKeyId(suite: PqHybrid.suiteHybridSigEd25519MlDsa65V1, publicKey: stk.edPub + stk.mldsaPub))
        let enrol = [UInt8](repeating: 31, count: 32)
        let session0 = try CredentialSession(chain: box.chain, now: t0)
        let slotKey = try SoftwareHybridKey(edSeed: hkdf(enrol, "flagship/server-join-key/ed25519/v1"), mldsaSeed: hkdf(enrol, "flagship/server-join-key/mldsa65/v1"))
        let reserve = try AuthStateHops.slotsChange(
            prev: session0.state, signer: secrets, signerCredId: session0.credId,
            slots: ServerSlot.slots(reserving: domain, in: session0.state.body, key: try ServerSlot.joinKey(enrolmentSecret: enrol), expiresAt: t0 + 3_600_000,
                                    unlockMode: unlockMode, signer: session0.credId, now: t0), now: t0)
        _ = try await com.client().postHops(accountId: session0.accountId, hops: [reserve])
        let afterReserve = try AuthState.verifyHop(session0.state, reserve, now: t0)
        let entry: JSONValue = .object([
            "serverId": .string(serverId), "domain": .string(domain), "stkEd": .string(PqBin.hex(stk.edPub)), "stkMldsa": .string(PqBin.hex(stk.mldsaPub)),
            "bootKeyId": .string(String(repeating: "bb", count: 32)), "boxKemId": .string(String(repeating: "cc", count: 32)), "custody": "software", "unlockMode": .string(unlockMode)])
        let joinBody = try AuthState.applyServerJoin(afterReserve.body, entry, issuedAt: t0 + 1)
        let hash = try AuthState.stateHash(joinBody)
        func sig(_ role: String, _ key: SoftwareHybridKey, _ r: String) throws -> JSONValue {
            let s = try Credential.sign(key, purpose: AuthState.tagServerJoin, payload: AuthState.serverJoinMessage(role: r, accountId: accountId, joinStateHash: hash))
            return .object(["role": .string(role), "ed": .string(s.ed), "mldsa": .string(s.mldsa)])
        }
        let join: JSONValue = .object(["body": joinBody, "sigs": .array([try sig("join-slot", slotKey, "slot"), try sig("server", stk, "server")]), "records": .array([])])
        _ = try await com.client().postHops(accountId: accountId, hops: [join])
        let phone = try CredentialSession(chain: box.chain, now: t0)
        _ = try await phone.refresh(client: com.client(), signer: { secrets }, now: { self.t0 })
        box.chain = phone.chain

        let bootKey = try SoftwareHybridKey(edSeed: [UInt8](repeating: 41, count: 32), mldsaSeed: [UInt8](repeating: 42, count: 32))
        let bootPub = bootKey.edPub + bootKey.mldsaPub
        let replySeed = [UInt8](repeating: 51, count: 32), leaseSeed = [UInt8](repeating: 61, count: 32)
        let head = phone.state
        let version = head.body["version"]!.safeInt!
        let request = try signedRequest(boot: bootKey, bootPub: bootPub, replySeed: replySeed, projHash: head.stateHash, projVersion: version, shareGen: wrapShareGen)
        let mailbox = MockSecretMailboxClient()
        requestBody([row(serverId, request)], mailbox: mailbox)
        let unlockPub = try PqHybrid.hybridSealKeygen(seed: secrets.kemUnlockSeed).publicKey
        let ctx = [PqBin.unhex(accountId)!, PqBin.unhex(serverId)!, PqBin.u64be(UInt64(wrapShareGen)), PqBin.unhex(record.credIdHex)!, PqBin.u64be(UInt64(version))]
        let wrapSealed = try PqHybrid.hybridSeal(recipientPublicKey: unlockPub, options: HybridSealOptions(purpose: BootUnlockV3.tagDiskUnlockWrap,
                                                 senderKeyId: PqBin.unhex(serverId)!, issuedAt: UInt64(t0)), context: ctx, plaintext: share)
        let wrap: JSONValue = .object(["v": .int(1), "accountId": .string(accountId), "serverId": .string(serverId), "credId": .string(record.credIdHex),
                                       "shareGen": .int(wrapShareGen), "shareId": .string(String(repeating: "aa", count: 16)), "authVersion": .int(version),
                                       "sealed": .string(PqBin.hex(wrapSealed))])
        mailbox.unlockWraps[serverId] = Data(try CanonicalJson.canonicalJsonBytes(.object(["wrap": wrap])))
        mailbox.bootKeyBindings[domain] = BootKeyBindingWire(binding: .init(serverDomain: domain, bootPubHex: PqBin.hex(bootKey.edPub), issuedAt: t0), signature: String(repeating: "00", count: 64))
        let leasePub = try PqHybrid.hybridSealKeygen(seed: leaseSeed).publicKey
        let material = BootUnlockV2.Material(serverDomain: domain, bootPubHex: PqBin.hex(bootKey.edPub), bootHybridPublicKey: bootPub, leaseKemPublicKey: leasePub,
                                             custody: "software", issuedAt: t0)
        let flow = BootUnlockV3Flow(mailbox: mailbox, session: { try CredentialSession(chain: box.chain, now: self.t0) }, signer: { _ in secrets },
                                    unlockSeed: { _ in secrets.kemUnlockSeed }, client: com.client(), persist: { box.chain = $0 }, now: { self.t0 },
                                    material: { _, _ in material })
        return World(flow: flow, mailbox: mailbox, secrets: secrets, serverId: serverId, accountId: accountId, replySeed: replySeed, leaseSeed: leaseSeed,
                     request: request, bootPub: bootPub, boot: bootKey, head: { (try? CredentialSession(chain: box.chain, now: self.t0).state)! })
    }

    private func sha(_ b: [UInt8]) -> String { PqBin.hex(Array(SHA256.hash(data: b))) }

    func testTheListHoldsOnlyRequestsThatVerify() async throws {
        let w = try await world()
        let pending = try await w.flow.pendingRequests()
        XCTAssertEqual(pending.count, 1)
        XCTAssertEqual(pending[0].serverDomain, domain)
        XCTAssertEqual(pending[0].serverId, w.serverId)
        // A request the box signed with another key, or naming another server's id, is left out.
        var bad = w.request.object!
        bad["sig"] = .string(String(repeating: "00", count: 3373))
        requestBody([row(w.serverId, .object(bad))], mailbox: w.mailbox)
        let none = try await w.flow.pendingRequests()
        XCTAssertEqual(none.count, 0)
        requestBody([row(String(repeating: "ab", count: 32), w.request)], mailbox: w.mailbox)
        let none2 = try await w.flow.pendingRequests()
        XCTAssertEqual(none2.count, 0)
    }

    func testAnApprovalPostsAReplySealedToTheRequestAndSignedByTheCredential() async throws {
        let w = try await world()
        try await w.flow.respond(serverDomain: domain)
        let posted = try XCTUnwrap(w.mailbox.postedBootRepliesV3.first)
        XCTAssertEqual(w.mailbox.postedBootRepliesV3.count, 1)
        let body = try XCTUnwrap(JSONValue.parse(utf8: [UInt8](posted)))
        let reply = try XCTUnwrap(body["reply"])
        XCTAssertEqual(body["serverId"]?.string, w.serverId)
        XCTAssertEqual(body["nonce"]?.string, String(repeating: "4e", count: 32))
        XCTAssertEqual(reply["kind"]?.string, "unlock")
        let sealed = PqBin.unhex(reply["sealed"]!.string!)!
        let opened = try PqHybrid.hybridOpen(recipientSecretKey: w.replySeed, expectedPurpose: BootUnlockV3.tagBootReply, context: [
            PqBin.unhex(w.accountId)!, PqBin.unhex(w.serverId)!, Array("unlock".utf8), PqBin.unhex(String(repeating: "4e", count: 32))!, PqBin.u64be(1)], sealed: sealed)
        XCTAssertEqual(opened.plaintext, share)
        let req = try BootUnlockV3.verifyRequest(w.request, bootHybridPublicKey: w.bootPub, now: t0)
        let statement = BootUnlockV3.canonicalBootReply(BootUnlockV3.ReplyStatement(
            kind: "unlock", accountId: w.accountId, serverId: w.serverId, bootKeyId: req.bootKeyId, nonce: req.nonce,
            replyKemKeyId: BootUnlockV3.kemKeyId(PqBin.unhex(req.replyKemPub)!), signer: reply["signer"]!.string!, authVersion: req.projVersion,
            projHash: req.projHash, shareGen: req.shareGen, sealedDigest: sha(sealed), issuedAt: t0))
        try Credential.verifySignature(edPub: w.secrets.edPub, mldsaPub: w.secrets.mldsaPub, purpose: BootUnlockV3.tagBootReply, payload: statement,
                                       sig: JSONSerializationBridge.any(reply["sig"]!))
        XCTAssertEqual(w.mailbox.unlockWrapReads.count, 1)
        XCTAssertEqual(w.mailbox.putBootLeasesV4.count, 0, "approve mode deposits no lease")
    }

    func testACredentialWithoutTheUnlockPermissionAnswersNothing() async throws {
        let w = try await world(permissions: ["admin", "order:lifecycle", "use:directory"])
        do {
            try await w.flow.respond(serverDomain: domain)
            XCTFail("answered without unlock:<server>")
        } catch let e as BootUnlockV3Flow.Refused {
            XCTAssertEqual(e.code, "needs-unlock-permission")
        }
        XCTAssertTrue(w.mailbox.postedBootRepliesV3.isEmpty)
        XCTAssertTrue(w.mailbox.unlockWrapReads.isEmpty, "the wrap is not even read")
    }

    func testAWrapOfAnotherGenerationIsStaleAndNothingIsPosted() async throws {
        let w = try await world(wrapShareGen: 1)
        // The request names generation 2; this credential's wrap is still generation 1.
        let h = w.head()
        let req2 = try signedRequest(boot: w.boot, bootPub: w.bootPub, replySeed: w.replySeed, projHash: h.stateHash, projVersion: h.body["version"]!.safeInt!, shareGen: 2)
        requestBody([row(w.serverId, req2)], mailbox: w.mailbox)
        do {
            try await w.flow.respond(serverDomain: domain)
            XCTFail("answered a generation the wrap does not hold")
        } catch let e as BootUnlockV3Flow.Refused {
            XCTAssertEqual(e.code, "share-stale")
        }
        XCTAssertTrue(w.mailbox.postedBootRepliesV3.isEmpty)
    }

    func testUnderLeaseModeAnApprovalKeepsALeaseDepositedAndDepositsAgainOnlyWhenTheProjectionMoves() async throws {
        let w = try await world(unlockMode: "lease")
        try await w.flow.respond(serverDomain: domain)
        XCTAssertEqual(w.mailbox.postedBootRepliesV3.count, 1)
        XCTAssertEqual(w.mailbox.putBootLeasesV4.count, 1)
        let (leaseDomain, raw) = w.mailbox.putBootLeasesV4[0]
        XCTAssertEqual(leaseDomain, domain)
        let lease = try XCTUnwrap(JSONValue.parse(utf8: [UInt8](raw))?["lease"])
        let sealed = PqBin.unhex(lease["sealed"]!.string!)!
        let opened = try PqHybrid.hybridOpen(recipientSecretKey: w.leaseSeed, expectedPurpose: BootUnlockV3.tagAutoUnlockLease, context: [
            PqBin.unhex(w.accountId)!, PqBin.unhex(w.serverId)!, PqBin.unhex(lease["leaseId"]!.string!)!, PqBin.u64be(1)], sealed: sealed)
        XCTAssertEqual(opened.plaintext, share)
        XCTAssertEqual(lease["maxUses"]?.safeInt, 16)
        // Nothing moved: the next tick finds it current.
        let again = try await w.flow.ensureLeaseDeposited(serverDomain: domain)
        XCTAssertEqual(again, "current")
        XCTAssertEqual(w.mailbox.putBootLeasesV4.count, 1)
    }

    func testAnApproveModeServerGetsNoLease() async throws {
        let w = try await world(unlockMode: "approve")
        let r = try await w.flow.ensureLeaseDeposited(serverDomain: domain)
        XCTAssertEqual(r, "not-applicable")
        XCTAssertTrue(w.mailbox.putBootLeasesV4.isEmpty)
    }

    func testAClosedCredentialIsNotPromptedByTheQuietTick() async throws {
        let w = try await world(unlockMode: "lease")
        let quiet = BootUnlockV3Flow(mailbox: w.mailbox, session: { nil }, signer: { _ in w.secrets }, unlockSeed: { _ in w.secrets.kemUnlockSeed }, isOpen: { false })
        let r = try await quiet.tickLeaseDeposits()
        XCTAssertTrue(r.isEmpty)
        XCTAssertTrue(w.mailbox.putBootLeasesV4.isEmpty)
    }

    func testAnEmptyListIsRefusedInWords() async throws {
        let w = try await world()
        requestBody([], mailbox: w.mailbox)
        do {
            try await w.flow.respond(serverDomain: domain)
            XCTFail("answered nothing")
        } catch let e as BootUnlockV3Flow.Refused {
            XCTAssertEqual(e.code, "no-pending-request")
        }
    }
}
