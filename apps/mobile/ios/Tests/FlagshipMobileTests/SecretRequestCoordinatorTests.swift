import XCTest
import CryptoKit
@testable import Flagship
@testable import FlagshipAPI
@testable import FlagshipCore

/// End-to-end-ish tests for the phone's relay coordinator against a mock
/// `.com` mailbox. Proves: directory re-verification drops a foreign STK;
/// the unlock-key reply round-trips against the box's STK; the entitlement
/// carrier matches the daemon's EntitlementBundle format.
final class SecretRequestCoordinatorTests: XCTestCase {

    // A deterministic mock mailbox capturing the posted reply.
    final class MockMailbox: SecretMailboxClient, @unchecked Sendable {
        var pending: [PendingSecretRequest] = []
        var directory: [PodDirectoryEntry] = []
        var lastPostedAuth: MailboxAuthEnvelope?
        var lastPostedResponse: SecretResponseBody?
        var deposited: [(lease: BoxSealedLeaseWire, signatureHex: String, bootAuth: String)] = []
        var revoked: [(request: LeaseRevokeWire, bootAuth: String)] = []
        var postedResponses: [(response: SecretResponseBody, bootAuth: String)] = []
        let username: String
        init(username: String) { self.username = username }

        func fetchPendingRequests(auth: MailboxAuthEnvelope) async throws -> SecretRequestsResponse {
            lastPostedAuth = auth
            return SecretRequestsResponse(username: username, requests: pending)
        }
        func postResponse(response: SecretResponseBody, bootAuth: String) async throws {
            lastPostedResponse = response
            postedResponses.append((response, bootAuth))
        }
        func fetchPods(username: String) async throws -> PodsDirectoryResponse {
            PodsDirectoryResponse(username: username, pods: directory)
        }
        func fetchLiveSync(username: String, cursor: String?) async throws -> LiveSyncResponse {
            LiveSyncResponse(cursor: "mock", username: username, pods: directory)
        }
        func depositBoxSealedLease(lease: BoxSealedLeaseWire, signatureHex: String, bootAuth: String) async throws {
            deposited.append((lease, signatureHex, bootAuth))
        }
        func revokeBoxSealedLease(request: LeaseRevokeWire, bootAuth: String) async throws {
            revoked.append((request, bootAuth))
        }
        func depositPairing(serverDomain: String, body: PairingDepositBody) async throws {}
        var entitlementDeposits: [(serverDomain: String, body: PairingDepositBody)] = []
        func depositEntitlement(serverDomain: String, body: PairingDepositBody) async throws {
            entitlementDeposits.append((serverDomain, body))
        }
        var swkDeposits: [(serverDomain: String, body: PairingDepositBody)] = []
        func depositSwk(serverDomain: String, body: PairingDepositBody) async throws {
            swkDeposits.append((serverDomain, body))
        }
        var cgkDeposits: [(serverDomain: String, body: PairingDepositBody)] = []
        func depositCgk(serverDomain: String, body: PairingDepositBody) async throws {
            cgkDeposits.append((serverDomain, body))
        }
    }

    /// This phone pinned the box's key at its first blessing (docs/first-contact.md), so these
    /// tests run against an already-blessed server.
    private func pinnedKeys() -> ServerKeyPins {
        let pins = ServerKeyPins.volatile()
        pins.pin(boxStk().publicKey.rawRepresentation, for: "home.alice.flagship.services")
        return pins
    }

    // Fixtures: a phone IRK, a box STK, and a phone unseal key.
    private let username = "alice"
    private func phoneIrk() -> Curve25519.Signing.PrivateKey {
        try! Curve25519.Signing.PrivateKey(rawRepresentation: Data(repeating: 0x01, count: 32))
    }
    // The box STK seed (all-0x07) — its X25519 secret is known from vectors.
    private let stkSeed = Data(repeating: 0x07, count: 32)
    private func boxStk() -> Curve25519.Signing.PrivateKey {
        try! Curve25519.Signing.PrivateKey(rawRepresentation: stkSeed)
    }
    private let stkX25519Priv = HexUtil.decode("28ad39fefd7fa3e200a9c626eef599e61a2d055c48a8288a4e7e4c4bca392878")!

    private func makeBoxRequest(purpose: SecretPurpose, nonce: Data, domain: String) -> (PendingSecretRequest, SecretRequest) {
        let stk = boxStk()
        let request = SecretRequest(
            serverDomain: domain, stkPub: stk.publicKey.rawRepresentation,
            purpose: purpose, nonce: nonce, issuedAt: 1_700_000_000_000
        )
        let sig = try! stk.signature(for: request.canonicalBytes())
        let pending = PendingSecretRequest(
            serverDomain: domain,
            requestNonceHex: HexUtil.encode(nonce),
            stkPub: HexUtil.encode(stk.publicKey.rawRepresentation),
            purpose: purpose.rawValue,
            issuedAt: request.issuedAt,
            requestSignature: HexUtil.encode(sig),
            deviceInfo: DeviceInfoHint(ip: "203.0.113.7", region: "fsn1", os: "Alpine 3.20"),
            postedAt: 1, expiresAt: 1_700_000_300_000
        )
        return (pending, request)
    }

    @MainActor
    private func makeCoordinator(_ mailbox: MockMailbox) -> SecretRequestCoordinator {
        SecretRequestCoordinator(
            mailbox: mailbox,
            username: username,
            irkProvider: { self.phoneIrk() },
            now: { 999 },
            nonceGen: { Data(repeating: 0xaa, count: 32) },
            serverKeys: pinnedKeys(),
            firstContactSecrets: InMemoryFirstContactSecrets(),
            studioSeen: StudioSeenStore(secrets: { InMemoryFirstContactSecrets() }),
            wildcardGrants: ServerWildcardGrantKeeper(defaults: UserDefaults(suiteName: "src-\(UUID().uuidString)")!)
        )
    }

    // MARK: - re-verify against directory

    @MainActor
    func testRejectsRequestNotInDirectory() async throws {
        let mailbox = MockMailbox(username: username)
        let (pending, _) = makeBoxRequest(purpose: .unlockKey, nonce: Data(repeating: 0x33, count: 32), domain: "home.alice.flagship.services")
        mailbox.pending = [pending]
        mailbox.directory = []   // box not registered
        let coord = makeCoordinator(mailbox)
        let verified = try await coord.fetchVerifiedRequests()
        XCTAssertTrue(verified.isEmpty)
    }

    @MainActor
    func testAForeignDirectoryKeyIsNotConsultedThePinDecides() async throws {
        let mailbox = MockMailbox(username: username)
        let (pending, _) = makeBoxRequest(purpose: .unlockKey, nonce: Data(repeating: 0x33, count: 32), domain: "home.alice.flagship.services")
        mailbox.pending = [pending]
        // The directory lists a DIFFERENT STK than the request was signed
        // by — a lying relay can't get the phone to seal for this box.
        let foreign = Curve25519.Signing.PrivateKey().publicKey.rawRepresentation
        mailbox.directory = [PodDirectoryEntry(
            serverDomain: "home.alice.flagship.services",
            identityPubKey: HexUtil.encode(foreign)
        )]
        let coord = makeCoordinator(mailbox)
        let verified = try await coord.fetchVerifiedRequests()
        XCTAssertEqual(verified.map(\.trust), [.pinned], "the request names the pinned key; .com's listing is not a trust input")
        // A request signed by another key than the pinned one is refused, whatever .com lists.
        let other = Curve25519.Signing.PrivateKey()
        let nonce = Data(repeating: 0x34, count: 32)
        let req = SecretRequest(serverDomain: "home.alice.flagship.services", stkPub: other.publicKey.rawRepresentation,
                                purpose: .entitlement, nonce: nonce, issuedAt: 1_700_000_000_000)
        mailbox.pending = [PendingSecretRequest(
            serverDomain: "home.alice.flagship.services", requestNonceHex: HexUtil.encode(nonce),
            stkPub: HexUtil.encode(other.publicKey.rawRepresentation), purpose: "entitlement", issuedAt: req.issuedAt,
            requestSignature: HexUtil.encode(try other.signature(for: req.canonicalBytes())), deviceInfo: nil,
            postedAt: 1, expiresAt: 1_700_000_300_000)]
        let changed = try await coord.fetchVerifiedRequests()
        XCTAssertEqual(changed.map(\.trust), [.keyChanged])
        do {
            try await coord.confirmAndRespond(changed[0])
            XCTFail("a changed key must be refused")
        } catch {
            XCTAssertEqual(error as? SecretRequestCoordinator.CoordinatorError, .keyChanged("home.alice.flagship.services"))
        }
        XCTAssertNil(mailbox.lastPostedResponse, "nothing sealed to the other key")
    }

    @MainActor
    func testAcceptsDirectoryVerifiedRequestAndExposesDeviceInfo() async throws {
        let mailbox = MockMailbox(username: username)
        let (pending, _) = makeBoxRequest(purpose: .unlockKey, nonce: Data(repeating: 0x33, count: 32), domain: "home.alice.flagship.services")
        mailbox.pending = [pending]
        mailbox.directory = [PodDirectoryEntry(
            serverDomain: "home.alice.flagship.services",
            identityPubKey: HexUtil.encode(boxStk().publicKey.rawRepresentation)
        )]
        let coord = makeCoordinator(mailbox)
        let verified = try await coord.fetchVerifiedRequests()
        XCTAssertEqual(verified.count, 1)
        XCTAssertEqual(verified[0].serverDomain, "home.alice.flagship.services")
        XCTAssertEqual(verified[0].purpose, .unlockKey)
        // The device-info backstop is surfaced for the confirm sheet.
        XCTAssertEqual(verified[0].deviceInfo?.ip, "203.0.113.7")
        XCTAssertEqual(verified[0].deviceInfo?.region, "fsn1")
    }

    // MARK: - unlock-key reply round-trip

    // MARK: - entitlement reply carrier

    @MainActor
    func testEntitlementReplyMatchesDaemonCarrier() async throws {
        let mailbox = MockMailbox(username: username)
        let nonce = Data(repeating: 0x44, count: 32)
        let (pending, _) = makeBoxRequest(purpose: .entitlement, nonce: nonce, domain: "home.alice.flagship.services")
        mailbox.pending = [pending]
        mailbox.directory = [PodDirectoryEntry(
            serverDomain: "home.alice.flagship.services",
            identityPubKey: HexUtil.encode(boxStk().publicKey.rawRepresentation)
        )]
        let coord = makeCoordinator(mailbox)
        let verified = try await coord.fetchVerifiedRequests()
        try await coord.confirmAndRespond(verified[0])

        let reply = try XCTUnwrap(mailbox.lastPostedResponse)
        XCTAssertEqual(reply.purpose, "entitlement")

        // The `sealed` is the hex of the EntitlementBundle JSON carrier the
        // daemon's entitlementBundleStore parses. Decode + assert shape.
        let carrierBytes = try XCTUnwrap(HexUtil.decode(reply.sealed))
        let obj = try JSONSerialization.jsonObject(with: carrierBytes) as! [String: Any]
        let root = obj["rootEntitlement"] as! [String: Any]
        XCTAssertEqual(root["username"] as? String, "alice")
        XCTAssertEqual(root["podPubKey"] as? String, HexUtil.encode(boxStk().publicKey.rawRepresentation))
        XCTAssertEqual(root["podCanonical"] as? String, "home.alice.flagship.services")
        XCTAssertEqual(root["issuedAt"] as? Int64, 999)
        XCTAssertEqual((obj["rootEntitlementSig"] as! String).count, 128)
        XCTAssertTrue(obj["serviceEntitlement"] is NSNull)

        // The carrier's RootEntitlement must verify under the user's IRK
        // (the daemon checks this against the baked phone key).
        let cert = RootEntitlement(
            username: "alice",
            podPubKey: boxStk().publicKey.rawRepresentation,
            podCanonical: "home.alice.flagship.services",
            issuedAt: 999
        )
        let sig = try XCTUnwrap(HexUtil.decode(obj["rootEntitlementSig"] as! String))
        XCTAssertTrue(RootEntitlement.verify(cert, signature: sig, irkPub: phoneIrk().publicKey))
    }

    // MARK: - Slice D: RootEntitlement signs under the admin master root

    /// The admin master root fixture (distinct from the IRK), supplied via the
    /// coordinator's `orderKeyProvider`.
    private func adminRoot() -> Curve25519.Signing.PrivateKey {
        try! Curve25519.Signing.PrivateKey(rawRepresentation: Data(repeating: 0x2c, count: 32))
    }

    @MainActor
    private func makeCoordinatorWithAdminRoot(_ mailbox: MockMailbox) -> SecretRequestCoordinator {
        SecretRequestCoordinator(
            mailbox: mailbox,
            username: username,
            irkProvider: { self.phoneIrk() },
            orderKeyProvider: { self.adminRoot() },
            now: { 999 },
            nonceGen: { Data(repeating: 0xaa, count: 32) },
            serverKeys: pinnedKeys(),
            firstContactSecrets: InMemoryFirstContactSecrets(),
            studioSeen: StudioSeenStore(secrets: { InMemoryFirstContactSecrets() }),
            wildcardGrants: ServerWildcardGrantKeeper(defaults: UserDefaults(suiteName: "src-\(UUID().uuidString)")!)
        )
    }

    /// When an admin master root is held, the entitlement-request reply's
    /// RootEntitlement verifies under the ADMIN ROOT — and NOT under the IRK
    /// (a reburned admin-pinned box requires exactly this). Canonical bytes are
    /// identical to the IRK path; only the signing key differs.
    @MainActor
    func testEntitlementReplySignsUnderAdminRootWhenPresent() async throws {
        let mailbox = MockMailbox(username: username)
        let nonce = Data(repeating: 0x44, count: 32)
        let (pending, _) = makeBoxRequest(purpose: .entitlement, nonce: nonce, domain: "home.alice.flagship.services")
        mailbox.pending = [pending]
        mailbox.directory = [PodDirectoryEntry(
            serverDomain: "home.alice.flagship.services",
            identityPubKey: HexUtil.encode(boxStk().publicKey.rawRepresentation)
        )]
        let coord = makeCoordinatorWithAdminRoot(mailbox)
        let verified = try await coord.fetchVerifiedRequests()
        try await coord.confirmAndRespond(verified[0])

        let reply = try XCTUnwrap(mailbox.lastPostedResponse)
        XCTAssertEqual(reply.purpose, "entitlement")
        let carrierBytes = try XCTUnwrap(HexUtil.decode(reply.sealed))
        let obj = try JSONSerialization.jsonObject(with: carrierBytes) as! [String: Any]
        let cert = RootEntitlement(
            username: "alice",
            podPubKey: boxStk().publicKey.rawRepresentation,
            podCanonical: "home.alice.flagship.services",
            issuedAt: 999
        )
        let sig = try XCTUnwrap(HexUtil.decode(obj["rootEntitlementSig"] as! String))
        // Verifies under the admin root…
        XCTAssertTrue(RootEntitlement.verify(cert, signature: sig, irkPub: adminRoot().publicKey),
                      "entitlement must be signed under the admin master root when present")
        // …and NOT under the IRK (the box would reject an IRK-signed one).
        XCTAssertFalse(RootEntitlement.verify(cert, signature: sig, irkPub: phoneIrk().publicKey),
                       "an admin-root account must NOT fall back to IRK-signing the entitlement")
    }

    // MARK: - a start-up unlock is the credential's, not the coordinator's

    /// The old IRK-signed disk-key reply and auto-unlock lease are gone (Q01 P19): a start-up unlock answered here posts
    /// nothing and deposits nothing. `BootUnlockV3FlowTests` (shared package) covers the credential's own answer.
    @MainActor
    func testAStartUpUnlockIsRefusedHereAndNothingIsPosted() async throws {
        let mailbox = MockMailbox(username: username)
        let (pending, _) = makeBoxRequest(purpose: .unlockKey, nonce: Data(repeating: 0x33, count: 32), domain: "home.alice.flagship.services")
        mailbox.pending = [pending]
        mailbox.directory = [PodDirectoryEntry(
            serverDomain: "home.alice.flagship.services",
            identityPubKey: HexUtil.encode(boxStk().publicKey.rawRepresentation)
        )]
        let coord = makeCoordinator(mailbox)
        let verified = try await coord.fetchVerifiedRequests()
        XCTAssertEqual(verified.count, 1)
        XCTAssertNil(verified[0].unlockV3)
        do {
            try await coord.confirmAndRespond(verified[0])
            XCTFail("the coordinator answered a start-up unlock")
        } catch SecretRequestCoordinator.CoordinatorError.unlockUsesCredential {}
        do {
            try await coord.approvePendingUnlock(serverDomain: "home.alice.flagship.services", expectedStkPubHex: nil)
            XCTFail("the coordinator answered a start-up unlock")
        } catch SecretRequestCoordinator.CoordinatorError.unlockUsesCredential {}
        XCTAssertTrue(mailbox.postedResponses.isEmpty)
        XCTAssertTrue(mailbox.deposited.isEmpty)
        XCTAssertTrue(mailbox.entitlementDeposits.isEmpty)
    }

    /// The watch's Approve reaches the coordinator too, and is refused the same way until P21 gives the watch its own
    /// credential: nothing is signed with the delegate key and nothing reaches the boot relay.
    @MainActor
    func testWatchApproveOfAStartUpUnlockWaitsForTheWatchCredential() async throws {
        let (mailbox, coord, id) = try watchFixture()
        let responder = WatchApprovalResponder(delegateEnrolled: { true }, hasSessionKey: { true }, makeSource: { coord })
        let reply = await responder.respond(to: .init(requestId: id))
        XCTAssertFalse(reply.ok)
        XCTAssertTrue(mailbox.postedResponses.isEmpty)
    }

    // MARK: - revoke the old lease route

    @MainActor
    func testRevokeAutoUnlockLeaseBuildsOwnerBootAuth() async throws {
        let mailbox = MockMailbox(username: username)
        let coord = makeCoordinator(mailbox)
        try await coord.revokeAutoUnlockLease(serverDomain: "home.alice.flagship.services", leaseId: "deadbeefdeadbeef")
        XCTAssertEqual(mailbox.revoked.count, 1)
        let rev = try XCTUnwrap(mailbox.revoked.first)
        XCTAssertEqual(rev.request.serverDomain, "home.alice.flagship.services")
        XCTAssertEqual(rev.request.leaseId, "deadbeefdeadbeef")
        // The DELETE carries no body signature now — it's authorized by an
        // owner-IRK Flagship-Boot-v1 header bound to the exact path.
        try assertOwnerBootAuth(
            rev.bootAuth,
            serverDomain: "home.alice.flagship.services",
            method: "DELETE",
            path: "/api/boot/lease/home.alice.flagship.services/deadbeefdeadbeef",
            irkPub: phoneIrk().publicKey
        )
    }

    /// Decode a `Flagship-Boot-v1 <b64url(json)>` header and assert it's an
    /// owner-role envelope bound to (serverDomain, method, path) whose
    /// signature verifies under the IRK — mirrors apps/boot/src/gate.ts.
    private func assertOwnerBootAuth(
        _ header: String,
        serverDomain: String,
        method: String,
        path: String,
        irkPub: Curve25519.Signing.PublicKey
    ) throws {
        let parts = header.split(separator: " ", maxSplits: 1).map(String.init)
        XCTAssertEqual(parts.first, "Flagship-Boot-v1")
        var b64 = try XCTUnwrap(parts.count == 2 ? parts[1] : nil)
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        while b64.count % 4 != 0 { b64 += "=" }
        let json = try XCTUnwrap(Data(base64Encoded: b64))
        let obj = try XCTUnwrap(try JSONSerialization.jsonObject(with: json) as? [String: Any])
        XCTAssertEqual(obj["role"] as? String, "owner")
        XCTAssertEqual(obj["method"] as? String, method)
        XCTAssertEqual(obj["path"] as? String, path)
        XCTAssertEqual(obj["serverDomain"] as? String, serverDomain)
        let pubHex = try XCTUnwrap(obj["pubKeyHex"] as? String)
        XCTAssertEqual(pubHex.lowercased(), HexUtil.encode(irkPub.rawRepresentation))
        let nonceHex = try XCTUnwrap(obj["nonceHex"] as? String)
        let issuedAt = try XCTUnwrap((obj["issuedAt"] as? NSNumber)?.int64Value)
        let sigHex = try XCTUnwrap(obj["signatureHex"] as? String)
        let canon = BootAuth.canonicalBytes(
            role: "owner", serverDomain: serverDomain, method: method, path: path,
            pubKeyHex: pubHex, nonceHex: nonceHex, issuedAt: issuedAt
        )
        XCTAssertTrue(irkPub.isValidSignature(try XCTUnwrap(HexUtil.decode(sigHex)), for: canon))
    }

    // MARK: - mailbox auth shape

    @MainActor
    func testMailboxAuthIsIrkSigned() async throws {
        let mailbox = MockMailbox(username: username)
        mailbox.directory = []
        let coord = makeCoordinator(mailbox)
        _ = try await coord.fetchVerifiedRequests()
        let auth = try XCTUnwrap(mailbox.lastPostedAuth)
        XCTAssertEqual(auth.auth.username, "alice")
        XCTAssertEqual(auth.auth.phoneIrkPub, HexUtil.encode(phoneIrk().publicKey.rawRepresentation))
        XCTAssertEqual(auth.auth.nonce.count, 64)   // 32 bytes hex
        XCTAssertEqual(auth.authSignature.count, 128)
        // Verify the auth signature re-verifies (proves it's IRK-signed
        // over the exact canonical bytes).
        let claim = DeviceEndpointClaim(
            username: auth.auth.username,
            endpointLabel: auth.auth.endpointLabel,
            phoneIrkPub: HexUtil.decode(auth.auth.phoneIrkPub)!,
            issuedAt: auth.auth.issuedAt,
            expiresAt: auth.auth.expiresAt,
            nonce: HexUtil.decode(auth.auth.nonce)!
        )
        let sig = HexUtil.decode(auth.authSignature)!
        XCTAssertTrue(DeviceEndpointClaim.verify(claim, signature: sig, irkPub: phoneIrk().publicKey))
    }

    // MARK: - Approve from the watch

    @MainActor
    private func watchFixture() throws -> (MockMailbox, SecretRequestCoordinator, String) {
        let mailbox = MockMailbox(username: username)
        let (pending, _) = makeBoxRequest(purpose: .unlockKey, nonce: Data(repeating: 0x44, count: 32), domain: "home.alice.flagship.services")
        mailbox.pending = [pending]
        mailbox.directory = [PodDirectoryEntry(
            serverDomain: "home.alice.flagship.services",
            identityPubKey: HexUtil.encode(boxStk().publicKey.rawRepresentation)
        )]
        let coord = SecretRequestCoordinator(
            mailbox: mailbox,
            username: username,
            irkProvider: { self.phoneIrk() },
            now: { 999 },
            nonceGen: { Data(repeating: 0xaa, count: 32) },
            serverKeys: pinnedKeys(),
            firstContactSecrets: InMemoryFirstContactSecrets(),
            studioSeen: StudioSeenStore(secrets: { InMemoryFirstContactSecrets() }),
            wildcardGrants: ServerWildcardGrantKeeper(defaults: UserDefaults(suiteName: "src-\(UUID().uuidString)")!)
        )
        return (mailbox, coord, pending.id)
    }

    @MainActor
    func testWatchApproveNeverPromptsAndNeverGuesses() async throws {
        let (mailbox, coord, id) = try watchFixture()
        func reply(enrolled: Bool, session: Bool, requestId: String = id) async -> WatchProtocol.ApproveReply {
            await WatchApprovalResponder(delegateEnrolled: { enrolled }, hasSessionKey: { session }, makeSource: { coord })
                .respond(to: .init(requestId: requestId))
        }
        let notEnrolled = await reply(enrolled: false, session: true)
        XCTAssertEqual(notEnrolled.errorMessage, WatchApprovalResponder.notEnrolled)
        let locked = await reply(enrolled: true, session: false)
        XCTAssertEqual(locked.errorMessage, WatchApprovalResponder.openAndUnlock)
        let stale = await reply(enrolled: true, session: true, requestId: "other.alice.flagship.services#00")
        XCTAssertEqual(stale.errorMessage, WatchApprovalResponder.gone)
        XCTAssertTrue(mailbox.postedResponses.isEmpty)
        let signedOut = await WatchApprovalResponder(delegateEnrolled: { true }, hasSessionKey: { true }, makeSource: { nil })
            .respond(to: .init(requestId: id))
        XCTAssertEqual(signedOut.errorMessage, WatchApprovalResponder.signedOut)
    }

    /// Before the session's first Face ID the watch is told precisely what to
    /// do, and the phone learns the watch is waiting, without relaying, signing
    /// or prompting anything.
    @MainActor
    func testWatchApproveBeforeTheFirstFaceIdSaysWhatToDo() async throws {
        let (mailbox, coord, id) = try watchFixture()
        var waiting: [String] = []
        var sourcesMade = 0
        func reply(enrolled: Bool = true, inFront: Bool) async -> WatchProtocol.ApproveReply {
            await WatchApprovalResponder(
                delegateEnrolled: { enrolled },
                hasSessionKey: { false },
                appInForeground: { inFront },
                onNeedsUnlock: { waiting.append($0) },
                makeSource: { sourcesMade += 1; return coord }
            ).respond(to: .init(requestId: id))
        }
        let open = await reply(inFront: true)
        XCTAssertFalse(open.ok)
        XCTAssertEqual(open.errorMessage, WatchApprovalResponder.unlockOnce)
        let away = await reply(inFront: false)
        XCTAssertEqual(away.errorMessage, WatchApprovalResponder.openAndUnlock)
        XCTAssertEqual(waiting, [id, id])
        let off = await reply(enrolled: false, inFront: true)
        XCTAssertEqual(off.errorMessage, WatchApprovalResponder.notEnrolled)
        XCTAssertEqual(waiting.count, 2, "Quick approve off: nothing for the app to unlock")
        XCTAssertEqual(sourcesMade, 0, "no relay call without the session key")
        XCTAssertTrue(mailbox.postedResponses.isEmpty)
    }

    @MainActor
    func testWatchWaitingPromptAsksOnlyInFrontUnlockedAndKeyless() {
        var clock = Date(timeIntervalSince1970: 1_000)
        let prompt = WatchApprovalPrompt(now: { clock })
        XCTAssertFalse(prompt.shouldAsk(inFront: true, appUnlocked: true, hasSessionKey: false))
        prompt.watchIsWaiting(serverFqdn: "home.alice.flagship.services")
        XCTAssertEqual(prompt.current?.serverFqdn, "home.alice.flagship.services")
        XCTAssertTrue(prompt.shouldAsk(inFront: true, appUnlocked: true, hasSessionKey: false))
        XCTAssertFalse(prompt.shouldAsk(inFront: false, appUnlocked: true, hasSessionKey: false), "never from the background")
        XCTAssertFalse(prompt.shouldAsk(inFront: true, appUnlocked: false, hasSessionKey: false), "the lock screen says it instead")
        XCTAssertFalse(prompt.shouldAsk(inFront: true, appUnlocked: true, hasSessionKey: true), "already unlocked once")
        clock = clock.addingTimeInterval(WatchApprovalPrompt.lifetime)
        XCTAssertNil(prompt.current, "an old ask expires with the boot request")
        XCTAssertFalse(prompt.shouldAsk(inFront: true, appUnlocked: true, hasSessionKey: false))
        prompt.watchIsWaiting(serverFqdn: "")
        XCTAssertNotNil(prompt.current)
        XCTAssertNil(prompt.current?.serverFqdn)
        prompt.clear()
        XCTAssertNil(prompt.current)
        XCTAssertTrue(WatchApprovalPrompt.message(serverName: "Home").contains("Home's start-up"))
        XCTAssertTrue(WatchApprovalPrompt.message(serverName: nil).contains("a server's start-up"))
    }
}
