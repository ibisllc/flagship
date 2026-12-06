import XCTest
import CryptoKit
@testable import FlagshipAPI
@testable import FlagshipUI
@testable import FlagshipCore

/// The owner's server order (docs/server-order.md): one order state in
/// `AppState` that Home and server detail both read.
@MainActor
final class ServerOrderTests: XCTestCase {
    private let stkA = String(repeating: "a1", count: 32)
    private let stkB = String(repeating: "b2", count: 32)
    private let stkC = String(repeating: "c3", count: 32)

    private func pod(_ id: String, _ stk: String, registeredAt: Int64, status: PodInfo.Status = .online) -> PodInfo {
        PodInfo(podId: id, name: id, fqdn: "\(id).harry.flagship.services", status: status,
                registeredAt: registeredAt, identityPubKeyHex: stk)
    }

    private func state() -> AppState {
        let s = AppState()
        s.completeOnboarding(username: "harry", pods: [
            pod("home3", stkA, registeredAt: 100),
            pod("leticia", stkB, registeredAt: 200),
            pod("work", stkC, registeredAt: 300),
        ])
        return s
    }

    private func saver(_ app: AppState, _ commander: any BoxCommanding) -> ServerOrderSaver {
        ServerOrderSaver(app: app, commander: commander, now: { 1_760_000_000_000 })
    }

    private func homeOrder(_ app: AppState) -> [String] { app.pods.map(\.podId) }

    /// A device whose credential lacks the permission never gets a command signed: the list goes back and the owner
    /// reads why.
    func testADeviceWithoutThePermissionDoesNotSignTheOrder() async throws {
        let app = state()
        let commander = MockBoxCommander()
        commander.allowed = false
        let outcome = await saver(app, commander).makeLeader(podId: "work")
        XCTAssertEqual(outcome, .failed(AdminOrderGate.server))
        XCTAssertTrue(commander.sent.isEmpty)
        XCTAssertEqual(homeOrder(app), ["home3", "leticia", "work"])
    }

    // MARK: - Make leader from server detail, then Home

    func testMakeLeaderFromServerDetailPutsTheServerFirstOnHome() async throws {
        let app = state()
        XCTAssertEqual(homeOrder(app), ["home3", "leticia", "work"])
        XCTAssertEqual(app.leaderPodId, "home3")
        let commander = MockBoxCommander()

        // Server detail's "Make leader" on `work`.
        let outcome = await saver(app, commander).makeLeader(podId: "work")

        XCTAssertEqual(outcome, .saved)
        // Back on Home: same AppState, already first with the Leader badge.
        XCTAssertEqual(homeOrder(app), ["work", "home3", "leticia"])
        XCTAssertEqual(app.leaderPodId, "work")
        XCTAssertEqual(app.currentPodId, "work")
        // Only the leader is labelled; the rest read their place from position.
        XCTAssertEqual(HomeScreen.leaderLabel(pods: app.pods), .init(podId: "work", standingInFor: nil))
        // One `server.order` command naming the servers, put in the lane for every box of the account.
        let sent = try XCTUnwrap(commander.sent.first)
        XCTAssertEqual(commander.sent.count, 1)
        XCTAssertEqual(sent.op, "server.order")
        XCTAssertNil(sent.serverDomain, "an order is the account's, not one server's")
        XCTAssertEqual(sent.delivery, .lane)
        XCTAssertEqual(sent.payload["order"], [.string(stkC), .string(stkA), .string(stkB)])
        XCTAssertFalse(app.isSavingServerOrder)
    }

    func testAFailedSendPutsHomeBack() async {
        let app = state()
        let commander = MockBoxCommander()
        commander.nextError = ScreensClientError.http(status: 500, message: "boom")
        let outcome = await saver(app, commander).makeLeader(podId: "work")
        guard case .failed = outcome else { return XCTFail("expected failure, got \(outcome)") }
        XCTAssertEqual(homeOrder(app), ["home3", "leticia", "work"])
        XCTAssertEqual(app.leaderPodId, "home3")
        XCTAssertEqual(app.currentPodId, "home3")
        XCTAssertFalse(app.isSavingServerOrder)
    }

    func testACancelledPromptPutsHomeBackAndSendsNothing() async {
        let app = state()
        let commander = MockBoxCommander()
        commander.nextError = CancellationError()
        let outcome = await saver(app, commander).save(podIds: ["leticia", "work", "home3"])
        guard case .failed = outcome else { return XCTFail("expected failure") }
        XCTAssertEqual(homeOrder(app), ["home3", "leticia", "work"])
        XCTAssertTrue(commander.sent.isEmpty)
    }

    func testANewerOrderElsewhereIsReportedAndRevertsLocally() async {
        let app = state()
        let commander = MockBoxCommander()
        commander.nextError = BoxCommandRefusal(code: "order-superseded", status: 409)
        let outcome = await saver(app, commander).makeLeader(podId: "leticia")
        XCTAssertEqual(outcome, .superseded)
        XCTAssertEqual(homeOrder(app), ["home3", "leticia", "work"])
    }

    func testAnOrderWhoseServersTheAccountDoesNotListYetIsNotSent() async {
        let app = state()
        let outcome = await saver(app, UnlistedServers()).makeLeader(podId: "work")
        XCTAssertEqual(outcome, .failed("This server isn't in the account yet. Try again in a minute."))
        XCTAssertEqual(homeOrder(app), ["home3", "leticia", "work"])
    }

    /// A commander whose head lists none of the pods (a server that has not joined yet).
    private struct UnlistedServers: BoxCommanding {
        func gate(op: String, serverDomain: String?, payload: [String: JSONValue]) -> BoxCommandGate { .ok }
        func servers() -> [AccountServerEntry] { [] }
        func send(_ request: BoxCommandRequest) async throws -> BoxCommandAnswer { throw BoxCommandRefusal(code: "unexpected") }
        func sign(_ request: BoxCommandRequest) async throws -> JSONValue { .null }
        func deliver(command: JSONValue, serverDomain: String) async throws -> BoxCommandAnswer { throw BoxCommandRefusal(code: "unexpected") }
    }

    func testADemoAccountReordersLocallyWithoutKeys() async {
        let demo = DemoServerBlock(fqdn: "demo.harry.flagship.services", status: "up")
        let app = AppState()
        app.completeOnboarding(username: "harry", pods: [
            PodInfo(podId: "a", name: "a", fqdn: "a.harry.flagship.services", status: .online, demoServer: demo, registeredAt: 1),
            PodInfo(podId: "b", name: "b", fqdn: "b.harry.flagship.services", status: .online, demoServer: demo, registeredAt: 2),
        ])
        XCTAssertTrue(app.isDemoAccount)
        let commander = MockBoxCommander()
        let outcome = await saver(app, commander).makeLeader(podId: "b")
        XCTAssertEqual(outcome, .local)
        XCTAssertEqual(homeOrder(app), ["b", "a"])
        XCTAssertTrue(app.holdsServerOrder("b"), "a demo leader is never left gray")
        XCTAssertTrue(commander.sent.isEmpty)
    }

    // MARK: - Acknowledgement

    func testTheLeaderIsUnconfirmedUntilItHoldsTheOrderOnScreen() async {
        let app = state()
        // Never ordered: boxes and apps both rank oldest first.
        XCTAssertTrue(app.holdsServerOrder("home3"))
        _ = await saver(app, MockBoxCommander()).makeLeader(podId: "work")
        XCTAssertFalse(app.holdsServerOrder("work"))
        // A stale heartbeat never moves the acknowledgement back.
        app.recordServerOrderAck(podId: "work", issuedAt: 1_760_000_000_000)
        app.recordServerOrderAck(podId: "work", issuedAt: 5)
        XCTAssertTrue(app.holdsServerOrder("work"))
        XCTAssertFalse(app.holdsServerOrder("home3"))
    }

    func testTheSavedOrderIsHandedToEveryServerThatIsUp() async throws {
        let app = state()
        app.upsertRegisteredPod(fqdn: "leticia.harry.flagship.services", name: "leticia",
                                registeredAt: 200, liveness: .unreachable, identityPubKeyHex: stkB)
        let commander = MockBoxCommander()
        let command: JSONValue = ["op": "server.order", "issuedAt": 42]
        await saver(app, commander).deliver(command, issuedAt: 42)
        XCTAssertEqual(Set(commander.delivered), ["home3.harry.flagship.services", "work.harry.flagship.services"],
                       "an offline box gets it from .com's lane")
        XCTAssertEqual(app.serverOrderAcks["work"], 42)
        XCTAssertEqual(app.serverOrderAcks["home3"], 42)
        XCTAssertNil(app.serverOrderAcks["leticia"])
    }

    func testABoxThatRefusesTheDeliveryIsNotAcknowledged() async throws {
        let app = state()
        let commander = MockBoxCommander()
        commander.nextDeliverError = BoxCommandRefusal(code: "auth-state-stale", status: 409)
        await saver(app, commander).deliver(["op": "server.order"], issuedAt: 42)
        XCTAssertEqual(app.serverOrderAcks.count, 2, "one box refused it, the other two took it")
    }

    func testTheReconcilerRecordsEachBoxsAcknowledgement() async {
        let app = AppState()
        app.completeOnboarding(username: "harry", pods: [])
        let dir = PodsDirectoryResponse(
            username: "harry",
            pods: [
                PodDirectoryEntry(serverDomain: "home3.harry.flagship.services", identityPubKey: stkA, lastReported: 1,
                                  registeredAt: 100, liveness: "live", orderIssuedAt: 7),
                PodDirectoryEntry(serverDomain: "leticia.harry.flagship.services", identityPubKey: stkB, lastReported: 1,
                                  registeredAt: 200, liveness: "live"),
            ]
        )
        let store = PendingServerStore(defaults: UserDefaults(suiteName: "ack-\(UUID().uuidString)")!)
        await PendingServerReconciler(app: app, store: store, fetchPods: { _ in dir }).reconcile()
        XCTAssertEqual(app.serverOrderAcks, [PodInfo.podId(forFqdn: "home3.harry.flagship.services"): 7])
    }

    func testOrderJsonDecodesTheAcknowledgement() throws {
        let json = #"{"serverDomain":"a.harry.flagship.services","identityPubKey":"aa","orderIssuedAt":1760000000000}"#
        let entry = try JSONDecoder().decode(PodDirectoryEntry.self, from: Data(json.utf8))
        XCTAssertEqual(entry.orderIssuedAt, 1_760_000_000_000)
    }

    // MARK: - Ranking and succession

    func testTheRolePassesDownWhileTheFirstIsDownAndComesBack() {
        let app = state()
        app.applyRemoteServerOrder(stks: [stkB, stkA, stkC], issuedAt: 10)
        XCTAssertEqual(homeOrder(app), ["leticia", "home3", "work"])
        XCTAssertEqual(app.leaderPodId, "leticia")

        app.upsertRegisteredPod(fqdn: "leticia.harry.flagship.services", name: "leticia",
                                registeredAt: 200, liveness: .unreachable, identityPubKeyHex: stkB)
        XCTAssertEqual(app.leaderPodId, "home3")
        XCTAssertEqual(app.currentPodId, "home3")
        XCTAssertEqual(HomeScreen.leaderLabel(pods: app.pods), .init(podId: "home3", standingInFor: "leticia"))

        app.upsertRegisteredPod(fqdn: "leticia.harry.flagship.services", name: "leticia",
                                registeredAt: 200, liveness: .live, identityPubKeyHex: stkB)
        XCTAssertEqual(app.leaderPodId, "leticia")
        XCTAssertEqual(app.currentPodId, "leticia")
    }

    func testANewServerRanksLastAndNeverSeizesTheLead() {
        let app = state()
        app.applyRemoteServerOrder(stks: [stkC], issuedAt: 10)
        XCTAssertEqual(homeOrder(app), ["work", "home3", "leticia"])
        app.addPod(pod("fresh", String(repeating: "d4", count: 32), registeredAt: 400))
        XCTAssertEqual(homeOrder(app), ["work", "home3", "leticia", "fresh"])
        XCTAssertEqual(app.leaderPodId, "work")
    }

    func testAStaleSnapshotNeverUndoesANewerOrderOrOneBeingSaved() {
        let app = state()
        app.applyRemoteServerOrder(stks: [stkC, stkA, stkB], issuedAt: 20)
        app.applyRemoteServerOrder(stks: [stkA, stkB, stkC], issuedAt: 10)
        XCTAssertEqual(app.leaderPodId, "work")
        app.beginServerOrderChange(podIds: ["leticia", "work", "home3"], issuedAt: 30)
        app.applyRemoteServerOrder(stks: [stkC, stkA, stkB], issuedAt: 40)
        XCTAssertEqual(homeOrder(app), ["leticia", "work", "home3"])
        app.finishServerOrderChange()
        app.applyRemoteServerOrder(stks: [stkC, stkA, stkB], issuedAt: 40)
        XCTAssertEqual(homeOrder(app), ["work", "home3", "leticia"])
    }

    func testTheReconcilerAppliesTheOrderFromPods() async {
        let app = AppState()
        app.completeOnboarding(username: "harry", pods: [])
        let dir = PodsDirectoryResponse(
            username: "harry",
            pods: [
                PodDirectoryEntry(serverDomain: "home3.harry.flagship.services", identityPubKey: stkA, lastReported: 1, registeredAt: 100, liveness: "live"),
                PodDirectoryEntry(serverDomain: "leticia.harry.flagship.services", identityPubKey: stkB, lastReported: 1, registeredAt: 200, liveness: "live"),
            ],
            serverOrder: ServerOrderWire(command: .init(accountId: "acc", issuedAt: 5, payload: .init(order: [stkB, stkA])))
        )
        let store = PendingServerStore(defaults: UserDefaults(suiteName: "order-\(UUID().uuidString)")!)
        // The ids are read from the phone's verified state; here a server's id is its key.
        await PendingServerReconciler(app: app, store: store, fetchPods: { _ in dir }, orderStks: { _, ids in ids }).reconcile()
        XCTAssertEqual(app.pods.map(\.name), ["leticia", "home3"])
        XCTAssertEqual(app.leaderPodId, app.pods.first?.podId)
    }

    // MARK: - Locked server list (docs/account-read-token.md)

    func testARefusedListWithNothingCachedIsLockedNotEmpty() {
        let app = AppState()
        app.completeOnboarding(username: "harry", pods: [])
        XCTAssertFalse(app.isServerListLocked)
        app.accountStatusPaused = true
        XCTAssertTrue(app.isServerListLocked)
        app.addPod(pod("home3", stkA, registeredAt: 1))
        XCTAssertFalse(app.isServerListLocked, "with servers on screen it's only paused")
    }

    func testADemoAccountIsNeverLocked() {
        let app = AppState()
        app.completeOnboarding(username: "demo", pods: [], demoServer: DemoServerBlock(fqdn: "demo.demo.flagship.services", status: "up"))
        app.accountStatusPaused = true
        XCTAssertFalse(app.isServerListLocked)
    }
}
