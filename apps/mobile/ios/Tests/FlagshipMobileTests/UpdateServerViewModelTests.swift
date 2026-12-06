import XCTest
@testable import FlagshipCore
@testable import FlagshipUI
@testable import FlagshipAPI

/// "Update this server": a `server.update` command v1 naming the release, the running one and the manifest digest
/// the box listed (Q01 P31).
@MainActor
final class UpdateServerViewModelTests: XCTestCase {
    private let server = "home.alice.flagship.services"
    /// The mock box's list: running, newer and older releases, each with its manifest digest.
    private let current = "9f2c1ab3de4567890abcdef1234567890abcdef1"
    private let target = "4b1e0c9d8f7a6b5c4d3e2f1a0b9c8d7e6f5a4b3c"
    private let targetDigest = String(repeating: "4b", count: 32)

    private let store = PendingUpdateStore(defaults: UserDefaults(suiteName: "update-vm-\(UUID().uuidString)")!)

    private func vm(commander: MockBoxCommander, currentCommit: String?, serverFqdn: String? = nil, now: Int64 = 1700) -> UpdateServerViewModel {
        let screens = MockScreensClient()
        screens.simulatedLatency = 0
        commander.now = { now }
        return UpdateServerViewModel(
            serverFqdn: serverFqdn ?? server,
            currentCommit: currentCommit,
            mailbox: MockSecretMailboxClient(),
            screens: screens,
            commander: commander,
            now: { now },
            pendingStore: store
        )
    }

    // MARK: - Gating

    func testCannotUpdateWithoutBoxReportedCommit() async {
        let c = MockBoxCommander()
        let m = vm(commander: c, currentCommit: nil)
        XCTAssertFalse(m.canUpdate)
        await m.update(targetCommit: target)
        if case .failed = m.phase {} else { XCTFail("expected failed, got \(m.phase)") }
        XCTAssertTrue(c.sent.isEmpty, "must never sign without a box-reported fromCommit")
    }

    func testRejectsMalformedTargetWithoutSigning() async {
        let c = MockBoxCommander()
        let m = vm(commander: c, currentCommit: current)
        await m.update(targetCommit: "deadbeef")
        if case .failed = m.phase {} else { XCTFail("expected failed") }
        XCTAssertTrue(c.sent.isEmpty)
    }

    func testRejectsTargetEqualToCurrent() async {
        let c = MockBoxCommander()
        let m = vm(commander: c, currentCommit: current)
        XCTAssertFalse(m.canOrder(current))
        await m.update(targetCommit: current)
        if case .failed = m.phase {} else { XCTFail("expected failed") }
        XCTAssertTrue(c.sent.isEmpty)
    }

    func testAReleaseTheBoxDidNotListIsNotOrdered() async {
        let c = MockBoxCommander()
        let m = vm(commander: c, currentCommit: current)
        let ok = await m.update(targetCommit: String(repeating: "d", count: 40))
        XCTAssertFalse(ok)
        XCTAssertEqual(m.failureMessage, "This server didn't list that release. Update the release list and try again.")
        XCTAssertTrue(c.sent.isEmpty)
    }

    func testADeviceWithoutThePermissionSignsNothing() async {
        let c = MockBoxCommander()
        c.allowed = false
        let m = vm(commander: c, currentCommit: current)
        let ok = await m.update(targetCommit: target)
        XCTAssertFalse(ok)
        XCTAssertEqual(m.failureMessage, "This device isn't allowed to do that. Ask an admin device.")
        XCTAssertTrue(c.sent.isEmpty)
    }

    // MARK: - The command

    func testUpdateSendsTheCommandWithTheListedManifest() async throws {
        let c = MockBoxCommander()
        let m = vm(commander: c, currentCommit: current)
        let ok = await m.update(targetCommit: target.uppercased()) // input normalizes
        XCTAssertTrue(ok)
        XCTAssertEqual(m.phase, .done)
        let sent = try XCTUnwrap(c.sent.first)
        XCTAssertEqual(c.sent.count, 1)
        XCTAssertEqual(sent.op, "server.update")
        XCTAssertEqual(sent.serverDomain, server)
        XCTAssertEqual(sent.payload["release"]?.string, target)
        XCTAssertEqual(sent.payload["from"]?.string, current, "from is the BOX-reported truth")
        XCTAssertEqual(sent.payload["endorsementDigest"]?.string, targetDigest)
        XCTAssertEqual(sent.delivery, .boxThenLane, "an update may wait for an offline box")
    }

    func testRefusalSurfaces() async {
        let c = MockBoxCommander()
        c.nextError = BoxCommandRefusal(code: "op-expired", status: 400)
        let m = vm(commander: c, currentCommit: current)
        let ok = await m.update(targetCommit: target)
        XCTAssertFalse(ok)
        XCTAssertEqual(m.failureMessage, "This request is too old. Try again.")
    }

    // MARK: - Display helpers

    func testRunningShortAndTargetProblemCopy() {
        let m = vm(commander: MockBoxCommander(), currentCommit: current)
        XCTAssertEqual(m.runningShort, "9f2c1ab3")
        XCTAssertNil(m.targetProblem(""))
        XCTAssertNotNil(m.targetProblem("nothex"))
        XCTAssertNotNil(m.targetProblem(current))
        XCTAssertNil(m.targetProblem(target))
        XCTAssertTrue(m.canOrder(" \(target) "))
    }

    // MARK: - Pending order

    func testSuccessfulSendRemembersPendingOrder() async {
        let m = vm(commander: MockBoxCommander(), currentCommit: current)
        XCTAssertNil(store.load(serverFqdn: server))
        let ok = await m.update(targetCommit: target.uppercased(), targetTag: "v1.4.0")
        XCTAssertTrue(ok)
        XCTAssertEqual(
            store.load(serverFqdn: server),
            PendingUpdateOrder(targetCommit: target, targetTag: "v1.4.0", fromCommit: current, orderedAt: 1700)
        )
        XCTAssertEqual(store.load(serverFqdn: server.uppercased())?.targetCommit, target)
    }

    func testFailedSendStoresNothing() async {
        let c = MockBoxCommander()
        c.nextError = BoxCommandRefusal(code: "permission-denied", status: 403)
        let m = vm(commander: c, currentCommit: current)
        await m.update(targetCommit: target)
        XCTAssertNil(store.load(serverFqdn: server))
    }

    func testRejectedTargetStoresNothing() async {
        let m = vm(commander: MockBoxCommander(), currentCommit: current)
        await m.update(targetCommit: current)
        XCTAssertNil(store.load(serverFqdn: server))
    }

    func testResendReplacesPendingOrderAndForgetClears() async {
        let c = MockBoxCommander()
        let old = PendingUpdateOrder(targetCommit: target, targetTag: "v1.4.0", fromCommit: current, orderedAt: 10)
        store.save(old, serverFqdn: server)
        let m = vm(commander: c, currentCommit: current, now: 5_000_000)
        let ok = await m.resend(old)
        XCTAssertTrue(ok)
        XCTAssertEqual(c.sent.count, 1)
        XCTAssertEqual(c.sent[0].payload["release"]?.string, target)
        XCTAssertEqual(store.load(serverFqdn: server)?.orderedAt, 5_000_000)
        XCTAssertEqual(store.load(serverFqdn: server)?.targetTag, "v1.4.0")
        m.forgetPending()
        XCTAssertNil(store.load(serverFqdn: server))
    }

    func testPendingOrderIsPerServer() async {
        let other = "work.alice.flagship.services"
        let m = vm(commander: MockBoxCommander(), currentCommit: current)
        await m.update(targetCommit: target)
        XCTAssertNotNil(store.load(serverFqdn: server))
        XCTAssertNil(store.load(serverFqdn: other))
        vm(commander: MockBoxCommander(), currentCommit: current, serverFqdn: other).forgetPending()
        XCTAssertNotNil(store.load(serverFqdn: server), "forgetting one server leaves the other's order")
    }
}
