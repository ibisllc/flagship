import XCTest
@testable import FlagshipCore
@testable import FlagshipUI
@testable import FlagshipAPI

/// Lock and power: a `server.power` command v1 sent straight to the box (Q01 P31).
@MainActor
final class LockPowerViewModelTests: XCTestCase {
    private let server = "home.alice.flagship.services"

    func testPowerOffSendsAPowerCommandToTheBox() async throws {
        let commander = MockBoxCommander()
        let vm = LockPowerViewModel(commander: commander, serverDomain: server)
        await vm.run(mode: .off)

        XCTAssertEqual(vm.phase, .sent(.off))
        let sent = try XCTUnwrap(commander.sent.first)
        XCTAssertEqual(commander.sent.count, 1)
        XCTAssertEqual(sent.op, "server.power")
        XCTAssertEqual(sent.serverDomain, server)
        XCTAssertEqual(sent.payload["action"], "power-off")
        XCTAssertEqual(sent.delivery, .box, "a power order only makes sense now: never kept for later")
        XCTAssertEqual(vm.summary, "The server is powering off.")
    }

    func testRestartMode() async {
        let commander = MockBoxCommander()
        let vm = LockPowerViewModel(commander: commander, serverDomain: server)
        await vm.run(mode: .restart)
        XCTAssertEqual(vm.phase, .sent(.restart))
        XCTAssertEqual(commander.sent[0].payload["action"], "restart")
        XCTAssertEqual(vm.summary, "The server is restarting.")
    }

    func testRefusalSurfacesWithTheBoxSentence() async {
        let commander = MockBoxCommander()
        commander.nextError = BoxCommandRefusal(code: "auth-state-stale", status: 409)
        let vm = LockPowerViewModel(commander: commander, serverDomain: server)
        await vm.run(mode: .off)
        XCTAssertEqual(vm.phase, .failed("The server is waiting for the latest account state. Try again in a minute."))
        XCTAssertEqual(vm.summary, "The power command didn't reach the server.")
    }

    func testADeviceWithoutThePermissionSendsNothing() async {
        let commander = MockBoxCommander()
        commander.allowed = false
        let vm = LockPowerViewModel(commander: commander, serverDomain: server)
        await vm.run(mode: .restart)
        XCTAssertEqual(vm.phase, .failed("This device isn't allowed to do that. Ask an admin device."))
        XCTAssertTrue(commander.sent.isEmpty)
    }

    func testAConnectionFailureSurfaces() async {
        let commander = MockBoxCommander()
        commander.nextError = URLError(.notConnectedToInternet)
        let vm = LockPowerViewModel(commander: commander, serverDomain: server)
        await vm.run(mode: .off)
        if case .failed = vm.phase {} else { XCTFail("expected failed, got \(vm.phase)") }
    }
}
