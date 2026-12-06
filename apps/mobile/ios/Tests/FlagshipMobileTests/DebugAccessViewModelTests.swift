import XCTest
import CryptoKit
@testable import FlagshipCore
@testable import FlagshipUI
@testable import FlagshipAPI

/// The server page's "Debug access" (docs/recipe-delivery-and-remote-install.md).
@MainActor
final class DebugAccessViewModelTests: XCTestCase {
    private let domain = "home.bright-maple.flagship.services"
    private let key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINBKsjJ0K7SrOhNovUYV5ObQIkq3GgFrr4UgozLJd4c3"
    private let admin = try! Curve25519.Signing.PrivateKey(rawRepresentation: Data(repeating: 0x5a, count: 32))
    private var clock: Int64 = 1_760_000_000_000
    private var defaults: UserDefaults!

    override func setUp() {
        super.setUp()
        defaults = UserDefaults(suiteName: "debug-access-\(UUID().uuidString)")
    }

    /// The mock box applies a grant or revoke to its debug state, as the box's executor does.
    private func world() -> (MockBoxCommander, MockScreensClient) {
        let screens = MockScreensClient()
        screens.simulatedLatency = 0
        let commander = MockBoxCommander()
        commander.handler = { [unowned self] req in
            func view(_ c: DebugAccessChange) -> JSONValue? {
                (try? JSONEncoder().encode(c.debugAccess)).flatMap { try? JSONSerialization.jsonObject(with: $0) }.flatMap { JSONValue(any: $0) }
            }
            do {
                switch req.op {
                case "debug.grant":
                    let c = try await screens.applyDebugGrant(sshPublicKey: req.payload["sshPublicKey"]?.string ?? "",
                                                              endsAt: req.payload["endsAt"]?.safeInt ?? 0, now: self.clock)
                    return ["change": .string(c.change), "debugAccess": view(c) ?? .null]
                default:
                    let c = try await screens.applyDebugRevoke(now: self.clock)
                    return ["change": .string(c.change), "debugAccess": view(c) ?? .null]
                }
            } catch { throw BoxCommandRefusal.from(error) }
        }
        return (commander, screens)
    }

    /// Prompts asked before a grant was signed.
    private var grantPrompts: [String] = []

    private func vm(_ commander: MockBoxCommander, canManage: Bool? = true, domain: String? = nil) -> DebugAccessViewModel {
        DebugAccessViewModel(
            serverDomain: domain ?? self.domain,
            view: nil,
            commander: commander,
            canManage: canManage,
            confirmGrant: { [unowned self] reason in await MainActor.run { self.grantPrompts.append(reason) } },
            now: { [unowned self] in self.clock },
            defaults: defaults
        )
    }

    func test_turnOnSendsAGrantCommandAndShowsTheBanner() async throws {
        let (commander, _) = world()
        let m = vm(commander)
        m.keyText = "\(key) harry@laptop"
        m.duration = .oneHour
        await m.turnOn()
        XCTAssertNil(m.error)
        XCTAssertTrue(m.isOn)
        XCTAssertEqual(m.view.expiresAt, clock + DebugAccess.hourMs)
        XCTAssertEqual(m.view.keyFingerprint, DebugAccess.fingerprint(key))
        XCTAssertEqual(m.bannerText, DebugAccessViewModel.banner(expiresAt: clock + DebugAccess.hourMs))
        XCTAssertTrue(m.bannerText!.hasPrefix("Debug access is on until "))

        let sent = try XCTUnwrap(commander.sent.last)
        XCTAssertEqual(sent.op, "debug.grant")
        XCTAssertEqual(sent.serverDomain, domain)
        XCTAssertEqual(sent.payload["sshPublicKey"]?.string, key, "the key line is normalised: no comment")
        XCTAssertEqual(sent.payload["endsAt"]?.safeInt, clock + DebugAccess.hourMs)
        XCTAssertEqual(sent.delivery, .box)
        // The key is remembered for Renew on this device.
        XCTAssertEqual(vm(commander).keyText, key)
    }

    func test_renewThenTurnOff() async throws {
        let (commander, _) = world()
        let m = vm(commander)
        m.keyText = key
        await m.turnOn()
        clock += 60_000
        m.duration = .sevenDays
        await m.turnOn()
        XCTAssertEqual(m.view.expiresAt, clock + DebugAccess.maxMs)
        // One fresh biometric per grant (turn on, then renew); turning off asks none.
        XCTAssertEqual(grantPrompts, ["Turn on debug access", "Renew debug access"])
        await m.turnOff()
        XCTAssertEqual(grantPrompts.count, 2)
        XCTAssertNil(m.error)
        XCTAssertFalse(m.isOn)
        XCTAssertNil(m.bannerText)
        XCTAssertEqual(m.notice, "Debug access is off.")
        let revoke = try XCTUnwrap(commander.sent.last)
        XCTAssertEqual(revoke.op, "debug.revoke")
        XCTAssertEqual(revoke.payload["grantId"]?.string?.count, 32, "an id for the audit")
    }

    func test_refusesWithoutAKeyBeforeSigning() async {
        let (commander, _) = world()
        let m = vm(commander)
        await m.turnOn()
        XCTAssertEqual(m.error, "Debug access needs an SSH public key.")
        m.keyText = "not a key"
        await m.turnOn()
        XCTAssertEqual(m.error, "That isn't an SSH public key this server can use.")
        XCTAssertTrue(commander.sent.isEmpty)
        XCTAssertTrue(grantPrompts.isEmpty, "A bad key is refused before Face ID.")
    }

    func test_showsTheBoxSentence() async {
        let (commander, _) = world()
        commander.nextError = BoxCommandRefusal(code: "debug-refused", status: 400, detail: "debug access can be on for at most 7 days at a time")
        let m = vm(commander)
        m.keyText = key
        await m.turnOn()
        XCTAssertEqual(m.error, "Debug access can be on for at most 7 days at a time.")
    }

    func test_aDeviceWithoutThePermissionIsToldSo() async {
        let (commander, _) = world()
        commander.allowed = false
        let m = vm(commander, canManage: nil)
        XCTAssertFalse(m.canManage, "the card reads the credential's permission")
        m.keyText = key
        await m.turnOn()
        await m.turnOff()
        XCTAssertTrue(commander.sent.isEmpty)
        XCTAssertTrue(grantPrompts.isEmpty, "No prompt on a device that can't change it.")
        XCTAssertEqual(DebugAccessViewModel.adminOnly, "Only an admin device can turn debug access on or off.")
    }

    func test_theBoxRefusingThePermissionReadsAsAdminOnly() async {
        let (commander, _) = world()
        commander.nextError = BoxCommandRefusal(code: "permission-denied", status: 403)
        let m = vm(commander)
        m.keyText = key
        await m.turnOn()
        XCTAssertEqual(m.error, DebugAccessViewModel.adminOnly)
    }

    func test_anEndedGrantIsOff() {
        let m = vm(MockBoxCommander())
        m.adopt(DebugAccessView(on: true, expiresAt: clock - 1, keyFingerprint: "SHA256:x", grantedBy: "admin"))
        XCTAssertFalse(m.isOn)
        XCTAssertNil(m.bannerText)
    }

    func test_activityLabels() {
        let title = { (kind: String) in BoxEventLabels.title(BoxActivityEntry(ts: 1, action: kind, kind: kind, ok: true)) }
        XCTAssertEqual(title("server.debug-access.granted"), "Debug access turned on")
        XCTAssertEqual(title("server.debug-access.renewed"), "Debug access renewed")
        XCTAssertEqual(title("server.debug-access.expired"), "Debug access ended")
        XCTAssertEqual(title("server.debug-access.revoked"), "Debug access turned off")
    }
}
