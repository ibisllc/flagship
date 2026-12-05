import XCTest
@testable import Flagship
@testable import FlagshipCore
@testable import FlagshipUI

/// Q01 P07: Add a device (this phone as the admin D) and Join (this phone as the new device S) through their view
/// models, over an in-memory QR pipe v3 relay and an in-memory `.com`.
@MainActor
final class EnrolV3ViewModelTests: XCTestCase {
    private func waitFor(_ what: String, timeout: TimeInterval = 10, _ cond: () -> Bool) async throws {
        let end = Date().addingTimeInterval(timeout)
        while !cond() {
            if Date() > end { XCTFail("timed out waiting for \(what)"); throw CancellationError() }
            try await Task.sleep(nanoseconds: 20_000_000)
        }
    }

    func test_addDeviceWithoutAnAdminCredentialSendsYouToAnAdminDevice() async {
        let vm = AddDeviceViewModel(session: { nil })
        await vm.start()
        guard case .unavailable(let msg) = vm.phase else { return XCTFail("expected unavailable, got \(vm.phase)") }
        XCTAssertTrue(msg.contains("Only an admin phone"), msg)
    }

    func test_joinRefusesALinkThatIsNotAPairingCode() async {
        let vm = JoinAccountViewModel(open: { _, _ in throw QrPipeError("session-closed") }, receiptKeys: { [] })
        await vm.connect(joinUrl: "https://flagshipserver.com/join?sid=abc&pk=def")
        guard case .failed(let msg) = vm.phase else { return XCTFail("expected failed, got \(vm.phase)") }
        XCTAssertTrue(msg.contains("isn't a Flagship pairing code"), msg)
    }

    func test_anAdminPhoneAddsAPhoneThroughBothScreens() async throws {
        let now = QrPipeV3.nowMs()
        let admin = try SoftwareCredentialSecrets.generate(kind: "phone")
        let rec = try admin.record(kind: "phone", custody: .hardwareWrapped, createdAt: now - 60_000)
        let g = try MemoryAuthStateCom.genesis(admin: admin, record: rec, permissions: ["admin", "order:apps", "use:apps", "wallet"], issuedAt: now - 30_000)
        let com = try MemoryAuthStateCom(genesis: g, now: QrPipeV3.nowMs)
        let gs = try AuthState.verifyHop(nil, g, now: now)
        let chain = CredentialChainRecord(accountId: gs.body["accountId"]!.string!, credId: rec.credIdHex, record: rec.canonicalJson,
                                          genesisHash: gs.stateHash, hops: [try CanonicalJson.canonicalJson(g)], receipt: nil, enrolSecrets: nil, username: nil)
        let session = try CredentialSession(chain: chain, now: now)
        let umk = Array(repeating: UInt8(7), count: 32), srk = Array(repeating: UInt8(9), count: 32)
        let (d, s) = await MemoryQrRelayV3.pair()

        let adder = AddDeviceViewModel(
            open: { _, _ in d }, client: com.client(), session: { session }, signer: { admin },
            secretsFor: { _, kind, perms in
                var out: [String: [UInt8]] = [:]
                for n in EnrolmentV3.secretsAllowed(kind: kind, permissions: perms) {
                    out[n] = n == "umk" ? umk : n == "srk" ? srk : n == "wallet" ? AddDeviceViewModel.walletKey(umk: umk) : try EnrolmentV3.deriveSubRoot(srk: srk, name: n)
                }
                return out
            },
            persist: { _ in })
        var kept: EnrolJoinV3.Joined?
        let joiner = JoinAccountViewModel(open: { _, _ in s }, client: com.client(), receiptKeys: { [] },
                                          keep: { joined, _ in kept = joined; return "harbour" })

        await adder.start()
        try await waitFor("the code") { if case .waitingForDevice = adder.phase { return true }; return false }
        guard case .waitingForDevice(let url) = adder.phase else { return }
        let joining = Task { await joiner.connect(joinUrl: url) }
        try await waitFor("the joiner's code") { if case .confirmCode = joiner.phase { return true }; return false }
        guard case .confirmCode(let code) = joiner.phase else { return }
        try joiner.answerCode(matches: true, name: "Harbour iPad")
        try await waitFor("the review") { if case .review(_, true) = adder.phase { return true }; return false }
        guard case .review(let req, _) = adder.phase else { return }
        XCTAssertEqual(req.sas, code, "both screens show the same code")
        XCTAssertEqual(req.label, "Harbour iPad")
        XCTAssertEqual(req.kind, "phone")
        adder.approve()
        XCTAssertNotEqual(adder.phase, .approving, "Approve waits for the codes to be confirmed")
        adder.codesMatch = true
        XCTAssertFalse(adder.kept.contains("admin"), "a new phone starts at member level")
        XCTAssertFalse(adder.makeAdmin)
        XCTAssertTrue(req.offersAdmin)
        adder.approve()
        await joining.value
        try await waitFor("added") { if case .added = adder.phase { return true }; return false }
        guard case .joined(let account, let isAdmin) = joiner.phase else { return XCTFail("expected joined, got \(joiner.phase)") }
        XCTAssertEqual(account, "harbour")
        XCTAssertFalse(isAdmin)
        XCTAssertNil(kept?.secrets["umk"], "only an admin phone gets the UMK")
        XCTAssertEqual(kept?.permissions.contains("order:apps"), true)
        XCTAssertEqual(com.entries.count, 2)
    }
}
