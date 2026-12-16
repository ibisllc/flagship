import XCTest
import FlagshipAPI
@testable import FlagshipCore

/// Spends through the private relay (docs/outbound-proxy.md "Failure handling"): the owner's own choice goes directly
/// when the relay fails, the trickle waits and backs off unless the plan is about to lapse, overage never goes
/// directly, and the Plan screen's privacy line follows.
@MainActor
final class VoucherWalletRelayTests: XCTestCase {
    let umk = [UInt8](repeating: 0x42, count: 32)
    let device: VoiciDeviceSigner = { _, _ in AccountDirectoryAuthorization(deviceId: "d1", signerPubHex: String(repeating: "a", count: 64), requestId: "r", issuedAt: 1, signatureHex: "s") }
    var clock: Int64 = 1_795_000_000_000
    let minute: Int64 = 60_000
    let day: Int64 = 86_400_000

    private func setUp(_ configure: (MockPaymentsComClient) -> Void = { _ in }) async -> (MockPaymentsComClient, VoucherWalletEngine) {
        let m = MockPaymentsComClient()
        m.now = { [unowned self] in self.clock }
        configure(m)
        let key = umk
        let e = VoucherWalletEngine(client: m, context: .init(username: "plucky-avocet", isAdmin: true, walletKey: { key }, device: device),
                                    defaults: UserDefaults(suiteName: UUID().uuidString)!)
        e.now = { [unowned self] in self.clock }
        e.random = { 0.5 }
        await e.refresh()
        await e.addTestVouchers(30)
        return (m, e)
    }

    func testSpendsGoThroughTheRelayAndTheLineNamesItsOperator() async {
        let (m, e) = await setUp()
        XCTAssertEqual(e.spendPrivacy, .thirdPartyRelay(operator: "Example Relay Co"))
        await e.choosePlan(.pro, delayStart: false)
        XCTAssertEqual(e.planState.plan, .pro)
        XCTAssertEqual(m.paths, [.relay(url: "https://relay.example.net/flagship")])
        XCTAssertEqual(e.spendPrivacy, .thirdPartyRelay(operator: "Example Relay Co"))
    }

    func testInterimRelayAndNoRelay() async {
        let (_, e) = await setUp { $0.ohttp.relays[0].interim = true }
        XCTAssertEqual(e.spendPrivacy, .interimRelay)
        let (m2, e2) = await setUp { $0.ohttp = .empty }
        XCTAssertEqual(e2.spendPrivacy, .noRelay)
        await e2.choosePlan(.pro, delayStart: false)
        XCTAssertEqual(m2.paths, [.direct(reason: "unconfigured")])
        XCTAssertEqual(e2.planState.plan, .pro)
        XCTAssertEqual(e2.spendPrivacy, .noRelay)
    }

    func testChoosingAPlanGoesDirectlyWhenTheRelayFails() async {
        let (m, e) = await setUp { $0.relayDown = true }
        await e.choosePlan(.pro, delayStart: false)
        XCTAssertEqual(e.planState.plan, .pro)
        XCTAssertEqual(m.paths, [.direct(reason: "relay-unreachable")])
        XCTAssertNil(e.lastError)
        XCTAssertEqual(e.spendPrivacy, .wentDirect)
        // The next relay success clears it.
        m.relayDown = false
        clock = e.nextSpendAt
        await e.refresh()
        await e.tick()
        XCTAssertEqual(m.paths.last, .relay(url: "https://relay.example.net/flagship"))
        XCTAssertEqual(e.spendPrivacy, .thirdPartyRelay(operator: "Example Relay Co"))
    }

    func testTheTrickleWaitsAndBacksOffThenGoesDirectBeforeTheGraceRunsOut() async {
        let (m, e) = await setUp()
        await e.choosePlan(.pro, delayStart: false)
        let paidUntil = e.planState.paidUntil
        m.relayDown = true
        clock = e.nextSpendAt
        await e.refresh()
        let balance = e.balance
        await e.tick()
        // Far from lapsing: skipped, not sent, no error.
        XCTAssertEqual(m.paths.count, 1)
        XCTAssertEqual(e.balance, balance)
        XCTAssertNil(e.lastError)
        XCTAssertEqual(e.relayFailures, 1)
        XCTAssertEqual(e.relayRetryAt, clock + 5 * minute)
        XCTAssertEqual(e.spendPrivacy, .relayWaiting)
        // Resting: not tried again, not counted again.
        clock += minute
        await e.tick()
        XCTAssertEqual(e.relayFailures, 1)
        // Retry time: tried, failed again, waits twice as long.
        clock += 4 * minute
        await e.tick()
        XCTAssertEqual(e.relayFailures, 2)
        XCTAssertEqual(e.relayRetryAt, clock + 10 * minute)
        XCTAssertEqual(e.planState.paidUntil, paidUntil)
        // Inside the grace, less than a day before the plan would lapse: it goes directly, marked.
        clock = paidUntil + 72 * 3_600_000 - day / 2
        await e.tick()
        XCTAssertEqual(m.paths.last, .direct(reason: "relay-unreachable"))
        XCTAssertGreaterThan(e.planState.paidUntil, paidUntil)
        XCTAssertEqual(e.spendPrivacy, .relayWaiting)
        // The relay is back: a success resets everything.
        m.relayDown = false
        clock = max(clock + 6 * 3_600_000, e.nextSpendAt)
        await e.refresh()
        e.relayRetryAt = 0
        await e.tick()
        if case .relay? = m.paths.last {} else { XCTFail("expected a relay spend, got \(String(describing: m.paths.last))") }
        XCTAssertEqual(e.relayFailures, 0)
        XCTAssertEqual(e.spendPrivacy, .thirdPartyRelay(operator: "Example Relay Co"))
    }

    func testOverageNeverGoesDirect() async {
        let (m, e) = await setUp()
        await e.choosePlan(.pro, delayStart: false)
        m.relayDown = true
        m.usedBytes["plucky-avocet"] = 245 * 1_073_741_824
        await e.refresh()
        let before = m.paths.count
        await e.tick()
        XCTAssertEqual(m.paths.count, before)
        XCTAssertGreaterThanOrEqual(e.relayFailures, 1)
        XCTAssertNil(e.lastError)
    }

    func testPaymentsInfoParsesTheRelayConfig() {
        let v = JSONValue.parse("""
        {"config":{},"keys":[],"ohttp":{"v":1,"keyConfigHex":"07647a0c135f1f9c6563107a32986e274b022dd629ca709a41c27235405ab298755e5c1ce28539b5c3744eea77d680b2ff82b9feca3301021cbfb982e702916a2980ea75b6218c7e7e673b7726599de536e391c9d995af7c281a0d51be4fa01945e69e5db48194642e0f183e9b09cfada0a8e705b8c597357828ab5562a797c6438354096851a7781acbbd06081fda17a6ca75941408f5a91cdc1252649952c996a48466063c7095ada16a1d019d507947ed85ae24084f5ccb128af338702b43af1b1da991424e219cfc2c1f447c71182b0cbca946426c55bb6a6e3f6883d2892f3e7ba2f0dc3a5b8486551bc248e84be8a4b2851517b6b78e61957b5b2c183af2cf05d3518bb750d1318aced674deb42821075bae69a69bf496fe8b66d898cdc10a78af5650352b162451cdb276ab3ed8203c80b52ed43082a154256ba0e54bc1721b19d652298ab40b10c0ac791bbac0396c2b77823a686a54cc183186c46681556e77c2fcb530caa289a6e03b34477ef29216eb40125689c1187bb0ad8c41cbab5bb7bb6515b321088298d162161c657ecf56426bfc9919d90db923b9b12a698e3c0d36ba35a4b873a42bb83834698c7081e37a056c9c7f00026d312a98431994dafa11150b7f92b79e528501632a368877aabdb848f879a9e46043cf113e17d0ae98cb634e785503f7655d017752d81efd756b705509f6295d641787bbc5090cc04d8b54721109a5d2ea5ffdb41463b08c571a0f40607f577a6cff58806fa58f6164c2be982d4a7c2517fb3df19b491219a63bcb0ad0599bfd19431847c11cfa9e866237a718378111222368017bd651323b1fd6f86166eac977a55123b6361a86ae18f52576b599455460664a4913b694647924c0e86b71f65b3170a3cc3a04be30849573042f4b3cd81c8b7e6a7aaf05c3726244cd152d60183dbf9676df3400057160aeb79a3c3cb0a36aa456716167120700a8449e3410ff0a77d30653d587322cfb2ffd03cd652a8038933626b831aaf5b0e80615781badd50abcefbc308f738f1c0422e84a5ab9b96b3d4c567e69ca17b15fb3aa2dddf3a4a60975db7468b380a06b0573915b87ec51782c87055c019a6c754df86b775628275f4647a24a8845905f04906bdf8490c1899ad62cba839c2f2767beefdc24d41c83f0b7a004b1449aaa184ceacb17903aab8b9881aa196855c2ef161644f0477e4b69725c2b2b40288606c7d8b68793a13b10c9277e2b2d4426c03d4748b95c5386b90ec538b945193f864742d35916f60563a8f518e7c09655da4208e4494c18640a669ae9da7c9c08acc304cfc57350d8b85019c0582893897720727a6c338706ba45c26678a7170865a8ea84b50b036e537055e6c3807a38986c034a15d97a1448706c81cb437654fd8971db15819ff86172011ee6058fbc634b82486cbc54c2816581a2817732e420d6322cd275660865662e68c24c1bcde813c34547b4fa70651d92834f85937c3209b766bb2527b5b517b838e6534441c7f2a825d4a68c9312039956c8d87c688fd4453077cd425493310612e4b9a260274e46a18f5afaaa18b72cd5f4504dc4bc8e2406fc50037b6519f271679171431f053983d1831c3064a8a1510789a65e5364e51844030ae7e0f748d435a0f66493620dfa6961b2ad71953609484215a98e41176b825912cff912152b4436f63921b17bc0b9ad6208ca08ed71000400010001",
         "relays":[{"url":"https://ohttp.flagshipserver.com/r","operator":"Us","interim":true},
                   {"url":"https://relay.example.net/r","operator":" Example ","interim":false}]}}
        """)
        let info = PaymentsInfo.parse(v, controlApex: "flagshipserver.com")
        XCTAssertEqual(info.ohttp.relays, [OhttpRelayEntry(url: "https://relay.example.net/r", operator: "Example", interim: false)])
        XCTAssertEqual(PaymentsInfo.parse(JSONValue.parse("{}"), controlApex: "flagshipserver.com").ohttp, .empty)
    }
}
