import XCTest
import FlagshipAPI
import FlagshipCore
@testable import FlagshipUI

/// The org Plan on the phone: a store pack bought for an org lands in the org's wallet (not the account's) before the
/// purchase is finished, a purchase for an org this phone hasn't opened waits, and the screen's sentences.
@MainActor
final class OrgPlanTests: XCTestCase {
    private var clock: Int64 = 1_795_000_000_000
    private let orgId = String(repeating: "0f", count: 16)
    private let device: VoiciDeviceSigner = { _, _ in
        AccountDirectoryAuthorization(deviceId: "d1", signerPubHex: String(repeating: "a", count: 64), requestId: "r", issuedAt: 1, signatureHex: "s")
    }

    override func tearDown() {
        OrgVoucherSinks.forgetAll()
        super.tearDown()
    }

    private func center(_ store: MockVoucherStore) async -> (PaymentsCenter, MockPaymentsComClient) {
        let mock = MockPaymentsComClient()
        mock.now = { [unowned self] in self.clock }
        let device = self.device
        let c = PaymentsCenter(defaults: UserDefaults(suiteName: UUID().uuidString)!, context: { u in
            .init(username: u, isAdmin: true, walletKey: { [UInt8](repeating: 7, count: 32) }, device: device)
        }, store: store, vault: MemoryShopVault())
        c.now = { [unowned self] in self.clock }
        c.shop?.destinations = UserDefaults(suiteName: UUID().uuidString)!
        c.configure(client: mock, username: "plucky-avocet", deviceId: "d1")
        await c.refreshAndTick()
        return (c, mock)
    }

    private func orgModel(_ state: OrgPlanStatus, admin: Bool = true) async -> (OrgPlanModel, MockOrgPaymentsComClient) {
        let com = MockOrgPaymentsComClient()
        com.now = { [unowned self] in self.clock }
        com.seed(orgId: orgId, state: state, liveSeats: 4, now: clock)
        let m = OrgPlanModel(fixtureOrgId: orgId, orgName: "acme", isOrgAdmin: admin, payments: com, now: { [unowned self] in self.clock })
        await m.load(interactive: true)
        return (m, com)
    }

    func testAPackBoughtForTheOrgGoesIntoTheOrgWallet() async throws {
        let store = MockVoucherStore()
        let (c, personal) = await center(store)
        let (m, com) = await orgModel(.trial)
        XCTAssertTrue(m.hasKey)
        let ok = await c.shop!.buy(units: 10, orgId: orgId)
        XCTAssertTrue(ok)
        XCTAssertEqual(c.shop?.outcome?.code, "added")
        XCTAssertEqual(c.balanceUnits, 0, "Not the account's balance.")
        XCTAssertNil(personal.wallets["plucky-avocet"], "Nothing was written to the account's wallet.")
        await m.load(interactive: false)
        XCTAssertEqual(m.balanceUnits, 10)
        XCTAssertEqual(com.writes.count, 1)
        XCTAssertEqual(store.finished.count, 1)
    }

    func testAPurchaseForAnOrgNotOpenWaits() async throws {
        let store = MockVoucherStore()
        let (c, _) = await center(store)
        let ok = await c.shop!.buy(units: 10, orgId: orgId)
        XCTAssertFalse(ok)
        XCTAssertEqual(c.shop?.outcome?.code, "no-device-key")
        XCTAssertTrue(store.purchases.isEmpty, "Nothing is bought for an org whose wallet this phone can't open.")
    }

    func testMemberSeesThePlanButCantBuy() async throws {
        let store = MockVoucherStore()
        let (c, _) = await center(store)
        let (m, _) = await orgModel(.paid, admin: false)
        XCTAssertEqual(m.plan?.status, .paid)
        XCTAssertFalse(m.hasKey)
        let ok = await c.shop!.buy(units: 10, orgId: orgId)
        XCTAssertFalse(ok)
    }

    func testGymCreditPaysALapsedOrgBackToPaid() async throws {
        let (m, com) = await orgModel(.lapsed)
        XCTAssertEqual(m.plan?.status, .lapsed)
        let ok = await m.addFixtureVouchers(30)
        XCTAssertTrue(ok)
        XCTAssertEqual(m.plan?.status, .paid)
        XCTAssertEqual(com.redeems.first?.seats, 4)
    }

    // MARK: voucher file import (Android's OrgPaymentsCenter.importFile)

    func testImportAVoucherFileIntoTheOrgWallet() async throws {
        let (m, com) = await orgModel(.trial)
        let vs = try com.payments.makeVouchers(3)
        let ok = await m.importFile(try VoucherFiles.text(vs))
        XCTAssertTrue(ok)
        XCTAssertEqual(m.importNotice, .added(units: 3))
        XCTAssertEqual(OrgPlanDisplay.added(3, m.config), "Added $3 to this organization's balance.")
        XCTAssertEqual(com.writes.count, 1)
        XCTAssertEqual(Set(m.wallet?.vouchers.map(Vouchers.nullifier) ?? []).intersection(vs.map(Vouchers.nullifier)).count, 3)
    }

    func testADamagedFileAddsNothing() async throws {
        let (m, com) = await orgModel(.trial)
        let vs = try com.payments.makeVouchers(2)
        let text = try VoucherFiles.text(vs)
        for bad in [String(text.dropLast(30)), "not json", #"{"kind":"flagship-vouchers","v":1,"vouchers":[]}"#] {
            let ok = await m.importFile(bad)
            XCTAssertFalse(ok)
            XCTAssertEqual(m.importNotice, .refused("file-bad"))
        }
        let unreadable = await m.importFile(nil)
        XCTAssertFalse(unreadable)
        XCTAssertEqual(m.importNotice, .refused("file-bad"))
        var forged = vs[0]
        forged.n = String(repeating: "ab", count: 32)
        let forgedOk = await m.importFile(try VoucherFiles.text([forged, vs[1]]))
        XCTAssertFalse(forgedOk)
        XCTAssertEqual(m.importNotice, .refused("file-bad"), "One voucher that doesn't verify refuses the whole file.")
        var unknown = vs[0]
        unknown.k = String(repeating: "1", count: unknown.k.count)
        let unknownOk = await m.importFile(try VoucherFiles.text([unknown]))
        XCTAssertFalse(unknownOk)
        XCTAssertEqual(m.importNotice, .refused("file-unknown-key"))
        XCTAssertEqual(com.writes.count, 0, "Nothing was written.")
        XCTAssertEqual(OrgPlanDisplay.importError("file-bad"), "This isn't a Flagship voucher file, or it was changed.")
        XCTAssertEqual(OrgPlanDisplay.importError("file-unknown-key"), "These vouchers aren't signed by a key Flagship accepts now.")
        XCTAssertEqual(OrgPlanDisplay.importError("file-too-many"), "This organization's balance can't hold that many vouchers.")
    }

    func testTheSameFileTwiceAddsNothingTheSecondTime() async throws {
        let (m, com) = await orgModel(.trial)
        let text = try VoucherFiles.text(try com.payments.makeVouchers(2))
        let first = await m.importFile(text)
        XCTAssertTrue(first)
        let held = m.wallet?.vouchers.count
        let again = await m.importFile(text)
        XCTAssertFalse(again)
        XCTAssertEqual(m.importNotice, .refused("file-already"))
        XCTAssertEqual(OrgPlanDisplay.importError("file-already"), "These vouchers are already in this wallet. Nothing was added.")
        XCTAssertEqual(m.wallet?.vouchers.count, held)
        XCTAssertEqual(com.writes.count, 1)
    }

    func testAMemberCantImport() async throws {
        let (m, com) = await orgModel(.paid, admin: false)
        let ok = await m.importFile(try VoucherFiles.text(try com.payments.makeVouchers(1)))
        XCTAssertFalse(ok)
        XCTAssertEqual(com.writes.count, 0)
    }

    func testReadingAPickedFile() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let ok = dir.appendingPathComponent("flagship-vouchers-1-abcd1234.json")
        try Data("{\"kind\":\"flagship-vouchers\"}".utf8).write(to: ok)
        XCTAssertEqual(VoucherFileReader.read(ok), "{\"kind\":\"flagship-vouchers\"}")
        let big = dir.appendingPathComponent("big.json")
        try Data(repeating: 0x20, count: VoucherFileReader.maxBytes + 1).write(to: big)
        XCTAssertNil(VoucherFileReader.read(big), "Never more than a valid file can be.")
        XCTAssertNil(VoucherFileReader.read(dir.appendingPathComponent("missing.json")))
    }

    func testSeatStepperFloor() async throws {
        let (m, _) = await orgModel(.trial)
        XCTAssertEqual(m.seats, 4)
        await m.setSeats(2)
        XCTAssertEqual(m.seats, 4)
        await m.setSeats(7)
        XCTAssertEqual(m.seats, 7)
    }

    func testSentences() {
        let cfg = PaymentsConfig.defaults
        XCTAssertEqual(OrgPlanDisplay.price(cfg, seats: 3), "$6 a seat a month: $18 a month")
        var priced = cfg
        priced.business.unitsPerSeatMonth = 8
        XCTAssertEqual(OrgPlanDisplay.price(priced, seats: 3), "$8 a seat a month: $24 a month", "Served numbers, never hard-coded.")
        XCTAssertEqual(OrgPlanDisplay.covers(cfg, balance: 36, seats: 3), "About 2 months at this seat count")
        XCTAssertEqual(OrgPlanDisplay.daysLeft(until: clock + 86_400_000 + 1, now: clock), 2)
        XCTAssertEqual(OrgPlanDisplay.daysLeft(until: clock - 1, now: clock), 0)
        let trial = OrgPlanServed(orgId: orgId, status: .trial, seatLimit: 10, paidSeats: 0, paidUntil: 0, trialEndsAt: clock + 5 * 86_400_000,
                                  coveredUntil: 0, liveSeats: 2, unitsPerSeatMonth: 6, minSeats: 3, maxSeats: 10_000, unitUsd: 1)
        XCTAssertEqual(OrgPlanDisplay.status(trial, now: clock), "Business, trial: 5 days left")
        XCTAssertEqual(OrgPlanDisplay.seatsInUse(trial), "2 of 10")
        var lapsed = trial
        lapsed.status = .lapsed
        XCTAssertEqual(OrgPlanDisplay.status(lapsed, now: clock), "Business has lapsed")
        XCTAssertEqual(OrgPlanDisplay.error("org-plan-lapsed"), "This org's plan has lapsed. Pay for seats on the Plan to add people.")
        XCTAssertEqual(OrgPlanDisplay.error("org-not-admin"), "Only an organization admin can change the organization's balance.")
    }

    func testServedPlanParses() {
        let p = OrgPlanServed.parse(["orgId": .string(orgId), "status": "paid", "seatLimit": 5, "paidSeats": 5, "paidUntil": 1_800_000_000_000,
                                     "trialEndsAt": 1_700_000_000_000, "coveredUntil": 1_800_000_000_000, "liveSeats": 4,
                                     "price": ["unitsPerSeatMonth": 7, "minSeats": 3, "maxSeats": 100, "unitUsd": 1]])
        XCTAssertEqual(p?.status, .paid)
        XCTAssertEqual(p?.config(.defaults).business.unitsPerSeatMonth, 7)
        XCTAssertEqual(p?.config(.defaults).business.maxSeats, 100)
        XCTAssertNil(OrgPlanServed.parse(["orgId": .string(orgId), "status": "free"]))
    }
}
