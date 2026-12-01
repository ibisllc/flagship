import XCTest
import CryptoKit
@testable import FlagshipAPI
@testable import FlagshipCore
@testable import FlagshipUI
@testable import Flagship

/// Settings → "Change your account name": the warning comes first, the new name is typed again before Pay turns on,
/// and the paid rename is the sign-up choice's, followed by the settings re-home (SettingsAccountRename.settle).
@MainActor
final class ChangeAccountNameTests: XCTestCase {
    typealias Base = ChooseAccountNameViewModelTests

    private var client = Base.FakeClient()
    private var wallet = Base.FakeWallet()
    private var store = Base.MemoryStore()
    private var settled: [PendingAccountRename] = []
    private var preflights = 0
    private var preflightAnswer: SettingsAccountRename.Preflight = .go(ownGrantId: "own-grant")
    private let keys = OpenedAccountKeys(
        username: "acme", deviceId: String(repeating: "a", count: 32), grantId: "",
        scopes: OpenAccountViewModel.foundingScopes, irk: .init(), adminRoot: .init(), deviceKey: .init(),
        umk: Data(repeating: 7, count: 32), accountDisplayName: "Acme", deviceDisplayName: "Test iPhone")

    private func makeVM(grant: NameGrant? = nil) -> ChooseAccountNameViewModel {
        let server = MockFlagshipServerClient()
        server.simulatedLatency = 0
        return ChooseAccountNameViewModel(
            suggested: "acme", grant: grant,
            openAccount: { [unowned self] in keys },
            client: client, dibs: nil, server: server, wallet: wallet, store: store,
            bindPq: { _, _ in XCTFail("Settings never binds through the sign-up path") },
            now: { 1_800_000_000_000 },
            settings: SettingsAccountRename(
                preflight: { [unowned self] _ in preflights += 1; return preflightAnswer },
                settle: { [unowned self] rec, _ in settled.append(rec) }))
    }

    func test_warningFirst_thenTypedName_beforePay() async {
        let vm = makeVM()
        vm.name = "acme-tools"
        XCTAssertTrue(vm.isSettings)
        XCTAssertFalse(vm.warningAccepted)
        XCTAssertFalse(vm.canPay)
        vm.acceptWarning()
        XCTAssertFalse(vm.canPay, "the new name must be typed again")
        vm.confirmName = "acme-tools"
        XCTAssertTrue(vm.canPay)
    }

    func test_typedNameMismatch_keepsPayOff_andNothingRuns() async {
        let vm = makeVM()
        vm.name = "acme-tools"
        vm.acceptWarning()
        vm.confirmName = "acme-tool"
        XCTAssertFalse(vm.canPay)
        vm.confirmName = "Acme-tools"
        XCTAssertFalse(vm.canPay)
        await vm.pay()
        XCTAssertTrue(client.log.isEmpty)
        XCTAssertEqual(preflights, 0)
        XCTAssertEqual(wallet.buys, 0)
    }

    func test_grantPaidRename_settlesUnderTheNewName() async {
        let grant = NameGrant(name: "acme-tools", code: "abc", expiresAt: 1_900_000_000_000, free: true)
        client.quote = NameChangeQuote(available: true, kind: "name-change", units: 10, paid: true)
        let vm = makeVM(grant: grant)
        vm.name = "acme-tools"
        vm.acceptWarning()
        vm.confirmName = "acme-tools"
        await vm.continueWithGrant()
        XCTAssertEqual(vm.phase, .done(name: "acme-tools"))
        XCTAssertEqual(client.payments, [.grant])
        XCTAssertEqual(settled.map(\.newName), ["acme-tools"])
        XCTAssertEqual(settled.first?.oldGrantId, "own-grant")
        XCTAssertNil(store.record)
    }

    func test_cardPaidRename_buysAPack_thenSettles() async {
        let vm = makeVM()
        vm.name = "acme-tools"
        vm.acceptWarning()
        vm.confirmName = "acme-tools"
        await vm.pay()
        XCTAssertEqual(vm.phase, .done(name: "acme-tools"))
        XCTAssertEqual(wallet.buys, 1)
        guard case .vouchers(let vs)? = client.payments.first else { return XCTFail("paid with vouchers") }
        XCTAssertEqual(vs.count, 10)
        XCTAssertEqual(preflights, 1)
        XCTAssertEqual(settled.count, 1)
        XCTAssertEqual(wallet.spent.first?.username, "acme-tools")
    }

    func test_draftsPending_refused_keepsTheName() async {
        client.renameError = NameChangeRefusal(status: 409, code: "voici-drafts-pending")
        let vm = makeVM()
        vm.name = "acme-tools"
        vm.acceptWarning()
        vm.confirmName = "acme-tools"
        await vm.useCodeAfterTyping("FLAG-1")
        XCTAssertEqual(vm.message, "Publish or discard the posts waiting for your voi.ci page first. Your account keeps the name acme.")
        XCTAssertTrue(settled.isEmpty)
        XCTAssertNil(store.record)
    }

    func test_preflightRefusal_paysNothing() async {
        preflightAnswer = .refuse(AccountRenameText.useWebapp)
        let vm = makeVM()
        vm.name = "acme-tools"
        vm.acceptWarning()
        vm.confirmName = "acme-tools"
        await vm.pay()
        XCTAssertEqual(vm.message, AccountRenameText.useWebapp)
        XCTAssertEqual(wallet.buys, 0)
        XCTAssertFalse(client.log.contains { $0.hasPrefix("rename") })
    }

    func test_failedTwentyDollarVoucherPayment_saysTwenty() async {
        client.quote = NameChangeQuote(available: true, kind: "dibs-claim", units: 20)
        client.renameError = NameChangeRefusal(status: 409, code: "rename-failed")
        let vm = makeVM()
        vm.name = "acme-tools"
        vm.acceptWarning()
        vm.confirmName = "acme-tools"
        await vm.pay()
        XCTAssertEqual(vm.message, "The name change didn't go through. Your account keeps the name acme, and your $20 stays in your account as vouchers.")
    }

    func test_entryShowsOnlyOnAnAdminDevice() {
        XCTAssertTrue(AccountRenameText.canChange(enabled: true, holdsAdminRoot: true, isDemo: false))
        XCTAssertFalse(AccountRenameText.canChange(enabled: true, holdsAdminRoot: false, isDemo: false))
        XCTAssertFalse(AccountRenameText.canChange(enabled: true, holdsAdminRoot: true, isDemo: true))
        XCTAssertFalse(AccountRenameText.canChange(enabled: false, holdsAdminRoot: true, isDemo: false))
    }

    func test_warningSaysWhatBreaks() {
        let items = AccountRenameText.items("acme")
        XCTAssertEqual(items.count, 6)
        XCTAssertEqual(items[1], "Links to your servers, apps and invites under acme stop working.")
        XCTAssertEqual(items[5], "acme stays held for you for 30 days, so nobody else can take it.")
    }

    func test_needsWebapp_forAPageMessagesServingOrDirect() {
        XCTAssertFalse(LiveAccountRename.needsWebapp(page: nil, messages: nil, serving: AccountServingResponse(servers: []), direct: DirectAccountState()))
        XCTAssertTrue(LiveAccountRename.needsWebapp(page: .object([:]), messages: nil, serving: nil, direct: nil))
        XCTAssertTrue(LiveAccountRename.needsWebapp(page: nil, messages: .object([:]), serving: nil, direct: nil))
    }
}

private extension ChooseAccountNameViewModel {
    func useCodeAfterTyping(_ c: String) async {
        code = c
        await useCode()
    }
}
