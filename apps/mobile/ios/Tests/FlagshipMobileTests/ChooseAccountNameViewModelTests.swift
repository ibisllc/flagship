import XCTest
import CryptoKit
@testable import FlagshipAPI
@testable import FlagshipCore
@testable import FlagshipUI
@testable import Flagship

/// "Choose your own account name" at sign-up: the account opens under the suggested name, the chosen name is quoted,
/// paid and renamed, the device catches up (grant, profiles, wallet), and only then is it PQ-bound. Anything that
/// fails leaves the suggested name and keeps the payment.
@MainActor
final class ChooseAccountNameViewModelTests: XCTestCase {

    final class FakeClient: AccountNameChangeClient, @unchecked Sendable {
        var quote = NameChangeQuote(available: true, kind: "name-change", units: 10)
        var renameError: Error?
        var irkAnswer: String?
        var irkError: Error?
        var log: [String] = []
        var payments: [NameChangePayment] = []
        var quoteGrants: [NameGrant?] = []
        var renameGrants: [NameGrant?] = []
        var minted: [DeviceCapabilityGrantEnvelope] = []
        var revoked: [(username: String, grantId: String)] = []
        var renameCommand: JSONValue?
        /// The precheck's answer (nil: `.com` couldn't answer, as an older `.com`), and the grants it was sent.
        var precheckAnswer: ((String, NameGrant?) -> NameChangeQuote?)?
        var prechecks: [(String, NameGrant?)] = []

        func precheck(newUsername: String, grant: NameGrant?) async -> NameChangeQuote? {
            prechecks.append((newUsername, grant))
            return precheckAnswer?(newUsername, grant)
        }

        func quote(username: String, newUsername: String, grant: NameGrant?) async throws -> NameChangeQuote {
            log.append("quote \(username)->\(newUsername)")
            quoteGrants.append(grant)
            return quote
        }
        func rename(command: JSONValue, oldUsername: String, newUsername: String,
                    payment: NameChangePayment, grant: NameGrant?) async throws -> NameChangeOutcome {
            log.append("rename \(oldUsername)->\(newUsername)")
            payments.append(payment)
            renameGrants.append(grant)
            renameCommand = command
            if let renameError { throw renameError }
            return NameChangeOutcome(newUsername: newUsername, oldNameReleased: true)
        }
        func mintDeviceGrant(_ grant: DeviceCapabilityGrantEnvelope, signatureHex: String) async throws {
            log.append("mint \(grant.username)")
            minted.append(grant)
        }
        func revokeDeviceGrant(username: String, grantId: String, reason: String, issuedAt: Int64, signatureHex: String) async throws {
            log.append("revoke \(grantId)")
            revoked.append((username, grantId))
        }
        func accountIrk(username: String) async throws -> String? {
            if let irkError { throw irkError }
            return irkAnswer
        }
    }

    final class FakeWallet: NameChangeWallet {
        var held: [Voucher] = []
        var purchase: NameChangeWalletPurchase = .added
        var buys = 0
        var spent: [(username: String, nullifiers: [String])] = []
        func prepare(username: String, deviceId: String) async {}
        func vouchers(_ n: Int) -> [Voucher]? { held.count >= n ? Array(held.prefix(n)) : nil }
        func buy(units: Int64) async -> NameChangeWalletPurchase {
            buys += 1
            if purchase == .added { held += (0..<Int(units)).map { FakeWallet.voucher($0 + held.count) } }
            return purchase
        }
        func markSpent(username: String, deviceId: String, _ nullifiers: [String]) async {
            spent.append((username, nullifiers))
            held.removeAll { nullifiers.contains(Vouchers.nullifier($0)) }
        }
        static func voucher(_ i: Int) -> Voucher {
            Voucher(k: "k1", p: String(repeating: "0", count: 64), n: String(format: "%064x", i), s: "c2ln")
        }
    }

    final class MemoryStore: PendingAccountRenameStore, @unchecked Sendable {
        var record: PendingAccountRename?
        var saved: [PendingAccountRename.Stage] = []
        func load() -> PendingAccountRename? { record }
        func save(_ r: PendingAccountRename) { record = r; saved.append(r.stage) }
        func clear() { record = nil }
    }

    private var client = FakeClient()
    private var wallet = FakeWallet()
    private var store = MemoryStore()
    private var moves: [(String, String)] = []
    private var keptKeys: [(String, String)] = []
    private var bound: [String] = []
    private var opens = 0
    private let keys = OpenedAccountKeys(
        username: "plucky-avocet", deviceId: String(repeating: "a", count: 32), grantId: "11111111-2222-3333-4444-555555555555",
        scopes: OpenAccountViewModel.foundingScopes, irk: .init(), adminRoot: .init(), deviceKey: .init(),
        umk: Data(repeating: 7, count: 32), accountDisplayName: "Plucky Avocet", deviceDisplayName: "Test iPhone")

    private var dibs = MockNameDibsClient()

    private func makeVM(grant: NameGrant? = nil, now: Int64 = 1_800_000_000_000, debounce: Duration = .milliseconds(600)) -> ChooseAccountNameViewModel {
        let server = MockFlagshipServerClient()
        server.simulatedLatency = 0
        return ChooseAccountNameViewModel(
            suggested: "plucky-avocet",
            grant: grant,
            openAccount: { [unowned self] in
                opens += 1
                bound.append("(opened)")
                return keys
            },
            client: client, dibs: dibs, server: server, wallet: wallet, store: store,
            local: .init(moveSlot: { [unowned self] in moves.append(($0, $1)) },
                         keepDeviceKey: { [unowned self] old, new, _, _ in keptKeys.append((old, new)) }),
            bindPq: { [unowned self] _, name in bound.append(name) },
            now: { now }, debounce: debounce, signRename: { from, to in ["op": "com.account-rename", "payload": ["from": .string(from), "to": .string(to)]] })
    }

    // MARK: success

    func test_payWithVouchers_buysRenamesCatchesUpThenBinds() async {
        let vm = makeVM()
        vm.name = "Harry"
        await vm.pay()

        XCTAssertEqual(vm.phase, .done(name: "harry"))
        XCTAssertEqual(vm.completedName, "harry")
        XCTAssertEqual(opens, 1)
        XCTAssertEqual(wallet.buys, 1)
        guard case .vouchers(let vs)? = client.payments.first else { return XCTFail("paid with vouchers") }
        XCTAssertEqual(vs.count, 10)
        XCTAssertEqual(client.log, ["quote plucky-avocet->harry", "rename plucky-avocet->harry", "mint harry", "revoke \(keys.grantId)"])
        // The rename is a `com.account-rename` command naming both names (Q01 P08).
        let cmd = try! XCTUnwrap(client.renameCommand)
        XCTAssertEqual(cmd["op"]?.string, "com.account-rename")
        XCTAssertEqual(cmd["payload"]?["from"]?.string, "plucky-avocet")
        XCTAssertEqual(cmd["payload"]?["to"]?.string, "harry")
        // The new grant: same device and key, the founding scopes, under the new name; signed by the admin root.
        let g = try! XCTUnwrap(client.minted.first)
        XCTAssertEqual(g.username, "harry")
        XCTAssertEqual(g.deviceId, keys.deviceId)
        XCTAssertEqual(g.devicePubKeyHex, HexUtil.encode(keys.deviceKey.publicKey.rawRepresentation))
        XCTAssertEqual(g.scopes, OpenAccountViewModel.foundingScopes)
        XCTAssertEqual(client.revoked.first?.username, "harry")
        // Local state moved, then the spent vouchers left the wallet under the new name.
        XCTAssertEqual(moves.first?.0, "plucky-avocet"); XCTAssertEqual(moves.first?.1, "harry")
        XCTAssertEqual(keptKeys.count, 1)
        XCTAssertEqual(wallet.spent.first?.username, "harry")
        XCTAssertEqual(wallet.spent.first?.nullifiers, vs.map(Vouchers.nullifier))
        XCTAssertEqual(store.saved, [.renaming, .renamed, .movedLocally, .grantSwapped, .profilesDone])
        XCTAssertNil(store.record, "the pending record goes once the device caught up")
        // PQ binding only after the rename, and as the new name.
        XCTAssertEqual(bound, ["(opened)", "harry"])
    }

    func test_useCode_paysWithTheCode_noPurchase() async {
        let vm = makeVM()
        vm.name = "harry"
        vm.showsCode = true
        vm.code = " FRIEND-CODE "
        await vm.useCode()

        XCTAssertEqual(vm.phase, .done(name: "harry"))
        XCTAssertEqual(client.payments, [.code("FRIEND-CODE")])
        XCTAssertEqual(wallet.buys, 0)
        XCTAssertTrue(wallet.spent.isEmpty)
        XCTAssertEqual(bound.last, "harry")
    }

    func test_vouchersAlreadyInTheWallet_areUsedWithoutBuying() async {
        wallet.held = (0..<10).map(FakeWallet.voucher)
        let vm = makeVM()
        vm.name = "harry"
        await vm.pay()
        XCTAssertEqual(wallet.buys, 0)
        XCTAssertEqual(vm.completedName, "harry")
    }

    // MARK: refusals

    func test_takenName_staysOnScreen_accountExists_nothingPaid() async {
        client.quote = NameChangeQuote(available: false, code: "taken")
        let vm = makeVM()
        vm.name = "harry"
        await vm.pay()
        XCTAssertEqual(vm.message, "Taken or too similar to an existing name")
        XCTAssertEqual(vm.phase, .editing)
        XCTAssertNotNil(vm.opened, "the account exists under the suggested name")
        XCTAssertEqual(wallet.buys, 0)
        XCTAssertTrue(client.payments.isEmpty)
        XCTAssertEqual(bound, ["(opened)"], "no PQ binding while the name is still being chosen")
        // Trying another name doesn't open the account again.
        client.quote = NameChangeQuote(available: true, kind: "name-change", units: 10)
        vm.name = "harry2"
        await vm.pay()
        XCTAssertEqual(opens, 1)
        XCTAssertEqual(vm.completedName, "harry2")
    }

    func test_dibsHeld_namesTheDomainAndDate() async {
        client.quote = NameChangeQuote(available: false, code: "dibs-held", heldUntil: 1_800_000_000_000)
        let vm = makeVM()
        vm.name = "acme"
        await vm.pay()
        let msg = try! XCTUnwrap(vm.message)
        XCTAssertTrue(msg.hasPrefix("Held for the owner of acme.com until "), msg)
        // An older .com, found only at Pay: the hold still shows under the field and Pay goes off.
        XCTAssertEqual(vm.heldStatus, msg)
        XCTAssertFalse(vm.canPay)
        XCTAssertTrue(msg.contains("2027"), msg)
    }

    func test_badCode_saysSo_andKeepsTheSuggestedName() async {
        client.renameError = NameChangeRefusal(status: 402, code: "code-invalid")
        let vm = makeVM()
        vm.name = "harry"
        vm.code = "nope"
        await vm.useCode()
        XCTAssertEqual(vm.message, "That voucher code isn't valid for an account name.")
        XCTAssertNil(vm.completedName)
        XCTAssertNil(store.record)
        XCTAssertTrue(moves.isEmpty)

        client.renameError = NameChangeRefusal(status: 402, code: "code-used")
        await vm.useCode()
        XCTAssertEqual(vm.message, "That voucher code was already used.")
    }

    func test_renameRefusedAfterVouchers_keepsSuggestedName_andTheVouchers() async {
        client.renameError = NameChangeRefusal(status: 409, code: "rename-failed")
        let vm = makeVM()
        vm.name = "harry"
        await vm.pay()
        XCTAssertEqual(vm.message, "The name change didn't go through. Your account keeps the name plucky-avocet, and your $10 stays in your account as vouchers.")
        XCTAssertEqual(wallet.held.count, 10, "the vouchers stay in the wallet")
        XCTAssertTrue(wallet.spent.isEmpty)
        XCTAssertNil(store.record)
        XCTAssertTrue(moves.isEmpty)
        XCTAssertEqual(bound, ["(opened)"])
        // Keep the suggested name: onboarding goes on as it, PQ-bound then.
        vm.keepSuggested()
        XCTAssertEqual(vm.completedName, "plucky-avocet")
        XCTAssertEqual(bound.last, "plucky-avocet")
    }

    func test_renameRefusedWithCode_saysTheCodeStillWorks() async {
        client.renameError = NameChangeRefusal(status: 409, code: "rename-failed")
        let vm = makeVM()
        vm.name = "harry"
        vm.code = "abc"
        await vm.useCode()
        XCTAssertEqual(vm.message, "The name change didn't go through. Your account keeps the name plucky-avocet, and your voucher code still works.")
    }

    func test_voucherSpent_dropsTheListedVouchers() async {
        let spent = Vouchers.nullifier(FakeWallet.voucher(0))
        client.renameError = NameChangeRefusal(status: 409, code: "voucher-spent", spent: [spent])
        let vm = makeVM()
        vm.name = "harry"
        await vm.pay()
        XCTAssertEqual(wallet.spent.first?.username, "plucky-avocet")
        XCTAssertEqual(wallet.spent.first?.nullifiers, [spent])
        XCTAssertEqual(wallet.held.count, 9)
    }

    func test_paymentCancelled_orFailed_keepsTheSuggestedName() async {
        wallet.purchase = .cancelled
        let vm = makeVM()
        vm.name = "harry"
        await vm.pay()
        XCTAssertEqual(vm.message, "Payment cancelled. Your account keeps the name plucky-avocet.")
        XCTAssertTrue(client.payments.isEmpty)
        wallet.purchase = .failed
        await vm.pay()
        XCTAssertEqual(vm.message, "The payment didn't go through. Your account keeps the name plucky-avocet.")
        XCTAssertNil(vm.completedName)
    }

    func test_localFormatProblem_blocksPaying() {
        let vm = makeVM()
        vm.name = "-bad"
        XCTAssertEqual(vm.nameProblem, "No hyphen at the start or end, or two in a row")
        XCTAssertFalse(vm.canPay)
        vm.name = "ok-name"
        XCTAssertNil(vm.nameProblem)
        XCTAssertTrue(vm.canPay)
    }

    // MARK: no answer to the rename

    func test_lostAnswer_butTheNameIsOurs_finishes() async {
        client.renameError = URLError(.networkConnectionLost)
        client.irkAnswer = HexUtil.encode(keys.irk.publicKey.rawRepresentation)
        let vm = makeVM()
        vm.name = "harry"
        await vm.pay()
        XCTAssertEqual(vm.completedName, "harry")
        XCTAssertNil(store.record)
    }

    func test_lostAnswer_andUnreachable_keepsTheRecordForLater() async {
        client.renameError = URLError(.networkConnectionLost)
        client.irkError = URLError(.notConnectedToInternet)
        let vm = makeVM()
        vm.name = "harry"
        await vm.pay()
        XCTAssertNil(vm.completedName)
        XCTAssertEqual(store.record?.stage, .renaming)
        XCTAssertTrue(AccountRenameResume.isRenaming("plucky-avocet", store: store))
        XCTAssertTrue(AccountRenameResume.isRenaming("harry", store: store))
    }

    // MARK: resume after a restart

    func test_resume_renameLanded_restoresAsTheNewName() async {
        store.record = PendingAccountRename(oldName: "plucky-avocet", newName: "harry", deviceId: keys.deviceId, oldGrantId: keys.grantId,
                                            irkPubHex: "ab", accountDisplayName: "Harry", deviceDisplayName: "iPhone")
        client.irkAnswer = "ab"
        let resume = AccountRenameResume(store: store)
        var moved: [(String, String)] = []
        let name = await resume.atLaunch(slot: "plucky-avocet", client: client, moveSlot: { moved.append(($0, $1)) })
        XCTAssertEqual(name, "harry")
        XCTAssertEqual(moved.first?.1, "harry")
        XCTAssertTrue(resume.needsFinish)
        XCTAssertEqual(store.record?.stage, .renamed)
    }

    func test_resume_renameNeverLanded_dropsTheRecord() async {
        store.record = PendingAccountRename(oldName: "plucky-avocet", newName: "harry", deviceId: keys.deviceId, oldGrantId: keys.grantId,
                                            irkPubHex: "ab", accountDisplayName: "Harry", deviceDisplayName: "iPhone")
        client.irkAnswer = nil
        let resume = AccountRenameResume(store: store)
        let name = await resume.atLaunch(slot: "plucky-avocet", client: client, moveSlot: { _, _ in XCTFail("no move") })
        XCTAssertEqual(name, "plucky-avocet")
        XCTAssertNil(store.record)
        XCTAssertFalse(resume.needsFinish)
    }

    func test_resume_unreachable_keepsOldNameAndRecord() async {
        store.record = PendingAccountRename(oldName: "plucky-avocet", newName: "harry", deviceId: keys.deviceId, oldGrantId: keys.grantId,
                                            irkPubHex: "ab", accountDisplayName: "Harry", deviceDisplayName: "iPhone")
        client.irkError = URLError(.notConnectedToInternet)
        let resume = AccountRenameResume(store: store)
        let name = await resume.atLaunch(slot: "plucky-avocet", client: client, moveSlot: { _, _ in XCTFail("no move") })
        XCTAssertEqual(name, "plucky-avocet")
        XCTAssertNotNil(store.record)
    }

    func test_finisher_resumesFromItsStage() async throws {
        let rec = PendingAccountRename(oldName: "plucky-avocet", newName: "harry", deviceId: keys.deviceId, oldGrantId: keys.grantId,
                                       irkPubHex: "ab", stage: .grantSwapped, accountDisplayName: "Harry", deviceDisplayName: "iPhone")
        store.record = rec
        let server = MockFlagshipServerClient()
        server.simulatedLatency = 0
        let f = AccountRenameFinisher(client: client, server: server, store: store, wallet: wallet,
                                      local: .init(moveSlot: { _, _ in XCTFail("already moved") }, keepDeviceKey: { _, _, _, _ in XCTFail("already kept") }))
        try await f.finish(rec, keys: AccountRenameKeys(irk: keys.irk, adminRoot: keys.adminRoot, deviceKey: keys.deviceKey, umk: keys.umk))
        XCTAssertTrue(client.minted.isEmpty, "the grant was already swapped")
        XCTAssertNil(store.record)
    }

    func test_accountGone_ignoresANameUnderRename() {
        let registry = AccountGoneRegistry()
        registry.setOwnNames(["plucky-avocet"])
        let s = store
        s.record = PendingAccountRename(oldName: "plucky-avocet", newName: "harry", deviceId: "d", oldGrantId: "g",
                                        irkPubHex: "ab", accountDisplayName: "", deviceDisplayName: "")
        registry.setRenameGuard { AccountRenameResume.isRenaming($0, store: s) }
        let url = URL(string: "https://flagshipserver.com/api/accounts/plucky-avocet/pods")!
        XCTAssertFalse(registry.note(url: url, status: 404, body: AccountGoneRegistry.body()))
        XCTAssertFalse(registry.isGone)
        s.record = nil
        XCTAssertTrue(registry.note(url: url, status: 404, body: AccountGoneRegistry.body()))
    }

    // MARK: name-grant links

    func test_grantLink_parses() {
        let link = URL(string: "https://flagshipserver.com/app/choose-name#n=Harry&g=abc123&e=1800000000000&f=1")!
        guard case .nameGrant(let g)? = DeepLink.parse(link) else { return XCTFail("routes to choose-name") }
        XCTAssertEqual(g, NameGrant(name: "harry", code: "abc123", expiresAt: 1_800_000_000_000, free: true))
        guard case .nameGrant(let paid)? = DeepLink.parse(URL(string: "https://flagshipserver.com/app/choose-name#n=harry&g=abc&e=5")!) else {
            return XCTFail("routes")
        }
        XCTAssertFalse(paid.free)
        XCTAssertNil(DeepLink.parse(URL(string: "https://flagshipserver.com/app/choose-name#n=harry&e=5")!), "no code, no grant")
    }

    func test_freeGrant_needsNoPayment() async {
        client.quote = NameChangeQuote(available: true, kind: "name-change", units: 10, paid: true)
        let grant = NameGrant(name: "harry", code: "abc", expiresAt: 1_900_000_000_000, free: true)
        let vm = makeVM(grant: grant)
        XCTAssertEqual(vm.name, "harry")
        XCTAssertTrue(vm.isFreeGrant)
        await vm.continueWithGrant()
        XCTAssertEqual(vm.completedName, "harry")
        XCTAssertEqual(client.payments, [.grant])
        XCTAssertEqual(client.quoteGrants, [grant])
        XCTAssertEqual(client.renameGrants, [grant])
        XCTAssertEqual(wallet.buys, 0)
    }

    func test_expiredGrant_saysSo_beforeOpeningTheAccount() async {
        let vm = makeVM(grant: NameGrant(name: "harry", code: "abc", expiresAt: 1_000, free: true))
        await vm.continueWithGrant()
        XCTAssertEqual(vm.message, "This link has expired. Ask for a new one.")
        XCTAssertEqual(opens, 0)
        client.quote = NameChangeQuote(available: false, code: "grant-used")
        let vm2 = makeVM(grant: NameGrant(name: "harry", code: "abc", expiresAt: 1_900_000_000_000, free: false))
        await vm2.pay()
        XCTAssertEqual(vm2.message, "This link doesn't work any more. Ask for a new one.")
    }

    func test_grantLink_onAnExistingAccount_explains() {
        XCTAssertEqual(NameGrantText.existingAccount, "Open this link when you create your account.")
        XCTAssertEqual(RootShell.tab(for: .nameGrant(NameGrant(name: "a", code: "b", expiresAt: 1, free: false)), selected: .home), .home)
    }

    // MARK: the keystore slot follows the name

    func test_moveProfileSlot_carriesTheSlotAndThePointer() throws {
        let deviceId = String(repeating: "b", count: 32)
        Keystore.setActiveProfile("slot-old")
        defer { Keystore.wipe(); Keystore.setActiveProfile(nil) }
        Keystore.storeAccountDeviceId(deviceId, accountId: "slot-old")
        try KeystoreTestSupport.write(account: "com.flagship.umk.wrapped.slot-old", data: Data([1, 2, 3]), sync: .cloudRoot)
        Keystore.moveProfileSlot(from: "slot-old", to: "slot-new")
        XCTAssertEqual(Keystore.activeProfileId, "slot-new")
        XCTAssertEqual(Keystore.accountDeviceId(accountId: "slot-new"), deviceId)
        XCTAssertNil(Keystore.accountDeviceId(accountId: "slot-old"))
        // A wrap an older build left in the synced class moves to the device (6e33f964d).
        XCTAssertEqual(KeystoreTestSupport.lastWrittenSyncClass(account: "com.flagship.umk.wrapped.slot-new"), .deviceLocal)
        XCTAssertNil(KeystoreTestSupport.lastWrittenSyncClass(account: "com.flagship.umk.wrapped.slot-old"))
        // Running it again (a crash after the move) changes nothing.
        Keystore.moveProfileSlot(from: "slot-old", to: "slot-new")
        XCTAssertEqual(Keystore.accountDeviceId(accountId: "slot-new"), deviceId)
        KeystoreTestSupport.wipeInMemory(account: "com.flagship.umk.wrapped.slot-new")
    }

    /// The field shows a fixed `voi.ci/` prefix; a pasted address keeps only the name.
    func testPastedAddressKeepsOnlyTheName() {
        XCTAssertEqual(VoiciAddress.stripPrefix("voi.ci/john"), "john")
        XCTAssertEqual(VoiciAddress.stripPrefix("https://voi.ci/john"), "john")
        XCTAssertEqual(VoiciAddress.stripPrefix("  HTTP://Voi.Ci/john"), "john")
        XCTAssertEqual(VoiciAddress.stripPrefix("john"), "john")
        XCTAssertEqual(VoiciAddress.stripPrefix("https://example.com/john"), "https://example.com/john")
        XCTAssertEqual(VoiciAddress.stripPrefix("voici"), "voici")
    }

    // MARK: the held-name precheck (before anything is opened or paid)

    private let heldUntil: Int64 = 1_823_558_400_000

    func test_precheck_heldName_disablesPay_andNothingIsOpenedOrCharged() async {
        client.precheckAnswer = { n, _ in
            n == "clou-dflare" ? NameChangeQuote(available: false, code: "dibs-held", heldUntil: self.heldUntil, domain: "cloudflare.com")
                               : NameChangeQuote(available: true, kind: "name-change", units: 10)
        }
        let vm = makeVM()
        vm.name = "clou-dflare"
        await vm.checkNow()
        XCTAssertTrue(vm.isHeld)
        let status = try! XCTUnwrap(vm.heldStatus)
        XCTAssertTrue(status.hasPrefix("Held for the owner of cloudflare.com until "), status)
        XCTAssertTrue(status.contains("2027"), status)
        XCTAssertTrue(vm.showsWhy)
        XCTAssertEqual(vm.heldDetails?.domain, "cloudflare.com")
        XCTAssertFalse(vm.canPay)
        vm.showsCode = true
        vm.code = "FRIEND-CODE"
        XCTAssertFalse(vm.canUseCode)
        await vm.pay()
        await vm.useCode()
        XCTAssertEqual(opens, 0, "a held name never opens the account")
        XCTAssertTrue(client.log.isEmpty, "no quote, no rename")
        XCTAssertEqual(wallet.buys, 0)
        XCTAssertEqual(client.prechecks.map(\.0), ["clou-dflare"], "asked once, without the account")
        // Another name: the hold goes and Pay works.
        vm.name = "harry"
        vm.nameDidChange()
        XCTAssertFalse(vm.isHeld)
        XCTAssertNil(vm.heldStatus)
        await vm.pay()
        XCTAssertEqual(vm.completedName, "harry")
        XCTAssertEqual(opens, 1)
    }

    func test_precheck_afterTheDebounce() async throws {
        client.precheckAnswer = { _, _ in NameChangeQuote(available: false, code: "dibs-held", heldUntil: self.heldUntil, domain: "acme.com") }
        let vm = makeVM(debounce: .milliseconds(20))
        vm.name = "acm"
        vm.nameDidChange()
        vm.name = "acme"
        vm.nameDidChange()
        XCTAssertFalse(vm.isHeld, "nothing until typing pauses")
        for _ in 0..<100 where !vm.isHeld { try await Task.sleep(for: .milliseconds(10)) }
        XCTAssertTrue(vm.isHeld)
        XCTAssertEqual(client.prechecks.map(\.0), ["acme"], "only the name typing paused on")
        // A badly formed name is never asked.
        vm.name = "a-"
        vm.nameDidChange()
        try await Task.sleep(for: .milliseconds(60))
        XCTAssertEqual(client.prechecks.count, 1)
    }

    func test_precheck_lookupFailed_saysCouldNotCheck_noWhy_andAsksAgain() async {
        var failing = true
        client.precheckAnswer = { _, _ in
            failing ? NameChangeQuote(available: false, code: "dibs-held", heldUntil: self.heldUntil, domain: "acme.com", checked: false)
                    : NameChangeQuote(available: true, kind: "name-change", units: 10)
        }
        let vm = makeVM()
        vm.name = "acme"
        await vm.checkNow()
        XCTAssertEqual(vm.heldStatus, "Couldn't check acme.com just now. Try again in a minute.")
        XCTAssertFalse(vm.showsWhy)
        XCTAssertFalse(vm.canPay)
        failing = false
        await vm.checkNow()
        XCTAssertFalse(vm.isHeld)
        XCTAssertTrue(vm.canPay)
    }

    func test_precheck_grantLiftsTheHoldOfItsName() async {
        let grant = NameGrant(name: "acme", code: "FLAG-G", expiresAt: 1_900_000_000_000, free: false)
        client.precheckAnswer = { _, g in
            g == nil ? NameChangeQuote(available: false, code: "dibs-held", heldUntil: self.heldUntil, domain: "acme.com")
                     : NameChangeQuote(available: true, kind: "name-change", units: 10)
        }
        let vm = makeVM(grant: grant)
        XCTAssertEqual(vm.name, "acme")
        await vm.checkNow()
        XCTAssertFalse(vm.isHeld)
        XCTAssertTrue(vm.canPay)
        XCTAssertEqual(client.prechecks.first?.1, grant)
        vm.name = "acmy"
        await vm.checkNow()
        XCTAssertTrue(vm.isHeld, "the grant opens only its own name")
        XCTAssertNil(client.prechecks.last?.1)
    }

    func test_precheck_takenName_showsUnderTheField_andPayOpensNothing() async {
        client.precheckAnswer = { _, _ in NameChangeQuote(available: false, code: "taken") }
        let vm = makeVM()
        vm.name = "rapid-bison"
        await vm.pay()
        XCTAssertEqual(vm.checkProblem, "Taken or too similar to an existing name")
        XCTAssertEqual(opens, 0)
        XCTAssertTrue(client.log.isEmpty)
    }

    func test_precheck_unreachable_fallsBackToTheCheckAtPay() async {
        client.precheckAnswer = { _, _ in nil }
        let vm = makeVM()
        vm.name = "harry"
        await vm.pay()
        XCTAssertEqual(vm.completedName, "harry")
        XCTAssertEqual(client.log.first, "quote plucky-avocet->harry")
    }

    func test_heldWithoutAnEndDate_andTheWhySentences() async {
        client.precheckAnswer = { _, _ in NameChangeQuote(available: false, code: "dibs-held") }
        let vm = makeVM()
        vm.name = "acme"
        await vm.checkNow()
        XCTAssertEqual(vm.heldStatus, "Held for the owner of acme.com.", "no date: no 'until .'")
        XCTAssertTrue(HeldNameText.rule(heldUntil: nil).hasPrefix("For a limited time,"))
        XCTAssertTrue(HeldNameText.rule(heldUntil: heldUntil).hasPrefix("Until "))
        XCTAssertEqual(HeldNameText.whyLabel(name: "acme"), "Why is acme held?")
        XCTAssertTrue(HeldNameText.yours(domain: "acme.com").hasPrefix("If acme.com is yours"))
        XCTAssertEqual(HeldNameText.dibsPageURL(language: "en").absoluteString, "https://flagshipserver.com/dibs")
        XCTAssertEqual(HeldNameText.dibsPageURL(language: "pt-BR").absoluteString, "https://flagshipserver.com/pt-br/dibs")
        let mail = try! XCTUnwrap(SupportContact.heldNameURL(name: "acme"))
        let parts = try! XCTUnwrap(URLComponents(url: mail, resolvingAgainstBaseURL: false))
        XCTAssertEqual(parts.path, "support@flagshipserver.com")
        XCTAssertEqual(parts.queryItems?.first { $0.name == "subject" }?.value, "Account name: acme")
        XCTAssertEqual(parts.queryItems?.first { $0.name == "body" }?.value, "Name I want: acme\nWhy:\n")
    }

    func test_dibsUsed_readsAsTaken_notAPaymentFailure() async {
        client.quote = NameChangeQuote(available: false, code: "dibs-used")
        let vm = makeVM()
        vm.name = "acme"
        await vm.pay()
        XCTAssertEqual(vm.message, "Taken or too similar to an existing name")
        XCTAssertEqual(wallet.buys, 0)
    }

    func test_dibsHeldAtPay_withoutHeldUntil_hasNoEmptyDate() async {
        client.quote = NameChangeQuote(available: false, code: "dibs-held", domain: "cloudflare.com")
        let vm = makeVM()
        vm.name = "clou-dflare"
        await vm.pay()
        XCTAssertEqual(vm.message, "Held for the owner of cloudflare.com.")
    }

    // MARK: a held name proved at sign-up (.com dibs)

    private func heldAcme() {
        client.precheckAnswer = { n, _ in
            n == "acme" ? NameChangeQuote(available: false, code: "dibs-held", heldUntil: self.heldUntil, domain: "acme.com")
                        : NameChangeQuote(available: true, kind: "name-change", units: 10)
        }
    }

    func test_proveHeldName_validProof_thenPay20_buysTwoPacksAndRenames() async throws {
        heldAcme()
        let vm = makeVM()
        vm.name = "acme"
        await vm.checkNow()
        XCTAssertTrue(vm.isHeld)
        XCTAssertTrue(vm.canProve)
        XCTAssertFalse(vm.showsPickAnother)
        XCTAssertFalse(vm.canPay)

        await vm.prove()
        // The account opened under the suggested name, and the claim is signed with its key, under that name.
        XCTAssertEqual(opens, 1)
        let initiate = try XCTUnwrap(dibs.initiates.first)
        XCTAssertEqual(initiate.request.username, "plucky-avocet")
        XCTAssertEqual(initiate.request.name, "acme")
        XCTAssertNil(initiate.kind)
        XCTAssertEqual(initiate.request.irkPubHex, HexUtil.encode(keys.irk.publicKey.rawRepresentation))
        let bytes = NameDibsInitiate.canonicalBytes(username: initiate.request.username, name: initiate.request.name,
                                                    irkPubHex: initiate.request.irkPubHex, issuedAt: initiate.request.issuedAt)
        XCTAssertTrue(keys.irk.publicKey.isValidSignature(HexUtil.decode(initiate.signature)!, for: bytes))
        let claim = try XCTUnwrap(vm.proofClaim)
        XCTAssertEqual(claim.publishAt.dns.name, "_flagship-claim.acme.com")
        XCTAssertFalse(vm.canPay)

        await vm.checkProof()
        XCTAssertEqual(dibs.verifies.first?.request.username, "plucky-avocet")
        XCTAssertTrue(vm.isProven)
        XCTAssertTrue(vm.canPay)
        XCTAssertFalse(vm.showsWhy)
        XCTAssertEqual(vm.heldStatus, "You've proven you own acme.com. This name costs $20.")
        XCTAssertEqual(vm.payLabel, "Pay $20")

        client.quote = NameChangeQuote(available: true, kind: "dibs-claim", units: 20)
        await vm.pay()
        XCTAssertEqual(vm.phase, .done(name: "acme"))
        XCTAssertEqual(opens, 1)
        XCTAssertEqual(wallet.buys, 2)
        guard case .vouchers(let vs)? = client.payments.first else { return XCTFail("paid with vouchers") }
        XCTAssertEqual(vs.count, 20)
        XCTAssertEqual(client.log.first, "quote plucky-avocet->acme")
    }

    func test_proveHeldName_proofNotFound_saysSo_andNothingIsPaid() async {
        heldAcme()
        dibs.verifyError = DibsClientError(status: 409, message: "no proof found yet — publish it at …", code: "no-proof")
        let vm = makeVM()
        vm.name = "acme"
        await vm.checkNow()
        await vm.prove()
        await vm.checkProof()
        XCTAssertFalse(vm.isProven)
        XCTAssertNotNil(vm.proofClaim)
        XCTAssertEqual(vm.proofError, "We couldn't find the code yet. DNS changes can take a few minutes, then tap Check now again.")
        XCTAssertFalse(vm.canPay)
        await vm.pay()
        XCTAssertTrue(client.payments.isEmpty)
        XCTAssertEqual(wallet.buys, 0)
        // The account exists under the suggested name, which the person may keep.
        vm.keepSuggested()
        XCTAssertEqual(vm.completedName, "plucky-avocet")
    }

    func test_proveHeldName_anotherAccountProvedFirst() async {
        heldAcme()
        dibs.initiateError = DibsClientError(status: 409, message: "another account has already proven that .com", code: "proven-elsewhere")
        let vm = makeVM()
        vm.name = "acme"
        await vm.checkNow()
        await vm.prove()
        XCTAssertEqual(vm.proof, ChooseAccountNameViewModel.Proof.none)
        XCTAssertEqual(vm.proofError, "Another account has already proven it owns acme.com.")
        XCTAssertFalse(vm.canPay)
    }

    func test_proveHeldName_thenADibsVoucherCodePays() async {
        heldAcme()
        dibs.initiateVerified = true
        let vm = makeVM()
        vm.name = "acme"
        await vm.checkNow()
        await vm.prove()
        XCTAssertTrue(vm.isProven)
        client.quote = NameChangeQuote(available: true, kind: "dibs-claim", units: 20)
        vm.code = "DIBS-CODE"
        await vm.useCode()
        XCTAssertEqual(vm.phase, .done(name: "acme"))
        XCTAssertEqual(client.payments, [.code("DIBS-CODE")])
        XCTAssertEqual(wallet.buys, 0)
    }

    func test_holdByTheDehyphenatedDotCom_offersNoProof_onlyTheGrantPath() async {
        client.precheckAnswer = { _, _ in NameChangeQuote(available: false, code: "dibs-held", heldUntil: self.heldUntil, domain: "cloudflare.com") }
        let vm = makeVM()
        vm.name = "clou-dflare"
        await vm.checkNow()
        XCTAssertFalse(vm.canProve)
        XCTAssertTrue(vm.showsPickAnother)
        XCTAssertTrue(vm.showsWhy)
    }

    func test_grantLink_liftsTheHold_andPaysWithoutAProof() async {
        client.precheckAnswer = { _, g in
            g == nil ? NameChangeQuote(available: false, code: "dibs-held", heldUntil: self.heldUntil, domain: "acme.com")
                     : NameChangeQuote(available: true, kind: "name-change", units: 10, paid: true)
        }
        client.quote = NameChangeQuote(available: true, kind: "name-change", units: 10, paid: true)
        let vm = makeVM(grant: NameGrant(name: "acme", code: "GRANTCODE", expiresAt: 1_900_000_000_000, free: true))
        await vm.checkNow()
        XCTAssertFalse(vm.isHeld)
        XCTAssertFalse(vm.canProve)
        await vm.continueWithGrant()
        XCTAssertEqual(vm.phase, .done(name: "acme"))
        XCTAssertTrue(dibs.initiates.isEmpty)
        XCTAssertEqual(wallet.buys, 0)
    }
}
