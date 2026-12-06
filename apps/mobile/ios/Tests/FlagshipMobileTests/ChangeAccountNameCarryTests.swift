import XCTest
import CryptoKit
@testable import FlagshipAPI
@testable import FlagshipCore
@testable import FlagshipUI
@testable import Flagship

/// Settings → "Change your account name" on an account in use: after `.com`'s rename the phone signs everything again
/// under the new name, as the webapp's settle does (lib/chooseName.js settleRenamedAccount): the grants, the server
/// order, the serving setting and its first lease, direct access and the derived direct names, the voi.ci page's index
/// and the sealed Messages state and call hours. A resume after a crash runs the same settle.
@MainActor
final class ChangeAccountNameCarryTests: XCTestCase {
    typealias Base = ChooseAccountNameViewModelTests

    private let old = "acme", new = "acme-tools"
    private let deviceId = String(repeating: "a", count: 32)
    private let otherDevice = String(repeating: "b", count: 32)
    private let stk = String(repeating: "c", count: 64)
    private let boxPub = String(repeating: "d", count: 64)
    private let now: Int64 = 1_800_000_000_000
    private var client = Base.FakeClient()
    private var store = Base.MemoryStore()
    private let server = MockFlagshipServerClient()
    private let mailbox = MockSecretMailboxClient()
    private let direct = MockDirectNamesClient()
    private let voici = MockVoiciComClient()
    private var adopted: [String] = []
    private let hours = VoiciCallHours(days: "1111100", from: "0900", to: "1800", zone: "UTC")
    private var keys: OpenedAccountKeys!
    private var pageSeq: Int64 = 0

    private func load(_ rel: String) throws -> JSONValue {
        let url = URL(fileURLWithPath: #filePath).deletingLastPathComponent().appendingPathComponent("../../../../../" + rel).standardized
        return try XCTUnwrap(JSONValue.parse(utf8: Array(try Data(contentsOf: url))))
    }

    private func grant(_ id: String, device: String, scopes: String) -> AccountDirectoryGrant {
        AccountDirectoryGrant(grantId: id, username: old, deviceId: device, devicePubHex: String(repeating: "e", count: 64), scopesJson: scopes,
                              issuedAt: now - 1_000, expiresAt: now + 1_000_000, signatureHex: "", revokedAt: nil, signerRoot: "irk")
    }

    override func setUp() async throws {
        keys = OpenedAccountKeys(username: old, deviceId: deviceId, grantId: "", scopes: OpenAccountViewModel.foundingScopes,
                                 irk: .init(), adminRoot: .init(), deviceKey: .init(), umk: Data(repeating: 7, count: 32),
                                 accountDisplayName: "Acme", deviceDisplayName: "Test iPhone")
        server.simulatedLatency = 0
        let grants = [grant("own-grant", device: deviceId, scopes: #"["admin"]"#), grant("their-grant", device: otherDevice, scopes: #"["browse"]"#)]
        for name in [old, new] {
            server.accountDirectories[name] = AccountDirectoryResponse(accountId: name, accountProfile: nil, devices: [], grants: grants,
                                                                       selfProfiles: [], managedProfiles: [])
        }
        let home = "home.\(old).flagship.services"
        mailbox.serving = [AccountServingEntry(
            serverDomain: home, boxPub: boxPub, regGen: 2,
            policy: SignedServingRecord(record: ServingPolicy(account: old, box: boxPub, regGen: 2, policyGen: 3, grace: .sevenDays, onLapse: .stopApps,
                                                              scopeSha256: ServingAuthority.boxScopeSha256(serverFqdn: home, account: old)!, issuedAt: 1),
                                        signature: String(repeating: "0", count: 128)))]
        direct.scripted = DirectAccountState(
            servers: [DirectServerState(serverDomain: home, on: true, addresses: ["1.2.3.4"])],
            names: [DirectNameState(name: "blog--\(old).fshp.app", serverDomain: home, enabled: true, state: "published"),
                    DirectNameState(name: "mine.fshp.app", serverDomain: home, enabled: true, state: "published")])

        // `.com` moved the page, the state and the call hours to the new name; each is still signed or sealed for the old.
        let adminPub = HexUtil.encode(keys.adminRoot.publicKey.rawRepresentation)
        voici.keys[new] = VoiciAccountKeys(irkPub: HexUtil.encode(keys.irk.publicKey.rawRepresentation), adminRootPub: adminPub)
        var idx = try XCTUnwrap(VoiciPage.parseVoiciPageIndex(try load("packages/protocol/test-vectors/voici-calls/vectors.json")["pageV2"]!["signed"]!))
        idx.username = old
        idx.signerKind = "admin-root"
        idx.pieces.append(VoiciPieceRef(role: "share", sha256: String(repeating: "ab", count: 32), size: 100))
        pageSeq = idx.seq
        for p in idx.pieces { voici.pieces[idx.pageId, default: [:]][p.sha256] = [UInt8](repeating: 0, count: Int(p.size)) }
        voici.pages[new] = try VoiciPage.signVoiciPageIndex(idx, signerSeed: Array(keys.adminRoot.rawRepresentation)).json
        voici.now = { [now] in now }
        let umk = Array(keys.umk)
        voici.states[new] = try VoiciMessages.sealMessagesState(stateKey: VoiciMessages.deriveMessagesStateKey(umk: umk), username: old, version: 3,
                                                                state: MessagesState()).json
        voici.callSettingsBlobs[new] = try VoiciCallSettingsSync.seal(key: VoiciCallSettingsSync.deriveKey(umk: umk), username: old, version: 2,
                                                                       settings: VoiciCallSettingsValue(hours: hours, updatedAt: 5))
    }

    private let commander = MockBoxCommander()

    private var settings: SettingsAccountRename {
        let mailbox = mailbox
        let carrier = AccountRenameCarrier(
            voici: voici, mailbox: mailbox, direct: direct, box: { _ in nil },
            renewer: { u in
                ServingRenewer(username: u, mailbox: mailbox, box: nil, renewalKey: { nil }, silentAdminRoot: { nil }, deviceKeyPub: { nil },
                               delegation: { _ in nil }, recordDelegation: { _ in })
            },
            apex: "flagship.services", commander: commander, threadSeedRoot: { [unowned self] in Array(self.keys.umk) }, now: { [now] in now })
        return SettingsAccountRename.make(client: client, server: server, mailbox: mailbox, direct: direct, serverOrder: { [stk] in [stk] },
                                          carrier: carrier, adopt: { [unowned self] rec, _ in adopted.append(rec.newName) }, now: { [now] in now })
    }

    /// Everything the webapp signs again after a rename is signed again by the phone, under the new name (the server order as a new command).
    private func assertCarried(file: StaticString = #filePath, line: UInt = #line) throws {
        let adminPub = HexUtil.encode(keys.adminRoot.publicKey.rawRepresentation)
        let newHome = "home.\(new).flagship.services"

        // Grants: this device's under the new name, its old one revoked, the other device's signed again.
        XCTAssertTrue(client.minted.contains { $0.username == new && $0.deviceId == deviceId }, file: file, line: line)
        XCTAssertTrue(client.minted.contains { $0.username == new && $0.deviceId == otherDevice && $0.scopes == ["browse"] }, file: file, line: line)
        XCTAssertTrue(client.revoked.contains { $0.grantId == "own-grant" && $0.username == new }, file: file, line: line)
        XCTAssertTrue(client.revoked.contains { $0.grantId == "their-grant" }, file: file, line: line)

        // The server order.
        let order = try XCTUnwrap(commander.sent.last, file: file, line: line)
        XCTAssertEqual(order.op, "server.order", file: file, line: line)
        XCTAssertEqual(order.payload["order"], [.string(stk)], file: file, line: line)
        XCTAssertEqual(order.delivery, .lane, file: file, line: line)

        // The serving setting for the server's new name, one generation up, and its first lease.
        let posted = try XCTUnwrap(mailbox.servingPolicies.last, file: file, line: line)
        XCTAssertEqual(posted.username, new, file: file, line: line)
        XCTAssertEqual(posted.body.policy.account, new, file: file, line: line)
        XCTAssertEqual(posted.body.policy.policyGen, 4, file: file, line: line)
        XCTAssertEqual(posted.body.policy.grace, "7d", file: file, line: line)
        XCTAssertEqual(posted.body.policy.scopeSha256, ServingAuthority.boxScopeSha256(serverFqdn: newHome, account: new), file: file, line: line)
        XCTAssertTrue(ServingAuthority.verifyEd25519(try posted.body.policy.canonicalBytes(), signatureHex: posted.body.signature, publicKeyHex: adminPub),
                      file: file, line: line)
        XCTAssertEqual(mailbox.servingLeasePosts.last?.body.leases.first?.lease.account, new, file: file, line: line)

        // Direct access and the derived name (the vanity name is left as it is).
        let access = try XCTUnwrap(direct.accessOrders.last, file: file, line: line)
        XCTAssertEqual(access.order.serverDomain, newHome, file: file, line: line)
        XCTAssertTrue(DirectAccess.verify(access.order, signatureHex: access.signatureHex, pub: keys.adminRoot.publicKey.rawRepresentation), file: file, line: line)
        XCTAssertEqual(direct.nameOrders.map(\.order.name), ["blog--\(new).fshp.app"], file: file, line: line)
        XCTAssertEqual(direct.nameOrders.first?.order.serverDomain, newHome, file: file, line: line)

        // The page: one seq up under the new name, the share card left out.
        guard case .ok(let page) = VoiciPage.checkVoiciPageIndex(try XCTUnwrap(voici.pages[new]), username: new, sensitiveKind: "admin-root",
                                                                 sensitivePub: adminPub) else { return XCTFail("page signed for \(new)", file: file, line: line) }
        XCTAssertEqual(page.seq, pageSeq + 1, file: file, line: line)
        XCTAssertFalse(page.pieces.contains { $0.role == "share" }, file: file, line: line)

        // Messages state and call hours: sealed for the new name, one version up.
        let umk = Array(keys.umk)
        XCTAssertNotNil(VoiciMessages.openMessagesState(stateKey: VoiciMessages.deriveMessagesStateKey(umk: umk), username: new, blob: voici.states[new]),
                        file: file, line: line)
        XCTAssertEqual(voici.states[new]?["version"]?.time, 4, file: file, line: line)
        XCTAssertEqual(VoiciCallSettingsSync.open(key: VoiciCallSettingsSync.deriveKey(umk: umk), username: new, blob: voici.callSettingsBlobs[new])?.hours,
                       hours, file: file, line: line)

        XCTAssertEqual(adopted, [new], file: file, line: line)
        XCTAssertNil(store.record, file: file, line: line)
    }

    func test_rename_reSignsPageMessagesServingAndDirect_underTheNewName() async throws {
        client.quote = NameChangeQuote(available: true, kind: "name-change", units: 10, paid: true)
        let vm = ChooseAccountNameViewModel(
            suggested: old, grant: NameGrant(name: new, code: "abc", expiresAt: 1_900_000_000_000, free: true),
            openAccount: { [unowned self] in keys }, client: client, dibs: nil, server: server, wallet: Base.FakeWallet(), store: store,
            bindPq: { _, _ in XCTFail("Settings never binds through the sign-up path") }, now: { [now] in now }, settings: settings, signRename: { from, to in ["op": "com.account-rename", "payload": ["from": .string(from), "to": .string(to)]] })
        vm.name = new
        vm.acceptWarning()
        vm.confirmName = new
        await vm.continueWithGrant()
        XCTAssertEqual(vm.phase, .done(name: new))
        try assertCarried()
    }

    /// The app died after `.com`'s rename: at the next unlock the resume runs the Settings settle, from the carry the
    /// pending record kept, not the sign-up finisher.
    func test_crashAfterRename_resumeRunsTheWholeSettle() async throws {
        let carry = AccountRenameCarry.of(serving: AccountServingResponse(servers: mailbox.serving), direct: direct.scripted, serverOrder: [stk])
        store.record = PendingAccountRename(oldName: old, newName: new, deviceId: deviceId, oldGrantId: "own-grant",
                                            irkPubHex: HexUtil.encode(keys.irk.publicKey.rawRepresentation), stage: .renamed,
                                            accountDisplayName: "Acme", deviceDisplayName: "Test iPhone", fromSettings: true, carry: carry)
        let resume = AccountRenameResume(store: store)
        let slot = await resume.atLaunch(slot: old, client: client, moveSlot: { _, _ in })
        XCTAssertEqual(slot, new)
        XCTAssertTrue(resume.needsFinish)
        var openedFor: [String] = []
        await resume.finishIfNeeded(client: client, server: server, wallet: nil, settings: settings,
                                    keys: { [unowned self] rec, _ in openedFor.append(rec.oldName); return keys })
        XCTAssertEqual(openedFor, [old])
        XCTAssertFalse(resume.needsFinish)
        try assertCarried()
    }

    func test_pendingRecord_keepsTheCarry() throws {
        let carry = AccountRenameCarry(policies: [.init(serverDomain: "home.acme.flagship.services", box: boxPub, regGen: 1, policyGen: 1, grace: "30d", onLapse: "stop-apps")],
                                       serverOrder: [stk])
        let rec = PendingAccountRename(oldName: old, newName: new, deviceId: deviceId, oldGrantId: "g", irkPubHex: "00", accountDisplayName: "A",
                                       deviceDisplayName: "D", fromSettings: true, carry: carry)
        let back = try JSONDecoder().decode(PendingAccountRename.self, from: try JSONEncoder().encode(rec))
        XCTAssertEqual(back, rec)
        // A record from before the carry still reads (a sign-up rename).
        let legacy = #"{"oldName":"a","newName":"b","deviceId":"d","oldGrantId":"g","newGrantId":"n","irkPubHex":"00","stage":"renamed","spentNullifiers":[],"accountDisplayName":"A","deviceDisplayName":"D"}"#
        let l = try JSONDecoder().decode(PendingAccountRename.self, from: Data(legacy.utf8))
        XCTAssertNil(l.fromSettings)
        XCTAssertNil(l.carry)
    }

    func test_scopeHash_andDerivedNames_matchTheWebapp() {
        // packages/protocol/test-vectors/serving-authority nameLists[0].
        XCTAssertEqual(ServingAuthority.boxScopeSha256(serverFqdn: "home.alice.flagship.services", account: "alice"),
                       "1bdf6b5c9528dd6376f4f02d531aa421be802476507ba57d0a80c3ad76f12feb")
        XCTAssertNil(ServingAuthority.boxScopeSha256(serverFqdn: "home.bob.flagship.services", account: "alice"))
        XCTAssertEqual(AccountRenameCarry.renamedDirectName("blog--acme.fshp.app", old: "acme", new: "acme-tools"), "blog--acme-tools.fshp.app")
        XCTAssertNil(AccountRenameCarry.renamedDirectName("mine.fshp.app", old: "acme", new: "acme-tools"))
        XCTAssertNil(AccountRenameCarry.renamedDirectName("--acme.fshp.app", old: "acme", new: "acme-tools"))
    }
}
