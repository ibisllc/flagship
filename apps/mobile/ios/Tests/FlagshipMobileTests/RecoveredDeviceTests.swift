import XCTest
import CryptoKit
@testable import Flagship
@testable import FlagshipAPI
@testable import FlagshipCore
@testable import FlagshipUI

/// A device back through cloud recovery: it finds its own entry again (or registers once and keeps that id), the
/// admin key's restore and backup are never silent, and Account security's code protection reads per account.
@MainActor
final class RecoveredDeviceTests: XCTestCase {

    private let user = "recov"
    private let current = "11111111111111111111111111111111"
    private let original = "22222222222222222222222222222222"
    private let other = "33333333333333333333333333333333"

    override func setUp() async throws {
        Keystore.setActiveProfile(user)
        Keystore.wipe()
        Keystore.setActiveProfile(nil)
    }

    override func tearDown() async throws {
        Keystore.setActiveProfile(user)
        Keystore.wipe()
        Keystore.setActiveProfile(nil)
    }

    // MARK: - Adoption

    private func pub(_ k: Curve25519.Signing.PrivateKey) -> String { HexUtil.encode(k.publicKey.rawRepresentation) }

    private func grants(_ entries: [(String, String, [String])]) -> [String: Any] {
        ["grants": entries.map { id, pub, scopes in
            ["username": user, "deviceId": id, "devicePubHex": pub, "scopes": scopes, "expiresAt": 9_999_999_999_999] as [String: Any]
        }]
    }

    private final class Box: @unchecked Sendable {
        var registered: [String] = []
        var saved: [String] = []
        var confirmed: String?
        var reclaimed: [String] = []
    }

    private func deps(_ box: Box, body: Any?, stored: [String: String] = [:], derived: [String: String] = [:],
                      former: String? = nil, reclaim: Bool = false) -> RecoveredDeviceAdoption.Deps {
        RecoveredDeviceAdoption.Deps(
            confirmedId: { box.confirmed },
            formerId: { former },
            grants: { body },
            storedKeyPub: { stored[$0] },
            derivedKeyPub: { derived[$0] },
            reclaim: { id, _, _ in if reclaim { box.reclaimed.append(id) }; return reclaim },
            register: { id in box.registered.append(id); return .registered },
            adopt: { box.saved.append($0) },
            confirm: { box.confirmed = $0 },
            now: { 1_000 })
    }

    func test_adoption_entryWhoseKeyThisPhoneHolds_isAdoptedAndSaved() async {
        let box = Box()
        let key = Curve25519.Signing.PrivateKey()
        let body = grants([(original, pub(key), ["admin", "browse"]), (other, pub(Curve25519.Signing.PrivateKey()), ["browse"])])
        let out = await RecoveredDeviceAdoption.run(account: user, currentId: current,
                                                    deps: deps(box, body: body, stored: [original: pub(key)]))
        XCTAssertEqual(out, .adopted(original))
        XCTAssertEqual(box.saved, [original])
        XCTAssertEqual(box.confirmed, original)
        XCTAssertTrue(box.registered.isEmpty)
    }

    func test_adoption_derivedKeyOfTheIdKeptAtSignOut_isAdopted_butNeverAnotherDevicesEntry() async {
        let box = Box()
        let mine = Curve25519.Signing.PrivateKey(), theirs = Curve25519.Signing.PrivateKey()
        let body = grants([(original, pub(mine), ["browse"]), (other, pub(theirs), ["browse"])])
        // The other member device also still signs with its derived key: this phone could derive it, but has no
        // evidence it is that device, so it is never taken.
        let derived = [original: pub(mine), other: pub(theirs)]
        let out = await RecoveredDeviceAdoption.run(account: user, currentId: current,
                                                    deps: deps(box, body: body, derived: derived, former: original))
        XCTAssertEqual(out, .adopted(original))

        let box2 = Box()
        let out2 = await RecoveredDeviceAdoption.run(account: user, currentId: current,
                                                     deps: deps(box2, body: body, derived: [other: pub(theirs)]))
        XCTAssertEqual(out2, .registered(current), "a derived key alone never adopts another device's entry")
        XCTAssertEqual(box2.saved, [current])
    }

    func test_adoption_keptEntryWithErasedKey_isReclaimedWithTheAdminRoot() async {
        let box = Box()
        let body = grants([(original, pub(Curve25519.Signing.PrivateKey()), ["admin", "browse"])])
        let out = await RecoveredDeviceAdoption.run(account: user, currentId: current,
                                                    deps: deps(box, body: body, former: original, reclaim: true))
        XCTAssertEqual(out, .reclaimed(original))
        XCTAssertEqual(box.reclaimed, [original])
        XCTAssertEqual(box.saved, [original])
        XCTAssertTrue(box.registered.isEmpty)
    }

    func test_adoption_noMatch_registersOnceAndSaves_andASecondUnlockDoesNotRegisterAgain() async {
        let box = Box()
        let body = grants([(other, pub(Curve25519.Signing.PrivateKey()), ["browse"])])
        let first = await RecoveredDeviceAdoption.run(account: user, currentId: current, deps: deps(box, body: body))
        XCTAssertEqual(first, .registered(current))
        XCTAssertEqual(box.registered, [current])
        XCTAssertEqual(box.saved, [current])

        let second = await RecoveredDeviceAdoption.run(account: user, currentId: current, deps: deps(box, body: body))
        XCTAssertEqual(second, .alreadyConfirmed)
        XCTAssertEqual(box.registered, [current], "a later unlock never registers another device")
    }

    func test_adoption_unreadableDeviceList_registersNothing() async {
        let box = Box()
        let out = await RecoveredDeviceAdoption.run(account: user, currentId: current, deps: deps(box, body: nil))
        XCTAssertEqual(out, .unavailable)
        XCTAssertTrue(box.registered.isEmpty)
        XCTAssertNil(box.confirmed)
    }

    func test_liveDevices_skipsExpiredRevokedAndOtherAccounts() {
        let p = pub(Curve25519.Signing.PrivateKey())
        let body: [String: Any] = ["grants": [
            ["username": user, "deviceId": original, "devicePubHex": p, "scopes": ["browse"], "expiresAt": 5_000],
            ["username": user, "deviceId": original, "devicePubHex": p, "scopes": ["admin"], "expiresAt": 5_000],
            ["username": user, "deviceId": other, "devicePubHex": p, "scopes": ["browse"], "expiresAt": 500],
            ["username": user, "deviceId": current, "devicePubHex": p, "scopes": ["browse"], "expiresAt": 5_000, "revokedAt": 1],
            ["username": "someone", "deviceId": current, "devicePubHex": p, "scopes": ["browse"], "expiresAt": 5_000],
        ]]
        let live = RecoveredDeviceAdoption.liveDevices(body, account: user, now: 1_000)
        XCTAssertEqual(live.map(\.deviceId), [original])
        XCTAssertEqual(Set(live.first?.scopes ?? []), ["admin", "browse"])
    }

    func test_signOut_erasesTheDeviceKey_andKeepsOnlyTheId() throws {
        Keystore.setActiveProfile(user)
        Keystore.storeAccountDeviceId(original, accountId: user)
        try Keystore.storeAccountDeviceSigningKey(Curve25519.Signing.PrivateKey(), accountId: user, deviceId: original)
        Keystore.wipe()
        XCTAssertNil(Keystore.storedAccountDeviceSigningKey(accountId: user, deviceId: original))
        XCTAssertNil(Keystore.accountDeviceId(accountId: user))
        XCTAssertEqual(Keystore.formerAccountDeviceId(accountId: user), original)
    }

    // MARK: - Admin key in cloud recovery

    private func freshState() -> AdminKeyBackupState {
        let name = "recovered-device-tests-\(UUID().uuidString)"
        return AdminKeyBackupState(defaults: { UserDefaults(suiteName: name)! })
    }

    struct Refused: Error {}

    func test_recovery_adminKeyImportFailure_isShown_andRestoreClearsIt() async throws {
        Keystore.setActiveProfile(user)
        _ = try await Keystore.openAccountRoots(reason: "test")
        XCTAssertTrue(Keystore.hasAdminRoot)
        let umk = try await Keystore.currentUMK(reason: "test")
        let server = MockFlagshipServerClient()
        let state = freshState()
        let setup = RecoveryViewModel(client: server, webAuthn: MockWebAuthnProvider(), username: { [user] in user }, adminKeyState: state)
        await setup.setup(umkSeed: umk, passphrase: "correcthorse")
        guard case .registered = setup.phase else { return XCTFail("setup: \(setup.phase)") }
        XCTAssertFalse(setup.adminRootBackupFailed)
        XCTAssertFalse(state.backupMissing(user))

        Keystore.wipe()
        let imports = Counter()
        let vm = RecoveryViewModel(client: server, webAuthn: MockWebAuthnProvider(),
                                   importAdminRoot: { _ in imports.bump(); throw Refused() }, adminKeyState: state)
        let seed = await vm.recover(username: user, passphrase: "correcthorse")
        XCTAssertNotNil(seed, "the account key still comes back")
        XCTAssertEqual(imports.value, 2, "the import is tried once more before giving up")
        XCTAssertTrue(vm.adminRootRestoreFailed)
        XCTAssertEqual(state.notice(user, holdsAdminKey: false), .restore)

        // Account security's "Restore admin key from cloud recovery" retries and clears the notice.
        let card = AdminKeyBackupViewModel(username: { [user] in user }, holdsAdminKey: { false }, state: state,
                                           restore: { _, _, _ in }, backUp: { _, _, _ in XCTFail("not a backup") })
        XCTAssertEqual(card.notice, .restore)
        await card.run(passphrase: "correcthorse")
        XCTAssertEqual(card.phase, .done)
        XCTAssertNil(card.notice)
        XCTAssertFalse(state.restoreNeeded(user))
    }

    func test_recovery_adminKeyImportSucceedsOnSecondTry_showsNothing() async throws {
        Keystore.setActiveProfile(user)
        _ = try await Keystore.openAccountRoots(reason: "test")
        let umk = try await Keystore.currentUMK(reason: "test")
        let server = MockFlagshipServerClient()
        let state = freshState()
        let setup = RecoveryViewModel(client: server, webAuthn: MockWebAuthnProvider(), username: { [user] in user }, adminKeyState: state)
        await setup.setup(umkSeed: umk, passphrase: "correcthorse")
        Keystore.wipe()
        let imports = Counter()
        let vm = RecoveryViewModel(client: server, webAuthn: MockWebAuthnProvider(),
                                   importAdminRoot: { _ in imports.bump(); if imports.value == 1 { throw Refused() }; return "" },
                                   adminKeyState: state)
        _ = await vm.recover(username: user, passphrase: "correcthorse")
        XCTAssertFalse(vm.adminRootRestoreFailed)
        XCTAssertNil(state.notice(user, holdsAdminKey: false))
    }

    func test_adminKeyBackup_failureStaysRetryable() async {
        let state = freshState()
        state.setBackupMissing(user, true)
        let attempts = Counter()
        let card = AdminKeyBackupViewModel(username: { [user] in user }, holdsAdminKey: { true }, state: state,
                                           restore: { _, _, _ in XCTFail("not a restore") },
                                           backUp: { _, _, _ in attempts.bump(); if attempts.value == 1 { throw Refused() } })
        XCTAssertEqual(card.notice, .backUp)
        await card.run(passphrase: "correcthorse")
        if case .failed = card.phase {} else { XCTFail("a failed backup is shown: \(card.phase)") }
        XCTAssertEqual(card.notice, .backUp)
        await card.run(passphrase: "correcthorse")
        XCTAssertEqual(card.phase, .done)
        XCTAssertNil(card.notice)
    }

    // MARK: - Account security

    func test_accountSecurity_buttonEnabledOnlyOnAnAdminDevice() {
        let server = MockFlagshipServerClient()
        XCTAssertFalse(AccountSecurityViewModel(server: server, username: { "a" }, canChange: { false }).codeProtectionButtonEnabled)
        XCTAssertTrue(AccountSecurityViewModel(server: server, username: { "a" }, canChange: { true }).codeProtectionButtonEnabled)
    }

    func test_accountSecurity_badgePerAccountType() async throws {
        let server = MockFlagshipServerClient()
        server.simulatedLatency = 0
        try await server.claimUsername(UsernameClaimRequest(
            request: .init(username: "alice", irkPub: String(repeating: "00", count: 32), issuedAt: 0),
            signature: String(repeating: "00", count: 64)))
        let vm = AccountSecurityViewModel(server: server, username: { "alice" }, canChange: { true })
        await vm.load()
        XCTAssertEqual(vm.badgeTitle, String(localized: "Single-device account"))
        XCTAssertEqual(vm.badgeDetail, String(localized: "Recovery needs your recovery passphrase and passkey. If your account key changed since you set it up, there's a 3-day wait."))
        server.accountTypeByUser["alice"] = "multi"
        await vm.load()
        XCTAssertEqual(vm.badgeTitle, String(localized: "Code protection is on"))
        XCTAssertEqual(vm.badgeDetail, String(localized: "Recovery needs a 6-digit authenticator code (or a recovery code) and a 24-hour wait."))
    }

    func test_accountSecurity_codeProtectionUnderAdvancedOnPersonalAccounts() {
        let server = MockFlagshipServerClient()
        let personal = AccountSecurityViewModel(server: server, username: { "a" }, canChange: { true }, isOrganization: { false })
        let org = AccountSecurityViewModel(server: server, username: { "a" }, canChange: { true }, isOrganization: { true })
        XCTAssertEqual(personal.codeProtectionPlacement, .advanced)
        XCTAssertEqual(org.codeProtectionPlacement, .visible)
    }
}

private final class Counter: @unchecked Sendable {
    private(set) var value = 0
    func bump() { value += 1 }
}
