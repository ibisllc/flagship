import XCTest
import CryptoKit
@testable import Flagship
@testable import FlagshipAPI
@testable import FlagshipCore
@testable import FlagshipUI

/// Covers the export + import view models that drive the `.flagshipkey`
/// backup UI. Crypto byte-compat lives in KeyfileTests; these pin the
/// VM state machines + the seams (UMK read on export, UMK install +
/// takeover re-pair on import).
@MainActor
final class KeyfileViewModelsTests: XCTestCase {

    override func tearDown() async throws {
        // Import installs a UMK and rotates the IRK (persisting the version
        // + pending slots in the real keychain). Clear them so later tests
        // don't inherit a stale IRK version — same hygiene as
        // ReplaceDeviceViewModelTests.
        Keystore.wipe()
        try? Keystore.setPendingIrkRotationVersion(nil)
        try await super.tearDown()
    }

    private func makeServer() -> MockFlagshipServerClient {
        let s = MockFlagshipServerClient()
        s.simulatedLatency = 0
        return s
    }

    final class InstallSpy: @unchecked Sendable {
        private(set) var installed: [SymmetricKey] = []
        func record(_ seed: SymmetricKey) { installed.append(seed) }
        var callCount: Int { installed.count }
    }

    // MARK: - Export

    func test_export_gateRequiresMinimumPassphraseAndControlAcknowledgment() {
        let vm = KeyfileExportViewModel(username: "harry", readUMK: { _ in SymmetricKey(size: .bits256) })
        XCTAssertFalse(vm.canCreate)
        vm.passphrase = "weak"
        vm.confirmPassphrase = "weak"
        XCTAssertFalse(vm.canCreate, "weak passphrase blocks")
        vm.passphrase = "twelveletters"
        vm.confirmPassphrase = "twelveletters"
        XCTAssertTrue(vm.passphraseStrong)
        XCTAssertTrue(vm.passphrasesMatch)
        XCTAssertFalse(vm.canCreate, "acknowledgment still unchecked")
        vm.ackControl = true
        XCTAssertTrue(vm.canCreate)
    }

    func test_export_mismatchedConfirmBlocks() {
        let vm = KeyfileExportViewModel(username: "harry", readUMK: { _ in SymmetricKey(size: .bits256) })
        vm.passphrase = "Str0ng-Passphrase!"
        vm.confirmPassphrase = "Different-One99!"
        vm.ackControl = true
        XCTAssertFalse(vm.passphrasesMatch)
        XCTAssertFalse(vm.canCreate)
    }

    func test_export_producesReadableKeyfile() async throws {
        let umk = SymmetricKey(size: .bits256)
        let vm = KeyfileExportViewModel(username: "harry", accountId: "acct-9", readUMK: { _ in umk })
        vm.passphrase = "Str0ng-Passphrase!"
        vm.confirmPassphrase = "Str0ng-Passphrase!"
        vm.ackControl = true

        await vm.createBackup()

        guard case .ready(let text) = vm.phase else {
            return XCTFail("expected .ready, got \(vm.phase)")
        }
        // The file the export produced unwraps back to the same UMK.
        let (recovered, meta) = try Keyfile.unwrap(fileText: text, passphrase: "Str0ng-Passphrase!")
        XCTAssertEqual(recovered.withUnsafeBytes { Data($0) }, umk.withUnsafeBytes { Data($0) })
        XCTAssertEqual(meta.username, "harry")
        XCTAssertEqual(meta.accountId, "acct-9")
    }

    func test_export_suggestedFilename() {
        XCTAssertEqual(KeyfileExportViewModel(username: "harry").suggestedFilename, "harry.flagshipkey")
        XCTAssertEqual(KeyfileExportViewModel(username: "").suggestedFilename, "account.flagshipkey")
    }

    func test_export_strengthRule() {
        XCTAssertFalse(KeyfileExportViewModel.isStrong("short"))
        XCTAssertFalse(KeyfileExportViewModel.isStrong("elevenchars"))
        XCTAssertTrue(KeyfileExportViewModel.isStrong("twelveletters"))
        XCTAssertTrue(KeyfileExportViewModel.isStrong("aaaaaaaaaaaa"))
    }

    // MARK: - Import

    /// Build a keyfile for `username` so the import VM can unwrap it.
    private func makeKeyfile(username: String, passphrase: String, umk: SymmetricKey) throws -> String {
        let fast = Keyfile.ArgonParams(m: 256, t: 1, p: 1)
        let meta = Keyfile.Meta(username: username, accountId: nil, createdAt: "2026-05-25T00:00:00.000Z")
        return try Keyfile.wrap(umkSeed: umk, passphrase: passphrase, meta: meta, params: fast)
    }

    /// A key file that holds the account's current key signs this device in at once, as one more device: the UMK is
    /// installed, the registered key adopted, and nothing is sent (no re-pair, no wait). Webapp d72230077, Android
    /// 88287c023.
    func test_import_currentKey_signsInAtOnce_noTakeover() async throws {
        let server = makeServer()
        let umk = SymmetricKey(size: .bits256)
        let v1 = try IrkLineage.key(umk: umk, scheme: .ios, version: 1)
        server.seedClaimedUsername("harry", irkPubHex: v1.pubHex)
        let file = try makeKeyfile(username: "harry", passphrase: "the-right-pass", umk: umk)
        let spy = InstallSpy()
        let vm = KeyfileImportViewModel(server: server, installUMK: { seed, _ in spy.record(seed) })
        var adopted: IrkLineage.Key?
        vm.adoptIrk = { adopted = $0 }
        vm.passphrase = "the-right-pass"

        await vm.importBackup(fileText: file)

        XCTAssertEqual(vm.phase, .finalized(username: "harry"))
        XCTAssertEqual(spy.callCount, 1)
        XCTAssertEqual(spy.installed.first?.withUnsafeBytes { Data($0) }, umk.withUnsafeBytes { Data($0) })
        XCTAssertEqual(adopted?.pubHex, v1.pubHex)
        XCTAssertNil(server.lastRePairInitiate, "a key file that holds the account's key never starts a takeover")
        XCTAssertNil(server.lastRePairComplete)
    }

    /// Windows acceptance 2026-11-05, Failure 4: an account made on Android registers Android's derivation of the
    /// UMK, not this app's v1. The file signs in with the key the account holds, whichever client made it.
    func test_import_accountMadeOnAndroid_adoptsItsRegisteredKey() async throws {
        let server = makeServer()
        let umk = SymmetricKey(size: .bits256)
        let androidV3 = try IrkLineage.key(umk: umk, scheme: .android, version: 3)
        server.seedClaimedUsername("harry", irkPubHex: androidV3.pubHex)
        let file = try makeKeyfile(username: "harry", passphrase: "the-right-pass", umk: umk)
        let vm = KeyfileImportViewModel(server: server, installUMK: { _, _ in })
        var adopted: IrkLineage.Key?
        vm.adoptIrk = { adopted = $0 }
        vm.passphrase = "the-right-pass"

        await vm.importBackup(fileText: file)

        XCTAssertEqual(vm.phase, .finalized(username: "harry"))
        XCTAssertEqual(adopted?.scheme, .android)
        XCTAssertEqual(adopted?.version, 3)
        XCTAssertNil(server.lastRePairInitiate)
    }

    private func makeV2Keyfile(username: String, umk: SymmetricKey, adminRootSeed: Data) throws -> String {
        let fast = Keyfile.ArgonParams(m: 256, t: 1, p: 1)
        let meta = Keyfile.Meta(username: username, accountId: nil, createdAt: "2026-05-25T00:00:00.000Z")
        return try Keyfile.wrapAccount(umkSeed: umk.withUnsafeBytes { Data($0) }, adminRootSeed: adminRootSeed, servers: [],
                                       passphrase: "the-right-pass", meta: meta, params: fast)
    }

    /// A v2 file's admin root is kept only when it is the admin root `.com` serves for the account (and this device's
    /// pin, if any): installed and pinned, then the account opens.
    func test_import_v2_keepsTheAdminRootWhenItIsTheAccounts() async throws {
        let server = makeServer()
        let umk = SymmetricKey(size: .bits256)
        server.seedClaimedUsername("harry", irkPubHex: try IrkLineage.key(umk: umk, scheme: .ios, version: 1).pubHex)
        let root = Curve25519.Signing.PrivateKey()
        let rootPub = HexUtil.encode(root.publicKey.rawRepresentation)
        server.pinnedAdminRoots["harry"] = rootPub
        let file = try makeV2Keyfile(username: "harry", umk: umk, adminRootSeed: root.rawRepresentation)
        let vm = KeyfileImportViewModel(server: server, installUMK: { _, _ in })
        vm.adoptIrk = { _ in }
        var installed: Data?
        var pinned: String?
        vm.installAdminRoot = { installed = $0 }
        vm.adminRootPin = { nil }
        vm.pinAdminRoot = { pinned = $0 }
        vm.holdsAdminRoot = { false }
        vm.passphrase = "the-right-pass"

        await vm.importBackup(fileText: file)

        XCTAssertEqual(vm.phase, .finalized(username: "harry"))
        XCTAssertEqual(installed, root.rawRepresentation)
        XCTAssertEqual(pinned, rootPub)
    }

    /// Another admin root (an older one, another account's, or one this device's pin disagrees with) is never
    /// installed, and a screen says so before the app opens.
    func test_import_v2_dropsAnAdminRootThatIsNotTheAccounts_andSaysSo() async throws {
        for (served, pin) in [(HexUtil.encode(Curve25519.Signing.PrivateKey().publicKey.rawRepresentation), nil as String?),
                              (nil as String?, nil as String?),
                              ("SELF", HexUtil.encode(Curve25519.Signing.PrivateKey().publicKey.rawRepresentation))] {
            let server = makeServer()
            let umk = SymmetricKey(size: .bits256)
            server.seedClaimedUsername("harry", irkPubHex: try IrkLineage.key(umk: umk, scheme: .ios, version: 1).pubHex)
            let root = Curve25519.Signing.PrivateKey()
            let rootPub = HexUtil.encode(root.publicKey.rawRepresentation)
            if let served { server.pinnedAdminRoots["harry"] = served == "SELF" ? rootPub : served }
            let file = try makeV2Keyfile(username: "harry", umk: umk, adminRootSeed: root.rawRepresentation)
            let vm = KeyfileImportViewModel(server: server, installUMK: { _, _ in })
            vm.adoptIrk = { _ in }
            var installed = false
            var pinned = false
            vm.installAdminRoot = { _ in installed = true }
            vm.adminRootPin = { pin }
            vm.pinAdminRoot = { _ in pinned = true }
            vm.holdsAdminRoot = { false }
            vm.passphrase = "the-right-pass"

            await vm.importBackup(fileText: file)

            XCTAssertEqual(vm.phase, .adminRootNotKept(username: "harry"))
            XCTAssertFalse(installed)
            XCTAssertFalse(pinned)
            vm.continueAfterNotice()
            XCTAssertEqual(vm.phase, .finalized(username: "harry"), "the notice is read, then the account opens")
            XCTAssertNil(server.lastRePairInitiate)
        }
    }

    func test_import_anotherAccountsKeyFile_refusedWithASentence_installsNothing() async throws {
        let server = makeServer()
        let other = try IrkLineage.key(umk: SymmetricKey(size: .bits256), scheme: .android, version: 1)
        server.seedClaimedUsername("harry", irkPubHex: other.pubHex)
        let file = try makeKeyfile(username: "harry", passphrase: "the-right-pass", umk: SymmetricKey(size: .bits256))
        let spy = InstallSpy()
        let vm = KeyfileImportViewModel(server: server, installUMK: { seed, _ in spy.record(seed) })
        vm.passphrase = "the-right-pass"

        await vm.importBackup(fileText: file)

        guard case .failed(let msg) = vm.phase else { return XCTFail("expected .failed, got \(vm.phase)") }
        XCTAssertTrue(msg.contains("harry"))
        XCTAssertFalse(msg.contains("IRK"))
        XCTAssertEqual(spy.callCount, 0, "nothing is installed")
        XCTAssertNil(server.lastRePairInitiate, "nothing is sent")
    }

    func test_import_wrongPassphrase_failsBeforeInstall() async throws {
        let server = makeServer()
        let umk = SymmetricKey(size: .bits256)
        let file = try makeKeyfile(username: "harry", passphrase: "the-right-pass", umk: umk)
        let spy = InstallSpy()
        let vm = KeyfileImportViewModel(server: server, installUMK: { seed, _ in spy.record(seed) })
        vm.passphrase = "the-wrong-pass"

        await vm.importBackup(fileText: file)

        guard case .failed(let msg) = vm.phase else {
            return XCTFail("expected .failed, got \(vm.phase)")
        }
        XCTAssertEqual(msg, "That passphrase didn't open the file.")
        XCTAssertEqual(spy.callCount, 0, "must not install on a wrong passphrase")
        XCTAssertNil(server.lastRePairInitiate)
    }

    func test_import_notAKeyfile_failsWithKeyfileCopy() async {
        let server = makeServer()
        let vm = KeyfileImportViewModel(server: server, installUMK: { _, _ in })
        vm.passphrase = "whatever-pass"
        await vm.importBackup(fileText: "{\"not\":\"a keyfile\"}")
        guard case .failed(let msg) = vm.phase else {
            return XCTFail("expected .failed, got \(vm.phase)")
        }
        XCTAssertEqual(msg, "This isn't a Flagship key file.")
    }

    func test_import_emptyPassphrase_blocks() async {
        let server = makeServer()
        let vm = KeyfileImportViewModel(server: server, installUMK: { _, _ in })
        XCTAssertFalse(vm.canImport)
        await vm.importBackup(fileText: "{}")
        guard case .failed = vm.phase else {
            return XCTFail("expected .failed for empty passphrase, got \(vm.phase)")
        }
    }
}
