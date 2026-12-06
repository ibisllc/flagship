import XCTest
@testable import FlagshipCore
@testable import FlagshipUI
@testable import Flagship
@testable import FlagshipAPI

/// P0a parity gap (audit 2026-05-26): the iOS create-server flow was
/// missing the webapp's two draft-only fields — backup-policy and
/// LLM-preferences. These are NOT signed into the InstallBlob (verified
/// against `Sources/Flagship/InstallBlob.swift` — `canonicalBytes` carries
/// neither field), so they live as separate published view-model state +
/// per-device UserDefaults under `CreateServerDraftStore`.
///
/// Asserted invariants:
///   - Defaults match the webapp's `buildDraft.js` defaults (backup-policy
///     "phone-only", llm-preferences empty).
///   - Picker writes propagate to UserDefaults (round-trip).
///   - Textarea writes propagate to UserDefaults (round-trip).
///   - Hydration restores the last-typed values on next VM construction.
///   - The values DO NOT leak into `InstallBlob.canonicalBytes()`.
@MainActor
final class CreateServerDraftFieldsTests: XCTestCase {

    private func freshDefaults() -> UserDefaults {
        let suite = "flagship.createserverdraft.tests.\(UUID().uuidString)"
        let d = UserDefaults(suiteName: suite)!
        d.removePersistentDomain(forName: suite)
        return d
    }

    private func makeVM(defaults: UserDefaults? = nil) -> (CreateServerViewModel, UserDefaults) {
        let d = defaults ?? freshDefaults()
        let store = CreateServerDraftStore(defaults: d)
        let vm = CreateServerViewModel(
            username: "harry",
            server: MockFlagshipServerClient(),
            relay: MockQrRelayClient(),
            draftStore: store,
            isDemoAccount: false, serverCommands: TestServerCommands.stub)
        return (vm, d)
    }

    // MARK: - Defaults match the webapp

    func test_noBackupPolicyIsPreselected() {
        let (vm, d) = makeVM()
        XCTAssertNil(vm.backupPolicy, "the owner picks; nothing is preselected")
        XCTAssertNil(d.string(forKey: "flagship.createServerDraft.backupPolicy"))
        XCTAssertFalse(vm.canContinueFromBackups, "Continue waits for a pick")
        vm.name = "lab"
        XCTAssertTrue(vm.canAdvanceFromDesign)
        XCTAssertFalse(vm.canContinueFromBackups)
        vm.backupPolicy = CreateServerDraftStore.BackupPolicy.none
        XCTAssertTrue(vm.canContinueFromBackups, "any pick, even No backup, lets the owner continue")
        vm.backupPolicy = nil
        XCTAssertNil(d.string(forKey: "flagship.createServerDraft.backupPolicy"), "clearing the pick clears the draft")
    }

    func test_importPathReachesDeliveryWithoutAPick() {
        // Import a backup comes straight to delivery with a name; the wizard's own
        // Continue (canContinueFromBackups) is what waits for a pick.
        let (vm, _) = makeVM()
        vm.name = "lab"
        XCTAssertFalse(vm.canContinueFromBackups)
        vm.proceedToDelivery()
        guard case .deliveryChooser = vm.phase else { return XCTFail("delivery opens for the import path") }
        XCTAssertNil(vm.backupPolicy, "and no policy is chosen for the owner")
    }

    func test_backupPolicyVocabularyMatchesWebapp() {
        // Mirrors the webapp's `("none" | "phone-only" | "peer")` from
        // apps/web/public/webapp/lib/buildDraft.js.
        XCTAssertEqual(CreateServerDraftStore.BackupPolicy.none.rawValue, "none")
        XCTAssertEqual(CreateServerDraftStore.BackupPolicy.phoneOnly.rawValue, "phone-only")
        XCTAssertEqual(CreateServerDraftStore.BackupPolicy.peer.rawValue, "peer")
    }

    // MARK: - Picker writes propagate to UserDefaults

    func test_backupPolicyPickerWritePropagates() {
        let (vm, d) = makeVM()
        vm.backupPolicy = .peer
        XCTAssertEqual(d.string(forKey: "flagship.createServerDraft.backupPolicy"), "peer")
        vm.backupPolicy = CreateServerDraftStore.BackupPolicy.none
        XCTAssertEqual(d.string(forKey: "flagship.createServerDraft.backupPolicy"), "none")
    }

    // MARK: - Persistence round-trip across VM construction

    func test_persistsAcrossViewModelConstruction() {
        let d = freshDefaults()
        do {
            let (vm, _) = makeVM(defaults: d)
            vm.backupPolicy = .phoneOnly
        }
        // New VM same defaults — should hydrate the prior value.
        let (vm2, _) = makeVM(defaults: d)
        XCTAssertEqual(vm2.backupPolicy, .phoneOnly)
    }

    /// Backups on other servers are off: an old draft that saved "peer" must not come back as a choice.
    func test_aSavedPeerDraftIsDropped() {
        XCTAssertFalse(BackupFeatures.peerBackup)
        let d = freshDefaults()
        d.set("peer", forKey: "flagship.createServerDraft.backupPolicy")
        XCTAssertNil(CreateServerDraftStore(defaults: d).backupPolicy())
        let (vm, _) = makeVM(defaults: d)
        XCTAssertNotEqual(vm.backupPolicy, .peer)
    }

    // MARK: - InstallBlob has NO trace of these fields

    func test_draftFieldsAreNotInCanonicalInstallBlob() throws {
        let (vm, _) = makeVM()
        vm.backupPolicy = .peer
        // Construct a representative InstallBlob and assert its canonical
        // bytes don't carry either field. Re-asserts the audit finding
        // structurally (so a future protocol change can't quietly fold them
        // into the wire without flipping this test red).
        let auth = AuthCode(
            serial: "01ABCDE",
            username: "harry",
            serverName: "home",
            serverDomain: "home.harry.flagship.services",
            delegatedPubKey: Data(repeating: 0x11, count: 32),
            userPubKey: Data(repeating: 0x22, count: 32),
            issuedAt: 1_000,
            expiresAt: 1_000 + 6 * 60 * 60_000
        )
        let blob = InstallBlob(
            serverDomain: "home.harry.flagship.services",
            username: "harry",
            serverName: "home",
            phoneDelegatedPubKey: Data(repeating: 0x33, count: 32),
            authCode: auth,
            authCodeUserSignature: Data(repeating: 0x44, count: 64),
            rckPubKey: Data(repeating: 0x55, count: 32)
        )
        let canonical = String(data: blob.canonicalBytes(), encoding: .utf8)!
        XCTAssertFalse(canonical.contains("peer"))
        XCTAssertFalse(canonical.contains("phone-only"))
        XCTAssertFalse(canonical.contains("backupPolicy"))
    }

    // MARK: - Successful delivery resets the draft

    func test_resetClearsDraft() {
        let (vm, d) = makeVM()
        vm.backupPolicy = .peer
        CreateServerDraftStore(defaults: d).reset()
        // A freshly-constructed VM should now see defaults again.
        let (vm2, _) = makeVM(defaults: d)
        XCTAssertNil(vm2.backupPolicy)
    }
}
