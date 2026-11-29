import SwiftUI
import CryptoKit
import UIKit
import Flagship
import FlagshipCore
import FlagshipAPI

/// The words of "This account was removed" (docs/account-gone.md); the
/// webapp's `ACCOUNT_GONE_COPY` with the phone variants ("device").
public enum AccountGoneCopy {
    public static let title = String(localized: "This account was removed")
    public static let body = String(localized: "This account no longer exists on Flagship. This can happen after a reset.")
    public static let restoreHint = String(localized: "If you saved a backup of your servers, you can restore it into a new account.")
    public static let create = String(localized: "Create a new account")
    /// docs/data-sovereignty.md 4.1: rescue starts from what this device holds, not from `.com`.
    public static let saveData = String(localized: "Save my servers' data")
    public static let remove = String(localized: "Remove it from this device")
    public static func account(_ name: String) -> String { "Account: \(name)" }
    public static let failed = String(localized: "Couldn't remove it yet. Close the app and try again.")
}

/// The words of "This device was removed from your account" (docs/revocation-ui.md): another device removed this
/// one, `.com` said so, and the account's keys are already erased from it.
public enum DeviceRemovedCopy {
    public static let title = String(localized: "This device was removed from your account")
    public static let body = String(localized: "Another device on the account removed it, so Flagship erased the account's keys from this device. The account and its servers are not changed.")
    public static let join = String(localized: "Join an account")
    public static let remove = AccountGoneCopy.remove
}

/// Erase this device's copy of an account that removed it: the same keys Sign out and Remove this device erase
/// (Keychain profile, admin root, PQ seeds, read tokens, pins, through `Keystore.wipe`), plus the stored account
/// device key, then sign out. No biometric prompt: the account already removed this device, and `.com` said so to
/// this device's own signed request (`AccountGoneRegistry`, never a push).
@MainActor
public enum DeviceRemovedErase {
    public static func run(app: AppState, name: String) {
        let deviceId = app.activeProfile?.deviceId ?? Keystore.accountDeviceId(accountId: name)
        QuantumSafetyService.forget(username: name)
        Keystore.forgetAccountDevice(accountId: name, deviceId: deviceId)
        Keystore.wipe()
        KeyBackupState.forget(username: name)
        app.signOut()
    }
}

/// Where the removal warning and Settings ask "does this device hold a key
/// that can still save a server's data?".
@MainActor
enum RescueKeyCheck {
    static func holdsRescueKey(_ app: AppState) -> Bool {
        var sessions = app.sessionPodIds?.count ?? 0
        #if DEBUG
        if let forced = GymSeams.serverSessionCount { sessions = forced }
        #endif
        return AdminKeyWarning.holdsRescueKey(
            isDemoAccount: app.isDemoAccount,
            hasAdminRoot: holdsAdminRoot,
            serverSessionCount: sessions
        )
    }

    static var holdsAdminRoot: Bool {
        #if DEBUG
        // The mock gym decides by its launch arguments, not by whatever an
        // earlier onboarding walk left in the simulator's keychain.
        if GymLaunch.usesMocks { return GymSeams.forceAdminRoot }
        #endif
        return Keystore.hasAdminRoot
    }
}

/// Forget this device's copy of the gone account: the keys it held (Keychain
/// profile, sealed admin root), the signed-in state, held read tokens and
/// demo session (through `AppState.onSignedOut`). Nothing else on the device
/// and no server is touched.
@MainActor
enum AccountGoneRemoval {
    static func removeCopy(app: AppState, gone: AccountGoneCenter?, thenCreate: Bool) {
        let name = gone?.goneName ?? app.currentUser ?? ""
        Keystore.wipe()
        KeyBackupState.forget(username: name)
        gone?.clear()
        app.openCreateAccountOnWelcome = thenCreate
        app.signOut()
    }
}

struct AccountGoneScreen: View {
    let name: String

    private enum Pending { case create, remove }

    @Environment(\.colorScheme) private var scheme
    @Environment(AppState.self) private var app
    @Environment(AccountGoneCenter.self) private var gone: AccountGoneCenter?
    @State private var pending: Pending?
    @State private var showBackup = false
    @State private var showRescue = false
    @State private var note: String?
    @State private var failure: String?

    var body: some View {
        if gone?.isDeviceRemoved == true {
            DeviceRemovedScreen(name: name)
        } else {
            goneBody
        }
    }

    private var goneBody: some View {
        let c = FSColors.scheme(scheme)
        return ZStack {
            c.bg.ignoresSafeArea()
            ScrollView {
                VStack(alignment: .leading, spacing: FS.space.s4) {
                    Text(AccountGoneCopy.title)
                        .font(FS.font.scaled(28, weight: .semibold))
                        .foregroundColor(c.text)
                        .accessibilityAddTraits(.isHeader)
                        .accessibilityIdentifier("account-gone-title")
                    Text(AccountGoneCopy.body)
                        .font(FS.font.scaled(17))
                        .foregroundColor(c.text)
                        .fixedSize(horizontal: false, vertical: true)
                        .accessibilityIdentifier("account-gone-body")
                    Text(AccountGoneCopy.account(name))
                        .font(FS.font.scaled(12))
                        .foregroundColor(c.textMuted)
                        .accessibilityIdentifier("account-gone-name")
                    Text(AccountGoneCopy.restoreHint)
                        .font(FS.font.scaled(15))
                        .foregroundColor(c.text)
                        .fixedSize(horizontal: false, vertical: true)
                        .accessibilityIdentifier("account-gone-restore-hint")
                    if let pending {
                        warning(pending, c: c)
                    } else {
                        VStack(spacing: FS.space.s3) {
                            // First: the keys on this device can still take a copy of each server's
                            // data over the local network, and both buttons below can erase them.
                            if RescueKeyCheck.holdsRescueKey(app) {
                                FSSecondaryButton(AccountGoneCopy.saveData, block: true, large: true) { showRescue = true }
                                    .accessibilityIdentifier("account-gone-save")
                            }
                            FSPrimaryButton(AccountGoneCopy.create, block: true, large: true) { ask(.create) }
                                .accessibilityIdentifier("account-gone-create")
                            Button(AccountGoneCopy.remove) { ask(.remove) }
                                .font(FS.font.scaled(15))
                                .foregroundColor(c.textMuted)
                                .frame(minHeight: 44)
                                .accessibilityIdentifier("account-gone-remove")
                        }
                    }
                    if let note {
                        Text(note)
                            .font(FS.font.scaled(14))
                            .foregroundColor(c.textMuted)
                            .fixedSize(horizontal: false, vertical: true)
                            .accessibilityIdentifier("account-gone-note")
                    }
                    if let failure {
                        Text(failure)
                            .font(FS.font.scaled(14))
                            .foregroundColor(c.danger)
                            .accessibilityIdentifier("account-gone-error")
                    }
                }
                .frame(maxWidth: 440, alignment: .leading)
                .padding(.horizontal, FS.space.s6)
                .padding(.vertical, FS.space.s8)
                .frame(maxWidth: .infinity, minHeight: UIScreen.main.bounds.height * 0.8, alignment: .center)
            }
            .scrollBounceBehavior(.basedOnSize)
        }
        .accessibilityElement(children: .contain)
        .accessibilityAddTraits(.isModal)
        .accessibilityIdentifier("account-gone")
        .sheet(isPresented: $showRescue) {
            NavigationStack {
                OfflineControlContainer(username: name, focus: nil)
                    .toolbar {
                        ToolbarItem(placement: .topBarTrailing) {
                            Button("Done") { showRescue = false }
                                .accessibilityIdentifier("account-gone-rescue-done")
                        }
                    }
            }
        }
        .sheet(isPresented: $showBackup) {
            NavigationStack {
                KeyfileExportScreen(vm: KeyfileExportViewModel(username: name))
                    .toolbar {
                        ToolbarItem(placement: .topBarTrailing) {
                            Button("Done") { showBackup = false }
                                .accessibilityIdentifier("account-gone-backup-done")
                        }
                    }
            }
        }
    }

    /// The removal warning, in place of the buttons: only the named buttons
    /// act, and nothing here dismisses on a tap outside.
    @ViewBuilder
    private func warning(_ pending: Pending, c: FSColors) -> some View {
        let w = AdminKeyWarning.remove
        VStack(alignment: .leading, spacing: FS.space.s3) {
            Text(w.title)
                .font(FS.font.scaled(17, weight: .semibold))
                .foregroundColor(c.text)
                .accessibilityIdentifier("account-gone-warning-title")
            Text(w.message)
                .font(FS.font.scaled(15))
                .foregroundColor(c.text)
                .fixedSize(horizontal: false, vertical: true)
                .accessibilityIdentifier("account-gone-warning-message")
            FSSecondaryButton(AdminKeyCopy.saveFirst, block: true, large: true) { Task { await saveFirst() } }
                .accessibilityIdentifier("account-gone-save-first")
            FSDangerButton(AdminKeyCopy.removeAnyway, block: true, large: true) { Task { await authenticateThenRemove(pending) } }
                .accessibilityIdentifier("account-gone-remove-anyway")
        }
    }

    private func ask(_ p: Pending) {
        note = nil
        failure = nil
        if RescueKeyCheck.holdsRescueKey(app) { pending = p } else { remove(p) }
    }

    /// This screen sits above the app lock and the removal erases a key that
    /// can still save a server's data (only then is the warning up), so an
    /// account not yet opened this session proves it is the owner first.
    @MainActor
    private func authenticateThenRemove(_ p: Pending) async {
        failure = nil
        if !DestructiveAuth.accountUnlocked(app) {
            switch await DestructiveAuth.ask(reason: String(localized: "Remove this account from the device")) {
            case .allowed: break
            case .declined: return
            case let .failed(message): failure = message; return
            }
        }
        remove(p)
    }

    private func remove(_ p: Pending) {
        AccountGoneRemoval.removeCopy(app: app, gone: gone, thenCreate: p == .create)
    }

    /// Save a backup of the account key before anything is removed: the
    /// existing account-key export. It never removes anything; the warning
    /// stays up.
    @MainActor
    private func saveFirst() async {
        note = nil
        #if DEBUG
        let bypass = GymSeams.bypassBiometricGates
        #else
        let bypass = false
        #endif
        if !(bypass || app.isDemoAccount || Keystore.hasSessionKey()) {
            note = AdminKeyCopy.unlockFirst
            return
        }
        showBackup = true
    }
}

/// "This device was removed from your account": the keys are already gone; join again or leave.
struct DeviceRemovedScreen: View {
    let name: String

    @Environment(\.colorScheme) private var scheme
    @Environment(AppState.self) private var app
    @Environment(AccountGoneCenter.self) private var gone: AccountGoneCenter?

    var body: some View {
        let c = FSColors.scheme(scheme)
        ZStack {
            c.bg.ignoresSafeArea()
            ScrollView {
                VStack(alignment: .leading, spacing: FS.space.s4) {
                    Text(DeviceRemovedCopy.title)
                        .font(FS.font.scaled(28, weight: .semibold))
                        .foregroundColor(c.text)
                        .accessibilityAddTraits(.isHeader)
                        .accessibilityIdentifier("device-removed-title")
                    Text(DeviceRemovedCopy.body)
                        .font(FS.font.scaled(17))
                        .foregroundColor(c.text)
                        .fixedSize(horizontal: false, vertical: true)
                        .accessibilityIdentifier("device-removed-body")
                    Text(AccountGoneCopy.account(name))
                        .font(FS.font.scaled(12))
                        .foregroundColor(c.textMuted)
                        .accessibilityIdentifier("device-removed-name")
                    VStack(spacing: FS.space.s3) {
                        FSPrimaryButton(DeviceRemovedCopy.join, block: true, large: true) { leave(join: true) }
                            .accessibilityIdentifier("device-removed-join")
                        Button(DeviceRemovedCopy.remove) { leave(join: false) }
                            .font(FS.font.scaled(15))
                            .foregroundColor(c.textMuted)
                            .frame(minHeight: 44)
                            .accessibilityIdentifier("device-removed-remove")
                    }
                }
                .frame(maxWidth: 440, alignment: .leading)
                .padding(.horizontal, FS.space.s6)
                .padding(.vertical, FS.space.s8)
                .frame(maxWidth: .infinity, minHeight: UIScreen.main.bounds.height * 0.8, alignment: .center)
            }
            .scrollBounceBehavior(.basedOnSize)
        }
        .accessibilityElement(children: .contain)
        .accessibilityAddTraits(.isModal)
        .accessibilityIdentifier("device-removed")
    }

    /// The keys went when `.com` said so (`DeviceRemovedErase`); this only forgets the rest and closes the screen.
    private func leave(join: Bool) {
        if app.isPaired { DeviceRemovedErase.run(app: app, name: name) }
        KeyBackupState.forget(username: name)
        gone?.clear()
        app.openConnectAccountOnWelcome = join
    }
}

private struct AccountGoneHost: ViewModifier {
    @Environment(AccountGoneCenter.self) private var gone: AccountGoneCenter?
    @Environment(AppState.self) private var app
    @Environment(PrivacySettings.self) private var privacy
    @Environment(\.sessionStore) private var sessionStore

    func body(content: Content) -> some View {
        let name = gone?.goneName
        content
            .accessibilityHidden(name != nil)
            // The detector learns which names are this device's own.
            .onChange(of: app.currentUser, initial: true) { _, user in
                gone?.setOwnNames([user, app.activeProfile?.cloudName, app.activeProfile?.accountId])
            }
            .onChange(of: name, initial: true) { _, next in presentUnlessRenamed(next) }
            // `.com` told this device's own signed request that the account removed it: erase now, without a prompt.
            .onChange(of: gone?.isDeviceRemoved ?? false, initial: true) { _, removed in
                guard removed, let name, app.isPaired else { return }
                DeviceRemovedErase.run(app: app, name: name)
            }
    }

    /// A renamed account gets the same answer as a deleted one: ask first (AccountRenamed.swift), with the device key
    /// this device holds for the old name, and show the screen only when it really is gone.
    private func presentUnlessRenamed(_ name: String?) {
        guard let name, gone?.isDeviceRemoved != true,
              let deviceId = app.activeProfile?.deviceId ?? Keystore.accountDeviceId(accountId: name),
              let key = Keystore.sessionAccountDeviceKey(accountId: name, deviceId: deviceId) else {
            present(name)
            return
        }
        Task { @MainActor in
            let moved = await AccountRenamed.follow(old: name, deviceId: deviceId, key: key, ops: LiveAccountRenamedOps(app: app, sessions: sessionStore)) { path, headers in
                let base = Endpoints.controlBaseUrl.absoluteString.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
                guard let url = URL(string: base + path) else { throw URLError(.badURL) }
                var req = URLRequest(url: url, timeoutInterval: 20)
                for (k, v) in headers { req.setValue(v, forHTTPHeaderField: k) }
                let (body, resp) = try await URLSession.shared.gatedData(for: req)
                return ((resp as? HTTPURLResponse)?.statusCode ?? 0, body)
            }
            if moved {
                gone?.clear()
            } else {
                present(name)
            }
        }
    }

    private func present(_ name: String?) {
        OverlayWindowPresenter.accountGone.sync(key: name.map { AnyHashable($0) }) {
            guard let name else { return AnyView(EmptyView()) }
            return AnyView(
                AccountGoneScreen(name: name)
                    .environment(app)
                    .environment(privacy)
                    .environment(gone)
                    .preferredColorScheme(privacy.themeMode.preferredColorScheme)
            )
        }
    }
}

extension View {
    /// Show "This account was removed" above the whole app when `.com` says
    /// this device's own account no longer exists, and keep the detector told
    /// which account is this device's own.
    public func accountGoneHost() -> some View { modifier(AccountGoneHost()) }
}

/// The Keychain and the app state for AccountRenamed.swift.
@MainActor
struct LiveAccountRenamedOps: AccountRenamed.Ops {
    let app: AppState
    var sessions: (any SessionStoring)? = nil
    var dataApex: String { Endpoints.dataApex }
    func serverRecords() -> [any AccountRenamed.ServerRecords] { [PinRecords(), UntrustedRecords()] }

    /// The key pins: a re-homed box's request under its new name is judged against the same pin.
    private struct PinRecords: AccountRenamed.ServerRecords {
        let pins = ServerKeyPins()
        func domains() -> [String] { pins.domains() }
        func carry(from: String, to: String) { pins.carry(from: from, to: to) }
    }

    /// A server this device stopped trusting stays untrusted under its new name.
    private struct UntrustedRecords: AccountRenamed.ServerRecords {
        func domains() -> [String] { Array(UntrustedServers.shared.all) }
        func carry(from: String, to: String) { UntrustedServers.shared.mark(to) }
    }
    func moveSlot(_ old: String, _ new: String) { Keystore.moveProfileSlot(from: old, to: new) }
    func movePqState(_ old: String, _ new: String) {
        PqKeyStore.shared.moveAccount(old: old, new: new)
        QuantumSafetyService.store.moveAccount(old: old, new: new)
    }
    func storedKey(account: String, deviceId: String) -> Curve25519.Signing.PrivateKey? {
        Keystore.storedAccountDeviceSigningKey(accountId: account, deviceId: deviceId)
    }
    func storeKey(_ key: Curve25519.Signing.PrivateKey, account: String, deviceId: String) {
        try? Keystore.storeAccountDeviceSigningKey(key, accountId: account, deviceId: deviceId)
        Keystore.storeAccountDeviceId(deviceId, accountId: account)
    }
    func renamed(_ old: String, _ new: String) {
        var tokens = Keystore.loadAccountReadTokens()
        if tokens.removeValue(forKey: old) != nil { Keystore.saveAccountReadTokens(tokens) }
        // This device's session with each box moves to the box's new name.
        if let sessions {
            let apex = dataApex
            Task { await AccountRenamed.carrySessions(old: old, new: new, apex: apex, store: sessions) }
        }
        app.renameAccount(from: old, to: new)
        // The account key's (and an admin root's) binding names the account: sign it again for the new name now.
        PqIdentityBindingService.upgradeAtUnlock(username: new, deviceId: Keystore.accountDeviceId(accountId: new))
    }
}
