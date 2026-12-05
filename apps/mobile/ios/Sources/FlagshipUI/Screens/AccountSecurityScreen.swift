import SwiftUI
import ImageIO
import FlagshipAPI
import FlagshipCore

/// v1.2 Phase 4 — Settings → Account security. Surfaces the
/// account-type badge ("Single-device account" vs "Code protection is on") +
/// the entry point into the four-step enrollment sheet.
///
/// The screen is intentionally lightweight. The heavy lifting lives
/// in AccountSecurityEnableSheet — this is just the badge + toggle.
public struct AccountSecurityScreen: View {
    @Environment(\.colorScheme) private var scheme
    @Environment(\.secretMailboxClient) private var mailbox
    @State private var showEnableSheet = false
    @State private var showDisableSheet = false
    @State private var disableCode: String = ""
    @State private var watchVM: WatchDelegateViewModel?
    @State private var rotateVM: RotateAdminRootViewModel?
    @State private var showRotateConfirm = false
    @State private var reEscrowPassphrase = ""
    @State private var reEscrowCode = ""
    @State private var advancedOpen = false
    @State private var adminKeyVM: AdminKeyBackupViewModel?
    @State private var codeCheckVM: RecoveryCodeCheckViewModel?
    @State private var confirmCodeCheckOff = false
    @Environment(\.flagshipServerClient) private var server
    @Bindable var viewModel: AccountSecurityViewModel
    /// The Watch delegate grant and code protection are admin-only orders
    /// (`.com` checks them under the admin root); a non-admin device sees
    /// them read-only.
    var canSignAdminOrders: Bool = true
    /// "Reset account keys" (the account-wide Wipe & restart ceremony): nil once done, else the sentence to show
    /// ("" says nothing). Nil hides the section.
    /// Runs Wipe & restart with the recovery passphrase the new cloud-recovery record is salted with.
    var onResetAccountKeys: ((String) async -> String?)?
    @State private var showResetConfirm = false
    @State private var resetPassphrase = ""
    @State private var resetting = false
    @State private var resetFailure: String?

    public init(viewModel: AccountSecurityViewModel, canSignAdminOrders: Bool = true,
                onResetAccountKeys: ((String) async -> String?)? = nil) {
        self.viewModel = viewModel
        self.canSignAdminOrders = canSignAdminOrders
        self.onResetAccountKeys = onResetAccountKeys
    }

    public var body: some View {
        let c = FSColors.scheme(scheme)
        ScrollView {
            VStack(alignment: .leading, spacing: FS.space.s6) {
                badge(c: c)
                    .padding(.top, FS.space.s4)
                if let adminKeyVM {
                    AdminKeyBackupCard(vm: adminKeyVM)
                }
                if let codeCheckVM, codeCheckVM.hasRecord {
                    recoveryCodeCheckSection(c: c, vm: codeCheckVM)
                }
                switch viewModel.codeProtectionPlacement {
                case .visible:
                    explainer(c: c)
                    actions(c: c)
                case .advanced:
                    DisclosureGroup(isExpanded: $advancedOpen) {
                        VStack(alignment: .leading, spacing: FS.space.s4) {
                            Text("Code protection adds a code from an authenticator app to recovery. It's worth it if this account is used on shared or company devices.")
                                .font(FS.font.caption())
                                .foregroundColor(c.textMuted)
                                .fixedSize(horizontal: false, vertical: true)
                                .accessibilityIdentifier("account-security-advanced-note")
                            explainer(c: c)
                            actions(c: c)
                        }
                        .padding(.top, FS.space.s3)
                    } label: {
                        Text("Advanced")
                            .font(FS.font.scaled(16, weight: .semibold))
                            .foregroundColor(c.text)
                    }
                    .accessibilityIdentifier("account-security-advanced")
                }

                if let watchVM {
                    watchSection(c: c, vm: watchVM)
                }

                if let rotateVM, rotateVM.canRotate {
                    rotateAdminSection(c: c, vm: rotateVM)
                }

                if onResetAccountKeys != nil {
                    resetKeysSection(c: c)
                }

                Spacer().frame(height: FS.space.s12)
            }
            .padding(.horizontal, FS.space.s6)
        }
        .background(c.bg.ignoresSafeArea())
        .navigationTitle("Account security")
        .navigationBarTitleDisplayMode(.inline)
        .task {
            if watchVM == nil { watchVM = viewModel.makeWatchDelegateViewModel(mailbox: mailbox) }
            if rotateVM == nil { rotateVM = viewModel.makeRotateAdminRootViewModel() }
            if adminKeyVM == nil { adminKeyVM = .live(server: server, username: { [viewModel] in viewModel.currentUsername }) }
            adminKeyVM?.refresh()
            if codeCheckVM == nil { codeCheckVM = RecoveryCodeCheckViewModel(server: server, username: { [viewModel] in viewModel.currentUsername }) }
            await codeCheckVM?.load()
            await viewModel.load()
            if viewModel.isMultiDevice { advancedOpen = true }
            await watchVM?.load()
        }
        .alert(
            "Rotate your admin key?",
            isPresented: $showRotateConfirm
        ) {
            Button("Rotate admin key", role: .destructive) {
                Task { await rotateVM?.rotate() }
            }
            Button("Cancel", role: .cancel) { }
        } message: {
            Text("Only if a device may be lost or stolen. Every other device loses admin and must recover to get it back. This can't be undone.")
        }
        .alert(RecoveryCodeCheckCopy.offTitle, isPresented: $confirmCodeCheckOff) {
            Button(String(localized: "Turn off"), role: .destructive) {
                Task { await codeCheckVM?.disable() }
            }
            Button("Cancel", role: .cancel) { }
        } message: {
            Text(RecoveryCodeCheckCopy.offMessage)
        }
        .alert(ResetAccountKeysCopy.confirmTitle, isPresented: $showResetConfirm) {
            // The new account key is escrowed for cloud recovery under the recovery passkey AND this
            // passphrase (Q01 P11: no fixed PRF salt any more).
            SecureField(String(localized: "Recovery passphrase"), text: $resetPassphrase)
                .textContentType(.password)
                .accessibilityIdentifier("reset-keys-passphrase")
            Button(ResetAccountKeysCopy.action, role: .destructive) {
                Task { await reset() }
            }
            .disabled(resetPassphrase.count < 8)
            Button("Cancel", role: .cancel) { resetPassphrase = "" }
        } message: {
            Text(ResetAccountKeysCopy.confirmMessage)
        }
        .sheet(isPresented: $showEnableSheet) {
            AccountSecurityEnableSheet(viewModel: viewModel) {
                showEnableSheet = false
                Task { await viewModel.load() }
            }
        }
        .alert(
            "Turn off code protection?",
            isPresented: $showDisableSheet
        ) {
            TextField("6-digit code or recovery code", text: $disableCode)
                .keyboardType(.numbersAndPunctuation)
                .textInputAutocapitalization(.never)
            Button("Disable", role: .destructive) {
                Task {
                    await viewModel.disableEnrollment(code: disableCode)
                    disableCode = ""
                    showDisableSheet = false
                }
            }
            Button("Cancel", role: .cancel) {
                disableCode = ""
                showDisableSheet = false
            }
        } message: {
            Text("Removes your authenticator and recovery codes. The account goes back to single-device with a 3-day recovery wait. Refused while other trusted devices exist.")
        }
    }

    /// "Ask for a code when recovering", right by cloud recovery: the admin's code check on the recovery
    /// download. Admin devices change it; others see it disabled with the reason.
    @ViewBuilder
    private func recoveryCodeCheckSection(c: FSColors, vm: RecoveryCodeCheckViewModel) -> some View {
        @Bindable var vm = vm
        FSCard {
            VStack(alignment: .leading, spacing: FS.space.s2) {
                Toggle(isOn: Binding(
                    get: {
                        if case .staged = vm.phase { return true }
                        return vm.isOn
                    },
                    set: { want in
                        if want { Task { await vm.beginEnable() } } else if vm.isOn { confirmCodeCheckOff = true } else { vm.cancel() }
                    }
                )) {
                    HStack(spacing: FS.space.s2) {
                        Image(systemName: "number.square").foregroundColor(c.accent)
                        Text(RecoveryCodeCheckCopy.title)
                            .font(FS.font.scaled(16, weight: .semibold))
                            .foregroundColor(c.text)
                    }
                }
                .accessibilityIdentifier("recovery-code-check-toggle")
                .disabled(!canSignAdminOrders || vm.phase == .working)

                Text(RecoveryCodeCheckCopy.explanation)
                    .font(FS.font.caption())
                    .foregroundColor(c.textMuted)
                    .fixedSize(horizontal: false, vertical: true)
                    .accessibilityIdentifier("recovery-code-check-note")

                if !canSignAdminOrders {
                    Text(RecoveryTotpCopy.adminOnly)
                        .font(FS.font.caption())
                        .foregroundColor(c.textMuted)
                        .accessibilityIdentifier("recovery-code-check-admin-only")
                }

                switch vm.phase {
                case .working:
                    ProgressView()
                case .staged(let staged):
                    recoveryCodeCheckSetUp(c: c, vm: vm, staged: staged)
                case .failed(let msg):
                    Text(msg)
                        .font(FS.font.caption())
                        .foregroundColor(c.danger)
                        .accessibilityIdentifier("recovery-code-check-error")
                case .idle:
                    EmptyView()
                }
            }
        }
    }

    /// The secret `.com` minted, shown this once, and the one code that proves it was added.
    @ViewBuilder
    private func recoveryCodeCheckSetUp(c: FSColors, vm: RecoveryCodeCheckViewModel, staged: RecoveryTotpBeginResponse) -> some View {
        @Bindable var vm = vm
        VStack(alignment: .leading, spacing: FS.space.s3) {
            Text(RecoveryCodeCheckCopy.scan)
                .font(FS.font.bodySm()).foregroundColor(c.text)
                .fixedSize(horizontal: false, vertical: true)
            if let image = QrPngDecoder.image(fromBase64: staged.qrPngBase64) {
                Image(uiImage: image)
                    .resizable()
                    .interpolation(.none)
                    .scaledToFit()
                    .frame(width: 200, height: 200)
                    .frame(maxWidth: .infinity)
                    .accessibilityIdentifier("recovery-code-check-qr")
            } else {
                Text(staged.otpauthUrl)
                    .font(FS.font.mono())
                    .foregroundColor(c.text)
                    .textSelection(.enabled)
            }
            VStack(alignment: .leading, spacing: 4) {
                Text("Or paste this manual key:")
                    .font(FS.font.caption()).foregroundColor(c.textMuted)
                Text(staged.secret)
                    .font(FS.font.mono())
                    .foregroundColor(c.text)
                    .textSelection(.enabled)
                    .accessibilityIdentifier("recovery-code-check-secret")
            }
            RecoveryCodeField(code: $vm.code)
                .accessibilityIdentifier("recovery-code-check-code")
            FSPrimaryButton(String(localized: "Turn on"),
                            enabled: RecoveryGatedFetch.normalisedCode(vm.code) != nil, block: true) {
                Task { await vm.confirmEnable() }
            }
            .accessibilityIdentifier("recovery-code-check-confirm")
            FSGhostButton(String(localized: "Cancel"), block: true) { vm.cancel() }
                .accessibilityIdentifier("recovery-code-check-cancel")
        }
    }

    /// Reset account keys: new account keys, every other device removed and every server paired again
    /// (docs/wipe-restart.md). Moved here from each trusted device's menu: it is about the account, not a device.
    private func resetKeysSection(c: FSColors) -> some View {
        FSCard {
            VStack(alignment: .leading, spacing: FS.space.s2) {
                HStack(spacing: FS.space.s2) {
                    Image(systemName: "arrow.triangle.2.circlepath").foregroundColor(c.danger)
                    Text(ResetAccountKeysCopy.action)
                        .font(FS.font.scaled(16, weight: .semibold))
                        .foregroundColor(c.text)
                }
                Text(ResetAccountKeysCopy.explanation)
                    .font(FS.font.caption())
                    .foregroundColor(c.textMuted)
                    .fixedSize(horizontal: false, vertical: true)
                if resetting {
                    HStack(spacing: FS.space.s2) {
                        ProgressView()
                        Text(ResetAccountKeysCopy.working).font(FS.font.caption()).foregroundColor(c.textMuted)
                    }
                } else {
                    if let resetFailure {
                        Text(resetFailure)
                            .font(FS.font.caption())
                            .foregroundColor(c.danger)
                            .accessibilityIdentifier("reset-account-keys-failed")
                    }
                    FSDangerButton(ResetAccountKeysCopy.action, block: true) { showResetConfirm = true }
                        .accessibilityIdentifier("reset-account-keys")
                }
            }
        }
    }

    private func reset() async {
        guard let onResetAccountKeys else { return }
        resetFailure = nil
        resetting = true
        let passphrase = resetPassphrase
        resetPassphrase = ""
        let failure = await onResetAccountKeys(passphrase)
        resetting = false
        if let failure, !failure.isEmpty { resetFailure = failure }
    }

    @ViewBuilder
    private func badge(c: FSColors) -> some View {
        FSCard {
            HStack(alignment: .top, spacing: FS.space.s3) {
                Image(systemName: viewModel.isMultiDevice ? "checkmark.shield.fill" : "shield.lefthalf.filled")
                    .imageScale(.large)
                    .foregroundColor(viewModel.isMultiDevice ? c.success : c.primary)
                VStack(alignment: .leading, spacing: 4) {
                    Text(viewModel.badgeTitle)
                        .font(FS.font.scaled(16, weight: .semibold))
                        .foregroundColor(c.text)
                        .accessibilityIdentifier("account-security-badge")
                    Text(viewModel.badgeDetail)
                        .font(FS.font.caption())
                        .foregroundColor(c.textMuted)
                }
                Spacer(minLength: 0)
            }
        }
    }

    @ViewBuilder
    private func explainer(c: FSColors) -> some View {
        VStack(alignment: .leading, spacing: FS.space.s2) {
            FSSectionLabel(viewModel.isMultiDevice ? String(localized: "Currently enabled") : String(localized: "Why turn it on?"))
            Text(viewModel.isMultiDevice
                 ? String(localized: "Set up on this device on \(formattedDate(viewModel.totpEnrolledAt)). Keep your recovery codes safe: they're the only way back in if you lose your authenticator app.")
                 : String(localized: "A check outside iCloud Keychain: anyone who steals your iCloud password still needs a live code from your authenticator app to take over your account."))
                .font(FS.font.bodySm())
                .foregroundColor(c.text)
        }
    }

    @ViewBuilder
    private func actions(c: FSColors) -> some View {
        VStack(spacing: FS.space.s3) {
            if viewModel.isMultiDevice {
                FSDangerButton(String(localized: "Turn off code protection"), muted: !canSignAdminOrders, block: true) {
                    showDisableSheet = true
                }
                .disabled(!canSignAdminOrders)
                .accessibilityIdentifier("account-security-disable-btn")
            } else {
                FSPrimaryButton(String(localized: "Turn on code protection"), enabled: canSignAdminOrders, block: true, large: true) {
                    showEnableSheet = true
                }
                .accessibilityIdentifier("account-security-enable-btn")
            }
            if !canSignAdminOrders {
                // Turning code protection on or off is an admin order (`.com`
                // refuses any other key with `totp-admin-only`).
                Text(CodeProtectionText.adminOnly)
                    .font(FS.font.caption())
                    .foregroundColor(c.textMuted)
                    .accessibilityIdentifier("account-security-admin-only")
            }
            if case .failed(let msg) = viewModel.phase {
                Text(msg)
                    .font(FS.font.caption())
                    .foregroundColor(c.danger)
                    .accessibilityIdentifier("account-security-failed-msg")
            }
        }
    }

    /// "Approve from watch" — the opt-in watch-delegate toggle
    /// (docs/watch-delegate-key-design.md §4). Default-OFF. Flipping it on
    /// mints a boot-approval-only delegate key (one Face ID); off revokes it.
    @ViewBuilder
    private func watchSection(c: FSColors, vm: WatchDelegateViewModel) -> some View {
        FSCard {
            VStack(alignment: .leading, spacing: FS.space.s2) {
                Toggle(isOn: Binding(
                    get: { vm.isEnabled },
                    set: { want in
                        Task { want ? await vm.enable() : await vm.disable() }
                    }
                )) {
                    HStack(spacing: FS.space.s2) {
                        Image(systemName: "applewatch")
                            .foregroundColor(c.accent)
                        Text("Approve from watch")
                            .font(FS.font.scaled(16, weight: .semibold))
                            .foregroundColor(c.text)
                    }
                }
                .accessibilityIdentifier("watch-delegate-toggle")
                .disabled(!canSignAdminOrders || vm.phase == .enabling || vm.phase == .disabling)

                if !canSignAdminOrders {
                    Text(AdminOrderGate.watchQuickApprove)
                        .font(FS.font.caption())
                        .foregroundColor(c.textMuted)
                        .accessibilityIdentifier("watch-delegate-admin-only")
                }

                Text("Approve server starts on your Apple Watch while Flagship is unlocked on this iPhone. To approve one while this iPhone is locked, turn on Start from your watch on that server's page. Everything else (revoke a server, wipe & restart, replace a device) still needs the iPhone. Off by default.")
                    .accessibilityIdentifier("watch-delegate-note")
                    .font(FS.font.caption())
                    .foregroundColor(c.textMuted)

                if vm.isEnabled, let exp = vm.expiresAt {
                    Text("Active — renews by \(formattedDate(exp))")
                        .font(FS.font.caption())
                        .foregroundColor(c.success)
                }
                if case .failed(let msg) = vm.phase {
                    Text(msg)
                        .font(FS.font.caption())
                        .foregroundColor(c.danger)
                        .accessibilityIdentifier("watch-delegate-failed-msg")
                }
            }
        }
    }

    /// Slice D §5 — "Rotate admin key" (a device-may-be-compromised remedy).
    /// Shown ONLY on a device that holds the admin master root. Rotating mints
    /// a fresh root, signs an `old → new` proof under the old root, publishes
    /// it, and re-seals the new root here — which revokes admin from every
    /// OTHER device (they hold the old root). When recovery is enrolled, an
    /// inline follow-up step (`reEscrowStep`) re-wraps the NEW root under the
    /// existing recovery credential.
    @ViewBuilder
    private func rotateAdminSection(c: FSColors, vm: RotateAdminRootViewModel) -> some View {
        FSCard {
            VStack(alignment: .leading, spacing: FS.space.s2) {
                HStack(spacing: FS.space.s2) {
                    Image(systemName: "key.horizontal.fill").foregroundColor(c.danger)
                    Text("Rotate admin key")
                        .font(FS.font.scaled(16, weight: .semibold))
                        .foregroundColor(c.text)
                }
                Text("Makes a new admin key and removes admin from every other device. They stay signed in as members but can't wipe, transfer or decommission your servers until they recover. Use it if a device is lost or stolen, or to cut off another admin. Servers switch on their next check-in.")
                    .font(FS.font.caption())
                    .foregroundColor(c.textMuted)

                switch vm.phase {
                case .rotating:
                    HStack(spacing: FS.space.s2) {
                        ProgressView()
                        Text("Rotating…").font(FS.font.caption()).foregroundColor(c.textMuted)
                    }
                case .rotated:
                    Text("Admin key rotated. Other devices must recover to regain admin.")
                        .font(FS.font.caption())
                        .foregroundColor(c.success)
                        .accessibilityIdentifier("rotate-admin-done-msg")
                    if vm.didSkipRecoveryUpdate {
                        Text("Your recovery backup still holds your old admin key. Re-run recovery setup to fix this.")
                            .font(FS.font.caption())
                            .foregroundColor(c.warning)
                            .accessibilityIdentifier("rotate-admin-reescrow-skipped-msg")
                    }
                case .rotatedNeedsRecoveryUpdate:
                    reEscrowStep(c: c, vm: vm)
                case .failed(let msg):
                    Text(msg)
                        .font(FS.font.caption())
                        .foregroundColor(c.danger)
                        .accessibilityIdentifier("rotate-admin-failed-msg")
                default:
                    EmptyView()
                }

                FSDangerButton(String(localized: "Rotate admin key"), block: true) {
                    showRotateConfirm = true
                }
                .accessibilityIdentifier("rotate-admin-btn")
                .disabled(vm.phase == .rotating || awaitingReEscrow(vm) || vm.isUpdatingRecoveryBackup)
            }
        }
    }

    private func awaitingReEscrow(_ vm: RotateAdminRootViewModel) -> Bool {
        if case .rotatedNeedsRecoveryUpdate = vm.phase { return true }
        return false
    }

    /// Slice D §5.3 (D-3) — inline post-rotation step: the recovery envelope
    /// still wraps the OLD admin root, so the user re-derives the wrap key
    /// (recovery passphrase + WebAuthn PRF) to re-escrow the NEW one. Skipping
    /// is allowed — the rotation is already done — but leaves recovery
    /// restoring a dead admin key until recovery setup is re-run.
    @ViewBuilder
    private func reEscrowStep(c: FSColors, vm: RotateAdminRootViewModel) -> some View {
        VStack(alignment: .leading, spacing: FS.space.s2) {
            Text("Your admin key changed. Enter your recovery passphrase so recovery restores the new key, not the old one.")
                .font(FS.font.caption())
                .foregroundColor(c.text)

            SecureField("Recovery passphrase", text: $reEscrowPassphrase)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .fsInputBox()
                .accessibilityIdentifier("rotate-admin-reescrow-passphrase")

            if vm.recoveryUpdateNeedsCode {
                RecoveryCodeField(code: $reEscrowCode)
                    .accessibilityIdentifier("rotate-admin-reescrow-code")
            }

            if let err = vm.recoveryUpdateError {
                Text(err)
                    .font(FS.font.caption())
                    .foregroundColor(c.danger)
                    .accessibilityIdentifier("rotate-admin-reescrow-error")
            }
            if vm.isUpdatingRecoveryBackup {
                HStack(spacing: FS.space.s2) {
                    ProgressView()
                    Text("Updating recovery backup…")
                        .font(FS.font.caption())
                        .foregroundColor(c.textMuted)
                }
            }

            FSPrimaryButton(
                String(localized: "Update recovery backup"),
                enabled: !reEscrowPassphrase.isEmpty && !vm.isUpdatingRecoveryBackup
                    && (!vm.recoveryUpdateNeedsCode || RecoveryGatedFetch.normalisedCode(reEscrowCode) != nil),
                block: true
            ) {
                Task {
                    await vm.updateRecoveryBackup(passphrase: reEscrowPassphrase,
                                                  totpCode: vm.recoveryUpdateNeedsCode ? reEscrowCode : nil)
                    if case .rotated = vm.phase { reEscrowPassphrase = ""; reEscrowCode = "" }
                }
            }
            .accessibilityIdentifier("rotate-admin-reescrow-btn")

            FSGhostButton(String(localized: "Skip for now"), block: true) {
                vm.skipRecoveryUpdate()
                reEscrowPassphrase = ""
            }
            .accessibilityIdentifier("rotate-admin-reescrow-skip")
        }
    }

    private func formattedDate(_ ms: Int64?) -> String {
        guard let ms else { return "an unknown date" }
        return Date.flagshipFormatted(epochMs: ms)
    }
}

/// v1.2 Phase 4 — four-step enrollment sheet. Step indices follow
/// the spec literally:
///
///   1. Explainer + Continue.
///   2. POST /enroll-begin → render QR + show base32 secret.
///   3. User enters sample 6-digit code → POST /enroll-confirm.
///   4. Recovery-codes display gated behind "I've saved these".
///
/// On success the host re-loads the parent screen so the badge
/// flips from "Single-device" to "Multi-device + 2FA".
struct AccountSecurityEnableSheet: View {
    @Environment(\.colorScheme) private var scheme
    @Bindable var viewModel: AccountSecurityViewModel
    @State private var sampleCode: String = ""
    @State private var savedRecoveryCodes = false
    var onClose: () -> Void

    var body: some View {
        let c = FSColors.scheme(scheme)
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: FS.space.s4) {
                    switch viewModel.phase {
                    case .idle, .beginning:
                        step1(c: c)
                    case .staged(let s):
                        step2(c: c, staged: s)
                    case .confirming:
                        step3Pending(c: c)
                    case .confirmed(let result):
                        step4(c: c, codes: result.recoveryCodes)
                    case .failed(let msg):
                        failedRow(c: c, message: msg)
                    case .disabling, .disabled:
                        // Not reachable from the enable sheet — the
                        // disable flow lives on the parent screen.
                        EmptyView()
                    }
                }
                .padding(FS.space.s6)
            }
            .background(c.bg.ignoresSafeArea())
            .navigationTitle("Turn on code protection")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Close") { onClose() }
                        .disabled(viewModel.isMidEnrollment && !savedRecoveryCodes && !viewModel.canCloseEarly)
                }
            }
        }
    }

    @ViewBuilder
    private func step1(c: FSColors) -> some View {
        VStack(alignment: .leading, spacing: FS.space.s4) {
            FSSectionLabel(String(localized: "Step 1 of 4"))
            Text("You need an authenticator app (1Password, Google Authenticator, Authy…). Scan the QR code or paste the key we show.")
                .foregroundColor(c.text)
            Text("Recovery then needs your 6-digit code (or a recovery code) and a 24-hour wait, not 3 days.")
                .font(FS.font.bodySm())
                .foregroundColor(c.textMuted)
            FSPrimaryButton(String(localized: "Continue"), block: true, large: true) {
                Task { await viewModel.beginEnrollment() }
            }
            .accessibilityIdentifier("account-security-step1-continue")
            if case .beginning = viewModel.phase {
                ProgressView().padding(.top, FS.space.s2)
            }
        }
    }

    @ViewBuilder
    private func step2(c: FSColors, staged: AccountSecurityViewModel.StagedSecret) -> some View {
        VStack(alignment: .leading, spacing: FS.space.s4) {
            FSSectionLabel(String(localized: "Step 2 of 4 — scan or paste"))
            FSCard {
                if let image = pngImage(fromBase64: staged.qrPngBase64) {
                    image
                        .resizable()
                        .interpolation(.none)
                        .scaledToFit()
                        .frame(width: 200, height: 200)
                        .accessibilityIdentifier("account-security-qr")
                } else {
                    // QR generation failed on the Worker side — surface
                    // the otpauth URL as a tappable alternative.
                    Text(staged.otpauthUrl)
                        .font(FS.font.mono())
                        .foregroundColor(c.text)
                        .textSelection(.enabled)
                }
            }
            VStack(alignment: .leading, spacing: 4) {
                Text("Or paste this manual key:")
                    .font(FS.font.caption()).foregroundColor(c.textMuted)
                Text(staged.secret)
                    .font(FS.font.mono())
                    .foregroundColor(c.text)
                    .textSelection(.enabled)
                    .accessibilityIdentifier("account-security-manual-secret")
            }
            Text("Step 3 — enter the 6-digit code your authenticator shows.")
                .font(FS.font.bodySm()).foregroundColor(c.textMuted)
            TextField("123456", text: $sampleCode)
                .keyboardType(.numberPad)
                .textContentType(.oneTimeCode)
                .font(FS.font.scaled(22, weight: .medium, design: .monospaced))
                .multilineTextAlignment(.center)
                .padding(.vertical, 12)
                .background(c.surface)
                .overlay(
                    RoundedRectangle(cornerRadius: FS.radius.md, style: .continuous)
                        .stroke(c.border, lineWidth: 1)
                )
                .clipShape(RoundedRectangle(cornerRadius: FS.radius.md, style: .continuous))
                .accessibilityIdentifier("account-security-sample-code")
            FSPrimaryButton(
                String(localized: "Verify code"),
                enabled: sampleCode.trimmingCharacters(in: .whitespaces).count == 6,
                block: true,
                large: true
            ) {
                Task { await viewModel.confirmEnrollment(sampleCode: sampleCode) }
            }
            .accessibilityIdentifier("account-security-verify-btn")
        }
    }

    @ViewBuilder
    private func step3Pending(c: FSColors) -> some View {
        VStack(alignment: .center, spacing: FS.space.s4) {
            ProgressView()
            Text("Verifying your code…").foregroundColor(c.textMuted)
        }
        .frame(maxWidth: .infinity)
    }

    @ViewBuilder
    private func step4(c: FSColors, codes: [String]) -> some View {
        VStack(alignment: .leading, spacing: FS.space.s4) {
            HStack(spacing: 6) {
                Image(systemName: "checkmark.circle.fill").foregroundColor(c.success)
                Text("Step 4 of 4 — save your recovery codes")
                    .font(FS.font.scaled(14, weight: .semibold)).foregroundColor(c.text)
            }
            Text("Print them or keep them in a password manager. Each works once. If you lose your authenticator, they're the only way back in.")
                .foregroundColor(c.text)
            FSCard {
                VStack(alignment: .leading, spacing: 6) {
                    ForEach(Array(codes.enumerated()), id: \.offset) { _, code in
                        Text(code)
                            .font(FS.font.mono())
                            .foregroundColor(c.text)
                            .textSelection(.enabled)
                    }
                }
                .accessibilityIdentifier("account-security-recovery-codes")
            }
            Toggle(isOn: $savedRecoveryCodes) {
                Text("I've saved these somewhere safe")
                    .foregroundColor(c.text)
            }
            .accessibilityIdentifier("account-security-saved-toggle")
            FSPrimaryButton(
                String(localized: "Done"),
                enabled: savedRecoveryCodes,
                block: true,
                large: true
            ) {
                viewModel.dismissEnrollment()
                onClose()
            }
            .accessibilityIdentifier("account-security-done-btn")
        }
    }

    @ViewBuilder
    private func failedRow(c: FSColors, message: String) -> some View {
        VStack(alignment: .leading, spacing: FS.space.s3) {
            HStack(spacing: 6) {
                Image(systemName: "exclamationmark.triangle.fill").foregroundColor(c.danger)
                Text("Something went wrong")
                    .font(FS.font.scaled(14, weight: .semibold)).foregroundColor(c.danger)
            }
            Text(message).foregroundColor(c.text)
                .accessibilityIdentifier("account-security-failed-msg")
            FSSecondaryButton(String(localized: "Start over"), block: true) {
                viewModel.dismissEnrollment()
                sampleCode = ""
            }
            FSGhostButton(String(localized: "Close"), block: true) {
                viewModel.dismissEnrollment()
                onClose()
            }
        }
    }

    /// Decode the base64 PNG returned by the Worker. Returns nil on
    /// a decode failure; the caller falls back to rendering the
    /// otpauth URL as plain text so manual entry still works.
    private func pngImage(fromBase64 base64: String) -> Image? {
        QrPngDecoder.image(fromBase64: base64).map { Image(uiImage: $0) }
    }
}

extension AccountSecurityViewModel {
    /// True iff the user is mid-enrollment AND closing now would lose
    /// the recovery codes. Used by the sheet's toolbar Close button
    /// to gate dismissal until the codes are saved.
    var isMidEnrollment: Bool {
        switch phase {
        case .staged, .confirming, .confirmed: return true
        default: return false
        }
    }

    /// Only step-2 (staged) can be cancelled cleanly without losing
    /// state; step-4 (confirmed-but-codes-not-saved) MUST gate.
    var canCloseEarly: Bool {
        if case .confirmed = phase { return false }
        return true
    }
}

/// Decodes the Worker's TOTP QR PNG once per secret, downsampled. The view
/// body runs on every state change, and a plain `UIImage(data:)` decoded the
/// full PNG each time; a larger-than-expected image from the server could
/// also blow up decode memory. Mirrors Android's bounded decode (81a22756).
enum QrPngDecoder {
    /// The QR is drawn at 200 pt — 600 px at 3x — so 800 px never softens it.
    static let maxPixelSize = 800

    private static let cache = NSCache<NSString, UIImage>()

    static func image(fromBase64 base64: String) -> UIImage? {
        let key = base64 as NSString
        if let hit = cache.object(forKey: key) { return hit }
        guard let data = Data(base64Encoded: base64),
              let source = CGImageSourceCreateWithData(data as CFData, nil) else { return nil }
        let options: [CFString: Any] = [
            kCGImageSourceCreateThumbnailFromImageAlways: true,
            kCGImageSourceCreateThumbnailWithTransform: true,
            kCGImageSourceThumbnailMaxPixelSize: maxPixelSize,
        ]
        guard let cg = CGImageSourceCreateThumbnailAtIndex(source, 0, options as CFDictionary) else {
            return nil
        }
        let image = UIImage(cgImage: cg)
        cache.setObject(image, forKey: key)
        return image
    }
}

/// The words of Account security → "Ask for a code when recovering".
public enum RecoveryCodeCheckCopy {
    public static let title = String(localized: "Ask for a code when recovering")
    public static let explanation = String(localized: "When on, downloading your cloud recovery also needs a code from an authenticator app. Flagship keeps the authenticator secret; it never unlocks your recovery.")
    public static let scan = String(localized: "Add this to your authenticator app: scan the QR code or paste the key. It is shown only this once. Then enter the code the app shows.")
    public static let offTitle = String(localized: "Turn off the code check?")
    public static let offMessage = String(localized: "Downloading your cloud recovery will need only your passkey again. Your recovery passphrase is still needed to open it.")
}

/// The words of Account security → Reset account keys (docs/revocation-ui.md, docs/wipe-restart.md).
public enum ResetAccountKeysCopy {
    public static let action = String(localized: "Reset account keys")
    public static let explanation = String(localized: "Makes new keys for your account. Every other device is removed and has to join again, and every server has to be paired again. Your servers keep their data, and the account stays on this device.")
    public static let confirmTitle = String(localized: "Reset your account keys?")
    public static let confirmMessage = String(localized: "Makes new keys for your account. Every other device is removed and has to join again, and every server has to be paired again. Your servers keep their data, and the account stays on this device. This can't be undone.")
    public static let working = String(localized: "Making new keys…")
    public static let done = String(localized: "Done. Your account has new keys. Pair your servers and other devices again.")
}
