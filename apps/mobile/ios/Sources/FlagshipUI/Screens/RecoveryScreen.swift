import SwiftUI
import FlagshipAPI
import CryptoKit
import Flagship
import FlagshipCore

/// Settings → Cloud recovery. Walks the user through registering a
/// passkey on flagshipserver.com + uploading a wrapped UMK envelope.
public struct RecoveryScreen: View {
    @Environment(\.colorScheme) private var scheme
    @Environment(\.flagshipServerClient) private var server
    @Bindable var vm: RecoveryViewModel
    /// Receives the recovery PASSPHRASE the user typed (Task #4 — entered
    /// twice + validated here before enroll).
    var onRunSetup: (String) async -> Void = { _ in }
    /// Receives the recovery PASSPHRASE for the restore path.
    var onRunRecover: (String) async -> Void = { _ in }
    var showReattachProgress: Bool = false
    var onShowReattachProgress: () -> Void = {}

    @State private var enrollPassphrase = ""
    @State private var enrollPassphrase2 = ""
    @State private var recoverPassphrase = ""
    @State private var localError: String?
    @State private var showHowItWorks = false
    @State private var adminKeyVM: AdminKeyBackupViewModel?

    public init(
        vm: RecoveryViewModel,
        onRunSetup: @escaping (String) async -> Void = { _ in },
        onRunRecover: @escaping (String) async -> Void = { _ in },
        showReattachProgress: Bool = false,
        onShowReattachProgress: @escaping () -> Void = {}
    ) {
        self.vm = vm
        self.onRunSetup = onRunSetup
        self.onRunRecover = onRunRecover
        self.showReattachProgress = showReattachProgress
        self.onShowReattachProgress = onShowReattachProgress
    }

    public var body: some View {
        let c = FSColors.scheme(scheme)
        ScrollView {
            VStack(alignment: .leading, spacing: FS.space.s4) {
                if showReattachProgress {
                    Button(action: onShowReattachProgress) {
                        FSCard {
                            HStack {
                                VStack(alignment: .leading, spacing: 2) {
                                    Text("Re-attach progress").foregroundColor(c.text)
                                    Text("See per-app re-anchoring after recovery.")
                                        .font(FS.font.bodySm())
                                        .foregroundColor(c.textMuted)
                                }
                                Spacer()
                                Image(systemName: "chevron.right").foregroundColor(c.textMuted)
                            }
                        }
                    }
                    .buttonStyle(.plain)
                    .accessibilityIdentifier("recovery-open-reattach-progress")
                }

                FSCard {
                    VStack(alignment: .leading, spacing: FS.space.s3) {
                        FSSectionLabel(String(localized: "Cloud recovery"))
                        switch vm.phase {
                        case .idle:
                            Text("Recovery isn't set up yet.").foregroundColor(c.text)
                            Text("Cloud recovery saves an encrypted copy of your account key with Flagship. It takes two things to open it: a passkey, which your phone keeps in iCloud Keychain or your password manager, and the recovery passphrase you choose below. On a new device you need both. Flagship can't open it.")
                                .font(FS.font.bodySm()).foregroundColor(c.textMuted)
                                .fixedSize(horizontal: false, vertical: true)
                                .accessibilityIdentifier("recovery-explainer")
                            Text("Pick a passphrase (8+ characters) — treat it like a password and write it down somewhere safe. You'll need it, plus your passkey, to get back in on a new device. We can't reset it.")
                                .font(FS.font.bodySm()).foregroundColor(c.textMuted)
                            SecureField("Recovery passphrase", text: $enrollPassphrase)
                                .textContentType(.newPassword)
                                .autocorrectionDisabled(true)
                                .textInputAutocapitalization(.never)
                                .fsInputBox()
                                .accessibilityIdentifier("recovery-enroll-passphrase")
                            PassphraseStrengthNote(passphrase: enrollPassphrase)
                            SecureField("Re-enter passphrase", text: $enrollPassphrase2)
                                .textContentType(.newPassword)
                                .autocorrectionDisabled(true)
                                .textInputAutocapitalization(.never)
                                .fsInputBox()
                                .accessibilityIdentifier("recovery-enroll-passphrase-2")
                            Text(RecoveryPasskeyCopy.passphraseHint)
                                .font(FS.font.caption()).foregroundColor(c.textMuted)
                                .fixedSize(horizontal: false, vertical: true)
                                .accessibilityIdentifier("recovery-enroll-hint")
                            if let localError {
                                Text(localError).font(FS.font.caption()).foregroundColor(c.danger)
                            }
                            FSPrimaryButton(String(localized: "Set up recovery"), block: true) {
                                guard validateEnroll() else { return }
                                let pp = enrollPassphrase
                                Task { await onRunSetup(pp) }
                            }
                            .accessibilityIdentifier("recovery-enroll-go")
                        case .settingUp:
                            HStack { ProgressView(); Text("Registering passkey…").foregroundColor(c.textMuted) }
                        case .registered(let credId):
                            HStack(spacing: FS.space.s2) {
                                Image(systemName: "checkmark.seal.fill").foregroundColor(c.success)
                                Text("Recovery active").foregroundColor(c.text)
                            }
                            Text("Passkey: \(credId)").font(FS.font.mono()).foregroundColor(c.textMuted).lineLimit(1).truncationMode(.middle)
                            Text("If you lose this device, install Flagship on a new one, choose \"Connect to an existing account,\" and recover with your passphrase.").font(FS.font.bodySm()).foregroundColor(c.textMuted)
                            if vm.adminRootBackupFailed, let adminKeyVM {
                                AdminKeyBackupCard(vm: adminKeyVM, prefilledPassphrase: enrollPassphrase)
                            }
                        case .recovering:
                            HStack { ProgressView(); Text("Verifying passkey…").foregroundColor(c.textMuted) }
                        case .recovered:
                            HStack(spacing: FS.space.s2) {
                                Image(systemName: "checkmark.seal.fill").foregroundColor(c.success)
                                Text("UMK recovered. Re-pair your servers.").foregroundColor(c.text)
                            }
                        case .failed(let msg):
                            ErrorCard(message: msg)
                            FSGhostButton(String(localized: "Try again"), block: true) { vm.phase = .idle }
                        }
                    }
                }
            }
            .padding(FS.space.s6)
        }
        .background(c.bg.ignoresSafeArea())
        .task {
            if adminKeyVM == nil { adminKeyVM = .live(server: server, username: { [vm] in vm.currentUsername }) }
        }
        .onChange(of: vm.adminRootBackupFailed) { adminKeyVM?.refresh() }
        .navigationTitle("Cloud recovery")
        .navigationBarTitleDisplayMode(.inline)
        // "How this works" sits behind the (?) at the top right.
        .toolbar {
            ToolbarItem(placement: .topBarTrailing) {
                Button { showHowItWorks = true } label: {
                    Image(systemName: "questionmark.circle")
                }
                .accessibilityLabel(Text("How this works"))
                .accessibilityIdentifier("recovery-how-it-works")
            }
        }
        .sheet(isPresented: $showHowItWorks) {
            RecoveryHowItWorksSheet()
                .presentationDetents([.medium])
                .presentationDragIndicator(.visible)
        }
    }

    /// Mirror recovery.js enroll validation: 8+ chars and the two entries
    /// must match. Surfaces the error inline without leaving `.idle`.
    private func validateEnroll() -> Bool {
        if enrollPassphrase.count < 8 {
            localError = RecoveryPasskeyCopy.passphraseTooShort
            return false
        }
        if enrollPassphrase != enrollPassphrase2 {
            localError = String(localized: "Passphrases do not match.")
            return false
        }
        localError = nil
        return true
    }
}

/// Cloud recovery's "How this works", opened from the (?) at the top right.
struct RecoveryHowItWorksSheet: View {
    @Environment(\.colorScheme) private var scheme
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        let c = FSColors.scheme(scheme)
        NavigationStack {
            ScrollView {
                Text("Recovery requires both your recovery passphrase and access to the passkey you saved for Flagship (in iCloud Keychain or your password manager). Together they unlock the encrypted copy of your account key stored on our servers; we cannot read it or reset your passphrase.")
                    .font(FS.font.body())
                    .foregroundColor(c.text)
                    .fixedSize(horizontal: false, vertical: true)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(FS.space.s6)
            }
            .background(c.bg.ignoresSafeArea())
            .navigationTitle("How this works")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("Done") { dismiss() }
                }
            }
        }
    }
}
