import SwiftUI
import Flagship
import FlagshipCore

/// The admin key and cloud recovery out of step (`AdminKeyBackupNotice`): what happened, and the one action that
/// fixes it with the recovery passphrase and the existing passkey. Shows nothing when they agree.
struct AdminKeyBackupCard: View {
    @Environment(\.colorScheme) private var scheme
    @Bindable var vm: AdminKeyBackupViewModel
    var prefilledPassphrase: String = ""
    @State private var passphrase = ""
    @State private var code = ""

    var body: some View {
        let c = FSColors.scheme(scheme)
        if let notice = vm.notice {
            FSCard {
                VStack(alignment: .leading, spacing: FS.space.s2) {
                    HStack(spacing: FS.space.s2) {
                        Image(systemName: "exclamationmark.triangle.fill").foregroundColor(c.warning)
                        Text(notice.title)
                            .font(FS.font.scaled(16, weight: .semibold))
                            .foregroundColor(c.text)
                            .accessibilityIdentifier("admin-key-backup-title")
                    }
                    Text(notice.detail)
                        .font(FS.font.caption())
                        .foregroundColor(c.textMuted)
                        .fixedSize(horizontal: false, vertical: true)
                    if prefilledPassphrase.isEmpty {
                        SecureField(String(localized: "Recovery passphrase"), text: $passphrase)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                            .fsInputBox()
                            .accessibilityIdentifier("admin-key-backup-passphrase")
                    }
                    if vm.needsRecoveryCode {
                        RecoveryCodeField(code: $code)
                            .accessibilityIdentifier("admin-key-backup-code")
                    }
                    if case .failed(let msg) = vm.phase {
                        Text(msg)
                            .font(FS.font.caption())
                            .foregroundColor(c.danger)
                            .accessibilityIdentifier("admin-key-backup-error")
                    }
                    if vm.phase == .working {
                        ProgressView()
                    } else {
                        let pp = prefilledPassphrase.isEmpty ? passphrase : prefilledPassphrase
                        let codeReady = !vm.needsRecoveryCode || RecoveryGatedFetch.normalisedCode(code) != nil
                        FSPrimaryButton(notice.action, enabled: pp.count >= 8 && codeReady, block: true) {
                            Task {
                                await vm.run(passphrase: pp, totpCode: vm.needsRecoveryCode ? code : nil)
                                if vm.phase == .done { passphrase = ""; code = "" }
                            }
                        }
                        .accessibilityIdentifier("admin-key-backup-action")
                    }
                }
            }
        }
    }
}

/// Home's banner when the admin key and cloud recovery are out of step: it opens Account security, which holds the
/// fix (`AdminKeyBackupCard`).
struct AdminKeyNoticeHomeSection: View {
    @Environment(\.colorScheme) private var scheme
    @Environment(AppState.self) private var app
    @Environment(DeepLinker.self) private var linker: DeepLinker?

    var body: some View {
        let c = FSColors.scheme(scheme)
        if !app.isDemoAccount, let user = app.currentUser,
           let notice = AdminKeyBackupState.shared.notice(user, holdsAdminKey: Keystore.hasAdminRoot) {
            Button { linker?.pending = .accountSecurity } label: {
                FSCard {
                    HStack(alignment: .top, spacing: FS.space.s3) {
                        Image(systemName: "exclamationmark.triangle.fill").foregroundColor(c.warning)
                        VStack(alignment: .leading, spacing: 4) {
                            Text(notice.title)
                                .font(FS.font.scaled(16, weight: .semibold))
                                .foregroundColor(c.text)
                            Text(notice.action)
                                .font(FS.font.caption())
                                .foregroundColor(c.primary)
                        }
                        Spacer(minLength: 0)
                        Image(systemName: "chevron.right").foregroundColor(c.textMuted)
                    }
                }
            }
            .buttonStyle(.plain)
            .accessibilityIdentifier("home-admin-key-notice")
        }
    }
}
