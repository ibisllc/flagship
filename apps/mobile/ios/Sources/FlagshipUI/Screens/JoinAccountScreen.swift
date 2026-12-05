import SwiftUI
import Flagship
import FlagshipCore

/// Join an account from this phone over QR pipe v3 (Q01 P07). Two ways in: the in-app scanner (`initialJoinUrl == nil`
/// shows the camera until a `/join` code is read) or a link (it connects at once). The six digits are compared with
/// the admin device's screen and confirmed here, with this phone's name, before anything is sent.
///
/// SAFEGUARDS: the screen is blanked under capture and a screenshot ends the session (`captureProtected`); one
/// attempt per code; a "No" ends it on both devices.
public struct JoinAccountScreen: View {
    @Environment(\.colorScheme) private var scheme
    @Environment(\.dismiss) private var dismiss
    // @State: the host builds a fresh model on every re-render, which would drop a pairing in progress.
    @State private var vm: JoinAccountViewModel
    let initialJoinUrl: String?
    let onJoined: (JoinAccountViewModel.AdmittedProfile) -> Void

    @State private var scanError: String?
    // The system's name for this device ("iPhone", "iPad"), as when creating an account.
    @State private var deviceDisplayName = OpenAccountScreen.osDeviceName() ?? String(localized: "This iPhone")
    @State private var deviceNameError: String?

    public init(vm: JoinAccountViewModel, initialJoinUrl: String? = nil, onJoined: @escaping (JoinAccountViewModel.AdmittedProfile) -> Void) {
        _vm = State(initialValue: vm)
        self.initialJoinUrl = initialJoinUrl
        self.onJoined = onJoined
    }

    public var body: some View {
        let c = FSColors.scheme(scheme)
        ScrollView {
            VStack(alignment: .leading, spacing: FS.space.s6) {
                content(c)
            }
            .padding(.horizontal, FS.space.s6)
            .padding(.top, FS.space.s4)
        }
        .background(c.bg.ignoresSafeArea())
        .navigationTitle("Join an account")
        .navigationBarTitleDisplayMode(.inline)
        .captureProtected { vm.invalidate(reason: String(localized: "We cancelled this for your security because a screenshot was taken. Scan the admin's code again to join.")) }
        .task {
            if let url = initialJoinUrl { await vm.connect(joinUrl: url) }
        }
        .onChange(of: joinedKey) { _, _ in
            if case .joined = vm.phase, let p = vm.admittedProfile { onJoined(p) }
        }
        .onDisappear { Task { await vm.cancel() } }
    }

    private var joinedKey: String {
        if case .joined(let acct, _) = vm.phase { return "joined:\(acct)" }
        return "pending"
    }

    @ViewBuilder
    private func content(_ c: FSColors) -> some View {
        switch vm.phase {
        case .idle:
            scannerCard(c)
        case .connecting:
            statusCard(c, system: "antenna.radiowaves.left.and.right", title: String(localized: "Connecting…"), detail: String(localized: "Setting up a secure channel with the admin's device."))
        case .confirmCode(let code):
            confirmCard(c, code: code)
        case .waitingForApproval:
            statusCard(c, system: "hourglass", title: String(localized: "Waiting for approval"), detail: String(localized: "Approve this phone on the admin device. It shows what this phone asked for."))
        case .finishing:
            statusCard(c, system: "lock.shield", title: String(localized: "Joining…"), detail: String(localized: "Checking the account's records and keeping this phone's keys."))
        case .joined(let account, let admin):
            joinedCard(c, account: account, admin: admin)
        case .failed(let msg):
            statusCard(c, system: "xmark.octagon", title: String(localized: "Couldn't join"), detail: msg)
            FSSecondaryButton(String(localized: "Try again"), block: true) { dismiss() }
        case .invalidated(let msg):
            statusCard(c, system: "eye.slash", title: String(localized: "Cancelled"), detail: msg)
            FSSecondaryButton(String(localized: "Close"), block: true) { dismiss() }
        }
    }

    private func scannerCard(_ c: FSColors) -> some View {
        VStack(alignment: .leading, spacing: FS.space.s4) {
            FSCard {
                HStack(alignment: .top, spacing: FS.space.s2) {
                    Image(systemName: "qrcode.viewfinder").foregroundColor(c.accent)
                    Text("Point your camera at the code on the admin's \"Add a device\" screen.")
                        .font(FS.font.bodySm()).foregroundColor(c.text)
                }
            }
            QRScannerView(
                onScan: { raw in Task { await vm.connect(joinUrl: raw) } },
                onError: { msg in scanError = msg },
                validate: { raw in JoinAccountViewModel.isJoinLink(raw) }
            )
            .frame(height: 320)
            .clipShape(RoundedRectangle(cornerRadius: FS.radius.md, style: .continuous))
            if let scanError {
                Text(scanError).font(FS.font.caption()).foregroundColor(c.danger)
            }
        }
    }

    private func confirmCard(_ c: FSColors, code: String) -> some View {
        FSCard {
            VStack(alignment: .leading, spacing: FS.space.s3) {
                Text("Compare the codes")
                    .font(FS.font.h4()).foregroundColor(c.text)
                Text("Both screens should show the same six digits. If they don't, tap No: someone may be in the middle.")
                    .font(FS.font.bodySm()).foregroundColor(c.textMuted)
                Text(QrRelay.formatMatchCode(code))
                    .font(FS.font.scaled(34, weight: .semibold, design: .monospaced))
                    .tracking(6)
                    .foregroundColor(c.text)
                    .frame(maxWidth: .infinity)
                    .accessibilityIdentifier("join-sas")
                TextField("Name of this device", text: $deviceDisplayName)
                    .fsInputBox()
                    .accessibilityIdentifier("join-device-name")
                Text("The admin sees this name when approving.")
                    .font(FS.font.caption()).foregroundColor(c.textMuted)
                if let deviceNameError {
                    Text(deviceNameError).font(FS.font.caption()).foregroundColor(c.danger)
                }
                FSPrimaryButton(String(localized: "Codes match, join"), enabled: !deviceDisplayName.trimmingCharacters(in: .whitespaces).isEmpty, block: true) {
                    do {
                        try vm.answerCode(matches: true, name: deviceDisplayName)
                        deviceNameError = nil
                    } catch {
                        deviceNameError = String(localized: "Use a name of 1 to 64 characters.")
                    }
                }
                FSSecondaryButton(String(localized: "No, they differ"), block: true) {
                    try? vm.answerCode(matches: false)
                }
            }
        }
    }

    private func joinedCard(_ c: FSColors, account: String, admin: Bool) -> some View {
        VStack(alignment: .leading, spacing: FS.space.s4) {
            FSCard {
                VStack(alignment: .leading, spacing: FS.space.s2) {
                    HStack(spacing: FS.space.s2) {
                        Image(systemName: "checkmark.seal.fill").foregroundColor(c.success)
                        Text("Joined \(account)").font(FS.font.h4()).foregroundColor(c.text)
                    }
                    Text(admin ? String(localized: "This phone is an admin device of the account.") : String(localized: "This phone can do what the admin allowed. Anything else needs approval on an admin device."))
                        .font(FS.font.bodySm()).foregroundColor(c.textMuted)
                }
            }
            FSPrimaryButton(String(localized: "Continue"), block: true) { dismiss() }
        }
    }

    private func statusCard(_ c: FSColors, system: String, title: String, detail: String) -> some View {
        FSCard {
            VStack(alignment: .leading, spacing: FS.space.s2) {
                HStack(spacing: FS.space.s2) {
                    Image(systemName: system).foregroundColor(c.accent)
                    Text(title).font(FS.font.h4()).foregroundColor(c.text)
                }
                Text(detail).font(FS.font.bodySm()).foregroundColor(c.textMuted)
            }
        }
    }
}
