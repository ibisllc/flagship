import SwiftUI
import Flagship
import FlagshipCore

/// Add a device from this admin phone over QR pipe v3 (Q01 P07). Settings → Devices → Add a device: show the code, the
/// new device scans it, then the admin sees what it asked for beside the six digits and approves with the permissions
/// it keeps (pq-suites.md §34.4 step 4).
///
/// SAFEGUARDS: the code is blanked under capture and a screenshot ends the session (`captureProtected`); one attempt per
/// code; Approve needs the codes confirmed and waits a moment so it cannot be tapped by reflex.
public struct AddDeviceScreen: View {
    @Environment(\.colorScheme) private var scheme
    @Environment(\.dismiss) private var dismiss
    // @State keeps the first model: Settings rebuilds this view (and a fresh model) whenever it re-renders.
    @State private var vm: AddDeviceViewModel

    public init(vm: AddDeviceViewModel) {
        _vm = State(initialValue: vm)
    }

    public var body: some View {
        let c = FSColors.scheme(scheme)
        ScrollView {
            VStack(alignment: .leading, spacing: FS.space.s6) {
                riskWarning(c)
                content(c)
            }
            .padding(.horizontal, FS.space.s6)
            .padding(.top, FS.space.s4)
        }
        .background(c.bg.ignoresSafeArea())
        .navigationTitle("Add a device")
        .navigationBarTitleDisplayMode(.inline)
        .captureProtected { vm.invalidate(reason: String(localized: "We hid this code because a screenshot was taken. Start again to add a device.")) }
        .task { await vm.start() }
        .onDisappear { Task { await vm.cancel() } }
    }

    private func riskWarning(_ c: FSColors) -> some View {
        FSCard {
            HStack(alignment: .top, spacing: FS.space.s2) {
                Image(systemName: "exclamationmark.triangle.fill").foregroundColor(c.warning)
                VStack(alignment: .leading, spacing: FS.space.s1) {
                    Text("Only for your own devices")
                        .font(FS.font.h4()).foregroundColor(c.text)
                    Text("Add only your own phones, tablets and browsers. To give another person access, use Share this server on the server's page. The code is for one device and expires in ten minutes.")
                        .font(FS.font.bodySm()).foregroundColor(c.textMuted)
                }
            }
        }
    }

    @ViewBuilder
    private func content(_ c: FSColors) -> some View {
        switch vm.phase {
        case .preparing:
            statusCard(c, system: "qrcode", title: String(localized: "Preparing a code…"), detail: String(localized: "Setting up a secure channel."))
        case .waitingForDevice(let qrUrl):
            qrCard(c, qrUrl: qrUrl)
        case .review(let request, let gateExpired):
            reviewCard(c, request: request, gateExpired: gateExpired)
        case .approving:
            statusCard(c, system: "lock.shield", title: String(localized: "Approving…"), detail: String(localized: "Adding the device to the account and sending it its keys."))
        case .added(let name):
            statusCard(c, system: "checkmark.seal.fill", title: String(localized: "Device added"), detail: name.isEmpty ? String(localized: "The new device can now do what you allowed.") : String(localized: "\(name) can now do what you allowed."))
            FSPrimaryButton(String(localized: "Done"), block: true) { dismiss() }
        case .failed(let msg):
            statusCard(c, system: "xmark.octagon", title: String(localized: "Couldn't add the device"), detail: msg)
            FSSecondaryButton(String(localized: "Try again"), block: true) { Task { await vm.start() } }
        case .invalidated(let msg):
            statusCard(c, system: "eye.slash", title: String(localized: "Pairing cancelled"), detail: msg)
            FSSecondaryButton(String(localized: "Start again"), block: true) { Task { await vm.start() } }
        case .unavailable(let msg):
            statusCard(c, system: "person.badge.key", title: String(localized: "Needs an admin device"), detail: msg)
                .accessibilityIdentifier("add-device-unavailable")
        }
    }

    private func qrCard(_ c: FSColors, qrUrl: String) -> some View {
        FSCard(padding: FS.space.s8) {
            VStack(spacing: FS.space.s4) {
                PairingQRView(text: qrUrl, size: 220)
                HStack(spacing: FS.space.s2) {
                    ProgressView()
                    Text("Waiting for the other device to scan…")
                        .font(FS.font.bodySm()).foregroundColor(c.textMuted)
                }
                // A computer without a camera: send it the same link to paste in its "Code or link" field. The codes are
                // still compared on both screens.
                if let url = URL(string: qrUrl) {
                    Text("No camera on the other device? Send it this link and paste it there.")
                        .font(FS.font.caption()).foregroundColor(c.textMuted)
                        .multilineTextAlignment(.center)
                    ShareLink(item: url) {
                        Label("Share link", systemImage: "square.and.arrow.up")
                    }
                    .accessibilityIdentifier("add-device-share-link")
                }
            }
            .frame(maxWidth: .infinity)
        }
    }

    private func reviewCard(_ c: FSColors, request: EnrolApproveV3.Request, gateExpired: Bool) -> some View {
        VStack(alignment: .leading, spacing: FS.space.s4) {
            FSCard {
                VStack(alignment: .leading, spacing: FS.space.s3) {
                    Text("Check the codes match")
                        .font(FS.font.h4()).foregroundColor(c.text)
                    Text(QrRelay.formatMatchCode(request.sas))
                        .font(FS.font.scaled(34, weight: .semibold, design: .monospaced))
                        .tracking(6)
                        .foregroundColor(c.text)
                        .frame(maxWidth: .infinity)
                        .accessibilityIdentifier("add-device-sas")
                    Toggle(isOn: Binding(get: { vm.codesMatch }, set: { vm.codesMatch = $0 })) {
                        Text("The other screen shows the same code").font(FS.font.bodySm()).foregroundColor(c.text)
                    }
                    .accessibilityIdentifier("add-device-codes-match")
                }
            }
            FSCard {
                VStack(alignment: .leading, spacing: FS.space.s2) {
                    Text(request.label).font(FS.font.h4()).foregroundColor(c.text)
                    Text(EnrolText.kind(request.kind)).font(FS.font.bodySm()).foregroundColor(c.textMuted)
                    Text("Key \(request.fingerprint)").font(FS.font.scaled(13, weight: .regular, design: .monospaced)).foregroundColor(c.textMuted)
                    Text(EnrolText.custody(request.custody)).font(FS.font.caption()).foregroundColor(c.textMuted)
                }
            }
            FSCard {
                VStack(alignment: .leading, spacing: FS.space.s2) {
                    Text("What it may do").font(FS.font.h4()).foregroundColor(c.text)
                    ForEach(request.requested.filter { !EnrolApproveV3.adminLevel.contains($0) }, id: \.self) { p in
                        Toggle(isOn: Binding(
                            get: { vm.kept.contains(p) },
                            set: { on in if on { vm.kept.insert(p) } else { vm.kept.remove(p) } }
                        )) {
                            Text(EnrolText.permission(p)).font(FS.font.bodySm()).foregroundColor(c.text)
                        }
                        .accessibilityIdentifier("add-device-perm-\(p)")
                    }
                    if request.offersAdmin {
                        Toggle(isOn: Binding(get: { vm.makeAdmin }, set: { vm.makeAdmin = $0 })) {
                            Text("Make this an admin phone").font(FS.font.bodySm()).foregroundColor(vm.makeAdmin ? c.danger : c.text)
                        }
                        .accessibilityIdentifier("add-device-make-admin")
                        Text("An admin device can add and remove devices and holds your account key. Only allow it for a device you fully control.")
                            .font(FS.font.caption()).foregroundColor(vm.makeAdmin ? c.danger : c.textMuted)
                        if vm.makeAdmin {
                            ForEach(request.requested.filter { EnrolApproveV3.adminLevel.contains($0) }, id: \.self) { p in
                                Text("• " + EnrolText.permission(p)).font(FS.font.caption()).foregroundColor(c.danger)
                            }
                        }
                    }
                }
            }
            FSPrimaryButton(String(localized: "Approve"), enabled: gateExpired && vm.codesMatch && !vm.granted(request).isEmpty, block: true) {
                vm.approve()
            }
            .accessibilityIdentifier("add-device-approve")
            FSSecondaryButton(String(localized: "No, stop"), block: true) { vm.deny() }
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
