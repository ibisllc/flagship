import SwiftUI
import FlagshipAPI
import FlagshipCore

/// The server page's "Direct paths for strangers" (docs/overlay-network.md §10). Hidden on a box that doesn't serve
/// it. Mirrors Android's `OverlayStrangerCard.kt` and the webapp's `views/overlay-stranger.js`.
struct OverlayStrangerCard: View {
    @Environment(\.colorScheme) private var scheme
    @Environment(\.screensClient) private var box
    @Environment(AppState.self) private var app

    let serverDomain: String

    @State private var vm: OverlayStrangerViewModel?
    @State private var confirmOn = false
    @State private var confirmOff = false

    var body: some View {
        let c = FSColors.scheme(scheme)
        Group {
            if let vm, !vm.supported {
                EmptyView()
            } else {
                VStack(alignment: .leading, spacing: FS.space.s3) {
                    FSSectionLabel(String(localized: "Direct paths for strangers"))
                    FSCard {
                        if let vm, vm.loaded {
                            content(vm, c: c)
                        } else {
                            ProgressView()
                        }
                    }
                }
                .accessibilityElement(children: .contain)
                .accessibilityIdentifier("sd-stranger")
            }
        }
        .task(id: serverDomain) {
            let made = OverlayStrangerViewModel(serverDomain: serverDomain, box: box, canManage: AdminOrderGate.allows(app))
            vm = made
            await made.load()
        }
        .confirmationDialog("Offer strangers a direct path?", isPresented: $confirmOn, titleVisibility: .visible) {
            Button("Turn on") { Task { await vm?.set(true) } }
                .accessibilityIdentifier("sd-stranger-confirm")
            Button("Cancel", role: .cancel) {}
        } message: {
            Text(OverlayStrangerViewModel.warning)
        }
        .confirmationDialog("Keep strangers on the relay?", isPresented: $confirmOff, titleVisibility: .visible) {
            Button("Turn off", role: .destructive) { Task { await vm?.set(false) } }
                .accessibilityIdentifier("sd-stranger-confirm")
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("People outside your account reach this server only through the relay again.")
        }
    }

    @ViewBuilder
    private func content(_ vm: OverlayStrangerViewModel, c: FSColors) -> some View {
        VStack(alignment: .leading, spacing: FS.space.s3) {
            if vm.isOn {
                Text("On. People outside your account may be offered a direct path, which shows them this server's network address.")
                    .font(FS.font.bodySm().weight(.semibold))
                    .foregroundColor(c.text)
                    .fixedSize(horizontal: false, vertical: true)
                    .accessibilityIdentifier("sd-stranger-state")
            } else {
                Text("Off. People outside your account reach this server only through the relay.")
                    .font(FS.font.bodySm())
                    .foregroundColor(c.textMuted)
                    .fixedSize(horizontal: false, vertical: true)
                    .accessibilityIdentifier("sd-stranger-state")
            }
            Text(OverlayStrangerViewModel.warning)
                .font(FS.font.caption())
                .foregroundColor(c.textMuted)
                .fixedSize(horizontal: false, vertical: true)
            if !vm.canManage {
                Text(OverlayStrangerViewModel.adminOnly)
                    .font(FS.font.caption())
                    .foregroundColor(c.textMuted)
                    .fixedSize(horizontal: false, vertical: true)
                    .accessibilityIdentifier("sd-stranger-admin-only")
            } else if vm.isOn {
                FSDangerButton(String(localized: "Turn off")) { confirmOff = true }
                    .disabled(vm.busy)
                    .accessibilityIdentifier("sd-stranger-toggle")
            } else {
                FSPrimaryButton(String(localized: "Turn on")) { confirmOn = true }
                    .disabled(vm.busy)
                    .accessibilityIdentifier("sd-stranger-toggle")
            }
            if let e = vm.error {
                Text(e).font(FS.font.caption()).foregroundColor(c.danger)
                    .fixedSize(horizontal: false, vertical: true)
                    .accessibilityIdentifier("sd-stranger-error")
            } else if let n = vm.notice {
                Text(n).font(FS.font.caption()).foregroundColor(c.textMuted)
                    .accessibilityIdentifier("sd-stranger-notice")
            }
        }
    }
}
