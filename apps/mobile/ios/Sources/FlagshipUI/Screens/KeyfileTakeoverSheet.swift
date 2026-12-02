import SwiftUI
import FlagshipAPI
import FlagshipCore

/// A takeover this phone's key started (an older build's key-file sign-in), reopened from Trusted devices: its
/// countdown with Finish now (once the wait is over), Close (it stays pending) and Cancel this request (the new key
/// signs the re-pair objection). The phone stays signed in either way. Mirrors Android's KeyfileTakeoverScreen and the
/// webapp's runImportGraceCountdown.
public struct KeyfileTakeoverSheet: View {
    @Environment(\.colorScheme) private var scheme
    @Environment(\.dismiss) private var dismiss

    @Bindable var vm: KeyfileTakeoverViewModel
    /// Called after a cancel or a finish, so the host reloads Trusted devices.
    public var onSettled: () -> Void

    @State private var confirmCancel = false

    public init(vm: KeyfileTakeoverViewModel, onSettled: @escaping () -> Void = {}) {
        self.vm = vm
        self.onSettled = onSettled
    }

    public var body: some View {
        let c = FSColors.scheme(scheme)
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: FS.space.s4) {
                    content(c: c)
                }
                .padding(FS.space.s6)
            }
            .background(c.bg.ignoresSafeArea())
            .navigationTitle("Bringing this device in")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Close") { dismiss() }
                        .accessibilityIdentifier("keyfile-takeover-close")
                }
            }
            .confirmationDialog(String(localized: "Cancel this request?"), isPresented: $confirmCancel, titleVisibility: .visible) {
                Button(String(localized: "Cancel this request"), role: .destructive) {
                    Task { await vm.cancel() }
                }
                Button(String(localized: "Keep waiting"), role: .cancel) {}
            } message: {
                Text("Your account keeps its current key and nothing changes on your other devices.")
            }
            .onChange(of: vm.phase) { _, phase in
                if phase == .cancelled || phase == .finished { onSettled() }
            }
        }
    }

    @ViewBuilder
    private func content(c: FSColors) -> some View {
        switch vm.phase {
        case .cancelled:
            settled(String(localized: "Request cancelled. Your account keeps its key."), c: c)
                .accessibilityIdentifier("keyfile-takeover-cancelled")
        case .finished:
            settled(String(localized: "Finished. Your account now uses the key this device holds."), c: c)
                .accessibilityIdentifier("keyfile-takeover-finished")
        default:
            countdown(c: c)
        }
    }

    private func settled(_ text: String, c: FSColors) -> some View {
        VStack(alignment: .leading, spacing: FS.space.s4) {
            FSCard {
                HStack(alignment: .top, spacing: FS.space.s2) {
                    Image(systemName: "checkmark.circle.fill").foregroundColor(c.success)
                    Text(text).font(FS.font.bodySm()).foregroundColor(c.text)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            FSPrimaryButton(String(localized: "Done"), enabled: true, block: true, large: true) { dismiss() }
                .accessibilityIdentifier("keyfile-takeover-done")
        }
    }

    private func countdown(c: FSColors) -> some View {
        TimelineView(.periodic(from: .now, by: 1)) { ctx in
            let nowMs = Int64(ctx.date.timeIntervalSince1970 * 1000)
            let remaining = max(0, vm.takeover.completesAt - nowMs)
            let elapsed = remaining == 0
            let busy = vm.phase == .busy
            VStack(alignment: .leading, spacing: FS.space.s4) {
                FSCard {
                    HStack(alignment: .top, spacing: FS.space.s2) {
                        Image(systemName: "clock.badge.exclamationmark").foregroundColor(c.accent)
                        Text(elapsed
                             ? String(localized: "The grace period has elapsed — you can finish now.")
                             : String(localized: "This device takes over in \(RealAccountLoginScreen.formatRemaining(remaining)). Your other devices are being alerted."))
                            .font(FS.font.bodySm()).foregroundColor(c.text)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
                Text("When it finishes, the account's identity key changes, your other devices are told, and your servers end their browser sessions.")
                    .font(FS.font.caption()).foregroundColor(c.textMuted)
                    .fixedSize(horizontal: false, vertical: true)
                Text("You can close this: the request stays pending. Open it again from Settings, Trusted devices.")
                    .font(FS.font.caption()).foregroundColor(c.textMuted)
                    .fixedSize(horizontal: false, vertical: true)
                if case .failed(let message) = vm.phase {
                    Text(message).font(FS.font.bodySm()).foregroundColor(c.danger)
                        .accessibilityIdentifier("keyfile-takeover-error")
                }
                FSPrimaryButton(String(localized: "Finish now"), enabled: elapsed && !busy, block: true, large: true) {
                    Task { await vm.finish() }
                }
                .accessibilityIdentifier("keyfile-takeover-finish")
                FSGhostButton(String(localized: "Cancel this request"), block: true) {
                    guard !busy else { return }
                    confirmCancel = true
                }
                .accessibilityIdentifier("keyfile-takeover-cancel")
            }
        }
        .accessibilityElement(children: .contain)
        .accessibilityIdentifier("keyfile-takeover-countdown")
    }
}
