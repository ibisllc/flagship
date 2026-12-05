import SwiftUI
import Observation
import Flagship
import FlagshipAPI
import FlagshipCore

/// What the admin-key recovery card shows on Trusted devices (docs/account-key-rotation.md "Lost the device that
/// held the admin key"): this phone's wait and Finish, an admin's Reject, or the way in on a phone without the admin key.
@Observable
@MainActor
public final class AdminKeyRecoveryModel {
    public enum Card: Equatable {
        case none
        case mine(AdminKeyRecovery.Status)
        case over
        case review(AdminKeyRecovery.Status)
        case entry
    }

    public private(set) var card: Card = .none
    public var message: String?
    public var noEscrow = false
    /// The account's cloud recovery asks for the admin's authenticator code (read with the escrow check).
    public private(set) var asksForCode = false
    private let server: any FlagshipServerClient
    private let username: String
    private let isAdmin: () -> Bool
    private let accountHasAdminRoot: () async -> Bool

    public static let entryTitle = String(localized: "Lost the device with the admin key?")
    public static let entryLine = String(localized: "Get the admin key back from your cloud recovery. It comes back after a wait of 3 days, which any admin device can stop, and then the lost device is removed and the keys are changed.")
    public static let startLabel = String(localized: "Recover the admin key")
    public static let waitingTitle = String(localized: "Recovering the admin key")
    public static func waitingLine(_ when: String) -> String { String(localized: "The admin key comes back on \(when), unless an admin device rejects it.") }
    public static let readyLine = String(localized: "The wait is over. Finish to remove the lost device and change the account key and the admin key.")
    public static let finishLabel = String(localized: "Finish")
    public static let cancelLabel = String(localized: "Stop the recovery")
    public static let vetoedLine = String(localized: "An admin device rejected the recovery of the admin key.")
    public static let reviewTitle = String(localized: "A device asked to recover the admin key")
    public static func reviewLine(_ when: String) -> String {
        String(localized: "If nobody rejects it, that device gets the admin key on \(when) and can then remove your other devices.")
    }
    public static let rejectLabel = String(localized: "Reject")
    public static let chooseLost = String(localized: "Which device did you lose?")
    public static let noEscrowTitle = String(localized: "Your cloud recovery has no copy of the admin key")
    public static let noEscrowLine = String(localized: "No device can make a new admin key: an admin device can't, by design, so a stolen phone can never take over your account. Your servers and apps keep working, and admin devices can still do everything except change the account key or the admin key and add or remove admins. You can remove the lost device from the account, but the admin key it holds still works on your servers. To cut it out for good, find the device, or move your servers to a new account: back up each server and restore it into the new account.")
    public static let failedLine = String(localized: "The admin key could not be recovered. Try again.")

    public init(server: any FlagshipServerClient, username: String, isAdmin: @escaping () -> Bool,
                accountHasAdminRoot: @escaping () async -> Bool) {
        self.server = server; self.username = username.lowercased(); self.isAdmin = isAdmin; self.accountHasAdminRoot = accountHasAdminRoot
    }

    public func load() async {
        let st = await AdminKeyRecoveryService.status(server: server, username: username)
        let mine = AdminKeyRecoveryService.pending(username)
        if let mine, let st, st.requestPubHex == mine.requestPubHex {
            card = st.live ? .mine(st) : .over
        } else if let st, st.live, st.state != "released", isAdmin() {
            card = .review(st)
        } else if !Keystore.hasAdminRoot, await accountHasAdminRoot() {
            card = .entry
        } else {
            card = .none
        }
    }

    /// Whether the cloud recovery names an admin-key escrow (asked before the passphrase).
    public func hasEscrow() async -> Bool {
        let state = (try? await server.recoveryRecordState(username: username)) ?? nil
        asksForCode = state?.asksForCode == true
        return state?.adminRootDigestHex != nil
    }

    /// The passphrase and the recovery passkey (and the authenticator code when asked), then the request.
    public func ask(passphrase: String, totpCode: String? = nil) async {
        let vm = RecoveryViewModel(client: server, webAuthn: RecoveryWebAuthn.provider(username: username))
        guard await vm.recover(username: username, passphrase: passphrase, totpCode: totpCode) != nil else {
            if vm.needsRecoveryCode { asksForCode = true }
            if case .failed(let m) = vm.phase { message = m }
            return
        }
        guard let wrapKey = vm.adminRootWrapKey else { noEscrow = true; return }
        guard let proof = vm.recoveryProofToken,
              await AdminKeyRecoveryService.begin(server: server, username: username, wrapKey: wrapKey, proofToken: proof,
                                                  digestHex: vm.adminRootDigestHex) != nil
        else { message = Self.failedLine; return }
        message = nil
        await load()
    }

    public func cancel() async {
        await AdminKeyRecoveryService.cancel(server: server, username: username)
        await load()
    }

    /// After the wait: the root on this phone. True when the change with the lost device removed may start.
    public func finish() async -> Bool {
        do {
            try await AdminKeyRecoveryService.finish(server: server, username: username)
            return true
        } catch {
            message = UserErrorText.of(error, fallback: Self.failedLine)
            await load()
            return false
        }
    }

    public func reject(_ s: AdminKeyRecovery.Status) async {
        do {
            try await AdminKeyRecoveryService.veto(server: server, username: username, status: s)
            message = nil
        } catch {
            if BiometricGate.GateError.from(error).isSilent { return }
            message = UserErrorText.of(error)
        }
        await load()
    }
}

/// The card itself. `devices` are the account's other live devices, from which the lost one is chosen; `onRotate`
/// opens the account-key change with it removed and the admin key rotating.
struct AdminKeyRecoveryCard: View {
    @Bindable var model: AdminKeyRecoveryModel
    let devices: [SettingsViewModel.DirectoryDevice]
    let onRotate: (SettingsViewModel.DirectoryDevice) -> Void
    @Environment(\.colorScheme) private var scheme
    @State private var askPassphrase = false
    @State private var passphrase = ""
    @State private var code = ""
    @State private var chooseLost = false
    @State private var confirmReject: AdminKeyRecovery.Status?

    private func when(_ ms: Int64) -> String { Date.flagshipFormatted(epochMs: ms, includeTime: true) }

    var body: some View {
        let c = FSColors.scheme(scheme)
        Group {
            switch model.card {
            case .none:
                EmptyView()
            case .mine(let st):
                card(c, title: AdminKeyRecoveryModel.waitingTitle,
                     line: st.ready ? AdminKeyRecoveryModel.readyLine : AdminKeyRecoveryModel.waitingLine(when(st.completesAt)), id: "akrec-mine") {
                    if st.ready {
                        FSPrimaryButton(AdminKeyRecoveryModel.finishLabel, block: true) { chooseLost = true }
                            .accessibilityIdentifier("akrec-finish")
                    }
                    FSSecondaryButton(AdminKeyRecoveryModel.cancelLabel, block: true) { Task { await model.cancel() } }
                }
            case .over:
                card(c, title: AdminKeyRecoveryModel.waitingTitle, line: AdminKeyRecoveryModel.vetoedLine, id: "akrec-over") { EmptyView() }
            case .review(let st):
                card(c, title: AdminKeyRecoveryModel.reviewTitle, line: AdminKeyRecoveryModel.reviewLine(when(st.completesAt)), id: "akrec-review") {
                    FSPrimaryButton(AdminKeyRecoveryModel.rejectLabel, block: true) { confirmReject = st }
                        .accessibilityIdentifier("akrec-reject")
                }
            case .entry:
                card(c, title: AdminKeyRecoveryModel.entryTitle, line: AdminKeyRecoveryModel.entryLine, id: "akrec-entry") {
                    FSSecondaryButton(AdminKeyRecoveryModel.startLabel, block: true) {
                        Task { if await model.hasEscrow() { askPassphrase = true } else { model.noEscrow = true } }
                    }
                    .accessibilityIdentifier("akrec-start")
                }
            }
        }
        .task { await model.load() }
        .alert(AdminKeyRecoveryModel.startLabel, isPresented: $askPassphrase) {
            SecureField("Recovery passphrase", text: $passphrase)
            if model.asksForCode {
                TextField(String(localized: "Code from your authenticator app"), text: $code)
                    .keyboardType(.numberPad)
                    .textContentType(.oneTimeCode)
                    .accessibilityIdentifier("akrec-code")
            }
            Button(AdminKeyRecoveryModel.startLabel) {
                let pp = passphrase
                let entered = model.asksForCode ? code : nil
                passphrase = ""
                code = ""
                Task { await model.ask(passphrase: pp, totpCode: entered) }
            }
            Button("Cancel", role: .cancel) { passphrase = ""; code = "" }
        }
        .alert(AdminKeyRecoveryModel.noEscrowTitle, isPresented: $model.noEscrow) {
            Button("OK", role: .cancel) {}
        } message: {
            Text(AdminKeyRecoveryModel.noEscrowLine).accessibilityIdentifier("akrec-no-escrow")
        }
        .confirmationDialog(AdminKeyRecoveryModel.chooseLost, isPresented: $chooseLost, titleVisibility: .visible) {
            ForEach(devices, id: \.deviceId) { d in
                Button(d.displayName) {
                    Task { if await model.finish() { onRotate(d) } }
                }
            }
            Button("Cancel", role: .cancel) {}
        }
        .confirmationDialog(AdminKeyRecoveryModel.reviewTitle, isPresented: Binding(get: { confirmReject != nil }, set: { if !$0 { confirmReject = nil } }),
                            titleVisibility: .visible) {
            Button(AdminKeyRecoveryModel.rejectLabel, role: .destructive) {
                if let s = confirmReject { Task { await model.reject(s) } }
            }
            Button("Keep waiting", role: .cancel) {}
        } message: {
            if let s = confirmReject { Text(AdminKeyRecoveryModel.reviewLine(when(s.completesAt))) }
        }
    }

    private func card<Buttons: View>(_ c: FSColors, title: String, line: String, id: String, @ViewBuilder buttons: () -> Buttons) -> some View {
        let actions = buttons()
        return FSCard {
            VStack(alignment: .leading, spacing: FS.space.s2) {
                Text(title).font(FS.font.h4()).foregroundColor(c.text)
                Text(line).font(FS.font.caption()).foregroundColor(c.textMuted).fixedSize(horizontal: false, vertical: true)
                if let m = model.message {
                    Text(m).font(FS.font.caption()).foregroundColor(c.danger)
                }
                actions
            }
        }
        .accessibilityElement(children: .contain)
        .accessibilityIdentifier(id)
    }
}
