import SwiftUI
import UIKit
import FlagshipCore
import FlagshipAPI
import Flagship

/// Adaptive root shell.
///
/// iPhone (compact): bottom TabView; each tab owns its own
/// NavigationStack(path:).
///
/// iPad (regular): custom HStack-based sidebar + main panel. We avoid
/// nesting NavigationStack inside NavigationSplitView's detail column: with
/// every visited destination kept alive, the split view's detail bar shows the
/// first stack's title (stuck on "Home"), and SwiftUI asserts on
/// `NavigationColumnState.boundPathChange` when the selection changes a tab
/// that owns a bound path, so the layout is composed by hand.
public struct RootShell: View {
    @Environment(\.horizontalSizeClass) private var sizeClass
    @Environment(\.scenePhase) private var scenePhase
    @Environment(DeepLinker.self) private var linker
    @Environment(AppState.self) private var app
    @Environment(PrivacySettings.self) private var privacy
    @Environment(ToastCenter.self) private var toasts
    // Slice B — auto-pair needs the box-pinned orders client + the per-pod token
    // store to self-provision a session token for every visible pod on unlock.
    @Environment(\.lockPowerClient) private var lockPower
    @Environment(\.sessionStore) private var sessionStore
    @Environment(\.flagshipServerClient) private var server

    @State private var selected: RootDestination
    /// Bumped each time the app locks. The shell is rebuilt under this id, so
    /// every menu, dialog, sheet and half-typed field that was open belongs to
    /// the old identity and is gone: nothing of the locked session survives,
    /// and nothing re-presents when the app unlocks (it opens at the tab roots).
    @State private var lockGeneration = 0
    /// Slice B — the auto-pair batch coordinator (built lazily, once).
    @State private var autoPair: AutoPairCoordinator?
    /// #92 — a friend redeem invite is presented as a full-screen cover
    /// (account-agnostic, independent of the tab nav stacks).
    @State private var pendingRedeem: RedeemTarget?
    /// Web-experience gating — a knock-authorize (QR-login for a restricted
    /// site) is presented the same way: a full-screen cover, account-agnostic,
    /// gated behind the lock screen until the visitor unlocks (they AID-sign).
    @State private var pendingKnock: KnockTarget?
    /// The account whose one-time voi.ci intro is showing (VoiciIntro).
    @State private var voiciIntroFor: VoiciIntroTarget?
    private struct VoiciIntroTarget: Identifiable, Equatable {
        let username: String
        var id: String { username }
    }
    /// A backup's browser download page asked this phone to approve (QR).
    @State private var pendingBackupApproval: BackupApprovalTarget?
    @Environment(\.podScreensClients) private var podClients
    /// v2 manual-approve — the AUTHOR finalizing a consumer's acceptance reply
    /// (`https://flagshipserver.com/invite-accept#…`), presented as a full-screen cover.
    @State private var pendingAccept: AcceptTarget?
    /// "Sign in with Flagship" from a voi.ci page (docs/voici-and-messages.md §6.5).
    @State private var pendingVoiciSignIn: VoiciSignInTarget?
    /// An organization's seat invitation (docs/enterprise-accounts.md §7).
    @State private var pendingOrgJoin: OrgJoinTarget?
    /// A "Load into Flagship" voucher link (docs/anonymous-vouchers.md "Voucher links").
    @State private var pendingVoucherLink: VoucherLinkTarget?
    /// A voucher file opened in Flagship from Files or Mail (an org admin imports it on the org's Plan).
    @State private var pendingVoucherFile: VoucherFileTarget?
    @State private var openedVoucherFile = OpenedVoucherFile.shared
    /// A name-grant link opened on a phone that already has an account: it is for a new account only.
    @State private var nameGrantRefused = false
    @Environment(\.voiciComClient) private var voiciCom
    @Environment(\.qrRelayClient) private var qrRelay

    private struct OrgJoinTarget: Identifiable, Equatable {
        let orgId: String, seatId: String, keyHex: String
        var id: String { "\(orgId):\(seatId)" }
    }

    private struct VoucherLinkTarget: Identifiable, Equatable {
        let link: String
        var id: String { link }
    }

    private struct VoucherFileTarget: Identifiable {
        let id = UUID()
        let text: String?
    }

    private struct VoiciSignInTarget: Identifiable, Equatable {
        let link: String
        var id: String { link }
    }

    private struct RedeemTarget: Identifiable, Equatable {
        let serverDomain: String
        let secretHex: String
        let authorAidHex: String?
        let inviteId: String?
        let serviceRef: String?
        var id: String { "\(serverDomain)#\(secretHex)" }
    }

    private struct AcceptTarget: Identifiable, Equatable {
        let serverDomain: String
        let inviteId: String
        let serviceRef: String
        let contactAidHex: String
        let acceptSigHex: String
        let acceptedAt: Int64
        var id: String { "\(serverDomain)#\(inviteId)#\(contactAidHex)" }
    }

    private struct BackupApprovalTarget: Identifiable, Equatable {
        let serverFqdn: String
        let archiveId: String
        let requestId: String
        var id: String { requestId }
    }

    private struct KnockTarget: Identifiable, Equatable {
        let serverDomain: String
        let svc: String
        let serviceRef: String
        let pageId: String
        var id: String { "\(serverDomain)#\(serviceRef)#\(pageId)" }
    }

    public init(initialDestination: RootDestination = .home) {
        _selected = State(initialValue: initialDestination)
    }

    public var body: some View {
        ZStack {
            Group {
                if sizeClass == .regular {
                    iPadShell(selected: $selected)
                } else {
                    iPhoneShell(selected: $selected)
                }
            }
            .id(lockGeneration)
            // The global operations sliver lives in the top safe-area inset
            // so it physically slides the whole shell (every tab + its nav
            // stack) DOWN to reveal itself — WhatsApp's active-call bar — and
            // collapses to zero height (no push) when idle. One mount covers
            // both the iPhone TabView and the iPad sidebar layout.
            .safeAreaInset(edge: .top, spacing: 0) {
                // The trust sliver sits ABOVE the operations sliver: a degraded
                // maintainer-trust state is higher priority than any running
                // operation, and both push the shell down from the top.
                VStack(spacing: 0) {
                    NoticeBannerView()
                    SecuritySliverBar()
                    AccountKeyRotationBar()
                    GlobalTrustBar()
                    GlobalOperationsBar()
                }
            }
            // Covering the shell is not enough: the lock screen's background
            // is not an accessibility element, so VoiceOver (and any
            // accessibility hit test) would still reach and activate the
            // controls underneath while locked.
            .accessibilityHidden(!app.isUnlocked)
            .allowsHitTesting(app.isUnlocked)
            // B12 — top overlay. The lock screen renders ABOVE the
            // shell whenever the runtime unlock latch is false. Putting
            // it inside the shell's ZStack (not as a presentation-style
            // overlay) means it traps interaction without a transition
            // flash.
            //
            // The latch is false in two cases: (a) the user requires
            // biometric-at-launch and `relockForBackground()` re-armed it,
            // or (b) the user explicitly tapped Lock (`AppState.lock()`),
            // which re-gates regardless of the launch preference. Gating on
            // the latch ALONE (not also `requireBiometricAtLaunch`) is what
            // lets an explicit Lock work even when auto-lock is off — the
            // latch starts `true` when the preference is off, so nothing
            // else flips it spuriously.
            if !app.isUnlocked {
                BiometricLockScreen()
                    .transition(.opacity)
                    .zIndex(10)
            }
        }
        .onChange(of: linker.pending) { _, link in
            if let link { route(link) }
        }
        // A new server's second approval ("Authorize device to join your cloud") comes about 80 s after the first:
        // when it shows in the inbox, bring the approvals back with a line saying so (SecondStepWatch).
        .onChange(of: app.boxRequestInbox) { _, _ in
            for server in SecondStepWatch.shared.arrived(app.serversAwaiting(.entitlement)) {
                toasts.info(String(localized: "One more approval for \(server): authorize it to join your cloud."), duration: 8)
                linker.enqueue(.secretRequests)
            }
        }
        .task(id: linker.pending) {
            if let link = linker.pending { route(link) }
        }
        .fullScreenCover(item: $pendingRedeem) { target in
            NavigationStack {
                InviteRedeemScreen(
                    serverDomain: target.serverDomain,
                    secretHex: target.secretHex,
                    authorAidHex: target.authorAidHex,
                    inviteId: target.inviteId,
                    serviceRef: target.serviceRef,
                    onOpenService: { _ in pendingRedeem = nil },
                    onDone: { pendingRedeem = nil }
                )
                .toolbar {
                    ToolbarItem(placement: .topBarLeading) {
                        Button("Close") { pendingRedeem = nil }
                    }
                }
            }
        }
        .fullScreenCover(item: $pendingAccept) { target in
            NavigationStack {
                InviteAcceptScreen(
                    serverDomain: target.serverDomain,
                    inviteId: target.inviteId,
                    serviceRef: target.serviceRef,
                    contactAidHex: target.contactAidHex,
                    acceptSigHex: target.acceptSigHex,
                    acceptedAt: target.acceptedAt,
                    username: app.currentUser ?? "",
                    onDone: { pendingAccept = nil }
                )
                .toolbar {
                    ToolbarItem(placement: .topBarLeading) {
                        Button("Close") { pendingAccept = nil }
                    }
                }
            }
        }
        .fullScreenCover(item: $pendingBackupApproval) { target in
            NavigationStack {
                BackupDownloadApprovalScreen(
                    vm: BackupDownloadApprovalViewModel(
                        serverFqdn: target.serverFqdn,
                        archiveId: target.archiveId,
                        requestId: target.requestId,
                        clients: podClients
                    ),
                    onDone: { pendingBackupApproval = nil }
                )
                .toolbar {
                    ToolbarItem(placement: .topBarLeading) {
                        Button("Close") { pendingBackupApproval = nil }
                    }
                }
            }
        }
        .fullScreenCover(item: $pendingOrgJoin) { t in
            NavigationStack {
                OrgJoinScreen(vm: OrgJoinViewModel(orgId: t.orgId, seatId: t.seatId, keyHex: t.keyHex), onDone: { pendingOrgJoin = nil })
            }
        }
        .alert(NameGrantText.existingAccount, isPresented: $nameGrantRefused) {
            Button("OK", role: .cancel) {}
        }
        // A published reduction of this account's plan, told once (Settings → Plan keeps it until it applies).
        .alert(PaymentsCenter.shared.reductionNotice.map { RightsText.reduction($0).title } ?? "",
               isPresented: Binding(get: { PaymentsCenter.shared.reductionNotice != nil }, set: { if !$0 { PaymentsCenter.shared.reductionNotice = nil } })) {
            Button("OK", role: .cancel) { PaymentsCenter.shared.reductionNotice = nil }
        } message: {
            Text(PaymentsCenter.shared.reductionNotice.map { RightsText.reduction($0).lines.joined(separator: "\n") } ?? "")
        }
        .fullScreenCover(item: $pendingVoucherLink) { t in
            NavigationStack {
                VoucherLinkScreen(link: t.link, center: PaymentsCenter.shared, onDone: {
                    pendingVoucherLink = nil
                    #if DEBUG
                    if let next = GymSeams.nextVoucherLink() {
                        Task { @MainActor in
                            try? await Task.sleep(nanoseconds: 800_000_000)
                            linker.enqueue(.voucherLink(link: next))
                        }
                    }
                    #endif
                })
            }
        }
        .sheet(item: $pendingVoucherFile) { t in
            NavigationStack {
                VoucherFileImportScreen(text: t.text, onDone: { pendingVoucherFile = nil })
            }
        }
        .onChange(of: openedVoucherFile.pending == nil) { _, _ in takeVoucherFile() }
        .fullScreenCover(item: $pendingVoiciSignIn) { target in
            NavigationStack {
                if let link = VoiciSignInLink.parse(target.link), let voiciCom {
                    VoiciSignInScreen(vm: VoiciSignInViewModel(link: link, client: voiciCom, relay: qrRelay, username: app.currentUser ?? ""),
                                      onDone: { pendingVoiciSignIn = nil })
                } else {
                    ContentUnavailableView("This sign-in link isn't valid", systemImage: "exclamationmark.triangle")
                        .toolbar { ToolbarItem(placement: .topBarLeading) { Button("Close") { pendingVoiciSignIn = nil } } }
                }
            }
        }
        .fullScreenCover(item: $pendingKnock) { target in
            NavigationStack {
                KnockAuthorizeScreen(
                    serverDomain: target.serverDomain,
                    svc: target.svc,
                    serviceRef: target.serviceRef,
                    pageId: target.pageId,
                    onDone: { pendingKnock = nil }
                )
                .toolbar {
                    ToolbarItem(placement: .topBarLeading) {
                        Button("Close") { pendingKnock = nil }
                    }
                }
            }
        }
        // A new account's one-time voi.ci intro, once onboarding has closed and the app is unlocked.
        .sheet(item: $voiciIntroFor) { t in
            VoiciIntroSheet(username: t.username) {
                SocialTab.goPublicOnOpen = true
                linker.pending = .pageEditor
            }
        }
        .task(id: "\(app.pendingVoiciIntro ?? "")|\(app.currentUser ?? "")|\(app.isUnlocked)|\(app.isPaired)") { await showVoiciIntroIfDue() }
        // The watch's Approve reached a session without its Face ID yet.
        .watchWaitingPrompt()
        // B12 — re-lock when the app moves to background. The .inactive
        // intermediate state happens during transitions (notification
        // pull-down, control center) — we DON'T relock on .inactive
        // because that would dump the user back to Face ID mid-task.
        // Only the hard .background transition (app actually backgrounded)
        // re-arms the gate.
        .onChange(of: scenePhase) { _, phase in
            if phase == .background {
                app.relockForBackground()
            }
        }
        // #92 — a redeem invite that arrived while locked is held in the
        // linker; replay it once the friend unlocks (they sign with their AID).
        // Slice B — also kick an auto-pair pass on unlock (one biometric covers
        // every not-yet-paired pod); re-arm it when the app re-locks.
        .onChange(of: app.isUnlocked) { _, unlocked in
            if unlocked {
                if let link = linker.pending { route(link) }
                takeVoucherFile()
                runAutoPair()
            } else {
                autoPair?.resetForNewUnlock()
                // Everything presented over the shell goes with the lock.
                pendingRedeem = nil
                pendingKnock = nil
                pendingAccept = nil
                pendingBackupApproval = nil
                pendingVoiciSignIn = nil
                pendingVoucherLink = nil
                pendingVoucherFile = nil
                voiciIntroFor = nil
                MessagesStore.shared.lock()
                lockGeneration += 1
                PresentationSweeper.dismissAll()
            }
        }
        // Slice B — the pod list loads asynchronously (after unlock on a cold
        // launch), so re-run the pass when it first populates / changes. The
        // coordinator's guards make this cheap + biometric-free once all pods are
        // paired.
        .onChange(of: app.pods.map { $0.fqdn }) { _, _ in
            runAutoPair()
        }
        .task { runAutoPair() }
        // Appearance override (Settings → Appearance). `auto` ⇒ nil ⇒ follow the
        // system; light/dark force the scheme app-wide. Every view that reads
        // `@Environment(\.colorScheme)` + `FSColors.scheme(scheme)` then resolves
        // to the chosen palette.
        .preferredColorScheme(privacy.themeMode.preferredColorScheme)
    }

    /// Slice B — fire one auto-pair pass over the currently-visible pods. Guarded
    /// so it only runs while unlocked + paired; the coordinator itself skips
    /// already-tokened pods and derives the IRK (one biometric) only when there's
    /// at least one unpaired pod. Safe to call repeatedly.
    /// Shows the intro the create flow armed, after the onboarding cover has gone (a short wait, so the two
    /// presentations don't race). Taking it records it as shown, so it never comes back for that account here.
    private func showVoiciIntroIfDue() async {
        // The armed account, or (after a relaunch before it showed) the current one if its intro is still pending.
        // Only a device that can publish the page is offered it (a new account's creating device is its admin device).
        guard let user = app.pendingVoiciIntro ?? app.currentUser, app.isUnlocked, app.isPaired, Keystore.hasAdminRoot,
              VoiciIntro.isPending(username: user) else { return }
        try? await Task.sleep(nanoseconds: 700_000_000)
        guard !Task.isCancelled, app.isUnlocked, app.isPaired, voiciIntroFor == nil else { return }
        app.pendingVoiciIntro = nil
        if VoiciIntro.take(username: user) { voiciIntroFor = VoiciIntroTarget(username: user) }
    }

    private func runAutoPair() {
        guard app.isUnlocked, app.isPaired, let username = app.currentUser, !username.isEmpty else { return }
        let coord = autoPair ?? AutoPairCoordinator(
            client: lockPower,
            store: sessionStore
        )
        autoPair = coord
        let pods = app.pods
        Task {
            // Demo profiles have no device-held owner IRK. Pair them through
            // the Worker's demo-only signer; real profiles keep the normal
            // biometric owner-signing path.
            for pod in pods where pod.status == .online {
                guard let demo = pod.demoServer else { continue }
                _ = try? await DemoSessionPairer.ensurePaired(
                    username: username,
                    server: demo,
                    client: server,
                    store: sessionStore
                )
            }
            await coord.pairVisiblePods(pods.filter { $0.demoServer == nil })
        }
    }

    /// Route a freshly-arrived deep link. The friend-redeem invite is consumed
    /// here into a full-screen cover (account-agnostic); every other link
    /// selects the owning tab and is consumed by that tab's own router.
    /// An opened voucher file is imported with an org admin's approval (this account's keys): wait for unlock.
    private func takeVoucherFile() {
        guard app.isUnlocked, openedVoucherFile.pending != nil, let t = openedVoucherFile.take() else { return }
        pendingVoucherFile = VoucherFileTarget(text: t)
    }

    private func route(_ link: DeepLink) {
        if case let .inviteRedeem(serverDomain, secretHex, authorAidHex, inviteId, serviceRef) = link {
            // Hold the link behind the lock screen until the friend is
            // unlocked (they sign the redeem with their own id for the app).
            guard app.isUnlocked else { return }
            _ = linker.consume()
            pendingRedeem = RedeemTarget(serverDomain: serverDomain, secretHex: secretHex, authorAidHex: authorAidHex,
                                         inviteId: inviteId, serviceRef: serviceRef)
            return
        }
        if case let .inviteAccept(serverDomain, inviteId, serviceRef, contactAidHex, acceptSigHex, acceptedAt) = link {
            // v2 manual-approve — THIS phone is the AUTHOR finalizing the
            // consumer's reply. Hold behind the lock (the author IRK/AID signs +
            // the lookup is biometric).
            guard app.isUnlocked else { return }
            _ = linker.consume()
            pendingAccept = AcceptTarget(serverDomain: serverDomain, inviteId: inviteId, serviceRef: serviceRef, contactAidHex: contactAidHex, acceptSigHex: acceptSigHex, acceptedAt: acceptedAt)
            return
        }
        if case let .knockAuthorize(serverDomain, svc, serviceRef, pageId) = link {
            // Same as redeem: hold behind the lock screen until the visitor is
            // unlocked (they AID-sign the authorization with their own AID).
            guard app.isUnlocked else { return }
            _ = linker.consume()
            pendingKnock = KnockTarget(serverDomain: serverDomain, svc: svc, serviceRef: serviceRef, pageId: pageId)
            return
        }
        if case let .approveBackupDownload(serverFqdn, archiveId, requestId) = link {
            // Signs with this account's keys: wait for unlock.
            guard app.isUnlocked else { return }
            _ = linker.consume()
            pendingBackupApproval = BackupApprovalTarget(serverFqdn: serverFqdn, archiveId: archiveId, requestId: requestId)
            return
        }
        if case let .orgJoin(orgId, seatId, keyHex) = link {
            // Joining signs with this account's keys (the seat keys come from the UMK): wait for unlock.
            guard app.isUnlocked else { return }
            _ = linker.consume()
            pendingOrgJoin = OrgJoinTarget(orgId: orgId, seatId: seatId, keyHex: keyHex)
            return
        }
        if case let .voucherLink(raw) = link {
            // Adding needs the account key (the wallet is sealed under it): wait for unlock. With no account on this
            // phone at all there is nothing to wait for, so the screen says to sign in first.
            if !app.isUnlocked, app.currentUser != nil { return }
            _ = linker.consume()
            pendingVoucherLink = VoucherLinkTarget(link: raw)
            return
        }
        if case .nameGrant = link {
            // Without an account the onboarding flow takes it to "Choose your own account name". Renaming an account
            // other devices (and PQ bindings) already signed under its name would break them, so here it only explains.
            guard app.isPaired else { return }
            _ = linker.consume()
            nameGrantRefused = true
            return
        }
        if case let .voiciSignIn(raw) = link {
            // Signs with this account's keys (one Face ID): wait for unlock, like an invite.
            guard app.isUnlocked else { return }
            _ = linker.consume()
            pendingVoiciSignIn = VoiciSignInTarget(link: raw)
            return
        }
        if case .shareServer = link {
            // Accepting signs with this account's keys: wait for unlock, then
            // let HomeTab push the accept screen from the same pending link.
            guard app.isUnlocked else { return }
            selected = .home
            return
        }
        if case .builderPair = link {
            // Pairing ends in minting a recipe (biometric, this account's keys):
            // wait for unlock, then HomeTab opens the create flow from the same
            // pending link.
            guard app.isUnlocked else { return }
            selected = .home
            return
        }
        if case .transferOffer = link {
            // Slice C — take over a transferred box. Hold behind the lock like
            // invite/knock (the claim rides the acquirer-IRK biometric); once
            // unlocked, switch to Home WITHOUT consuming — HomeTab reads the same
            // pending link and pushes the TransferAcquirer route into its stack.
            guard app.isUnlocked else { return }
            selected = .home
            return
        }
        selected = tab(for: link)
    }

    /// Tab that owns a given deep-link target. Inner navigation
    /// (NavigationStack push) is handled by the tab itself when it
    /// reads the same `linker.pending` value.
    private func tab(for link: DeepLink) -> RootDestination {
        Self.tab(for: link, selected: selected)
    }

    static func tab(for link: DeepLink, selected: RootDestination) -> RootDestination {
        switch link {
        case .secretRequests, .accountActivity:       return .activity
        case .serverDetail, .createServer, .installProgress: return .home
        case .appDetail, .marketplace, .vibeCodeChat, .vibeCodeChatOnServer, .startVibeCode,
             .appDetailOnServer, .createAppOnServer: return .apps
        case .recoverySetup, .joinAccount, .companionDockApproval,
             .accountSecurity, .accountDevices: return .settings
        case .transferOffer, .shareServer, .builderPair, .sharedWithMe: return .home
        case .messages, .pageEditor, .voiciRepost: return .messages
        case .inviteRedeem, .inviteAccept, .knockAuthorize, .approveBackupDownload, .voiciSignIn, .orgJoin, .voucherLink, .nameGrant: return selected
        }
    }
}

/// Maps the persisted appearance choice to a SwiftUI scheme override.
/// `auto` returns nil so the system appearance is honoured.
public extension PrivacySettings.ThemeMode {
    var preferredColorScheme: ColorScheme? {
        switch self {
        case .auto: return nil
        case .light: return .light
        case .dark: return .dark
        }
    }
}

// MARK: - iPhone (TabView)

private struct iPhoneShell: View {
    @Binding var selected: RootDestination
    @Environment(\.colorScheme) private var scheme
    @Environment(AppState.self) private var app

    var body: some View {
        TabView(selection: $selected) {
            ForEach(RootDestination.allCases) { dest in
                destinationContent(dest)
                    // Switches and other controls take the teal, as on iPad; only the tab bar is ink.
                    .tint(FSColors.scheme(scheme).accent)
                    // The TabView hosts each tab in its own UIKit controller, which the
                    // shell's accessibilityHidden doesn't reach: hide every tab's content
                    // here too while locked, or VoiceOver reaches it behind the lock screen.
                    .accessibilityHidden(!app.isUnlocked)
                    .tabItem { Label(dest.title, systemImage: dest.systemImage) }
                    .badge(dest == .messages ? SocialBadges.shared.total : 0)
                    .tag(dest)
            }
        }
        .tint(FSColors.scheme(scheme).text)
    }
}

// MARK: - iPad (custom sidebar + content)

struct iPadShell: View {
    @Binding var selected: RootDestination
    @Environment(\.colorScheme) private var scheme
    @Environment(AppState.self) private var app

    /// 280pt on an iPad; on narrower regular-width displays (the iPhone Duo's
    /// inner screen) it shrinks with the window, down to 220pt, so the
    /// content pane keeps a usable width.
    static func sidebarWidth(for totalWidth: CGFloat) -> CGFloat {
        min(280, max(220, totalWidth * 0.3))
    }

    var body: some View {
        let c = FSColors.scheme(scheme)
        GeometryReader { geo in
            HStack(spacing: 0) {
                Sidebar(selected: $selected, app: app, c: c)
                    .frame(width: Self.sidebarWidth(for: geo.size.width))
                    .background(c.sidebar)
                    // Addressable so the gym's iPad pass can assert the regular
                    // (iPad) shell renders the 280pt sidebar — and NOT the iPhone
                    // TabView — at the iPad destination (§7-C, D8). iPhone (compact)
                    // never builds this branch, so the id is iPad-only by construction.
                    .accessibilityIdentifier("ipad-sidebar")
                Divider()
                // Every destination visited stays alive (hidden when not
                // selected), as the iPhone TabView keeps its tabs: switching
                // destinations keeps each one's navigation, so a server page
                // opened on Home is still open after a visit to Services.
                ZStack {
                    ForEach(RootDestination.allCases.filter { visited.contains($0) || $0 == selected }) { dest in
                        let on = dest == selected
                        destinationContent(dest)
                            .opacity(on ? 1 : 0)
                            .allowsHitTesting(on)
                            .accessibilityHidden(!on)
                            .zIndex(on ? 1 : 0)
                    }
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
        }
        .tint(c.accent)
        .onAppear { visited.insert(selected) }
        .onChange(of: selected) { _, dest in visited.insert(dest) }
    }

    @State private var visited: Set<RootDestination> = []
}

private struct Sidebar: View {
    @Binding var selected: RootDestination
    let app: AppState
    let c: FSColors

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            VStack(alignment: .leading, spacing: 4) {
                Text("Flagship")
                    .font(FS.font.scaled(28, weight: .bold))
                    .foregroundColor(c.text)
                if let user = app.currentUser {
                    Text(user)
                        .font(FS.font.scaled(15, weight: .semibold))
                        .foregroundColor(c.text)
                    Text(app.pods.count == 1 ? String(localized: "1 server") : String(localized: "\(app.pods.count) servers"))
                        .font(FS.font.caption())
                        .foregroundColor(c.textMuted)
                }
            }
            .padding(.horizontal, FS.space.s6)
            .padding(.top, FS.space.s8)
            .padding(.bottom, FS.space.s6)

            FSSectionLabel(String(localized: "Destinations"))
                .padding(.horizontal, FS.space.s6)
                .padding(.bottom, FS.space.s2)

            VStack(spacing: 2) {
                ForEach(RootDestination.allCases) { dest in
                    SidebarRow(dest: dest, isSelected: dest == selected, c: c) {
                        selected = dest
                    }
                }
            }
            .padding(.horizontal, FS.space.s3)
            .background(Color.clear)

            Spacer()
        }
    }
}

private struct SidebarRow: View {
    let dest: RootDestination
    let isSelected: Bool
    let c: FSColors
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            HStack(spacing: FS.space.s3) {
                Image(systemName: dest.systemImage)
                    .foregroundColor(isSelected ? c.accent : c.textMuted)
                    .frame(minWidth: 22)
                Text(dest.title)
                    .font(FS.font.scaled(15, weight: isSelected ? .semibold : .regular))
                    .foregroundColor(isSelected ? c.text : c.textMuted)
                Spacer()
                if dest == .messages { CountBadge(count: SocialBadges.shared.total) }
            }
            .padding(.horizontal, FS.space.s3)
            .padding(.vertical, FS.space.s2)
            // The raised surface with a hairline reads in both schemes (a fixed white pill
            // left light text unreadable in dark mode); the teal icon and semibold title mark it.
            .background(isSelected ? c.surface : Color.clear)
            .clipShape(RoundedRectangle(cornerRadius: FS.radius.sm, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: FS.radius.sm, style: .continuous)
                    .strokeBorder(isSelected ? c.border : Color.clear, lineWidth: 1)
            )
        }
        .buttonStyle(.plain)
    }
}

// MARK: - Destination dispatch

@ViewBuilder
private func destinationContent(_ dest: RootDestination) -> some View {
    switch dest {
    case .home:     HomeTab()
    case .apps:     ServicesTab()
    case .messages: SocialTab()
    case .activity: ActivityTab()
    case .settings: SettingsTab()
    }
}
