import SwiftUI
import FlagshipCore
import FlagshipAPI
import Flagship

public struct ActivityTab: View {
    @Environment(\.screensClient) private var client
    @Environment(\.flagshipServerClient) private var server
    @Environment(AppState.self) private var app
    @Environment(DeepLinker.self) private var linker
    @State private var path: [ActivityRoute] = []
    @State private var vm: ActivityViewModel?
    @Environment(\.secretMailboxClient) private var mailbox
    /// The pending boot approvals, shown inside their section.
    @State private var approvals: SecretRequestsModel?
    /// Bumped by a boot-approval push or link so the section opens.
    @State private var openApprovals = 0
    /// Server filter for the switcher. `nil` = "All servers" (the default and
    /// the entry the dropdown starts on). Picking a concrete server also
    /// repoints the active pod so its per-server install events load; "All
    /// servers" leaves the active pod untouched and shows the unfiltered feed
    /// (account-wide events are always all-servers; true cross-pod aggregation
    /// of install events is a follow-up).
    @State private var serverFilter: String?

    public init() {}

    public var body: some View {
        NavigationStack(path: $path) {
            content
                .navigationDestination(for: ActivityRoute.self) { route in
                    switch route {
                    case .installProgress(let serial): InstallProgressStub(serial: serial)
                    case .postRecovery: PostRecoveryContainer()
                    case .auditLog:
                        AuditLogScreen(
                            vm: AuditLogViewModel(
                                server: server,
                                username: app.currentUser ?? ""
                            )
                        )
                    case .conversation(let conv): ThreadScreen(conv: conv)
                    case .calls:
                        VoiciCallsScreen()
                            .onAppear { SocialBadges.shared.callsSeen() }
                            .onDisappear { SocialBadges.shared.callsSeen() }
                    }
                }
        }
        .onChange(of: linker.pending) { _, link in
            consume(link)
        }
        .task(id: linker.pending) { consume(linker.pending) }
    }

    /// A call or social entry: its conversation or the Calls page here, the page on the Social tab.
    private func openSocial(_ e: SocialActivityEntry) {
        switch e.target {
        case .thread(let conv): path.append(.conversation(conv: conv))
        case .calls: path.append(.calls)
        case .page: linker.enqueue(.pageEditor)
        }
    }

    /// Pop or push onto our path stack when a DeepLink lands on this
    /// tab. Specific-requestId unlock approves still drop onto the
    /// list (a per-id detail screen would be a future enhancement).
    private func consume(_ link: DeepLink?) {
        guard let link else { return }
        switch link {
        case .secretRequests:
            // No page of its own: the Server approvals section opens with the request in it.
            openApprovals += 1
            Task { await approvals?.reload() }
            _ = linker.consume()
        case .accountActivity:
            if path.last != .auditLog { path.append(.auditLog) }
            _ = linker.consume()
        default:
            break
        }
    }

    @ViewBuilder
    private var content: some View {
        ZStack {
            FSColors.scheme(.light).bg.ignoresSafeArea()
            if let vm {
                ActivityScreen(
                    state: vm.state,
                    pods: app.pods,
                    currentPodId: serverFilter,
                    leaderPodId: app.leaderPodId,
                    onPickPod: { pod in
                        serverFilter = pod.podId
                        app.setCurrentPod(pod.podId)
                    },
                    onPickAll: { serverFilter = nil },
                    approvals: approvals,
                    openApprovals: openApprovals,
                    onOpenPostRecovery: { path.append(.postRecovery) },
                    onOpenAuditLog: { path.append(.auditLog) },
                    onRefresh: {
                        await vm.load()
                        await approvals?.reload()
                        await MessagesStore.shared.refresh()
                    },
                    onLoadMoreAudit: { await vm.loadMoreAudit() },
                    onLoadMoreBox: { await vm.loadMoreBoxEvents() },
                    social: MessagesStore.shared.socialActivity,
                    onOpenSocial: openSocial,
                    onOpenServer: (serverFilter ?? app.currentPodId).map { podId in { linker.enqueue(.serverDetail(podId: podId)) } }
                )
            } else {
                ProgressView()
            }
        }
        .task {
            if vm == nil {
                vm = ActivityViewModel(
                    client: client,
                    server: server,
                    username: { [app] in app.currentUser }
                )
            }
            if approvals == nil { approvals = makeApprovals() }
            // The approvals load on their own, so the header can show how many wait
            // even when the daemon feed can't load.
            Task { await approvals?.loadIfNeeded() }
            if case .idle = vm?.state { await vm?.load() }
        }
    }
}

extension ActivityTab {
    /// The account's pending approvals, over the coordinator for the signed-in user.
    @MainActor
    func makeApprovals() -> SecretRequestsModel {
        SecretRequestsModel(
            source: { [app, mailbox, server] in
                guard let username = app.currentUser else { return nil }
                return Self.coordinator(mailbox: mailbox, username: username, server: server)
            },
            isFirstBoot: { [app] serverDomain in
                // A box absent from the list (no reconcile yet) is treated as on its first boot.
                guard let pod = app.pods.first(where: { $0.fqdn.lowercased() == serverDomain.lowercased() }) else { return true }
                return !pod.cameOnline
            },
            onRequests: { verified in
                // Mirror the pending approvals onto the watch (a no-op when unwired).
                WatchSecurityAlertsBridge.shared.publishApprovals(
                    verified.map { WatchProtocol.PendingApproval(secretRequest: $0.pending) }
                )
            }
        )
    }

    static func coordinator(mailbox: any SecretMailboxClient, username: String, server: any FlagshipServerClient) -> SecretRequestCoordinator {
        SecretRequestCoordinator(
            mailbox: mailbox,
            username: username,
            irkProvider: {
                try await Keystore.deriveIRK(reason: String(localized: "Approve your server's boot secret"))
            },
            unsealSeedProvider: { serverDomain in
                // The installer seals the LUKS key against one of the phone's
                // Ed25519 keys. Try the per-server BAK first (derivable from the
                // UMK), then the IRK: whichever it was sealed against opens it.
                var seeds: [Data] = []
                if let bak = try? await Keystore.deriveBAK(
                    serverId: serverDomain,
                    reason: String(localized: "Unseal the disk key for \(serverDomain)")
                ) {
                    seeds.append(bak.rawRepresentation)
                }
                if let irk = try? await Keystore.deriveIRK(reason: String(localized: "Unseal the disk key")) {
                    seeds.append(irk.rawRepresentation)
                }
                return seeds
            },
            // The RootEntitlement this approval mints signs under the admin master
            // root when this device holds one (a reburned admin-pinned box rejects
            // an IRK-signed one), else the owner IRK.
            orderKeyProvider: {
                Keystore.isAdminDevice
                    ? try await Keystore.adminSigningKey(reason: String(localized: "Authorize your server to serve"))
                    : nil
            },
            // "Approve from watch": a plain unlock approval signs the
            // boot-response with the delegate key (role="delegate"), no biometric.
            watchDelegateKeyProvider: { Keystore.watchDelegateKey() },
            // Boot unlock v2: seal hybrid and sign with the account key's PQ half when the box
            // publishes v2 material; a strict server takes nothing else.
            ownerPqProvider: { irk in await QuantumSafetyService.ownerPqSigner(irk: irk, username: username) },
            strictFor: { QuantumSafetyService.isStrict(username: username, serverDomain: $0) },
            // The disk key's hybrid copy on `.com` (pq-suites.md §24), and the one move of a pre-0.5 copy.
            accountKemSeedProvider: {
                [try await Keystore.deriveAccountKemSeed(reason: String(localized: "Unseal the disk key"))]
            },
            migrateClassicalCopy: { serverDomain, diskKey, classical in
                guard let irk = try? await Keystore.deriveIRK(reason: String(localized: "Unseal the disk key")),
                      let kemSeed = try? await Keystore.deriveAccountKemSeed(reason: String(localized: "Unseal the disk key")),
                      let body = try? DiskDeposit.migrationBody(serverDomain: serverDomain, diskKey: diskKey, classicalSealed: classical,
                                                                kemSeed: kemSeed, irk: irk, issuedAt: Int64(Date().timeIntervalSince1970 * 1000)) else { return }
                // The box seals its next copy (a keyslot change) to the account receive key: publish it too.
                if let kemBody = try? DiskDeposit.bindingJson(username: username, kemSeed: kemSeed, irk: irk, issuedAt: Int64(Date().timeIntervalSince1970 * 1000)) {
                    _ = try? await server.accountKeyCall(method: "PUT", path: "/api/accounts/\(username.lowercased())/account-kem", authorization: nil, body: kemBody)
                }
                let path = "/api/server/\(serverDomain.lowercased())/sealed-luks-key/hybrid"
                _ = try? await server.accountKeyCall(method: "POST", path: path, authorization: nil, body: body)
            }
        )
    }
}

struct InstallProgressStub: View {
    let serial: String
    var body: some View {
        VStack(spacing: FS.space.s4) {
            ProgressView()
            Text("Watching \(serial)…").font(FS.font.mono())
        }
        .padding(FS.space.s8)
        .navigationTitle("Provisioning")
        .navigationBarTitleDisplayMode(.inline)
    }
}
