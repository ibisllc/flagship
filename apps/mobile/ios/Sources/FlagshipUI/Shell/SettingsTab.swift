import SwiftUI
import CryptoKit
import Flagship
import FlagshipCore
import FlagshipAPI

public struct SettingsTab: View {
    @Environment(\.scenePhase) private var scenePhase
    @Environment(\.podScreensClients) private var podClients
    @Environment(\.screensClient) private var client
    @Environment(\.flagshipServerClient) private var server
    @Environment(\.pairingRelayClient) private var pairingRelay
    @Environment(\.pushRegistrar) private var pushRegistrar
    @Environment(ToastCenter.self) private var toasts
    @Environment(AppState.self) private var app
    @Environment(DeepLinker.self) private var linker
    @Environment(PrivacySettings.self) private var privacy
    @Environment(\.voiciComClient) private var voiciCom
    @Environment(\.directNamesClient) private var directNames
    @Environment(\.secretMailboxClient) private var mailbox
    @Environment(\.sessionStore) private var sessionStore

    @State private var path: [SettingsRoute] = []
    @State private var pqLabels: [String: String] = [:]
    @State private var vm: SettingsViewModel?
    /// Recovering the admin key after its device is lost (docs/account-key-rotation.md).
    @State private var adminKeyRecovery: AdminKeyRecoveryModel?
    @State private var replaceVm: ReplaceDeviceViewModel?
    /// "Set up cloud recovery again" from the quiet Settings row (a record from before the passkey check).
    @State private var recoveryUpdate: RecoveryUpdateViewModel?
    @State private var showDemoDeleteNotice = false
    @State private var companionRequestsVm: CompanionRequestsViewModel?
    @State private var pendingCompanionCount: Int = 0
    /// "Change your account key" for the device being removed (docs/account-key-rotation.md).
    @State private var changeKeyVm: RotateAccountKeyViewModel?
    @State private var keyfileTakeoverVm: KeyfileTakeoverViewModel?

    private func openChangeAccountKey(for device: SettingsViewModel.DirectoryDevice) { openChangeAccountKey(for: device, removedHoldsRoot: false) }

    private func openChangeAccountKey(for device: SettingsViewModel.DirectoryDevice, removedHoldsRoot: Bool) {
        guard let user = app.currentUser, let deviceId = app.activeProfile?.deviceId else { return }
        let servers = app.placementPods.map { RotateAccountKeyViewModel.Server(name: $0.name, fqdn: $0.fqdn) }
        let clients = podClients
        let name = app.activeProfile?.deviceDisplayName
        changeKeyVm = RotateAccountKeyViewModel(
            server: server, username: user, deviceId: deviceId, removedDeviceId: device.deviceId, removedName: device.displayName,
            servers: servers,
            deps: .live(server: server, statusOf: { s in
                let client = await clients.client(forFqdn: s.fqdn)
                return try? await client.accountKeyStatus().status
            }, selfName: { name }), removedHoldsRoot: removedHoldsRoot)
    }

    public init() {}

    /// Demo accounts (and the mock gym's session) never wrap a real key, so
    /// the sign-out recovery gate doesn't apply to them.
    private var isDemoSession: Bool {
        #if DEBUG
        if GymLaunch.usesMocks { return true }
        #endif
        return app.isDemoAccount
    }

    public var body: some View {
        NavigationStack(path: $path) {
            content
                .navigationDestination(for: SettingsRoute.self) { route in
                    settingsDestination(for: route)
                }
        }
        .onChange(of: linker.pending) { _, link in consume(link) }
        .task(id: linker.pending) { consume(linker.pending) }
    }

    /// Consume a DeepLink that targets the Settings tab. Handles
    /// `.recoverySetup` (Home → "Set it up" nudge) and Phase 3b
    /// `.joinAccount` (a scanned/native-camera pairing link arriving
    /// while the app is already paired — routes into the incoming
    /// add-profile join flow). Other links are handled by their owning
    /// tabs.
    private func consume(_ link: DeepLink?) {
        guard let link else { return }
        switch link {
        case .recoverySetup:
            if path.last != .recovery {
                path.append(.recovery)
            }
            _ = linker.consume()
        case .joinAccount(let sid, let pk):
            // Reconstruct the canonical /join link the JoinAccountViewModel
            // parses (a deeplink can arrive as either the universal-link
            // or custom-scheme form; rebuild the canonical https form).
            let joinUrl = "https://\(PairingQr.joinHost)\(PairingQr.joinPath)?sid=\(sid)&pk=\(pk)"
            if path.last != .joinAccount(joinUrl: joinUrl) {
                path.append(.joinAccount(joinUrl: joinUrl))
            }
            _ = linker.consume()
        case .companionDockApproval(let link):
            if path.last != .companionDockApproval(link: link) {
                path.append(.companionDockApproval(link: link))
            }
            _ = linker.consume()
        case .accountSecurity:
            if path.last != .accountSecurity {
                path.append(.accountSecurity)
            }
            _ = linker.consume()
        case .accountDevices:
            // Settings' own page lists the devices and any pending re-pair.
            path.removeAll()
            _ = linker.consume()
        default:
            break
        }
    }

    /// Each trusted device's post-quantum key, for the Trusted devices list. This device's
    /// custody is known here; for the others `.com` only says whether a key is registered.
    private func loadPqLabels() async {
        guard let user = app.currentUser?.lowercased(), let client = PqIdentityBindingService.client else { return }
        var out: [String: String] = [:]
        if let bindings = try? await client.fetch(username: user) {
            for b in bindings.devices { out[b.subjectId] = String(localized: "Post-quantum key registered") }
        }
        if let deviceId = app.activeProfile?.deviceId.lowercased(),
           let key = Keystore.sessionAccountDeviceKey(accountId: user, deviceId: deviceId),
           let custody = PqKeyStore.shared.custody(for: PqIdentity(role: .device, subjectId: deviceId, edKey: key)) {
            out[deviceId] = String(localized: "Post-quantum key: \(custody.label)")
        }
        pqLabels = out
    }

    @ViewBuilder
    private var content: some View {
        ZStack {
            FSColors.scheme(.light).bg.ignoresSafeArea()
            if let vm {
                SettingsScreen(
                    username: app.currentUser ?? "",
                    accountDisplayName: vm.accountDisplayName,
                    controlDevices: vm.controlDevices,
                    trustedDevices: vm.trustedDevices,
                    pendingRePair: vm.pendingRePair,
                    canRejectRecovery: Keystore.isAdminDevice,
                    onRejectRecovery: { await vm.vetoPendingRecovery() },
                    canAddDevice: AddDeviceGate.allows(app),
                    onAddDevice: {
                        guard AddDeviceGate.allows(app) else { return }
                        // Adding a device hands over the UMK (account master
                        // key) — gate it behind an explicit Face ID before we
                        // even reveal the pairing QR.
                        Task { @MainActor in
                            do {
                                try await BiometricGate().evaluate(
                                    reason: String(localized: "Add one of your own phones or tablets"))
                                path.append(.addDevice)
                            } catch {
                                // Cancelled or failed — stay put.
                            }
                        }
                    },
                    onScanPairingCode: { path.append(.scanPairingCode) },
                    onRevokeDevice: { session in Task { await vm.revoke(session) } },
                    onRemoveTrustedDevice: { device in await vm.removeFromAccount(device) },
                    canChangeAccountKey: Keystore.hasAdminRoot && !app.isDemoAccount,
                    onChangeAccountKey: { device in openChangeAccountKey(for: device) },
                    canManageNames: Keystore.isAdminDevice,
                    onRenameAccount: { name in await vm.renameAccount(name) },
                    onRenameCurrentDevice: { name in await vm.renameCurrentDevice(name) },
                    onSetManagedDeviceName: { deviceId, name, locked in
                        await vm.setManagedName(for: deviceId, displayName: name, locked: locked)
                    },
                    onRemoveManagedDeviceName: { deviceId in
                        await vm.removeManagedName(for: deviceId)
                    },
                    onLock: {
                        // Tier 1 — LOCK. Re-gate behind Face ID with zero
                        // side effects: no network, the key + session stay
                        // in the Keychain. Re-entry is the BiometricLockScreen.
                        app.lock()
                    },
                    onSignOut: {
                        // Tier 2 — SIGN OUT. Erase this device's local key
                        // material from the Keychain (snoop-hardening at
                        // rest) but DO NOT revoke server-side: the device
                        // stays a valid account member, so signing back in
                        // via passkey recovery restores the SAME IRK and
                        // re-pairs instantly. Deliberately NO pushRegistrar
                        // revoke — that's a server mutation reserved for the
                        // danger-zone eviction below.
                        //
                        // #52 — ACTION-LAYER gate (not just UI): without
                        // cloud recovery this Keychain entry is the ONLY
                        // copy of the identity key, so wiping it orphans
                        // the account. The screen already replaces the
                        // confirm with a route into recovery enrollment;
                        // this guard makes the wipe structurally
                        // unreachable even if some other path fires the
                        // closure. Demo/mock sessions are exempt (they
                        // never wrap a real UMK).
                        guard SignOutPolicy.evaluate(
                            hasCloudRecovery: app.hasCloudRecovery,
                            isDemoAccount: isDemoSession
                        ) == .allowed else { return }
                        QuantumSafetyService.forget(username: app.currentUser)
                        Keystore.wipe()
                        app.signOut()
                    },
                    onOpenAiKeys: { path.append(.aiKeys) },
                    onOpenPlan: { path.append(.plan) },
                    onOpenRecovery: { path.append(.recovery) },
                    onOpenKeyfileBackup: { path.append(.keyfileBackup) },
                    onOpenOfflineControl: { path.append(.offlineControl) },
                    onOpenAccountSecurity: { path.append(.accountSecurity) },
                    onOpenQuantumSafety: { path.append(.quantumSafety) },
                    onOpenOrganizations: { path.append(.organizations) },
                    pqLabels: pqLabels,
                    onOpenProfiles: { path.append(.profiles) },
                    onOpenPeerBackup: { path.append(.peerBackup) },
                    onOpenCompanionDock: { path.append(.companionDock) },
                    onOpenSecuredSessions: { path.append(.securedSessions) },
                    onOpenCompanionRequests: { path.append(.companionRequests) },
                    pendingCompanionWritesCount: pendingCompanionCount,
                    onOpenAbout: { path.append(.about) },
                    onOpenPrivacy: { path.append(.privacy) },
                    onOpenYourPage: MessagesStore.shared.hasAccount || MessagesStore.shared.isSampleReadOnly ? { linker.pending = .pageEditor } : nil,
                    onChangeAccountName: AccountRenameText.canChange(holdsAdminRoot: Keystore.hasAdminRoot, isDemo: app.isDemoAccount)
                        ? { path.append(.changeAccountName) } : nil,
                    onRefresh: { await vm.load() },
                    trustedDevicesNeedUnlock: vm.trustedDevicesNeedUnlock,
                    onLoadTrustedDevices: { await vm.loadTrustedDevices() },
                    onRemoveFromAccount: {
                        // Recovery gate (mirrors onSignOut): removing this
                        // device wipes the local key, so without cloud
                        // recovery it would orphan the account. The button
                        // is greyed in that state; this action-layer guard
                        // makes the wipe structurally unreachable even if
                        // some other path fires the closure. Demo/mock
                        // sessions are exempt.
                        guard SignOutPolicy.evaluate(
                            hasCloudRecovery: app.hasCloudRecovery,
                            isDemoAccount: isDemoSession
                        ) == .allowed else { return }
                        // B6a — full self-revoke: drop push token on
                        // .com, wipe Keystore (UMK / IRK / wrapped
                        // UMK / push X25519 / pushTokenId), and sign
                        // out. We tolerate the push revoke failing
                        // (network down, server already lost track) —
                        // local wipe still proceeds because the
                        // server's GC will eventually catch the
                        // orphan via E7's detector.
                        await pushRegistrar?.revoke()
                        await MainActor.run {
                            QuantumSafetyService.forget(username: app.currentUser)
                            Keystore.wipe()
                            app.signOut()
                        }
                    },
                    onFinalizeReplace: { completesAt in
                        // M4 — "Finalize now" on the pending-re-pair banner.
                        // Routes into the SAME finalize screen as a freshly-
                        // initiated replace, carrying the snapshot's deadline
                        // so the countdown + Complete gate are correct. This
                        // is the entry point to finish a replace that may have
                        // been started here OR on another device. The
                        // container reconstructs replaceVm on cold entry.
                        path.append(.replaceDeviceFinalize(completesAt: completesAt))
                    },
                    keyfileTakeover: vm.keyfileTakeover,
                    onOpenKeyfileTakeover: { takeover in
                        keyfileTakeoverVm = KeyfileTakeoverViewModel(server: server, takeover: takeover)
                    },
                    hasCloudRecovery: app.hasCloudRecovery,
                    signOutPolicy: SignOutPolicy.evaluate(
                        hasCloudRecovery: app.hasCloudRecovery,
                        isDemoAccount: isDemoSession,
                        isLastDevice: isLastDevice
                    ),
                    onRecoveryRequired: {
                        toasts.warning(String(localized: "Set up account recovery to use this."))
                    },
                    onDeleteAccount: {
                        if app.isDemoAccount {
                            showDemoDeleteNotice = true
                        } else if !AdminOrderGate.allows(app) {
                            // `.com` deletes an account only on an admin-root
                            // order; this device would be refused.
                            toasts.warning(AdminOrderGate.deleteAccount)
                        } else {
                            path.append(.deleteAccount)
                        }
                    },
                    isDemoAccount: app.isDemoAccount,
                    holdsAdminKey: !app.isDemoAccount && RescueKeyCheck.holdsAdminRoot,
                    holdsRescueKey: RescueKeyCheck.holdsRescueKey(app),
                    keyBackedUp: KeyBackupState.hasBackup(username: app.currentUser ?? ""),
                    onSaveDataFirst: { path.append(.keyfileBackup) },
                    recoveryNeedsUpdate: app.recoveryNeedsPasskeyUpdate && !app.isDemoAccount,
                    onUpdateRecovery: {
                        guard let user = app.currentUser else { return }
                        recoveryUpdate = RecoveryUpdateViewModel(username: user, client: server,
                                                                 webAuthn: RecoveryWebAuthn.provider(username: user))
                    },
                    adminKeyRecovery: app.isDemoAccount ? nil : adminKeyRecovery,
                    onLostAdminKeyRotate: { device in openChangeAccountKey(for: device, removedHoldsRoot: true) }
                )
                .sheet(isPresented: Binding(get: { keyfileTakeoverVm != nil }, set: { if !$0 { keyfileTakeoverVm = nil } })) {
                    if let model = keyfileTakeoverVm {
                        KeyfileTakeoverSheet(vm: model) { Task { await vm.loadPendingRePair() } }
                    }
                }
                .sheet(isPresented: Binding(get: { recoveryUpdate != nil }, set: { if !$0 { recoveryUpdate = nil } })) {
                    if let vm = recoveryUpdate {
                        RecoveryUpdateSheet(vm: vm) {
                            app.recoveryNeedsPasskeyUpdate = false
                            toasts.success(RecoveryUpdatePrompt.updated)
                        }
                    }
                }
                .sheet(isPresented: Binding(get: { changeKeyVm != nil }, set: { if !$0 { changeKeyVm = nil } })) {
                    if let model = changeKeyVm {
                        ChangeAccountKeyScreen(vm: model, onClose: {
                            changeKeyVm = nil
                            AccountKeyRotationCenter.shared.didRotate()
                            Task { await vm.loadTrustedDevices() }
                        }, onSetUpRecovery: {
                            changeKeyVm = nil
                            AccountKeyRotationCenter.shared.didRotate()
                            path.append(.recovery)
                        })
                    }
                }
                .alert("Demo account", isPresented: $showDemoDeleteNotice) {
                    Button("Remove from this device", role: .destructive) {
                        QuantumSafetyService.forget(username: app.currentUser)
                        Keystore.wipe()
                        app.signOut()
                    }
                    Button("Cancel", role: .cancel) {}
                } message: {
                    Text("This demo account is managed by Flagship, so it can't be deleted from the app — you can remove it from this device instead. Accounts you create yourself are permanently deleted from here.")
                }
            } else {
                ProgressView()
            }
        }
        .task {
            if vm == nil {
                vm = SettingsViewModel(
                    client: client,
                    server: server,
                    username: { [app] in app.currentUser },
                    profile: { [app] in app.activeProfile },
                    cacheNames: { [app] accountName, deviceName in
                        app.cachePresentationNames(accountDisplayName: accountName, deviceDisplayName: deviceName)
                    }
                )
            }
            if case .idle = vm?.browserSessions { await vm?.load() }
            if adminKeyRecovery == nil, let user = app.currentUser {
                let srv = server
                adminKeyRecovery = AdminKeyRecoveryModel(server: srv, username: user, isAdmin: { Keystore.isAdminDevice },
                                                         accountHasAdminRoot: { ((try? await srv.pinnedAdminRoot(username: user)) ?? nil).map { !$0.isEmpty && $0 != "none" } ?? false })
            }
        }
        .task {
            await refreshCompanionPendingCount()
        }
        .task(id: app.currentUser) { await loadPqLabels() }
        // The list waited because Face ID could not be shown: try again once the app is frontmost, which
        // uses this session's key when the app lock just opened it, and asks once otherwise.
        // Not while the app lock is up: its own prompt would collide with this one.
        .onChange(of: scenePhase) { _, _ in retryTrustedDevicesIfWaiting() }
        .onChange(of: app.isUnlocked) { _, _ in retryTrustedDevicesIfWaiting() }
    }

    private func retryTrustedDevicesIfWaiting() {
        guard scenePhase == .active, app.isUnlocked, vm?.trustedDevicesNeedUnlock == true else { return }
        Task { await vm?.loadTrustedDevices() }
    }

    /// One-shot fetch of the pending companion-write count so the
    /// Settings nav row can render a badge. Best-effort: a daemon that
    /// doesn't implement the endpoint yet silently leaves the badge at
    /// 0 instead of surfacing an error.
    private func refreshCompanionPendingCount() async {
        do {
            let r = try await client.companionPendingWrites()
            pendingCompanionCount = r.pending.count
        } catch {
            pendingCompanionCount = 0
        }
    }

    /// True when this is the account's last device (the founding device is not
    /// in the roster — docs §0), so a no-recovery wipe is account DEATH. Unknown
    /// (devices not yet loaded) ⇒ false: conservatively shows "set up recovery"
    /// rather than the delete ceremony; the server independently re-enforces
    /// last-device on the self-delete bundle anyway.
    private var isLastDevice: Bool {
        if case .loaded(let devs)? = vm?.trustedDevices { return devs.count <= 1 }
        return false
    }

    @ViewBuilder
    private func settingsDestination(for route: SettingsRoute) -> some View {
        switch route {
        case .deleteAccount:
            // Step 2 of the last-device deletion ceremony: the full-page
            // irreversible warning. Reached only when SignOutPolicy.evaluate
            // == .deletionCeremony (no recovery + last device). On confirm the
            // VM signs the owner-IRK self-delete bundle, POSTs it, wipes every
            // Keychain profile, then drops to Welcome via signOut.
            AccountDeletionScreen(
                vm: AccountDeletionViewModel(
                    server: server,
                    username: { [app] in app.currentUser },
                    onWiped: { app.signOut() }
                ),
                username: app.currentUser ?? "",
                onTransferGuidance: {
                    toasts.info(String(localized: "To keep a server, open it from Home and choose Transfer to another account before you delete."), duration: 6)
                }
            )
        case .aiKeys:
            AiKeysScreen(
                vm: AiKeysViewModel(),
                freeAiService: FreeAiCreditsService(client: server, username: { [app] in app.currentUser }),
                catalog: { [server] in await ModelMenuCache.catalog { try await server.inferenceModels() } }
            )
        case .plan:
            PlanScreen(
                lists: SeparateListsWarningViewModel(
                    client: client,
                    serverNames: Dictionary(app.pods.map { ($0.fqdn.lowercased(), AppPlacementCopy.serverName($0)) },
                                            uniquingKeysWith: { a, _ in a })),
                gate: { reason in
                    do { try await BiometricGate().evaluate(reason: reason); return true } catch { return false }
                })
        case .recovery:
            RecoveryContainer(onShowPostRecoveryProgress: { path.append(.postRecoveryProgress) })
        case .accountSecurity:
            AccountSecurityContainer()
        case .quantumSafety:
            QuantumSafetyScreen(viewModel: QuantumSafetyViewModel(app: app, clients: podClients))
        case .changeAccountName:
            if let user = app.currentUser {
                ChooseAccountNameScreen(
                    changing: user,
                    settings: LiveAccountRename.settings(app: app, server: server, voici: voiciCom, direct: directNames,
                                                         mailbox: mailbox, clients: podClients, sessions: sessionStore),
                    openExisting: { try await LiveAccountRename.openKeys(app: app, username: user) },
                    onRenamed: { _ in path.removeAll() })
            }
        case .organizations:
            #if DEBUG
            if let gym = OrgPlanModel.gymFixture() { OrgPlanScreen(model: gym) } else { OrgListScreen(vm: OrgViewModel()) }
            #else
            OrgListScreen(vm: OrgViewModel())
            #endif
        case .keyfileBackup:
            KeyfileExportScreen(
                vm: KeyfileExportViewModel(username: app.currentUser ?? "")
            )
        case .offlineControl:
            OfflineControlContainer(username: app.currentUser ?? "", focus: nil)
        case .postRecoveryProgress:
            PostRecoveryContainer()
        case .about:
            AboutStub()
        case .addDevice:
            // Phase 3b — admin side. Construct the VM with the active
            // account; the relay seam comes from the environment.
            AddDeviceScreen(
                vm: AddDeviceViewModel(
                    account: app.currentUser ?? "",
                    relay: pairingRelay
                )
            )
        case .scanPairingCode:
            // "Scan a code or enter a link": a scanned or pasted Flagship code
            // or link goes through the deep-link router, so it opens the same
            // screen a tapped link opens (a /join link: JoinAccountScreen).
            ScanOrLinkScreen()
        case .joinAccount(let joinUrl):
            // Phase 3b — incoming side via a deeplink/universal link.
            JoinAccountScreen(
                vm: JoinAccountViewModel(relay: pairingRelay, server: server),
                initialJoinUrl: joinUrl,
                onJoined: { profile in
                    app.addProfile(
                        Profile(
                            cloudName: profile.cloudName,
                            accountId: profile.cloudName,
                            deviceId: profile.deviceId,
                            deviceDisplayName: profile.deviceDisplayName
                        ),
                        setActive: true
                    )
                }
            )
        case .replaceDeviceFinalize(let completesAt):
            // B7 — the finalize surface (24h grace countdown + Complete) for a
            // re-pair started elsewhere (a recovery); the container builds the VM.
            ReplaceDeviceFinalizeContainer(
                vm: $replaceVm,
                completesAt: completesAt,
                onCompleted: {
                    // The IRK just rotated — the in-memory session is
                    // stale. Drop push + sign out so the app re-pairs
                    // cleanly on next open.
                    Task { @MainActor in
                        await pushRegistrar?.revoke()
                        app.signOut()
                    }
                }
            )
        case .privacy:
            PrivacyScreen()
        case .profiles:
            ProfilesContainer()
        case .peerBackup:
            PeerBackupScreen(vm: PeerBackupViewModel(client: client))
        case .companionDock:
            CompanionDockContainer(initialLink: nil)
        case .companionDockApproval(let link):
            CompanionDockContainer(initialLink: link)
        case .companionRequests:
            CompanionRequestsContainer(
                vm: $companionRequestsVm,
                onPendingCountChanged: { count in pendingCompanionCount = count }
            )
        case .securedSessions:
            SecuredSessionsContainer()
        }
    }
}

/// Settings → Profiles. "Add a profile" opens the onboarding flow (sign in, create, or join by code) in a
/// sheet; it ends by adding the new profile and making it active, never by signing out of this one.
struct ProfilesContainer: View {
    @Environment(AppState.self) private var app
    @State private var adding = false
    @State private var added = false
    @State private var keySlotBefore = Keystore.defaultProfileId

    var body: some View {
        ProfilesScreen(
            profiles: app.profiles,
            activeCloudName: app.activeProfileCloudName,
            onSelect: { name in app.setActiveProfile(name) },
            onAddProfile: {
                added = false
                keySlotBefore = Keystore.activeProfileId
                adding = true
            }
        )
        .sheet(isPresented: $adding, onDismiss: {
            // Left part-way: a sign-in may already point the keychain at the other account's slot.
            guard !added, Keystore.activeProfileId != keySlotBefore else { return }
            Keystore.setActiveProfile(keySlotBefore == Keystore.defaultProfileId ? nil : keySlotBefore)
        }) {
            OnboardingFlow(addingProfile: {
                added = true
                adding = false
            }, onCancel: { adding = false })
        }
    }
}

/// Owns the SecuredSessionsViewModel lifecycle so the SettingsTab can navigate
/// to "Open secured sessions" without keeping the VM alive after pop. Mirrors
/// CompanionRequestsContainer; the client + store come from the environment.
struct SecuredSessionsContainer: View {
    @Environment(\.serviceAccessClient) private var serviceAccess
    @Environment(\.securedSessionStore) private var store
    @State private var vm: SecuredSessionsViewModel?

    var body: some View {
        ZStack {
            FSColors.scheme(.light).bg.ignoresSafeArea()
            if let vm {
                SecuredSessionsScreen(vm: vm)
            } else {
                ProgressView()
            }
        }
        .task {
            if vm == nil {
                vm = SecuredSessionsViewModel(client: serviceAccess, store: store)
            }
        }
    }
}

/// P14 Phase 2 — container that owns the CompanionRequestsViewModel
/// lifecycle so the SettingsTab can navigate to it without keeping the
/// VM alive after pop. Mirrors PostRecoveryContainer's shape.
/// Owns the remote-approval view model for the life of the screen: it holds a
/// live relay session, so it must not be rebuilt when Settings re-renders.
struct CompanionDockContainer: View {
    @Environment(\.podScreensClients) private var podClients
    @Environment(\.qrRelayClient) private var relay
    @Environment(AppState.self) private var app
    let initialLink: String?
    @State private var vm: CompanionDockViewModel?

    var body: some View {
        Group {
            if let vm {
                CompanionDockScreen(vm: vm, initialApprovalLink: initialLink)
            } else {
                ProgressView()
            }
        }
        .task {
            guard vm == nil else { return }
            let servers = app.pods
                .filter { $0.status != .pending && !$0.fqdn.isEmpty }
                .map { CompanionDockViewModel.ServerChoice(fqdn: $0.fqdn, name: $0.name, online: app.hasLiveSession($0)) }
            // A relay of its own: the shared live one also carries the
            // create-server delivery.
            #if DEBUG
            let ownRelay: any QrRelayClient = relay is MockQrRelayClient ? relay : LiveQrRelayClient()
            #else
            let ownRelay: any QrRelayClient = LiveQrRelayClient()
            #endif
            vm = CompanionDockViewModel(
                clients: podClients,
                relay: ownRelay,
                servers: servers,
                defaultFqdn: app.currentPod?.fqdn,
                username: app.currentUser ?? ""
            )
        }
        .onDisappear { Task { await vm?.cancel() } }
    }
}

struct CompanionRequestsContainer: View {
    @Environment(\.screensClient) private var client
    @Environment(\.flagshipServerClient) private var server
    @Environment(AppState.self) private var app
    @Binding var vm: CompanionRequestsViewModel?
    var onPendingCountChanged: (Int) -> Void = { _ in }

    var body: some View {
        ZStack {
            FSColors.scheme(.light).bg.ignoresSafeArea()
            if let vm {
                CompanionRequestsScreen(vm: vm)
                    .onChange(of: countFor(vm.state)) { _, newValue in
                        onPendingCountChanged(newValue)
                    }
            } else {
                ProgressView()
            }
        }
        .task {
            if vm == nil {
                vm = CompanionRequestsViewModel(
                    client: client,
                    server: server,
                    username: { [app] in app.currentUser }
                )
            }
            if case .idle = vm?.state { await vm?.load() }
        }
    }

    private func countFor(_ state: LoadingState<[CompanionPendingWrite]>) -> Int {
        if case .loaded(let rows) = state { return rows.count }
        return 0
    }
}

/// B7 — owns the ReplaceDeviceViewModel for the finalize screen, built on
/// entry (the per-device Replace device action is gone: docs/revocation-ui.md). Built as a container so the VM is
/// created in `.task` (never during view-body evaluation), mirroring
/// `CompanionRequestsContainer`.
struct ReplaceDeviceFinalizeContainer: View {
    @Environment(\.flagshipServerClient) private var server
    @Environment(AppState.self) private var app
    @Binding var vm: ReplaceDeviceViewModel?
    let completesAt: Int64?
    var onCompleted: () -> Void = {}

    var body: some View {
        ZStack {
            FSColors.scheme(.light).bg.ignoresSafeArea()
            if let vm {
                ReplaceDeviceFinalizeScreen(
                    vm: vm,
                    completesAt: completesAt,
                    onCompleted: onCompleted
                )
            } else {
                ProgressView()
            }
        }
        .task {
            if vm == nil {
                vm = ReplaceDeviceViewModel(
                    server: server,
                    username: { [app] in app.currentUser }
                )
            }
        }
    }
}

/// B12 — privacy preferences. Today the single toggle is biometric
/// at launch; gated behind a Face ID confirmation when turning ON
/// (matches iOS Settings.app conventions for security-relevant flips).
/// Turning OFF doesn't gate — the user is presumed authorized, the
/// alternative would be an infinite "Enter biometrics to remove
/// biometrics" loop.
struct PrivacyScreen: View {
    @Environment(\.colorScheme) private var scheme
    @Environment(PrivacySettings.self) private var privacy
    @Environment(AppState.self) private var app
    @State private var pendingError: String?

    var body: some View {
        let c = FSColors.scheme(scheme)
        ScrollView {
            VStack(alignment: .leading, spacing: FS.space.s6) {
                Text("Lock the app")
                    .font(FS.font.scaled(17, weight: .semibold))
                    .foregroundColor(c.text)
                Toggle(isOn: Binding(
                    get: { privacy.requireBiometricAtLaunch },
                    set: { newValue in toggle(to: newValue) },
                )) {
                    Text("Require unlock when the app opens")
                        .foregroundColor(c.text)
                }
                .tint(c.accent)
                Text("On by default: unlock each time the app opens or comes back, without retyping your passphrase. Off: it opens straight in. Your servers keep running either way; this only controls who can see and tap.")
                    .font(FS.font.bodySm())
                    .foregroundColor(c.textMuted)
                if let msg = pendingError {
                    Text(msg).font(FS.font.caption()).foregroundColor(c.danger)
                }

                Divider().padding(.vertical, FS.space.s2)

                Text("Require your passphrase")
                    .font(FS.font.scaled(17, weight: .semibold))
                    .foregroundColor(c.text)
                Toggle(isOn: Binding(
                    get: { privacy.requirePassphraseAtLaunch },
                    set: { privacy.requirePassphraseAtLaunch = $0 },
                )) {
                    Text("Sign in with your passphrase every time")
                        .foregroundColor(c.text)
                }
                .tint(c.accent)
                .accessibilityIdentifier("privacy-require-passphrase-toggle")
                Text("Off by default. On: Flagship never keeps you signed in; every launch needs your account passphrase, not just a quick unlock. Strongest and slowest.")
                    .font(FS.font.bodySm())
                    .foregroundColor(c.textMuted)

                Divider().padding(.vertical, FS.space.s2)

                Toggle(isOn: Binding(
                    get: { privacy.pushNotificationsEnabled },
                    set: { privacy.pushNotificationsEnabled = $0 },
                )) {
                    Text(PushPreferenceCopy.title)
                        .font(FS.font.scaled(17, weight: .semibold))
                        .foregroundColor(c.text)
                }
                .tint(c.accent)
                .accessibilityIdentifier("privacy-push-notifications-toggle")
                Text(PushPreferenceCopy.detail)
                    .font(FS.font.bodySm())
                    .foregroundColor(c.textMuted)

                Spacer()
            }
            .padding(FS.space.s6)
        }
        .navigationTitle("Privacy")
        .navigationBarTitleDisplayMode(.inline)
    }

    private func toggle(to newValue: Bool) {
        pendingError = nil
        if newValue {
            // Enabling — challenge once so a malicious bystander
            // can't silently enable lock-and-trap. On success, persist
            // the preference + sync to AppState.
            Task {
                do {
                    try await BiometricGate().evaluate(reason: String(localized: "Enable app lock"))
                    privacy.requireBiometricAtLaunch = true
                    app.requireBiometricAtLaunch = true
                    // Already past auth → stay unlocked this session.
                    app.markUnlocked()
                } catch {
                    let gate = BiometricGate.GateError.from(error)
                    if !gate.isSilent {
                        pendingError = String(localized: "Couldn't enable: \(UserErrorText.of(gate))")
                    }
                }
            }
        } else {
            // Disabling doesn't gate — see the docs above.
            privacy.requireBiometricAtLaunch = false
            app.requireBiometricAtLaunch = false
        }
    }
}

struct RecoveryContainer: View {
    @Environment(\.flagshipServerClient) private var serverClient
    @Environment(\.screensClient) private var screensClient
    @Environment(ToastCenter.self) private var toasts
    @Environment(AppState.self) private var app
    @State private var vm: RecoveryViewModel?
    @State private var showReattachProgress = false
    var onShowPostRecoveryProgress: () -> Void = {}

    var body: some View {
        ZStack {
            FSColors.scheme(.light).bg.ignoresSafeArea()
            if let vm {
                RecoveryScreen(
                    vm: vm,
                    onRunSetup: { passphrase in
                        // Wrap THIS account's key (the UMK in its Keystore
                        // slot); the passphrase comes from the screen's
                        // validated SecureFields. This is the one place a
                        // phone enrolls cloud recovery since the backup
                        // page after account creation is gone.
                        let umk: SymmetricKey
                        do {
                            umk = try await Keystore.currentUMK(reason: String(localized: "Set up cloud recovery"))
                        } catch {
                            if !BiometricGate.GateError.from(error).isSilent { vm.phase = .failed(UserErrorText.of(error)) }
                            return
                        }
                        await vm.setup(umkSeed: umk, passphrase: passphrase)
                        if case .registered = vm.phase {
                            app.hasCloudRecovery = true
                            toasts.success(String(localized: "Recovery is active."))
                        }
                    },
                    onRunRecover: { passphrase in
                        let recovered = await vm.recover(
                            username: app.currentUser ?? "",
                            passphrase: passphrase
                        )
                        if recovered != nil {
                            toasts.success(String(localized: "UMK recovered."))
                        }
                    },
                    showReattachProgress: showReattachProgress,
                    onShowReattachProgress: onShowPostRecoveryProgress
                )
            } else { ProgressView() }
        }
        .task {
            if vm == nil {
                // Wire the platform-backed provider on device; the
                // simulator path falls back to a stable HKDF derivation.
                vm = RecoveryViewModel(
                    client: serverClient,
                    webAuthn: RecoveryWebAuthn.provider(username: app.currentUser),
                    username: { [app] in app.currentUser }
                )
            }
        }
        .task {
            while !Task.isCancelled {
                do {
                    let status = try await screensClient.postRecoveryStatus()
                    showReattachProgress = status.report?.hasActiveReattach == true
                } catch {
                    showReattachProgress = false
                }
                try? await Task.sleep(nanoseconds: 5_000_000_000)
            }
        }
    }
}

/// Account security — TOTP enroll/disable, recovery codes, and the Watch
/// delegate. A container (mirrors `RecoveryContainer`) so the
/// `AccountSecurityViewModel` — which holds the in-progress enroll state —
/// is built ONCE in `.task`, not re-created on each body evaluation.
struct AccountSecurityContainer: View {
    @Environment(\.flagshipServerClient) private var server
    @Environment(\.pushRegistrar) private var pushRegistrar
    @Environment(AppState.self) private var app
    @Environment(ToastCenter.self) private var toasts
    @State private var vm: AccountSecurityViewModel?
    @State private var wipeVm: WipeRestartViewModel?

    var body: some View {
        ZStack {
            FSColors.scheme(.light).bg.ignoresSafeArea()
            if let vm {
                AccountSecurityScreen(
                    viewModel: vm,
                    canSignAdminOrders: AdminOrderGate.allows(app),
                    onResetAccountKeys: app.isDemoAccount ? nil : { passphrase in await resetAccountKeys(passphrase: passphrase) }
                )
            } else { ProgressView() }
        }
        .task {
            if vm == nil {
                vm = AccountSecurityViewModel(
                    server: server,
                    username: { [app] in app.currentUser },
                    canChange: { [app] in AdminOrderGate.allows(app) }
                )
            }
        }
    }
}

extension AccountSecurityContainer {
    /// Reset account keys: the Wipe & restart ceremony (docs/wipe-restart.md), as it ran from a trusted device's
    /// menu before. The new account key is wrapped under a REAL platform passkey: a mock PRF would upload an
    /// envelope cloud recovery can never unwrap. The mock gym keeps the mock.
    @MainActor
    fileprivate func resetAccountKeys(passphrase: String) async -> String? {
        if wipeVm == nil {
            #if DEBUG
            let webAuthn: WebAuthnProvider = GymLaunch.usesMocks ? MockWebAuthnProvider() : PlatformWebAuthnProvider()
            #else
            let webAuthn: WebAuthnProvider = PlatformWebAuthnProvider()
            #endif
            wipeVm = WipeRestartViewModel(server: server, webAuthn: webAuthn, username: { [app] in app.currentUser })
        }
        await wipeVm?.run(currentEtag: nil, passphrase: passphrase)
        switch wipeVm?.phase {
        case .completed:
            toasts.success(ResetAccountKeysCopy.done)
            // The account key just changed: the in-memory session is stale, so drop to Welcome as before.
            await pushRegistrar?.revoke()
            app.signOut()
            return nil
        case .failed(let msg):
            return msg
        default:
            return ""
        }
    }
}

/// Embeds the post-recovery polling view-model + screen. Lives in the
/// shell so the SettingsTab can navigate to it without leaking the
/// screens-client dependency into Routes.swift (which is FlagshipCore,
/// and FlagshipCore can't import FlagshipAPI).
struct PostRecoveryContainer: View {
    @Environment(\.screensClient) private var client
    @State private var vm: PostRecoveryViewModel?

    var body: some View {
        ZStack {
            FSColors.scheme(.light).bg.ignoresSafeArea()
            if let vm {
                PostRecoveryScreen(vm: vm)
            } else { ProgressView() }
        }
        .task {
            if vm == nil { vm = PostRecoveryViewModel(client: client) }
        }
    }
}

struct AboutStub: View {
    @Environment(\.colorScheme) private var scheme

    var body: some View {
        let c = FSColors.scheme(scheme)
        ScrollView {
            VStack(alignment: .leading, spacing: FS.space.s4) {
                Text("Your stuff, on your hardware.")
                    .font(FS.font.bodySm())
                    .foregroundColor(c.textMuted)
                FSCard {
                    VStack(alignment: .leading, spacing: FS.space.s3) {
                        labeled(String(localized: "Version"), appVersion, c: c)
                        labeled(String(localized: "License"), String(localized: "BUSL-1.1 → Apache 2.0 (2030)"), c: c)
                        labeled(String(localized: "Patents"), String(localized: "Patent Pending"), c: c)
                        labeled(String(localized: "Source"), "github.com/ibisllc/flagship", c: c, mono: true)
                    }
                }
            }
            .padding(FS.space.s6)
        }
        .navigationTitle("About")
        .navigationBarTitleDisplayMode(.inline)
    }

    private var appVersion: String {
        let info = Bundle.main.infoDictionary
        return ProductVersion.aboutLine(
            short: info?["CFBundleShortVersionString"] as? String,
            build: info?["CFBundleVersion"] as? String
        )
    }

    private func labeled(_ label: String, _ value: String, c: FSColors, mono: Bool = false) -> some View {
        HStack {
            Text(label).foregroundColor(c.textMuted)
            Spacer()
            Text(value).font(mono ? FS.font.mono() : FS.font.body()).foregroundColor(c.text)
        }
    }
}
