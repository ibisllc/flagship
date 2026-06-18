import SwiftUI
import CryptoKit
import UIKit
import Flagship
import FlagshipCore
import FlagshipAPI
import FlagshipUI

@main
struct FlagshipApp: App {
    @UIApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate
    @Environment(\.scenePhase) private var scenePhase
    @State private var appState: AppState
    @State private var linker = DeepLinker()
    @State private var toasts = ToastCenter()
    @State private var operations = ActiveOperationsCenter()
    @State private var trust: TrustCenter
    @State private var privacy = PrivacySettings()
    /// Security notices (docs/security-notices.md): the banner, and the
    /// "Update required" lock for a security reason.
    @State private var notices: SecurityNoticeCenter
    /// "This account was removed" (docs/account-gone.md): `.com` says this
    /// device's own account no longer exists.
    @State private var accountGone = AccountGoneCenter()
    /// An operator's notices to this account and its suspension (docs/abuse-handling.md).
    @State private var abuseNotices = AbuseNoticeCenter()
    @State private var pushRegistrar: PushRegistrar?
    @State private var persistedIdentityRestoreStarted = false
    @State private var orphanedPersistedUsername: String?
    #if DEBUG
    private let mockClient = MockScreensClient()
    #endif
    private let liveClient: any ScreensClient
    private let livePodClients: PodScreensClientFactory
    // The session store backing the live screens client. Owned here so
    // the shell can repoint `podBaseUrl` at the currently selected online
    // server (see PodSessionSync). The same instance is injected into the
    // environment so views drive it without reaching into the client.
    private let sessionStore: any SessionStoring

    init() {
        // The gym's launch seams (Debug builds only), FIRST: the live clients
        // below capture their base URL at init, so `-apex-host` must retarget
        // `Endpoints` before any of them is built.
        #if DEBUG
        GymLaunch.applyApexHostArg()
        Self.applySmokeOnboardingIfRequested()
        #endif
        let state = AppState()
        #if DEBUG
        // The mock gym starts every launch from nothing; `-smoke-persist-names`
        // keeps the real store so a relaunch can be checked.
        let keepNames = !ProcessInfo.processInfo.arguments.contains("-smoke-mode")
            || ProcessInfo.processInfo.arguments.contains("-smoke-persist-names")
        #else
        let keepNames = true
        #endif
        if keepNames { state.presentationNames = PresentationNameStore() }
        #if DEBUG
        // The mock gym taps the moment a button exists, so it has no quiet
        // period, unless a scenario is about it (`-smoke-tap-settle <seconds>`).
        do {
            let args = ProcessInfo.processInfo.arguments
            if args.contains(where: { $0.hasPrefix("-smoke-") }) {
                let i = args.firstIndex(of: "-smoke-tap-settle")
                TapSettle.quietPeriod = i.flatMap { $0 + 1 < args.count ? Double(args[$0 + 1]) : nil } ?? 0
            }
        }
        #endif
        // A fresh install holds no serving renewal key: drop one a previous install left in the Keychain.
        RenewalKey.discardIfFreshInstall()
        _appState = State(initialValue: state)
        _notices = State(initialValue: Self.makeNoticeCenter())
        // `.com` serves the account's servers, devices and app names only
        // with a read token (docs/account-read-token.md), minted from keys
        // already at hand and never with a prompt.
        let readTokens = AccountReadTokenProvider(
            minter: LiveAccountReadTokenMinter(),
            store: KeychainAccountReadTokenStore(),
            credentials: { username in
                // A VoIP push may have launched the app with no screen: the ringing call's account then reads.
                let (user, deviceId) = await MainActor.run {
                    AccountReadCredentials.identity(signedIn: state.currentUser, deviceId: state.activeProfile?.deviceId,
                                                    duringCall: PhoneRouteController.activeCallIdentity)
                }
                guard user == username else { return [] }
                return AccountReadCredentials.keystore.credentials(username: username, deviceId: deviceId)
            },
            isKeyless: { _ in await MainActor.run { state.isDemoAccount } },
            onPausedChanged: { paused in
                Task { @MainActor in state.accountStatusPaused = paused }
            }
        )
        self.readTokens = readTokens
        self.liveVoiciName = LiveVoiciNameClient(readTokens: readTokens)
        self.liveDirectNames = LiveDirectNamesClient(readTokens: readTokens)
        let voiciCom = LiveVoiciComClient(readTokens: readTokens, caKeys: { await TrustChecker().authorizedCaKeys() })
        self.liveVoiciCom = voiciCom
        self.livePayments = LivePaymentsComClient(readTokens: readTokens, caKeys: { await TrustChecker().authorizedCaKeys() },
                                                  rightsTrust: { await TrustChecker().rightsTrust() })
        PaymentsCenter.shared.conversionToken = { [readTokens] u in await readTokens.token(for: u) }
        ServerShareServices.readTokens.set(readTokens)
        // "Choose your own account name": while a rename is under way its 404s don't mean the account was removed.
        AccountGoneRegistry.shared.setRenameGuard { AccountRenameResume.isRenaming($0) }
        // The `device-removed` push: ask `.com` with this device's own key now, and erase only on its answer.
        DeviceRemovedCheck.setHandler { [readTokens] in
            let user = await MainActor.run { state.currentUser }
            guard let user, !user.isEmpty else { return }
            _ = await readTokens.retryNow(for: user)
            await MainActor.run {
                let r = AccountGoneRegistry.shared
                guard r.isGone, r.reason == .deviceRemoved, state.isPaired else { return }
                DeviceRemovedErase.run(app: state, name: r.goneName ?? user.lowercased())
            }
        }
        var pqLive = true
        #if DEBUG
        pqLive = !GymLaunch.usesMocks
        // The mock gym buys from a stand-in App Store whose purchases the mock `.com` signs.
        // The mock `.com` starts empty on every launch, so the phone's copy of the wallet does too.
        if GymLaunch.usesMocks {
            PaymentsCenter.shared.setShop(store: MockVoucherStore(), vault: MemoryShopVault())
            for k in UserDefaults.standard.dictionaryRepresentation().keys where k.hasPrefix("flagship.payments.") {
                UserDefaults.standard.removeObject(forKey: k)
            }
        }
        #endif
        if pqLive { PqIdentityBindingService.configure(client: LivePqKeyBindingClient(readTokens: readTokens)) }
        // A VoIP push can launch the app in the background with no screen: a locked call then needs `.com` before
        // Messages is configured.
        if pqLive { VoiciCallCenter.shared.fallbackClient = voiciCom }
        // Every LIVE /pods response feeds the cert-pin registry (verify the
        // STK-signed daemon-status per pod → install/clear that box's
        // fingerprint pin). Live-only by construction: the Mock never invokes
        // onPods, so demo/mock sessions can never install pins.
        self.liveMailbox = LiveSecretMailboxClient(
            readTokens: readTokens,
            onPods: { response in
                CertPinRegistry.shared.update(pods: response.pods)
                BoxKeyPins.shared.observe(username: response.username, pods: response.pods)
                LanDirectRegistry.shared.refreshActive()
            }
        )
        // Keychain-backed token persistence: pod base URL stays in
        // UserDefaults (non-secret), the 32-byte session token lives
        // in Keychain with WhenUnlockedThisDeviceOnly access.
        let store = KeychainSessionStore()
        self.sessionStore = store
        // The screens client dials the BOX (`<server>.<user>.flagship.
        // services` + service names under it), so it rides the pinned
        // session: server-trust challenges run default validation first,
        // then HARD-FAIL unless the served leaf matches the box's
        // STK-signed fingerprint when a verified pin exists (A′ phase 4).
        // SSE + the browser-stream WebSocket share the same session, so
        // they're covered too. A host that is not one of this phone's boxes keeps
        // default validation; a known box with no verified pin is refused, never
        // let through on ordinary web trust (SECURITY-HARDENING-PLAN.md 7.1).
        BoxPinPolicy.install(isKnownBox: { CertPinRegistry.shared.isKnownBox(host: $0) })
        let pinnedSession = BoxPinnedURLSession.make(
            pinFor: { CertPinRegistry.shared.pinFor(host: $0) }
        )
        let lanClient = LiveScreensClient(
            urlSession: pinnedSession,
            store: store
        )
        self.liveClient = lanClient
        // LAN-direct (docs/lan-direct.md): verify the active box's signed LAN
        // hint against its pin + cached STK and route to it when proven.
        LanDirectRegistry.shared.configure(
            pinFor: { CertPinRegistry.shared.pinFor(host: $0) },
            stkPubFor: { CertPinRegistry.shared.stkPub(forDomain: $0) },
            activeBox: { await store.podBaseUrl.flatMap { URL(string: $0)?.host } },
            fetchHint: { try? await lanClient.lanHint() },
            // Direct access (docs/direct-access-and-domains.md): public endpoints only inside an order
            // that verifies under this account's admin root, which an admin device holds. Other devices
            // use the LAN part alone.
            fetchHintV2: { try? await lanClient.lanHintV2() },
            authorityPubsFor: { _ in Keystore.adminRootPubHex().flatMap { HexUtil.decode($0) }.map { [$0] } ?? [] }
        )
        // The overlay's punched UDP path (docs/overlay-network.md §9): candidates go to the active box over its
        // relayed TLS; the relays' echo endpoints come from `.com`'s endpoints answer.
        UdpDirectRegistry.shared.configure(
            pinFor: { CertPinRegistry.shared.pinFor(host: $0) },
            postPunch: { await lanClient.overlayPunch($0) },
            echo: { await RelayAddressFetcher.fetch().map(udpEchoEndpoints) ?? [] }
        )
        // Relay addresses (docs/relay-addresses.md): when a box's name won't resolve, ask `.com`
        // where the relay is, test it against a known box, and reach the box through it.
        RelayAddressRegistry.shared.configure(
            fetchBody: { await RelayAddressFetcher.fetch() },
            pinTarget: { CertPinRegistry.shared.anyPin() }
        )
        RelayRoute.shared.configure(pinFor: { CertPinRegistry.shared.pinFor(host: $0) })
        RelayAddressRegistry.shared.startIfDue()
        let podClients = PodScreensClientFactory.live(urlSession: pinnedSession, store: store)
        self.livePodClients = podClients
        // The phone's copy of each phone-side server's newest backup, fetched
        // in the background on power and Wi-Fi. Registered before launch ends.
        PhoneBackupTask.register(clients: podClients)
        PhoneBackupTask.schedule()
        // First contact: hand each server its app-name grant once it answers, and sign
        // owed grants at the next Face ID that opens the admin root.
        FirstContactUpkeep.install(clients: podClients)
        // The lock/power-off routes are signature-authed daemon
        // endpoints on the SAME box; share the box-pinned session so a rogue
        // `.com` cert can't intercept a power-off either.
        self.liveLockPower = LiveLockPowerClient(urlSession: pinnedSession)
        // Owner orders are `flagship/command/v1` commands (Q01 P31): the same box-pinned session carries them.
        self.liveBoxCommander = BoxCommander.phone(boxSession: pinnedSession)
        self.liveFrontPage = LiveFrontPageClient(urlSession: pinnedSession)
        // Box-direct leadership read (`GET /api/leads`) rides the SAME box-pinned
        // session so a rogue `.com` cert can't feed a forged direct view.
        self.liveLeads = LiveLeadsClient(urlSession: pinnedSession)
        // Owner-signed service uninstall (`DELETE /api/services/:id`) rides the
        // SAME box-pinned session so a rogue `.com` cert can't intercept it.
        self.liveServiceUninstall = LiveServiceUninstallClient(urlSession: pinnedSession)
        // Box calls (set-mode/redeem) over the box-pinned session; `.com` calls
        // (create/list/revoke) over the default public-CA session.
        self.liveServiceAccess = LiveServiceAccessClient(boxSession: pinnedSession)
        // Maintainer-trust short-circuit: the live `.com` client refuses to
        // send when the control server is positively untrusted (and the owner
        // hasn't overridden). `.unknown`/`.trusted` + any network-error
        // "no verdict" all let traffic through — we never brick on the absence
        // of a verdict, only on a valid blessing that fails verification.
        // Seeded locally rather than read back through `_trust.wrappedValue`:
        // Swift 6.3 treats that read as a use of `self` before every stored
        // property is initialized.
        let trustCenter = TrustCenter()
        _trust = State(initialValue: trustCenter)
        let serverClient = LiveFlagshipServerClient(
            trustGate: { @Sendable in await MainActor.run { trustCenter.isServerTrusted } },
            readTokens: readTokens
        )
        self.liveServerClient = serverClient
        Self.wireInstallProgressBridge(app: state)
        Self.wireProvisionPhaseBridge()
        // AppState's profile-switch hook bridges into the iOS-only
        // Keystore so UMK/IRK derivation tracks the active cloud. The
        // hook is unset on watchOS (which doesn't link the iOS-only
        // Flagship target / has no keystore).
        appState.onActiveProfileChanged = { cloudName in
            Keystore.setActiveProfile(cloudName)
        }
        appState.loadDeviceId = { cloudName in Keystore.accountDeviceId(accountId: cloudName) }
        appState.saveDeviceId = { cloudName, deviceId in Keystore.storeAccountDeviceId(deviceId, accountId: cloudName) }
        // Right after a recovery the session already holds the account key: settle which device this phone is now
        // (the unlock observer ran before the profile existed). The admin root is asked for only to take back this
        // phone's own former entry.
        appState.onRealAccountLogin = { _ in
            Task { @MainActor in
                guard let umk = Keystore.sessionUMKIfCached() else { return }
                _ = await Self.settleDeviceId(state: state, umk: umk, server: serverClient, adminRoot: {
                    guard Keystore.hasAdminRoot else { return nil }
                    if let held = Keystore.sessionAdminRoot() { return held }
                    return try? await Keystore.adminRootKey(reason: String(localized: "Bring this device back on your account"))
                })
            }
        }
        appState.onSignedOut = {
            Task {
                await store.setDemoSession(nil)
                await readTokens.clearAll()
            }
        }
        // The first unwrap of the UMK in a session keeps this device's
        // account key at hand, so read tokens mint without it from then on
        // (the app lock is optional, docs/account-read-token.md).
        Keystore.setSessionUmkObserver { umk in
            Task { @MainActor in
                guard !state.isDemoAccount, let user = state.currentUser,
                      var deviceId = state.activeProfile?.deviceId else { return }
                if let settled = await Self.settleDeviceId(state: state, umk: umk, server: serverClient,
                                                            adminRoot: { Keystore.sessionAdminRoot() }), state.currentUser == user {
                    deviceId = settled
                }
                AccountReadCredentials.keystore.keepDeviceKey(umk: umk, username: user, deviceId: deviceId)
                // Architecture v2: bind this session's identities' ML-DSA keys on `.com`
                // (accounts made before PQ keys upgrade here), never prompting.
                // Not while a rename is under way: `.com` refuses a rename once the account holds a PQ binding.
                if !AccountRenameResume.isRenaming(user) {
                    PqIdentityBindingService.upgradeAtUnlock(username: user, deviceId: deviceId)
                }
                // Milestone 4: requests to servers this device holds as strict go over the PQ channel.
                QuantumSafetyService.activate(username: user, deviceId: deviceId)
                // Account key rotation (docs/account-key-rotation.md): off a device key derived from the account key
                // (admin devices), this device's receive key, a rotation this device sent or a new key waiting for it.
                var mocked = false
                #if DEBUG
                mocked = GymLaunch.usesMocks
                #endif
                if !mocked, !AccountRenameResume.isRenaming(user) {
                    _ = await AccountKeyRotationService.migrateDerivedDeviceKey(
                        server: serverClient, username: user, deviceId: deviceId, umk: umk, adminRoot: Keystore.sessionAdminRoot())
                    await AccountKeyRotationService.publishReceiveKey(server: serverClient, username: user, deviceId: deviceId)
                    await AccountKeyRotationCenter.shared.check(server: serverClient, app: state, interactive: false)
                }
            }
        }
        // The `account-key-rotated` push: look for this device's new key now (nothing is installed without the
        // checks against the admin root this device pins).
        AccountKeyRotationCheck.setHandler {
            await AccountKeyRotationCenter.shared.check(server: serverClient, app: state, interactive: false)
        }
        appState.retryAccountRead = {
            guard let user = await MainActor.run(body: { state.currentUser }) else { return }
            await readTokens.retryNow(for: user)
        }
    }

    /// Which device of the account this phone is (`RecoveredDeviceAdoption`): once per account and device id, at an
    /// unlock or right after a recovery. Never prompts; the admin root is used only when the session holds it.
    @MainActor
    static func settleDeviceId(state: AppState, umk: Data, server: any FlagshipServerClient,
                               adminRoot: @escaping () async -> Curve25519.Signing.PrivateKey?) async -> String? {
        #if DEBUG
        if GymLaunch.usesMocks { return nil }
        #endif
        guard !state.isDemoAccount, let user = state.currentUser, let profile = state.activeProfile,
              profile.deviceCapability == nil, !AccountRenameResume.isRenaming(user) else { return nil }
        let outcome = await RecoveredDeviceAdoption.run(
            account: user, currentId: profile.deviceId,
            deps: RecoveredDeviceAdoption.live(server: server, state: state, username: user, umk: umk, adminRoot: adminRoot))
        switch outcome {
        case .kept(let id), .adopted(let id), .reclaimed(let id), .registered(let id): return id
        case .alreadyConfirmed, .unavailable: return nil
        }
    }

    /// The notice center: the real poller against `flagshipserver.com`. The
    /// mock gym (Debug builds) has no `.com`: it serves whatever
    /// `-gym-notice` names (SecurityNoticeGym) and otherwise nothing.
    @MainActor
    private static func makeNoticeCenter() -> SecurityNoticeCenter {
        #if DEBUG
        if GymLaunch.usesMocks {
            if let gym = SecurityNoticeGym.center(args: ProcessInfo.processInfo.arguments) {
                gymNoticeFeed = (gym.feed, gym.every)
                return gym.center
            }
            return SecurityNoticeCenter(storage: SecurityNoticeStorage(defaults: UserDefaults(suiteName: "flagship.gym.notices") ?? .standard),
                                        fetcher: SecurityNoticeGym.Feed([]))
        }
        #endif
        return SecurityNoticeCenter()
    }

    #if DEBUG
    private nonisolated(unsafe) static var gymNoticeFeed: (feed: SecurityNoticeGym.Feed, every: TimeInterval)?
    #endif

    #if DEBUG
    /// The mock gym's entry point (Debug builds only): launched with
    /// `-smoke-mode YES` the app skips onboarding and lands directly on the
    /// paired shell with DemoFixtures sample pods. ContentView pairs this
    /// with `-smoke-tab` to pre-route the shell to a tab.
    @MainActor
    private static func applySmokeModeIfRequested(
        _ app: AppState,
        linker: DeepLinker,
        operations: ActiveOperationsCenter,
        trust: TrustCenter,
        privacy: PrivacySettings,
        screens: MockScreensClient,
        mocks: GymMocks
    ) {
        let args = ProcessInfo.processInfo.arguments
        guard args.contains("-smoke-mode") else { return }
        // Determinism: a simulator can carry a persisted `requireBiometricAtLaunch`
        // from prior manual use, which would drop the gym into the biometric lock
        // screen on launch (and the Simulator has no enrolled biometric to clear
        // it). Force the launch-lock OFF + the unlock latch ON for the gym so the
        // shell is reachable on ANY simulator — UNLESS `-smoke-locked` is passed,
        // which deliberately lands on the lock screen to test the trap (D4-E1).
        // Gym-only; production never passes `-smoke-mode`.
        let wantLocked = args.contains("-smoke-locked")
        // `-smoke-theme light|dark` (store screenshots): the in-app Appearance choice, since the
        // simulator's own appearance can't be switched reliably from a UI test on iPad.
        if let i = args.firstIndex(of: "-smoke-theme"), i + 1 < args.count,
           let theme = PrivacySettings.ThemeMode(rawValue: args[i + 1]) {
            privacy.themeMode = theme
        }
        privacy.requireBiometricAtLaunch = wantLocked
        app.requireBiometricAtLaunch = wantLocked
        app.isUnlocked = !wantLocked
        // No automatic unlock attempt: whether the simulator has a face
        // enrolled is left over from other runs, and the scenarios that land on
        // the lock screen need it to stay up.
        app.awaitingManualUnlock = wantLocked
        // `-smoke-no-recovery` seeds an account with NO cloud recovery so the
        // session-tiers grey-out + recovery-required toast (D3-C1) is exercisable.
        // A demo session is normally recovery-exempt, so we also force the
        // SignOutPolicy block (the override is gym-only — see SignOutPolicy).
        if args.contains("-smoke-no-recovery") {
            app.hasCloudRecovery = false
            SignOutPolicy.gymForceBlockNoRecovery = true
        } else {
            // Default the override off so a same-process re-evaluation can't leak
            // a prior launch's block into a non-flagged run.
            SignOutPolicy.gymForceBlockNoRecovery = false
            // `-smoke-recovery-enrolled` seeds an account that already has cloud
            // recovery (no setup nudge) — the App Store showcase capture.
            if args.contains("-smoke-recovery-enrolled") {
                app.hasCloudRecovery = true
            }
        }
        // `-smoke-username <name>` overrides the seeded handle (App Store
        // screenshot captures); gym runs keep the default.
        var user = "smoketest"
        if let i = args.firstIndex(of: "-smoke-username"), i + 1 < args.count, !args[i + 1].hasPrefix("-") {
            user = args[i + 1]
        }
        if !app.isPaired {
            // The total-gym D5 seed variants pick a different fixture pod set so
            // a server-event state (awaiting-unlock / dead) renders
            // deterministically with no backend. Mutually exclusive; default =
            // the three legacy sample pods. Gym-only.
            if args.contains("-smoke-awaiting-unlock") {
                DemoFixtures.activate(
                    app,
                    username: user,
                    pods: DemoFixtures.samplePodsWithAwaitingUnlock(username: user)
                )
            } else if args.contains("-smoke-revoked") {
                DemoFixtures.activate(
                    app,
                    username: user,
                    pods: DemoFixtures.samplePodsWithRevokedServer(username: user)
                )
            } else if args.contains("-smoke-dead") {
                DemoFixtures.activate(
                    app,
                    username: user,
                    pods: DemoFixtures.samplePodsWithDeadServer(username: user)
                )
            } else {
                DemoFixtures.activate(app, username: user)
            }
        }
        // A box that isn't online doesn't answer: the mock fails its server
        // detail, as a real one would.
        screens.unreachablePodIds = Set(app.pods.filter { $0.status != .online }.map(\.podId))
        // `-smoke-ops` seeds ONE in-flight build so the global operations
        // sliver (`global-operations-bar`) renders deterministically for the
        // gym's sliver scenario. The default DemoFixtures pods are all
        // online/offline (no pending), so without this the sliver — correctly
        // — stays hidden. Gym-only; production never passes the arg.
        // `-smoke-ops-on-server` names the last server instead, as an
        // AI-needs-you alert does, so the chat opens bound to that server.
        if args.contains("-smoke-ops") {
            let server = args.contains("-smoke-ops-on-server") ? app.pods.last?.fqdn : nil
            operations.upsertBuild(
                id: "build:gym-smoke",
                subject: "blog",
                onServer: String(localized: "Home"),
                target: server.map { .vibeCodeChatOnServer(sessionId: "gym-smoke", serverFqdn: $0) }
                    ?? .vibeCodeChat(sessionId: "gym-smoke")
            )
        }
        // `-smoke-awaiting-backup` marks the first online server as created to
        // restore a backup and still waiting for it (Home's "Waiting for its
        // backup" + Send the backup). Gym-only.
        if args.contains("-smoke-awaiting-backup"), let pod = app.pods.first(where: { $0.status == .online }) {
            app.podsAwaitingBackup[pod.fqdn.lowercased()] = AwaitingBackupWire(archiveId: String(repeating: "ab", count: 16), state: "waiting")
        }
        // `-smoke-admin-root` treats this device as holding the admin master
        // root (GymSeams.forceAdminRoot) so the Slice-D admin-gated surfaces
        // (Account-security Rotate-admin card; the add-device promote toggle)
        // render offline. Assigned BOTH ways so a prior same-process launch's
        // seed can never leak into an unflagged run. Gym-only.
        GymSeams.forceAdminRoot = args.contains("-smoke-admin-root")
        GymSeams.serverSessionCount = args.contains("-smoke-server-session") ? 1 : 0
        // `-smoke-key-backed-up`: this device already wrote an account-key
        // file (Sign out then says what to keep). Set both ways.
        if args.contains("-smoke-key-backed-up") { KeyBackupState.record(username: user) } else { KeyBackupState.forget(username: user) }
        // Smoke launches bypass the UI-level Face-ID consent prompts (no
        // enrolled biometric on a Simulator) — consent-only, no crypto
        // emitted; see GymSeams. EXCEPT under -smoke-locked: the launch lock
        // screen AUTO-prompts, and a bypassed prompt would auto-unlock the
        // very trap that scenario asserts (D4-E1). `-smoke-accept-biometric`
        // passes the prompts while locked too (the lock screen still waits for
        // a tap: `awaitingManualUnlock`), so the lock-screen Sign out, which
        // asks first, reaches its question on a simulator with or without an
        // enrolled face.
        GymSeams.bypassBiometricGates = !wantLocked || args.contains("-smoke-accept-biometric")
        GymSeams.refuseBiometricGates = args.contains("-smoke-refuse-biometric")
        GymSeams.accountRootSeed = Data(repeating: 0x47, count: 32)
        // The smoke account is admin-pinned like every account opened today:
        // the mock `.com` and boxes verify sensitive orders under its admin
        // root (refusing the IRK), and `-smoke-admin-root` makes this device
        // hold that root. Without it the device is a non-admin one.
        GymSeams.adminRootSeed = GymSeams.forceAdminRoot ? GymSeams.gymAdminRootSeed : nil
        GymOrderCanonical.install()
        MockOrderSigners.shared.pin(
            adminRoot: (try? Curve25519.Signing.PrivateKey(rawRepresentation: GymSeams.gymAdminRootSeed))?.publicKey,
            irk: Keystore.gymIRK()?.publicKey
        )
        GymSeams.suppressAccessAlerts = !args.contains("-smoke-access-alert")
        if !GymSeams.suppressAccessAlerts {
            // "Not now" persists for a day; a prior run's answer must not hide the sheet.
            UserDefaults.standard.removeObject(forKey: "flagship.appAccess.notNowUntil")
        }
        // `-smoke-trust-untrusted` seeds a positively-untrusted maintainer-trust
        // verdict so the red GlobalTrustBar (`global-trust-bar`) renders (D4-E7).
        // The live path derives this from a real `.com` blessing check
        // (ContentView.runTrustCheck, live-client only); the gym injects a fixed
        // failure so the degraded-trust experience is exercisable offline.
        GymSweepSeams.apply(args: args, app: app, operations: operations, mocks: mocks)
        if args.contains("-smoke-trust-untrusted") {
            trust.markUntrusted([
                TrustFailure(
                    certClass: .control,
                    // A fixed, obviously-fake 64-hex cert-hash slug; never a real cert.
                    certHash: String(repeating: "ab", count: 32),
                    caPubkey: String(repeating: "cd", count: 32)
                )
            ])
        }
    }

    /// Gym-only (`-smoke-onboarding`): start unpaired with nothing left from a
    /// previous run (the onboarding walk creates real keys on the simulator,
    /// and a leftover account would be restored instead of showing Welcome),
    /// against the mock clients (GymLaunch), with the UI-level Face ID
    /// prompts passed as in `-smoke-mode`.
    private static func applySmokeOnboardingIfRequested() {
        guard ProcessInfo.processInfo.arguments.contains("-smoke-onboarding") else { return }
        Keystore.wipeAllProfiles()
        // A demo account joined by an earlier walk lives in the session
        // store, not the keychain: drop it too, or the next launch restores
        // that demo instead of showing Welcome.
        UserDefaults.standard.removeObject(forKey: "flagship.demoSession.v1")
        GymSeams.bypassBiometricGates = true
        GymSeams.suppressAccessAlerts = true
    }
    #endif


    /// Wire the FlagshipUI InstallProgressBridge to the App-target
    /// Live Activity. The bridge is set up once at @main init so every
    /// checkpoint (the pending-pod watcher's and install screens' polls, or
    /// a push) drives the Dynamic Island / Lock Screen + the Watch without
    /// each call site importing ActivityKit. The bridge starts one activity
    /// per install on its first checkpoint and ends it on live / error.
    @MainActor
    private static func wireInstallProgressBridge(app: AppState) {
        let b = InstallProgressBridge.shared
        b.onStart = { serial, podName in
            InstallProgressLiveActivityCenter.shared.start(
                serial: serial,
                podName: podName ?? String(localized: "New server")
            )
        }
        b.onStep = { serial, phase in
            Task { await InstallProgressLiveActivityCenter.shared.advance(serial: serial, to: bridge(phase)) }
        }
        b.onComplete = { serial, fqdn in
            Task { await InstallProgressLiveActivityCenter.shared.complete(serial: serial, serverFqdn: fqdn) }
        }
        b.onFailed = { serial, reason in
            Task { await InstallProgressLiveActivityCenter.shared.fail(serial: serial, reason: reason) }
        }
        // A push never names the server: the pending pod holding the
        // serial (or address) does.
        b.nameForKey = { key in
            app.pods.first(where: { $0.pendingAuthCodeSerial == key || (!$0.fqdn.isEmpty && $0.fqdn == key) })?.name
        }
        // Rich poll-driven path: forward the full canonical status onto
        // the Watch timeline (history + serverDomain). Sparse push-driven
        // updates go through wireProvisionPhaseBridge below.
        b.onStatus = { status, podName in
            WatchTimelinePublisher.shared.update(from: status, podName: podName)
        }
    }

    /// Wire FlagshipCore's ProvisionPhaseBridge (fed by `provision-status`
    /// pushes from .com) into the SAME InstallProgressBridge the polls
    /// report to. This turns a phase push into a Live Activity
    /// transition — provisioning becomes a glass box even when the app is
    /// backgrounded and the user never opened the progress screen. The
    /// phase is the single canonical `ProvisionStatusPhase`.
    @MainActor
    private static func wireProvisionPhaseBridge() {
        ProvisionPhaseBridge.shared.onPhase = { event in
            // serverDomain isn't carried on the push meta; the poll path
            // fills in the FQDN.
            let progress = InstallProgressBridge.shared
            progress.report(
                key: event.serial.isEmpty ? "provision" : event.serial,
                phase: event.phase,
                detail: event.detail
            )
            // Mirror the phase onto the watch's install-progress surface
            // (W1) keyed by the order serial — same install yields the
            // same serial across every phase push, so history accumulates
            // correctly on the watch.
            WatchTimelinePublisher.shared.update(
                phase: event.phase,
                serial: event.serial,
                detail: event.detail,
                podName: progress.nameForKey?(event.serial) ?? String(localized: "Provisioning")
            )
        }
    }

    // A gym onboarding walk starts on Welcome, even after an earlier walk
    // signed in to the mock demo. Release builds have no such walk.
    private static var gymStartsOnWelcome: Bool {
        #if DEBUG
        return GymLaunch.startsOnWelcome
        #else
        return false
        #endif
    }

    /// One-to-one translation from the canonical `ProvisionStatusPhase`
    /// to the widget-extension's ActivityAttributes.Step (the
    /// widget-local twin of the same vocabulary). They're separate types
    /// only because the widget extension can't link FlagshipAPI; the raw
    /// strings are identical so this is a total, lossless mapping.
    @MainActor
    private static func bridge(_ phase: ProvisionStatusPhase) -> InstallProgressAttributes.Step {
        switch phase {
        case .booting:      return .booting
        case .downloading:  return .downloading
        case .partitioning: return .partitioning
        case .installing:   return .installing
        case .installed:    return .installed
        case .registering:  return .registering
        case .sealing:      return .sealing
        case .pairing:      return .pairing
        case .live:         return .live
        case .error:        return .error
        // Forward-compat sentinel for an unrecognised wire phase — keep
        // the Live Activity showing "booting" rather than crashing.
        case .unknown:      return .booting
        }
    }
    private let liveServerClient: any FlagshipServerClient
    private let liveRelay: any QrRelayClient = LiveQrRelayClient()
    private let liveLockPower: any LockPowerClient
    private let liveBoxCommander: any BoxCommanding
    private let liveFrontPage: any FrontPageClient
    private let liveLeads: any LeadsClient
    private let liveServiceUninstall: any ServiceUninstallClient
    private let liveServerTransfer: any ServerTransferClient = LiveServerTransferClient()
    private let liveServerMigration: any ServerMigrationClient = LiveServerMigrationClient()
    private let liveServiceAccess: any ServiceAccessClient
    private let liveMailbox: any SecretMailboxClient
    private let readTokens: AccountReadTokenProvider
    // Custom voi.ci name client — hits `.com` with the account read token for
    // its checks and list.
    private let liveVoiciName: any VoiciNameClient
    // Direct access on `.com` (docs/direct-access-and-domains.md §8), read token for the state and the probe.
    private let liveDirectNames: any DirectNamesClient
    // voi.ci pages and Messages (`.com`, docs/voici-and-messages.md).
    private let liveVoiciCom: any VoiciComClient
    // Payments (`.com`: vouchers, the sealed wallet, the plan; docs/payments-privacy-and-rails.md).
    private let livePayments: any PaymentsComClient
    #if DEBUG
    // The mock gym's clients (Debug builds only): every one stands in for
    // its live twin when GymLaunch.usesMocks.
    // Seed the mock with one demo user so "Connect to an existing account" →
    // type "demo" opens a populated sandbox in mock mode WITHOUT minting
    // an identity or hitting the network (DemoFixtures is purely local;
    // the screens are served by MockScreensClient). Nothing is created
    // anywhere — sign-out clears it.
    private let mockServerClient: any FlagshipServerClient = {
        let m = MockFlagshipServerClient()
        m.demoServers = [
            "demo": DemoServerBlock(
                fqdn: "home.demo.flagship.services",
                status: "up",
                ttlIdleMinutes: 30
            )
        ]
        // `-smoke-recovery-enrolled` (screenshot captures): the mock must
        // report recovery too, or Home's recovery-status poll unsets it.
        let args = ProcessInfo.processInfo.arguments
        if args.contains("-smoke-recovery-enrolled") {
            let i = args.firstIndex(of: "-smoke-username")
            let user = i.flatMap { $0 + 1 < args.count ? args[$0 + 1] : nil } ?? "smoketest"
            m.cloudRecoveryByUser[user.lowercased()] = true
        }
        return m
    }()
    private let mockRelay = MockQrRelayClient()
    // Phone-as-unlock-endpoint relay mailbox. Live in production so the
    // SecretRequestsContainer can fetch + answer the box's boot-secret
    // requests; Mock (empty inbox) in dev/preview.
    private let mockMailbox = MockSecretMailboxClient()
    // Lock/power-off box-direct client. Live (box-pinned session) in
    // production; the in-process Mock in dev/preview/demo.
    private let mockLockPower = MockLockPowerClient()
    // Owner orders as commands: the mock records them; GymSweepSeams wires it to the mock world.
    private let mockBoxCommander = MockBoxCommander()
    // Front-page (owner-assignable apex) box-direct client — same pinned
    // session and live/mock split as lock/power.
    private let mockFrontPage = MockFrontPageClient()
    // Direct (box-read) per-service leadership — `GET /api/leads` over the SAME
    // box-pinned session, preferred over the `.com` `/pods` relay when a box is
    // reachable. The Mock returns nil ("no fresher source") so dev/preview/demo
    // keep the relay value untouched.
    private let mockLeads = MockLeadsClient()
    // Service-uninstall box-direct client — same pinned session and live/mock
    // split as lock/power + front-page.
    private let mockServiceUninstall = MockServiceUninstallClient()
    // Transfer-a-box broker client — hits `.com` (the namespace-migration
    // broker), not a box-pinned pipe, so it's a plain live client; live/mock
    // split as the others.
    private let mockServerTransfer = MockServerTransferClient()
    // Name-dibs client — hits `.com`; live/mock split as transfer.
    private let mockNameDibs = MockNameDibsClient()
    // Custom voi.ci name client — mock half; the live half is built with the read token.
    private let mockVoiciName = MockVoiciNameClient()
    private let mockDirectNames = MockDirectNamesClient.shared
    // voi.ci pages and Messages: the in-memory `.com` the GymMessages scenarios seed.
    private let mockVoiciCom = MockVoiciComClient()
    // Payments: the in-memory `.com` (free test vouchers on, like the gym's).
    private let mockPayments = MockPaymentsComClient()
    // Server-migration lane client — hits `.com` (the migration orchestration
    // lane), not a box-pinned pipe; live/mock split as transfer.
    private let mockServerMigration = MockServerMigrationClient()
    // Per-service access gating (#92): box calls ride the SAME box-pinned
    // session (set-mode + redeem are signature-authed daemon endpoints); the
    // invite create/list/revoke calls hit `.com` over the default public-CA
    // session. Live/mock split as the other box-direct clients.
    private let mockServiceAccess = MockServiceAccessClient()
    /// Gym-only (`-smoke-mode -smoke-access-fixture`): a members list on the
    /// demo apps' Access control, signed with fixed keys instead of the Keystore.
    /// `-smoke-non-admin-device` plays a device without the admin root (a
    /// Manager in the apps); `-smoke-member-rank-device` one an admin set to
    /// Member. `-smoke-list-scope free|pro|separate` adds the Pro switch for
    /// a separate access list on each server (feat/marketplace).
    private let accessFixture = AccessFixtureOnce()
    private var accessFixtureKeys: ServiceAccessKeys? {
        let args = ProcessInfo.processInfo.arguments
        if args.contains("-smoke-mode"), args.contains("-smoke-store-world"), GymLaunch.usesMocks {
            return accessFixture.keys { GymSweepSeams.storeAccessKeys() }
        }
        guard args.contains("-smoke-mode"), args.contains("-smoke-access-fixture"), GymLaunch.usesMocks else { return nil }
        func value(_ flag: String) -> String? {
            args.firstIndex(of: flag).flatMap { args.indices.contains($0 + 1) ? args[$0 + 1] : nil }
        }
        return accessFixture.keys {
            ServiceAccessFixture.seed(access: mockServiceAccess, screens: mockClient,
                                      serviceIds: ["bright-maple--plants", "bright-maple--wiki", "trent--scratchpad"],
                                      nonAdmin: args.contains("-smoke-non-admin-device"),
                                      memberRank: args.contains("-smoke-member-rank-device"),
                                      listScope: value("-smoke-list-scope"),
                                      username: value("-smoke-username") ?? "bright-maple")
        }
    }
    /// Every mock client, for the gym's launch seams.
    private var gymMocks: GymMocks {
        var mocks = GymMocks(screens: mockClient, server: mockServerClient as? MockFlagshipServerClient, mailbox: mockMailbox,
                             lockPower: mockLockPower, commander: mockBoxCommander, frontPage: mockFrontPage, uninstall: mockServiceUninstall,
                             access: mockServiceAccess, transfer: mockServerTransfer, migration: mockServerMigration,
                             relay: mockRelay)
        mocks.voici = mockVoiciCom
        return mocks
    }
    #else
    private var accessFixtureKeys: ServiceAccessKeys? { nil }
    #endif
    private let liveNameDibs: any NameDibsClient = LiveNameDibsClient()
    /// What the shell injects: the live clients, or the mock gym's in a Debug
    /// build launched with `-smoke-mode` / `-smoke-onboarding`.
    private var activeClient: any ScreensClient {
        #if DEBUG
        if GymLaunch.usesMocks { return mockClient }
        #endif
        return liveClient
    }
    private var activePodClients: PodScreensClientFactory {
        #if DEBUG
        if GymLaunch.usesMocks {
            let mock = mockClient
            return PodScreensClientFactory { fqdn in GymSweepSeams.podClient(forFqdn: fqdn) ?? mock }
        }
        #endif
        return livePodClients
    }
    private var activeServerClient: any FlagshipServerClient {
        #if DEBUG
        if GymLaunch.usesMocks { return mockServerClient }
        #endif
        return liveServerClient
    }
    private var activeRelay: any QrRelayClient {
        #if DEBUG
        if GymLaunch.usesMocks { return mockRelay }
        #endif
        return liveRelay
    }
    private var activeMailbox: any SecretMailboxClient {
        #if DEBUG
        if GymLaunch.usesMocks { return mockMailbox }
        #endif
        return liveMailbox
    }
    private var activeLockPower: any LockPowerClient {
        #if DEBUG
        if GymLaunch.usesMocks { return mockLockPower }
        #endif
        return liveLockPower
    }
    private var activeBoxCommander: any BoxCommanding {
        #if DEBUG
        if GymLaunch.usesMocks { return mockBoxCommander }
        #endif
        return liveBoxCommander
    }
    private var activeFrontPage: any FrontPageClient {
        #if DEBUG
        if GymLaunch.usesMocks { return mockFrontPage }
        #endif
        return liveFrontPage
    }
    private var activeLeads: any LeadsClient {
        #if DEBUG
        if GymLaunch.usesMocks { return mockLeads }
        #endif
        return liveLeads
    }
    private var activeServiceUninstall: any ServiceUninstallClient {
        #if DEBUG
        if GymLaunch.usesMocks { return mockServiceUninstall }
        #endif
        return liveServiceUninstall
    }
    private var activeServiceAccess: any ServiceAccessClient {
        #if DEBUG
        if GymLaunch.usesMocks { return mockServiceAccess }
        #endif
        return liveServiceAccess
    }
    private var activeServerTransfer: any ServerTransferClient {
        #if DEBUG
        if GymLaunch.usesMocks { return mockServerTransfer }
        #endif
        return liveServerTransfer
    }
    private var activeNameDibs: any NameDibsClient {
        #if DEBUG
        if GymLaunch.usesMocks { return mockNameDibs }
        #endif
        return liveNameDibs
    }
    private var activeDirectNames: any DirectNamesClient {
        #if DEBUG
        if GymLaunch.usesMocks { return mockDirectNames }
        #endif
        return liveDirectNames
    }
    private var activeVoiciName: any VoiciNameClient {
        #if DEBUG
        if GymLaunch.usesMocks { return mockVoiciName }
        #endif
        return liveVoiciName
    }
    private var activeVoiciCom: any VoiciComClient {
        #if DEBUG
        if GymLaunch.usesMocks { return mockVoiciCom }
        #endif
        return liveVoiciCom
    }
    private var activePayments: any PaymentsComClient {
        #if DEBUG
        if GymLaunch.usesMocks {
            // App Store review screenshots (IapReviewCaptureTests): only what a buyer sees, no gym test credit.
            if ProcessInfo.processInfo.arguments.contains("-smoke-iap-review") { mockPayments.testIssueOn = false }
            return mockPayments
        }
        #endif
        return livePayments
    }
    private var activeVaultCom: any VaultComClient {
        #if DEBUG
        if GymLaunch.usesMocks { return mockVaultCom }
        #endif
        return LiveVaultComClient(readTokens: readTokens)
    }
    #if DEBUG
    private let mockVaultCom = MockVaultComClient()
    #endif
    private var activeServerMigration: any ServerMigrationClient {
        #if DEBUG
        if GymLaunch.usesMocks { return mockServerMigration }
        #endif
        return liveServerMigration
    }

    var body: some Scene {
        WindowGroup {
            ContentView()
                // Inside the environment below: the overlay windows read the app state.
                .updateLockHost()
                .accountGoneHost()
                .abuseNoticeHost()
                .onGeometryChange(for: CGSize.self, of: { $0.size }) { _ in
                    OrientationPolicy.reconcile()
                }
                .environment(appState)
                .environment(linker)
                .environment(toasts)
                .environment(operations)
                .environment(trust)
                .environment(privacy)
                .environment(notices)
                .environment(accountGone)
                .environment(abuseNotices)
                .environment(\.screensClient, activeClient)
                .environment(\.sessionStore, sessionStore)
                .environment(\.podScreensClients, activePodClients)
                .environment(\.flagshipServerClient, activeServerClient)
                .environment(\.qrRelayClient, activeRelay)
                .environment(\.secretMailboxClient, activeMailbox)
                .environment(\.lockPowerClient, activeLockPower)
                .environment(\.boxCommander, activeBoxCommander)
                .environment(\.frontPageClient, activeFrontPage)
                .environment(\.leadsClient, activeLeads)
                .environment(\.serviceUninstallClient, activeServiceUninstall)
                .environment(\.serviceAccessClient, activeServiceAccess)
                .environment(\.serviceAccessKeys, accessFixtureKeys)
                .environment(\.serverTransferClient, activeServerTransfer)
                .environment(\.nameDibsClient, activeNameDibs)
                .environment(\.voiciNameClient, activeVoiciName)
                .environment(\.directNamesClient, activeDirectNames)
                .environment(\.voiciComClient, activeVoiciCom)
                .environment(\.paymentsComClient, activePayments)
                .environment(\.serverMigrationClient, activeServerMigration)
                .environment(\.pushRegistrar, pushRegistrar)
                .alert(
                    "Account no longer listed",
                    isPresented: Binding(
                        get: { orphanedPersistedUsername != nil && appState.isUnlocked },
                        set: { presented in
                            if !presented { orphanedPersistedUsername = nil }
                        }
                    )
                ) {
                    Button("Keep on This iPhone", role: .cancel) {
                        orphanedPersistedUsername = nil
                    }
                    Button("Erase Local Keys and Data", role: .destructive) {
                        // This is the only wipe in this flow: an explicit local
                        // choice made after the phone has been unlocked.
                        Keystore.wipe()
                        appState.signOut()
                        orphanedPersistedUsername = nil
                    }
                } message: {
                    Text("Flagship.com no longer lists this account. Nothing on this iPhone has been deleted. You can keep using the local account, or erase its local keys and data to start over.")
                }
                .onAppear {
                    #if DEBUG
                    Self.applySmokeModeIfRequested(appState, linker: linker, operations: operations, trust: trust, privacy: self.privacy,
                                                   screens: mockClient, mocks: gymMocks)
                    GymSweepSeams.applyOnboarding(args: ProcessInfo.processInfo.arguments, mocks: gymMocks)
                    // GYM-ONLY live-e2e identity adoption (the iOS analogue of
                    // the webapp's __gymAdopt). When launched with
                    // `-gym-adopt-seed <hex> -gym-username <u> -gym-fqdn <f>`,
                    // install the box's owner UMK seed, mark paired + live, and
                    // mint a box paired session — so an XCUITest drives the REAL
                    // app against a REAL box. Production never passes the arg, so
                    // this is dead in the live app. Runs async (network);
                    // restorePersistedIdentity() stands aside while it's requested.
                    if let gymArgs = GymLiveAdoption.parse(ProcessInfo.processInfo.arguments) {
                        Task { @MainActor in
                            do {
                                try await GymLiveAdoption.adopt(
                                    gymArgs,
                                    app: appState,
                                    dev: dev,
                                    store: sessionStore,
                                    privacy: privacy,
                                    urlSession: BoxPinnedURLSession.make(
                                        pinFor: { CertPinRegistry.shared.pinFor(host: $0) }
                                    )
                                )
                            } catch {
                                // Surface to the test log + leave a visible
                                // unpaired shell (the test asserts on paired
                                // state, so a failed adopt fails the test).
                                print("GymLiveAdoption FAILED: \(error)")
                            }
                        }
                    }
                    #endif
                    appDelegate.linker = linker
                    linker.makeCurrent()
                    // "Unlock to answer" on an open app that shows no lock screen may ask Face ID for the account keys
                    // itself; a locked app has its lock screen, whose unlock reaches the call through `unlocked()`.
                    VoiciCallCenter.shared.mayAskForKeys = { [appState] in appState.isUnlocked && !appState.isDemoAccount }
                    WatchBridge.shared.activate(
                        client: activeClient,
                        mailbox: activeMailbox,
                        currentUser: { [appState] in appState.currentUser }
                    )
                    // Wire the FlagshipCore security-alerts bridge → the
                    // App-target publisher so the boot-approval + audit
                    // surfaces fan out to the paired watch.
                    WatchSecurityAlertsPublisher.shared.activate()
                    let push = PushNotifications(linker: linker) {
                        let profile = Keystore.activeProfileId
                        guard let seed = Keystore.pushSealSeed(profile: profile),
                              let tokenId = Keystore.sealedPushTokenId(profile: profile) else { return nil }
                        return (seed, tokenId)
                    }
                    let privacy = self.privacy
                    let registrar = PushRegistrar(appState: appState, client: activeServerClient,
                                                  isEnabled: { privacy.pushNotificationsEnabled })
                    push.onDeviceTokenChange = { token in
                        Task { @MainActor in await registrar.handle(deviceToken: token) }
                    }
                    appDelegate.push = push
                    appDelegate.pushRegistrar = registrar
                    pushRegistrar = registrar
                    PushRegistrar.current = registrar
                }
                .task {
                    await restorePersistedIdentity()
                    // Renewal on use: opening the app on an admin device keeps its servers serving.
                    ServingRenewal.install(app: appState, mailbox: activeMailbox, clients: activePodClients)
                    // Strict by default: an admin device turns quantum-safe protection on after each unlock.
                    DefaultStrictSweep.install(app: appState, mailbox: activeMailbox, clients: activePodClients)
                    await ServingRenewal.appOpened()
                    // The phone's bare name (docs/architecture-v2/phone-route.md): foreground only, live clients only.
                    var phoneRouteLive = true
                    #if DEBUG
                    phoneRouteLive = !GymLaunch.usesMocks
                    #endif
                    if phoneRouteLive {
                        PhoneRouteController.install(app: appState)
                        if scenePhase == .active { PhoneRouteController.appForeground() }
                    }
                }
                .task { startNotices() }
                #if DEBUG
                .task { await openGymVoucherLinks() }
                .task { await openStoreChat() }
                #endif
                // voi.ci calls (docs/voici-calls.md §8): the app's own call screen above everything.
                .overlay { VoiciCallScreen() }
                .overlay {
                    if AccountRenameResume.shared.isFinishing {
                        ZStack {
                            Color.black.opacity(0.35).ignoresSafeArea()
                            VStack(spacing: 12) {
                                ProgressView()
                                Text("Finishing your account name…")
                            }
                            .padding(24)
                            .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 16))
                        }
                    }
                }
                // Messages (docs/voici-and-messages.md): the store follows the account, so the admin phone takes
                // direct deliveries (and Home knows about the page) even before the tab is opened.
                .task(id: "\(appState.currentUser ?? "")|\(appState.isUnlocked)") {
                    MessagesStore.installWipeHook()
                    MessagesStore.shared.configure(client: activeVoiciCom, username: appState.currentUser,
                                                   deviceId: appState.activeProfile?.deviceId, isDemo: appState.isDemoAccount)
                    // Payments: the phone holds the vouchers and pays a little at a time, ahead of need.
                    PaymentsCenter.shared.configure(client: activePayments, username: appState.isUnlocked ? appState.currentUser : nil,
                                                    deviceId: appState.activeProfile?.deviceId)
                    // Flagship Vault (docs/plans-and-backup-offer.md §10.4): signed calls to `.com` under keys from the UMK.
                    if VaultService.shared == nil { VaultService.shared = VaultService(com: activeVaultCom) }
                    if appState.isUnlocked {
                        // A rename interrupted by a restart: finish it (grant, profiles, wallet; from Settings the whole
                        // settle) before anything else.
                        await AccountRenameResume.shared.finishIfNeeded(
                            client: LiveAccountNameChangeClient(), server: activeServerClient,
                            wallet: PaymentsCenterNameChangeWallet(client: activePayments),
                            settings: LiveAccountRename.settings(app: appState, server: activeServerClient, voici: activeVoiciCom,
                                                                 direct: activeDirectNames, mailbox: activeMailbox,
                                                                 commander: activeBoxCommander, clients: activePodClients, sessions: sessionStore),
                            keys: { rec, reason in try await LiveAccountRename.resumeKeys(rec, reason: reason) })
                        // A call waiting for this unlock joins first (when Messages already holds the page); the
                        // second call below covers a page that loads with the refresh. Only one joins.
                        VoiciCallCenter.shared.unlocked()
                        await PaymentsCenter.shared.refreshAndTick()
                        await OrgPlanTrickle.runAll()
                        await MessagesStore.shared.refresh()
                        VoiciCallCenter.shared.accountChanged()
                        VoiciCallCenter.shared.unlocked()
                    }
                }
                .task {
                    #if DEBUG
                    if GymLaunch.usesMocks {
                        AccountGoneGym.start(args: ProcessInfo.processInfo.arguments, ownName: { [appState] in appState.currentUser })
                    }
                    #endif
                }
                .onChange(of: scenePhase) { _, phase in
                    if phase == .active {
                        noticesForeground()
                        RelayAddressRegistry.shared.startIfDue()
                        Task { await ServingRenewal.appOpened() }
                        PhoneRouteController.appForeground()
                        Task { await MessagesStore.shared.checkReplies() }
                        if appState.isUnlocked { Task { await PaymentsCenter.shared.refreshAndTick(); await OrgPlanTrickle.runAll() } }
                        VoiciCallCenter.shared.appForegrounded()
                    }
                    // The relay forwarder is a listener on this phone's loopback: close it (and the
                    // session that remembers its port) before suspension; the next need starts a new one.
                    if phase == .background {
                        RelayRoute.shared.suspend()
                        PhoneRouteController.appBackground()
                        VoiciCallCenter.shared.appBackgrounded()
                    }
                }
                .onOpenURL { url in
                    // A voucher file opened in Flagship from Files, Mail or a share sheet (the document type in Info.plist).
                    if url.isFileURL { OpenedVoucherFile.shared.open(url); return }
                    if let link = DeepLink.parse(url) { linker.enqueue(link) }
                }
                // Universal links (AASA) — the native Camera opening a
                // `https://flagshipserver.com/{join,transfer,…}` link arrives as a
                // web-browsing user activity, NOT via onOpenURL. Route it through
                // the same DeepLink parser (Slice C take-over relies on this).
                .onContinueUserActivity(NSUserActivityTypeBrowsingWeb) { activity in
                    if let url = activity.webpageURL, let link = DeepLink.parse(url) {
                        linker.enqueue(link)
                    }
                }
        }
    }

    #if DEBUG
    /// Gym-only (`-smoke-voucher-link`): three vouchers signed by the mock `.com`, offered as a "Load into Flagship"
    /// link once payments know the key; closing the screen opens the same link again, then a truncated copy of it
    /// (GymVoucherLinkTests).
    @MainActor
    private func openGymVoucherLinks() async {
        guard ProcessInfo.processInfo.arguments.contains("-smoke-voucher-link"), GymLaunch.usesMocks,
              let vs = try? mockPayments.makeVouchers(3),
              let link = try? VoucherLink.encodeLinks(vs, apex: Endpoints.controlHost).first else { return }
        for _ in 0..<100 where PaymentsCenter.shared.info == nil { try? await Task.sleep(nanoseconds: 100_000_000) }
        GymSeams.voucherLinkQueue = [link, String(link.dropLast(40))]
        linker.enqueue(.voucherLink(link: link))
    }
    #endif

    #if DEBUG
    /// Store screenshots (`-smoke-store-chat <sessionId>`, docs/store-assets/capture-plan.md slide 08): open the store
    /// world's build chat once the Services tab is up, as its push link would.
    @MainActor
    private func openStoreChat() async {
        let args = ProcessInfo.processInfo.arguments
        guard GymLaunch.usesMocks, let i = args.firstIndex(of: "-smoke-store-chat"), i + 1 < args.count else { return }
        let id = args[i + 1]
        try? await Task.sleep(nanoseconds: 1_500_000_000)
        linker.enqueue(.vibeCodeChat(sessionId: id))
    }
    #endif

    /// Poll for a notice shortly after launch (the mock gym polls its own feed).
    @MainActor
    private func startNotices() {
        #if DEBUG
        if GymLaunch.usesMocks {
            if let gym = Self.gymNoticeFeed { SecurityNoticeGym.poll(notices, feed: gym.feed, every: gym.every) }
            return
        }
        #endif
        notices.start()
    }

    @MainActor
    private func noticesForeground() {
        #if DEBUG
        if GymLaunch.usesMocks { return }
        #endif
        notices.foreground()
    }

    @MainActor
    private func restorePersistedIdentity() async {
        guard !persistedIdentityRestoreStarted else { return }
        persistedIdentityRestoreStarted = true
        // GYM-ONLY: a `-gym-adopt-seed` launch owns the session (installed by
        // GymLiveAdoption in onAppear) and keeps the biometric lock off so the
        // headless test reaches the shell — skip restore and lock arming.
        #if DEBUG
        if GymLiveAdoption.isRequested { return }
        #endif

        // Arm the user's local lock preference before restoring. The directory
        // lookup below never participates in deciding whether local access is
        // allowed and cannot delay the Face ID screen.
        appState.requireBiometricAtLaunch = privacy.requireBiometricAtLaunch
        if privacy.requireBiometricAtLaunch && appState.isPaired {
            appState.isUnlocked = false
        }

        if !appState.isPaired {
            if !privacy.requirePassphraseAtLaunch,
               Keystore.hasWrappedUMK,
               Keystore.activeProfileId != Keystore.defaultProfileId {
                // A rename that landed before a restart: the session restores as the new name.
                let username = await AccountRenameResume.shared.atLaunch(slot: Keystore.activeProfileId, client: LiveAccountNameChangeClient())
                if privacy.requireBiometricAtLaunch {
                    appState.isUnlocked = false
                }
                let outcome = await PersistedSessionReconciler.reconcile(
                    username: username,
                    server: liveServerClient,
                    restore: { appState.restorePersistedSession(username: $0) }
                )
                if outcome == .missing {
                    orphanedPersistedUsername = username
                }
            } else if !Keystore.hasWrappedUMK,
                      !Self.gymStartsOnWelcome,
                      let demo = await sessionStore.demoSession {
                DemoAccount.activate(
                    appState,
                    username: demo.username,
                    demoServer: demo.server
                )
                if privacy.requireBiometricAtLaunch {
                    appState.isUnlocked = false
                }
            }
        }
    }
}

/// UIKit bridge for things SwiftUI doesn't fully cover yet:
///   - APNs device-token registration (didRegisterForRemoteNotificationsWithDeviceToken)
///   - UNUserNotificationCenter delegation (notification taps)
final class AppDelegate: NSObject, UIApplicationDelegate {
    var linker: DeepLinker?
    var push: PushNotifications?
    var pushRegistrar: PushRegistrar?

    func application(
        _ application: UIApplication,
        didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]? = nil
    ) -> Bool {
        // Push is wired up lazily once the user pairs — see
        // PushBootstrap below — so we don't prompt on the cold-start
        // welcome screen. voi.ci calls register PushKit here: a VoIP push can launch the app and must reach CallKit
        // before anything else runs (PushKit asks no permission).
        MainActor.assumeIsolated { VoiciCallCenter.shared.start() }
        return true
    }

    func application(
        _ application: UIApplication,
        supportedInterfaceOrientationsFor window: UIWindow?
    ) -> UIInterfaceOrientationMask {
        OrientationPolicy.mask(for: window)
    }

    func application(
        _ application: UIApplication,
        didRegisterForRemoteNotificationsWithDeviceToken deviceToken: Data
    ) {
        Task { @MainActor in
            push?.setDeviceToken(deviceToken)
        }
    }

    func application(
        _ application: UIApplication,
        didFailToRegisterForRemoteNotificationsWithError error: Error
    ) {
        Task { @MainActor in push?.setDeviceToken(nil) }
    }

    /// A background wake (`content-available`): today only `device-removed`, which asks `.com` about this device.
    func application(
        _ application: UIApplication,
        didReceiveRemoteNotification userInfo: [AnyHashable: Any],
        fetchCompletionHandler completionHandler: @escaping (UIBackgroundFetchResult) -> Void
    ) {
        let decoded = userInfo["sealedPush"] == nil ? userInfo : push?.notificationInfo(userInfo)
        guard let userInfo = decoded else { completionHandler(.noData); return }
        if AccountKeyRotationCheck.isPush(userInfo) {
            Task {
                await AccountKeyRotationCheck.run()
                completionHandler(.newData)
            }
            return
        }
        guard DeviceRemovedCheck.isPush(userInfo) else { completionHandler(.noData); return }
        Task {
            await DeviceRemovedCheck.run()
            completionHandler(.newData)
        }
    }
}

#if DEBUG
/// Seeds the gym's Access control fixture once per launch.
private final class AccessFixtureOnce {
    private var cached: ServiceAccessKeys?
    func keys(_ make: () -> ServiceAccessKeys) -> ServiceAccessKeys {
        if let cached { return cached }
        let k = make()
        cached = k
        return k
    }
}
#endif
