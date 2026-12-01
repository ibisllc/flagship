import SwiftUI
import FlagshipCore
import FlagshipAPI

/// Onboarding stack presented as a fullScreenCover over the RootShell
/// when AppState.isPaired == false.
///
///   Welcome
///     ├─ Create your account → ChooseUsername → OpenAccount → Home
///     │     Phase 2 decouples account identity from server
///     │     provisioning: OpenAccount generates the UMK, derives the
///     │     IRK, POSTs a standalone `claimUsername`, and names this
///     │     first device. The user lands on Home with ZERO servers + an
///     │     "Add your first server" CTA, where the voi.ci intro is the
///     │     one onboarding step and backing up is a Home reminder
///     │     (owner, 2026-11-21: no backup page after creating). Provisioning
///     │     a box (the old CreateServer mint/relay flow, claim removed)
///     │     is now a reusable "Add a server" reachable from Home.
///     └─ Connect to an existing account → ConnectAccountScreen, one page:
///         ├─ Join with a pairing code (scan, or paste a code or link)
///         │     → JoinAccountScreen (the incoming pairing join)
///         └─ Sign in with your account name (username-first)
///           → preflight /api/account/resolve (200 always):
///             ├─ demo    → DemoAccount.activate (attach a new device)
///             ├─ unknown → inline "no account by that name" state
///             └─ single/multi → RealAccountLoginScreen — the Phase-3
///                       state machine (RealAccountLoginViewModel):
///                       no-recovery STATE / single 3-day-grace takeover
///                       / multi 24h-grace + recovery-TOTP takeover →
///                       install UMK → re-pair → completeOnboarding
///                       (the device is left unnamed).
public struct OnboardingFlow: View {
    @Environment(AppState.self) private var app
    @Environment(DeepLinker.self) private var linker
    @Environment(\.pairingRelayClient) private var pairingRelay
    @Environment(\.flagshipServerClient) private var server
    @State private var path: [OnboardingRoute] = []
    /// A name-grant link opened before the account exists: kept until "Choose your own account name" takes it.
    @State private var pendingGrant: NameGrant?
    /// Set when Settings → Profiles opens the flow to add another account: the flow ends by adding that
    /// profile and making it active (`AppState.addProfile`), never through `completeOnboarding`, which would
    /// carry this session's device capability over, and never by signing out.
    private let onProfileAdded: (() -> Void)?
    private let onCancel: (() -> Void)?
    private var addingProfile: Bool { onProfileAdded != nil }

    public init() {
        onProfileAdded = nil
        onCancel = nil
    }

    public init(addingProfile onAdded: @escaping () -> Void, onCancel: @escaping () -> Void) {
        onProfileAdded = onAdded
        self.onCancel = onCancel
    }

    public var body: some View {
        NavigationStack(path: $path) {
            WelcomeScreen(
                onCreate:   { path.append(.chooseUsername) },
                onExisting: { path.append(.connectAccount) }
            )
            .toolbar {
                if addingProfile, let onCancel {
                    ToolbarItem(placement: .cancellationAction) {
                        Button("Cancel", action: onCancel).accessibilityIdentifier("add-profile-cancel")
                    }
                }
            }
            .onChange(of: linker.pending) { _, link in if !addingProfile { consumePairingLink(link) } }
            .task(id: linker.pending) { if !addingProfile { consumePairingLink(linker.pending) } }
            .task(id: app.openCreateAccountOnWelcome) {
                guard app.openCreateAccountOnWelcome else { return }
                app.openCreateAccountOnWelcome = false
                path.append(.chooseUsername)
            }
            .task(id: app.openConnectAccountOnWelcome) {
                guard app.openConnectAccountOnWelcome else { return }
                app.openConnectAccountOnWelcome = false
                path.append(.connectAccount)
            }
            .navigationDestination(for: OnboardingRoute.self) { route in
                switch route {
                case .chooseUsername:
                    // Create is create-only now. Demo + device-capability
                    // activation moved OUT of the create path and into
                    // Join (username-first preflight) per the login
                    // redesign — typing a demo username under "Connect to
                    // an existing account" is the only demo entry. Continuing
                    // pushes the Phase-2 Open-account step (NOT
                    // server-mint): account identity is created on its
                    // own, server provisioning is a later, optional act.
                    SuggestUsernameScreen(
                        onContinue: { username in
                            path.append(.openAccount(username: username))
                        },
                        onChooseOwn: { suggested in
                            let grant = pendingGrant
                            pendingGrant = nil
                            path.append(.chooseOwnName(suggested: suggested, grant: grant))
                        },
                        autoChooseOwn: pendingGrant != nil
                    )
                case .chooseOwnName(let suggested, let grant):
                    ChooseAccountNameScreen(
                        suggested: suggested,
                        grant: grant,
                        onOpened: { username, accountName, deviceName, deviceId in
                            completeNewAccount(username: username, accountName: accountName, deviceName: deviceName, deviceId: deviceId)
                        }
                    )
                case .openAccount(let username):
                    // Phase 2 — open the account: generate the UMK,
                    // derive the IRK, POST the standalone username claim,
                    // and name this first device. Land on Home with ZERO
                    // servers. Provisioning a box is now "Add a server"
                    // from Home (CreateServerContainer in HomeTab), with
                    // the claim removed from mintInstallBlob.
                    OpenAccountScreen(
                        username: username,
                        onOpened: { accountName, deviceName, deviceId in
                            completeNewAccount(username: username, accountName: accountName, deviceName: deviceName, deviceId: deviceId)
                        }
                    )
                case .connectAccount:
                    // One page, both ways in. Sign in by name: the single
                    // preflight branches — demo attaches a device + opens
                    // the sandbox here; unknown renders inline; single/
                    // multi push the Phase-3 RealAccountLoginScreen. Join
                    // with a pairing code: the incoming JoinAccountScreen
                    // (nil = its scanner; a link connects at once).
                    ConnectAccountScreen(
                        onDemo: { username, demoServer in
                            // This session's capability belongs to the other account.
                            if addingProfile { app.deviceCapability = nil }
                            DemoAccount.activate(
                                app,
                                username: username,
                                demoServer: demoServer
                            )
                            onProfileAdded?()
                        },
                        onRealAccount: { resolution in
                            path.append(.realAccountLogin(resolution: resolution))
                        },
                        onJoin: { joinUrl in
                            path.append(.joinByPairing(joinUrl: joinUrl))
                        }
                    )
                case .realAccountLogin(let resolution):
                    // Phase 3 — the real single/multi state machine. The
                    // VM runs the Mock passkey-PRF unwrap, installs the
                    // recovered UMK, and initiates the takeover re-pair
                    // (multi attaches the recovery-TOTP / recovery-code
                    // as totpProof). On completion the host records this
                    // fresh account-scoped device identity and flips AppState paired.
                    RealAccountLoginScreen(
                        resolution: resolution,
                        onComplete: { username in
                            completeRealAccountLogin(username: username)
                        },
                        onBack: { path.removeLast() }
                    )
                case .joinByPairing(let joinUrl):
                    // Phase 3b — brand-new collaborator joining via QR.
                    // The incoming JoinAccount flow attaches a FRESH
                    // device key + installs the shared UMK into a new
                    // per-profile slot, then we complete onboarding
                    // paired on the joined account.
                    JoinAccountScreen(
                        vm: JoinAccountViewModel(relay: pairingRelay, server: server),
                        initialJoinUrl: joinUrl,
                        onJoined: { profile in
                            completePairingJoin(profile: profile)
                        }
                    )
                }
            }
        }
    }

    /// Observe the linker for a Phase-3b `.joinAccount` deeplink while
    /// UNPAIRED and push the incoming join flow.
    private func consumePairingLink(_ link: DeepLink?) {
        if case .nameGrant(let grant) = link {
            // Before the account exists: suggest a name to open it under, then "Choose your own account name".
            _ = linker.consume()
            pendingGrant = grant
            path = [.chooseUsername]
            return
        }
        guard case .joinAccount(let sid, let pk) = link else { return }
        let joinUrl = "https://\(Endpoints.controlHost)/join?sid=\(sid)&pk=\(pk)"
        if path.last != .joinByPairing(joinUrl: joinUrl) {
            path.append(.joinByPairing(joinUrl: joinUrl))
        }
        _ = linker.consume()
    }

    // MARK: - State writes

    /// A new account (as suggested, or under its chosen name) is open: record it and land on Home.
    fileprivate func completeNewAccount(username: String, accountName: String, deviceName: String, deviceId: String) {
        app.addProfile(Profile(
            cloudName: username,
            cloudRootPubHex: "",
            accountId: username,
            deviceId: deviceId,
            accountDisplayName: accountName,
            deviceDisplayName: deviceName,
            deviceCapability: nil,
            demoServer: nil,
            createdAt: Date()
        ), setActive: addingProfile)
        if let onProfileAdded {
            VoiciIntro.arm(app, username: username)
            onProfileAdded()
            return
        }
        // completeOnboarding activates the profile and lands on Home. No backup
        // page (owner, 2026-11-21): Home reminds about cloud recovery and a backup
        // file instead. A new account only: the shell offers its voi.ci page once
        // (VoiciIntro).
        app.completeOnboarding(username: username, pods: [])
        VoiciIntro.arm(app, username: username)
    }

    /// Phase 3 — completion of the real single/multi takeover. By the
    /// time we're here `RealAccountLoginViewModel` has ALREADY:
    ///   - run the Mock passkey-PRF unwrap of the cloud UMK,
    ///   - installed the recovered UMK via `Keystore.installUMK` (the
    ///     stub `completeRecoveryPair` left it on the floor — retired),
    ///   - initiated the takeover re-pair (multi with `totpProof`).
    /// So the host's only job is to record this device's **`admin`**
    /// label (the no-lockout / `ukey.*`-reach primitive) and flip
    /// AppState to paired with the resolved username (pods hydrate from
    /// /devices later — Phase 4). The "recovered-user" placeholder is
    /// gone; the username comes from the preflight throughout.
    /// Phase 3b — completion of a brand-new collaborator pairing-join.
    /// The JoinAccountViewModel has already minted a fresh device key,
    /// verified the admin's admit, installed the shared UMK into THIS
    /// account's per-profile slot, and POSTed `/devices/admit`. The host
    /// records the new (quarantined, non-admin) profile + flips paired.
    fileprivate func completePairingJoin(profile: JoinAccountViewModel.AdmittedProfile) {
        if !addingProfile { app.completeOnboarding(username: profile.cloudName, pods: []) }
        app.addProfile(
            Profile(
                cloudName: profile.cloudName,
                accountId: profile.cloudName,
                deviceId: profile.deviceId,
                deviceDisplayName: profile.deviceDisplayName
            ),
            setActive: true
        )
        onProfileAdded?()
    }

    fileprivate func completeRealAccountLogin(username: String) {
        if let onProfileAdded {
            app.addProfile(Self.signedInProfile(app, username: username), setActive: true)
            app.onRealAccountLogin?(username)
            onProfileAdded()
            return
        }
        // `completeOnboarding` already upserts the profile with this
        // account's opaque deviceId. Nothing further is recorded: a
        // credential-proven takeover confers ADMINISTRATOR CAPABILITY, which
        // lives in the device's signed capability grant and is decided
        // server-side — it is not a name. The device stays unnamed until its
        // owner writes an encrypted self-profile through the normal rename
        // flow, exactly as on web and Android.
        app.completeOnboarding(username: username, pods: [])
        app.onRealAccountLogin?(username)
    }

    /// The profile an account signed into from Settings → Profiles gets: the device ID `.com` registered for
    /// this device on that account, if one was saved (else a new one), and no capability of the other account's.
    static func signedInProfile(_ app: AppState, username: String) -> Profile {
        let existing = app.profiles.first { $0.cloudName == username }
        let deviceId = existing?.deviceId ?? app.loadDeviceId?(username)
            ?? (try? AccountMetadata.generateDeviceId()) ?? "00000000000000000000000000000000"
        return Profile(
            cloudName: username,
            cloudRootPubHex: "",
            accountId: username,
            deviceId: deviceId,
            accountDisplayName: existing?.accountDisplayName ?? app.presentationNames?.get(username)?.account,
            deviceDisplayName: existing?.deviceDisplayName ?? app.presentationNames?.get(username)?.device,
            deviceCapability: nil,
            demoServer: nil,
            createdAt: Date()
        )
    }
}
