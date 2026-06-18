package com.flagshipserver.app

import com.flagshipserver.app.core.FSStrings
import android.content.Intent
import android.os.Bundle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.fragment.app.FragmentActivity
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.WindowInsetsSides
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.only
import androidx.compose.foundation.layout.systemBars
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.material3.Surface
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.windowsizeclass.ExperimentalMaterial3WindowSizeClassApi
import androidx.compose.material3.windowsizeclass.WindowSizeClass
import androidx.compose.material3.windowsizeclass.WindowWidthSizeClass as MaterialWindowWidthSizeClass
import androidx.compose.material3.windowsizeclass.calculateWindowSizeClass
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.DisposableEffect
import android.os.Build
import com.flagshipserver.app.core.AndroidVersionPolicy
import com.flagshipserver.app.ui.components.WindowSecurity
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.Modifier
import com.flagshipserver.app.api.BuildClient
import com.flagshipserver.app.api.EncryptedSessionStore
import com.flagshipserver.app.api.FlagshipServerClient
import com.flagshipserver.app.api.LiveBuildClient
import com.flagshipserver.app.api.LiveScreensClient
import com.flagshipserver.app.api.LiveSecretMailboxClient
import com.flagshipserver.app.api.LiveServerTransferClient
import com.flagshipserver.app.api.ServerTransferClient
import com.flagshipserver.app.core.LocalServerTransferClient
import com.flagshipserver.app.api.LiveFlagshipServerClient
import com.flagshipserver.app.api.ScreensClient
import com.flagshipserver.app.api.SecretMailboxClient
import com.flagshipserver.app.api.SessionStoring
import com.flagshipserver.app.core.ActiveOperationsCenter
import com.flagshipserver.app.core.AppState
import com.flagshipserver.app.core.AiKeyStore
import com.flagshipserver.app.core.DeepLink
import com.flagshipserver.app.core.DeepLinker
import com.flagshipserver.app.core.LiveQrRelayClient
import com.flagshipserver.app.core.LocalActiveOperationsCenter
import com.flagshipserver.app.core.LocalAppState
import com.flagshipserver.app.core.LocalDeepLinker
import com.flagshipserver.app.core.LocalFlagshipServerClient
import com.flagshipserver.app.core.HexUtil
import com.flagshipserver.app.core.LocalPrivacySettings
import com.flagshipserver.app.core.LocalVibeCodeEnvelopeSigner
import com.flagshipserver.app.core.LocalBuildClient
import com.flagshipserver.app.core.LocalQrRelayClient
import com.flagshipserver.app.core.LocalScreensClient
import com.flagshipserver.app.core.LocalSecretMailboxClient
import com.flagshipserver.app.core.LocalSessionStore
import com.flagshipserver.app.core.LocalToastCenter
import com.flagshipserver.app.core.OkHttpJsonTransport
import com.flagshipserver.app.core.LocalTrustCenter
import com.flagshipserver.app.core.TrustCenter
import com.flagshipserver.app.core.TrustChecker
import com.flagshipserver.app.core.TrustGatedTransport
import com.flagshipserver.app.ui.components.GlobalTrustBar
import com.flagshipserver.app.core.PrivacySettings
import com.flagshipserver.app.core.ThemeMode
import com.flagshipserver.app.core.QrRelayClient
import com.flagshipserver.app.core.ToastCenter
import com.flagshipserver.app.keystore.BiometricAuthority
import com.flagshipserver.app.keystore.Keystore
import com.flagshipserver.app.keystore.readTokenCredentials
import androidx.lifecycle.lifecycleScope
import com.flagshipserver.app.push.FlagshipFcmService
import com.flagshipserver.app.push.PushHolder
import com.flagshipserver.app.push.PushRegistrar
import com.flagshipserver.app.push.SecretRequestBridge
import com.flagshipserver.app.ui.components.GlobalOperationsBar
import com.flagshipserver.app.ui.components.Toaster
import com.flagshipserver.app.ui.onboarding.OnboardingFlow
import com.flagshipserver.app.ui.shell.RootShell
import com.flagshipserver.app.ui.shell.WindowWidthSizeClass
import com.flagshipserver.app.ui.theme.FS
import com.flagshipserver.app.ui.theme.FlagshipTheme
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.launch
import okhttp3.OkHttpClient
import java.util.concurrent.TimeUnit

class MainActivity : FragmentActivity() {

    private lateinit var deepLinker: DeepLinker
    private lateinit var appState: AppState
    private lateinit var biometric: BiometricAuthority

    /** GYM smoke-mode (§10 Phase-5) — the tab the shell should open on when
     *  launched with `flagship.smokeTab`. Null in production / a normal launch
     *  ⇒ RootShell defaults to Home. */
    private var smokeInitialTab: com.flagshipserver.app.core.RootDestination? = null
    /** The mock clients of a debug gym run; null everywhere else (always in release). */
    private var gymMocks: com.flagshipserver.app.core.GymMocks? = null

    private val saveBackupPicker = registerForActivityResult(
        androidx.activity.result.contract.ActivityResultContracts.CreateDocument("application/octet-stream"),
    ) { uri -> com.flagshipserver.app.core.PendingBackupSave.onPicked(applicationContext, uri) }

    private val notificationPermission = registerForActivityResult(
        androidx.activity.result.contract.ActivityResultContracts.RequestPermission(),
    ) { }

    /** The activity is visible; internet-access requests are fetched only then. */
    private val foreground = MutableStateFlow(false)

    /** Phone-sized screens portrait-only, tablet-sized left to the system.
     *  Re-run on every configuration change so a foldable picks up the right
     *  rule when it opens or closes, whether or not the activity is recreated. */
    private fun applyOrientationPolicy(config: android.content.res.Configuration = resources.configuration) {
        val wanted = com.flagshipserver.app.core.OrientationPolicy.requestedOrientation(
            config.smallestScreenWidthDp,
        )
        if (requestedOrientation != wanted) requestedOrientation = wanted
    }

    override fun onConfigurationChanged(newConfig: android.content.res.Configuration) {
        super.onConfigurationChanged(newConfig)
        applyOrientationPolicy(newConfig)
    }

    @OptIn(ExperimentalMaterial3WindowSizeClassApi::class)
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        com.flagshipserver.app.core.PendingBackupSave.launcher = { name -> saveBackupPicker.launch(name) }
        enableEdgeToEdge()
        applyOrientationPolicy()
        // FIRST: a debug build's launch overrides (the gym's backend apex),
        // BEFORE the clients below read Endpoints. A release build has none.
        com.flagshipserver.app.core.Variant.applyLaunchOverrides(applicationContext, intent)
        Keystore.attach(applicationContext)
        // First contact (docs/first-contact.md): the one pin store, the enrollment secrets of the
        // servers this device created, and app-name grants waiting for their box, all device-local.
        com.flagshipserver.app.core.ServerKeyPins.shared =
            com.flagshipserver.app.core.ServerKeyPins(com.flagshipserver.app.keystore.KeystoreServerKeyPinStore)
        com.flagshipserver.app.core.FirstContact.shared = com.flagshipserver.app.keystore.KeystoreEnrollmentSecretStore
        com.flagshipserver.app.core.UntrustedServers.shared =
            com.flagshipserver.app.core.UntrustedServers(com.flagshipserver.app.keystore.KeystoreUntrustedServerStore)
        // Offline control (docs/data-sovereignty.md 4.9): where each server was last seen on a LAN.
        com.flagshipserver.app.core.RescueServerBook.shared =
            com.flagshipserver.app.core.RescueServerBook(com.flagshipserver.app.keystore.KeystoreRescueBookStore)
        com.flagshipserver.app.core.WildcardGrants.outbox = com.flagshipserver.app.keystore.KeystoreWildcardGrantOutbox
        // Pins and the list of boxes this phone knows survive a restart, so a cold start is not a
        // window in which a known box falls back to ordinary web trust.
        com.flagshipserver.app.core.CertPinRegistry.shared.attach(
            com.flagshipserver.app.core.CertPinPrefs(applicationContext),
        )
        FlagshipFcmService.ensureChannel(applicationContext)
        biometric = BiometricAuthority(this)
        BiometricAuthority.set(biometric)

        val privacy = PrivacySettings.fromContext(applicationContext)
        // The process's one AppState (AppRuntime): a call push may have made it before this screen, restored from the
        // Keystore behind the app lock (unless a full passphrase sign-in is asked on every open). A gym launch starts
        // from a fresh one, with no remembered names, as with the AI keys below.
        val gymFresh = savedInstanceState == null && com.flagshipserver.app.core.Variant.isGymLaunch(intent)
        appState = if (gymFresh) AppRuntime.freshAppState(applicationContext) else AppRuntime.appState(applicationContext)
        if (gymFresh) appState.presentationNames?.clear()
        // App lock (device bug M12): a cold start of a signed-in device with
        // "Lock with biometrics" on opens locked. Logged (no account data) so
        // a report of the app opening unlocked can be traced.
        runCatching {
            android.util.Log.i(
                com.flagshipserver.app.core.ErrorLog.TAG,
                "launch: lockOn=${privacy.requireBiometricAtLaunch.value} " +
                    "passphraseOn=${privacy.requirePassphraseAtLaunch.value} " +
                    "restored=${appState.isPaired.value} unlocked=${appState.isUnlocked.value}",
            )
        }
        val sessionStore = EncryptedSessionStore.create(applicationContext)
        // Keep a copy of each server's newest backup on this phone (in the background).
        if (!com.flagshipserver.app.core.Variant.isGymLaunch(intent)) runCatching { com.flagshipserver.app.core.BackupFetchWorker.schedule(applicationContext) }
        appState.onSignedOut = { sessionStore.setDemoSession(null) }
        if (!appState.isPaired.value && !Keystore.hasUmkSeed()) {
            sessionStore.demoSession()?.let { demo ->
                com.flagshipserver.app.core.DemoAccount.activate(
                    appState,
                    demo.username,
                    demoServer = demo.server,
                )
            }
        }
        val toasts = ToastCenter()
        // App-wide "active operations" registry feeding the global teal sliver.
        // Deploy ops are kept in sync from the pod list in AppRoot; build ops
        // are registered by the build lifecycle (BuildGitViewModel).
        val operations = ActiveOperationsCenter()
        // App-wide maintainer-trust verdict + failing-cert registry feeding the
        // red persistent trust sliver + the `.com` backend short-circuit.
        val trustCenter = TrustCenter()
        deepLinker = DeepLinker()

        // GYM launch (§10 Phase-5), debug builds only (src/debug Variant): seed
        // the gym's state, land on the requested tab and, unless the run keeps
        // the live clients, swap in the mocks. A release build has no gym code,
        // so an intent can never seed fixtures there.
        com.flagshipserver.app.core.Variant.gymLaunch(applicationContext, intent, appState, operations, trustCenter)?.let { gym ->
            smokeInitialTab = gym.initialTab
            gymMocks = gym.mocks
        }
        val mocks = gymMocks
        val useLive = mocks == null
        // Security notices: decide from the stored notice now and poll shortly
        // after launch (after a gym launch has reset the previous run's state).
        com.flagshipserver.app.core.SecurityNoticeCenter.install(applicationContext)
        com.flagshipserver.app.core.RelayAddressCenter.install(applicationContext).start()
        // Which names are this device's own account, for the account-removed screen. A gym run on mocks has no
        // `.com` account: a stray live call's 404 for the fixture account must not cover every screen (CI F11).
        // "Choose your own account name": its crash record outlives the process (before anything reads it).
        com.flagshipserver.app.core.AccountNameChoice.store = com.flagshipserver.app.core.PrefsPendingNameChoiceStore(applicationContext)
        if (useLive) {
            com.flagshipserver.app.core.AccountGone.ownNames = {
                listOfNotNull(appState.currentUser.value, appState.activeCloudName.value)
            }
            // docs/revocation-ui.md: `.com` said this device was removed. Erase the account's keys now, without a
            // prompt (the account already removed it); the removed screen then takes over.
            val appContext = applicationContext
            com.flagshipserver.app.core.AccountGone.onDeviceRemoved = { name ->
                com.flagshipserver.app.ui.shell.eraseAccountKeysFromDevice(appContext, name, sessionStore)
            }
            // A `device-removed` push asks `.com` again with this device's own key; only its answer erases.
            com.flagshipserver.app.core.DeviceRemovedCheck.check = {
                appState.currentUser.value?.let { com.flagshipserver.app.core.AccountReadTokens.shared?.recheck(it) }
            }
        } else {
            com.flagshipserver.app.core.AccountGone.ownNames = { emptyList() }
            com.flagshipserver.app.core.AccountGone.onDeviceRemoved = null
            com.flagshipserver.app.core.DeviceRemovedCheck.check = null
            com.flagshipserver.app.keystore.AccountKeyService.wake = null
            com.flagshipserver.app.core.AccountGone.clear()
        }

        // The leader becomes the current server only when this device can
        // talk to it (docs/app-placement.md §1). A gym run on mocks needs no session.
        appState.hasSession = { podId ->
            !useLive || sessionStore.sessionToken(forPodId = podId) != null
        }
        AiKeyStore.attach(applicationContext)
        // GYM: each smoke launch starts with no saved AI keys (the store is
        // on-device and would carry one scenario's key into the next).
        if (smokeInitialTab != null) AiKeyStore.clear()
        com.flagshipserver.app.core.SecuredSessionStore.attach(applicationContext)
        com.flagshipserver.app.core.InviteOwners.attach(applicationContext)
        val okHttp = AppRuntime.okHttp()
        // LAN-direct probes are only valid for the network they ran on.
        // Registered once per activity and dropped with it: the system allows only
        // about a hundred per app, and an unremoved one made a long-lived process
        // (many recreations) fail with TooManyRequestsException.
        val networkCallback = object : android.net.ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: android.net.Network) {
                com.flagshipserver.app.core.LanDirectRegistry.shared.onNetworkChanged()
                com.flagshipserver.app.core.overlay.UdpDirectRegistry.shared.onNetworkChanged()
            }
            override fun onLost(network: android.net.Network) {
                com.flagshipserver.app.core.LanDirectRegistry.shared.onNetworkChanged()
                com.flagshipserver.app.core.overlay.UdpDirectRegistry.shared.onNetworkChanged()
            }
        }
        getSystemService(android.net.ConnectivityManager::class.java)?.let { cm ->
            runCatching { cm.registerDefaultNetworkCallback(networkCallback) }
                .onSuccess { registeredNetworkCallback = networkCallback }
        }

        // Gym live e2e (debug builds only; nothing in release): adopt a real
        // box's owner identity before the first composition.
        com.flagshipserver.app.core.Variant.adoptLiveIdentity(intent, appState, sessionStore, okHttp, lifecycleScope)

        // Identity / security plane: the real flagshipserver.com (identity
        // claims, login/resolve, recovery, device admit/replace/wipe, TOTP,
        // audit, revoke, peer-backup, tier).
        // Maintainer-trust short-circuit: the live `.com` transport refuses to
        // send when the control server is positively untrusted (and the owner
        // hasn't overridden). UNKNOWN/TRUSTED + any network-error no-verdict
        // all let traffic through (we never brick on the absence of a verdict).
        val liveFlagshipServer = LiveFlagshipServerClient(
            TrustGatedTransport(OkHttpJsonTransport(okHttp)) { trustCenter.isServerTrusted },
        )

        com.flagshipserver.app.core.AccountNameChoice.ops = if (!useLive) null else {
            {
                com.flagshipserver.app.core.LiveNameChoiceOps(
                    app = appState,
                    server = liveFlagshipServer,
                    transport = OkHttpJsonTransport(okHttp),
                    deviceModel = { com.flagshipserver.app.core.DeviceDisplayName.suggested(applicationContext) },
                    nameDibs = com.flagshipserver.app.api.LiveNameDibsClient(OkHttpJsonTransport(okHttp)),
                )
            }
        }

        val liveScreens = LiveScreensClient(client = okHttp, store = sessionStore)
        // #91 — drains the box's phone-pollable AlertInbox (GET /api/phone/alerts)
        // for AI-chat-needs-you events. Shares the box-pinned OkHttp + session
        // store with the screens client. The poller is built + started in
        // setContent (where the live/session pivot + operations center are in
        // scope), mirroring the deploy-sync LaunchedEffect.
        val livePhoneAlerts = com.flagshipserver.app.api.LivePhoneAlertClient(
            client = okHttp,
            store = sessionStore,
        )
        val appContext = applicationContext
        val liveBuild = LiveBuildClient(client = okHttp, store = sessionStore)
        val liveRelay = LiveQrRelayClient(client = okHttp)
        // Accepting a share asks `.com` about this account's own admin key (docs/share-a-server.md §5.1).
        val liveShares = com.flagshipserver.app.viewmodels.ServerShareRuntime.live(
            okHttp,
            appContext,
            account = {
                appState.currentUser.value?.let {
                    com.flagshipserver.app.core.ShareAccount(it, com.flagshipserver.app.core.AppState.isDemoAccount(appState.activeProfile, appState.pods.value))
                }
            },
        ) { trustCenter.isServerTrusted }
        // Organizations (docs/enterprise-accounts.md): `.com` org routes; seats and their keys on this phone.
        val orgSeatKeys = com.flagshipserver.app.keystore.KeystoreOrgSeatKeys(appContext)
        // Org reads carry an org read token minted with a key at hand (docs/account-read-token.md "Org routes").
        com.flagshipserver.app.core.OrgReadTokens.shared.credentials = { orgId ->
            orgSeatKeys.readTokenCredentials(orgId) { com.flagshipserver.app.keystore.Keystore.umkSeedIfOpen() }
        }
        val liveOrgs = com.flagshipserver.app.viewmodels.OrgRuntime(
            com.flagshipserver.app.core.OrgClient(com.flagshipserver.app.core.LiveOrgHttp(OkHttpJsonTransport(okHttp))),
            orgSeatKeys,
        ) { reason ->
            com.flagshipserver.app.keystore.Keystore.ensureUnlocked(reason)
            com.flagshipserver.app.keystore.Keystore.loadOrCreateUmkSeed()
        }
        val liveTransfer = LiveServerTransferClient(OkHttpJsonTransport(okHttp))
        val liveNameDibs = com.flagshipserver.app.api.LiveNameDibsClient(OkHttpJsonTransport(okHttp))
        val liveVoiciName = com.flagshipserver.app.api.LiveVoiciNameClient(OkHttpJsonTransport(okHttp))
        val liveDirectNames = com.flagshipserver.app.api.LiveDirectNamesClient(OkHttpJsonTransport(okHttp))
        // A′ pinning — every live /pods fetch reconciles the cert-pin
        // registry under the server keys THIS device pinned at each server's
        // first blessing (docs/first-contact.md). Live-only by construction
        // (the mock never invokes the observer), so demo/mock sessions can
        // never install pins; a server with no pinned key gets none either.
        val liveMailbox = LiveSecretMailboxClient(
            OkHttpJsonTransport(okHttp),
            onPods = { response ->
                if (Keystore.hasUmkSeed()) {
                    val pins = com.flagshipserver.app.core.ServerKeyPins.shared
                    com.flagshipserver.app.core.CertPinRegistry.shared.update(response.pods, pins::pinnedStk)
                    // LAN-direct: refresh the active box's signed LAN hint,
                    // bound to the pin just verified (docs/lan-direct.md).
                    val box = sessionStore.podBaseUrl.value
                        ?.let { runCatching { java.net.URI(it).host }.getOrNull() }
                    val boxKey = box?.let(pins::pinnedStk)
                    if (box != null && boxKey != null) {
                        com.flagshipserver.app.core.LanDirectRegistry.shared.refresh(
                            box,
                            boxKey,
                            com.flagshipserver.app.core.CertPinRegistry.shared.pinFor(box),
                            fetch = { liveScreens.lanHint() },
                            // Direct access (docs/direct-access-and-domains.md): public endpoints only
                            // inside an order that verifies under this account's admin root, which an
                            // admin device holds; other devices use the LAN part alone.
                            fetchV2 = { liveScreens.lanHintV2() },
                            authorityPubs = { listOfNotNull(Keystore.adminRootPubHex()?.let(com.flagshipserver.app.core.HexUtil::decode)) },
                        )
                        // The overlay's punched UDP path (docs/overlay-network.md §9), in the background: only the
                        // device's own box, its candidates sent over the relayed TLS, never through `.com`.
                        com.flagshipserver.app.core.overlay.UdpDirectRegistry.shared.refresh(
                            box,
                            boxKey,
                            trust = com.flagshipserver.app.core.overlay.PeerTrust.OWN,
                            post = { offer -> liveScreens.overlayPunch(offer) },
                            echo = {
                                runCatching {
                                    val req = okhttp3.Request.Builder().url("${com.flagshipserver.app.core.Endpoints.controlBaseUrl}/api/services/endpoints").build()
                                    okHttp.newCall(req).execute().use { r -> r.body?.string()?.let { b -> com.flagshipserver.app.core.overlay.udpEchoEndpoints(b) } }
                                }.getOrNull().orEmpty()
                            },
                        )
                    }
                }
            },
        )

        // Account read tokens (docs/account-read-token.md): every private read
        // of the account's servers, devices and apps on `.com` carries one.
        // Minted with the account device key (no prompt on Android) or the IRK
        // when the biometric session is already fresh — never a prompt.
        // A gym run on mocks mints nothing: the fixture account does not exist on `.com`, and each refused mint
        // was charged to the account-resolve budget (journal F15).
        AppRuntime.mockRun = !useLive
        if (!useLive) com.flagshipserver.app.core.AccountReadTokens.shared = null else AppRuntime.readTokens(appState)
        // Abuse notices and suspension (docs/abuse-handling.md): read with the account read token; a gym run
        // on mocks has no `.com` to ask.
        com.flagshipserver.app.core.AbuseNoticeCenter.shared = if (mocks != null) null else com.flagshipserver.app.core.AbuseNoticeCenter(
            api = com.flagshipserver.app.core.LiveAbuseNoticesApi(OkHttpJsonTransport(okHttp)),
            username = { appState.currentUser.value },
            isAdmin = { com.flagshipserver.app.core.AddServerGate.allows(appState) },
        )

        // voi.ci pages and Messages (docs/voici-and-messages.md): one center per process; it reads the account
        // lazily, so a profile switch only needs a refresh.
        // The live one is the process's (AppRuntime), so a call push that woke the app already rings through it.
        val voiciCenter = if (mocks == null) AppRuntime.voiciCenter(applicationContext) else com.flagshipserver.app.core.voici.VoiciCenter(
            client = mocks.voici ?: com.flagshipserver.app.api.LiveVoiciClient(OkHttpJsonTransport(okHttp), okHttp),
            keyring = com.flagshipserver.app.core.voici.VoiciKeystoreKeyring(appState, { com.flagshipserver.app.core.Variant.forceAdminRoot }, mockRun = true),
            vault = com.flagshipserver.app.core.voici.VoiciVault(com.flagshipserver.app.core.voici.MemoryVoiciVaultStore()),
            caKeysSource = mocks.voiciCaKeys ?: { TrustChecker(OkHttpJsonTransport(okHttp)).verifiedCaKeys() },
            http = null,
            callKeyVault = com.flagshipserver.app.calls.MemoryCallKeyVault(),
            shareCard = com.flagshipserver.app.core.voici.AndroidShareCardRenderer,
            lockedNames = com.flagshipserver.app.calls.MemoryLockedNamesStore(),
            lockedNamesSettings = com.flagshipserver.app.calls.VoiciLockedNamesSettings(applicationContext),
        ).also { com.flagshipserver.app.core.voici.VoiciCenter.shared = it }
        // Vouchers and the plan (docs/payments-privacy-and-rails.md): the wallet lives on the admin phones, sealed
        // under the UMK and synced like the call hours; only an admin device spends.
        val paymentsKeys = com.flagshipserver.app.core.voici.VoiciKeystoreKeyring(appState, { com.flagshipserver.app.core.Variant.forceAdminRoot }, mockRun = mocks != null)
        com.flagshipserver.app.core.payments.PaymentsCenter.shared = com.flagshipserver.app.core.payments.PaymentsCenter(
            client = mocks?.payments ?: com.flagshipserver.app.api.LivePaymentsClient(OkHttpJsonTransport(okHttp)),
            keyring = object : com.flagshipserver.app.core.payments.PaymentsKeyring {
                // The account made on "Choose your own account name" pays before it is onboarded.
                override fun username() = com.flagshipserver.app.core.AccountNameChoice.signUp?.username ?: paymentsKeys.username()
                override fun umk() = paymentsKeys.umk()
                // P15: a credential's own wallet key and Vault root; paymentsKeys.umk() is the thread-seed root there.
                override fun walletKey(): ByteArray? =
                    if (com.flagshipserver.app.keystore.SessionSubRoots.hasCredential()) runCatching { com.flagshipserver.app.keystore.SessionSubRoots.rootIfOpen(com.flagshipserver.app.core.pq.SubRoots.WALLET) }.getOrNull()
                    else paymentsKeys.umk()?.let(com.flagshipserver.app.core.payments.VoucherWallets::deriveKey)
                override fun vaultSeed(): ByteArray? =
                    if (com.flagshipserver.app.keystore.SessionSubRoots.hasCredential()) runCatching { com.flagshipserver.app.keystore.SessionSubRoots.rootIfOpen(com.flagshipserver.app.core.pq.SubRoots.VAULT) }.getOrNull()
                    else paymentsKeys.umk()
                override fun device() = com.flagshipserver.app.core.AccountNameChoice.signUp?.let { s ->
                    val umk = paymentsKeys.umk() ?: return@let null
                    com.flagshipserver.app.api.VoiciDeviceSigner(
                        s.deviceId,
                        com.flagshipserver.app.core.HexUtil.encode(Keystore.accountDevicePublicKey(umk, s.username, s.deviceId)),
                        Keystore.accountDeviceSigner(umk, s.username, s.deviceId),
                    )
                } ?: paymentsKeys.device()
                override fun isAdmin() = com.flagshipserver.app.core.Variant.forceAdminRoot || com.flagshipserver.app.keystore.Keystore.isAdminDevice()
                override suspend fun confirm(reason: String) = paymentsKeys.confirm(reason)
            },
            local = com.flagshipserver.app.core.payments.PrefsPaymentsLocalStore(applicationContext),
            communityTrust = if (mocks != null) null else ({
                TrustChecker(OkHttpJsonTransport(okHttp)).verifiedCaKeys() to
                    com.flagshipserver.app.core.ohttp.OhttpCommunity.deviceSeed(applicationContext)
            }),
            // The signed feature rights (FeatureRights.kt), verified under the CA keys and holder bindings checked here.
            rightsTrust = if (mocks != null) null else ({ TrustChecker(OkHttpJsonTransport(okHttp)).rightsTrust() }),
            rightsHolder = com.flagshipserver.app.core.FeatureRightsHolder.shared(applicationContext).also {
                if (mocks == null) com.flagshipserver.app.core.FeatureRightsHolder.trust = { TrustChecker(OkHttpJsonTransport(okHttp)).rightsTrust() }
            },
            conversionToken = { u -> com.flagshipserver.app.core.AccountReadTokens.authorize(u) { auth -> (auth["Authorization"] ?: auth["authorization"])?.removePrefix("Bearer ") } },
        )
        // Flagship Vault (docs/plans-and-backup-offer.md §10.4): signed calls to `.com` under keys from the UMK.
        com.flagshipserver.app.core.vault.VaultService.shared = com.flagshipserver.app.core.vault.VaultService(
            mocks?.vault ?: com.flagshipserver.app.core.vault.LiveVaultTransport(OkHttpJsonTransport(okHttp)),
        )
        // The Business plan for orgs (docs/plans-and-backup-offer.md §3): each org's wallet, opened by its org admins.
        val orgsForPlan = mocks?.orgs ?: liveOrgs
        com.flagshipserver.app.viewmodels.OrgPlanCenters.installLive(
            orgsForPlan,
            mocks?.payments ?: com.flagshipserver.app.api.LivePaymentsClient(OkHttpJsonTransport(okHttp)),
            quietUmk = { paymentsKeys.umk() },
            local = com.flagshipserver.app.core.payments.PrefsOrgPaymentsLocal(applicationContext),
        )
        mocks?.orgPlans?.let { com.flagshipserver.app.viewmodels.OrgPlanCenters.factory = it }
        // The Google Play voucher shop (§11): only where this copy may sell (release: installed by Play).
        // Without the encrypted store there is no shop: a paid-for request set must survive a crash.
        val shopStore: com.flagshipserver.app.core.payments.ShopStore? = if (mocks != null) com.flagshipserver.app.core.payments.MemoryShopStore()
        else runCatching { com.flagshipserver.app.core.payments.EncryptedShopStore(applicationContext) }.getOrNull()
        com.flagshipserver.app.core.payments.VoucherShop.shared = com.flagshipserver.app.core.payments.PaymentsCenter.shared?.let { center ->
            com.flagshipserver.app.core.payments.VoucherShop(
                billing = mocks?.billing ?: if (mocks == null && shopStore != null && com.flagshipserver.app.core.Variant.storeSales(this)) {
                    com.flagshipserver.app.core.payments.LivePlayBilling.shared(applicationContext)
                } else null,
                client = mocks?.payments ?: com.flagshipserver.app.api.LivePaymentsClient(OkHttpJsonTransport(okHttp)),
                center = center,
                store = shopStore ?: com.flagshipserver.app.core.payments.MemoryShopStore(),
                scope = lifecycleScope,
            )
        }
        // The owner's call hours, as synced, stay on this device too: a locked phone still holds a call to them.
        voiciCenter.onCallHours = { h -> com.flagshipserver.app.calls.CallSettingsStore(applicationContext).setCallHours(h) }
        com.flagshipserver.app.calls.VoiciOutgoingCalls.integrity =
            if (mocks != null) com.flagshipserver.app.core.voici.VoiciIntegrity.NONE
            else com.flagshipserver.app.core.voici.PlayVoiciIntegrity(applicationContext)
        com.flagshipserver.app.keystore.Keystore.onWipe = { voiciCenter.forgetLocal() }
        // A demo account holds no account keys: the keystore never mints one for it.
        com.flagshipserver.app.keystore.Keystore.isDemoProfile = { appState.isDemoAccountNow() }
        val voiciSignInFlows = com.flagshipserver.app.ui.screens.VoiciSignInFlows {
            com.flagshipserver.app.core.voici.VoiciSignInFlow(
                voiciCenter,
                com.flagshipserver.app.core.voici.VoiciKeystoreKeyring(appState, { com.flagshipserver.app.core.Variant.forceAdminRoot }, mockRun = mocks != null),
                mocks?.voiciSignInPipe?.invoke() ?: com.flagshipserver.app.core.voici.LiveVoiciSignInPipe(okHttp),
                if (mocks != null) com.flagshipserver.app.core.voici.VoiciIntegrity.NONE
                else com.flagshipserver.app.core.voici.PlayVoiciIntegrity(applicationContext),
            )
        }

        // A Settings rename a crash left behind resumes with the whole Settings settle (ChangeAccountName.kt).
        com.flagshipserver.app.core.AccountNameChoice.settingsOps = if (!useLive) null else {
            {
                com.flagshipserver.app.core.LiveSettingsRename.ops(
                    live = requireNotNull(com.flagshipserver.app.core.AccountNameChoice.ops).invoke(),
                    app = appState,
                    server = liveFlagshipServer,
                    transport = OkHttpJsonTransport(okHttp),
                    voici = voiciCenter.client,
                    mailbox = liveMailbox,
                    direct = liveDirectNames,
                    sessions = sessionStore,
                    podClients = com.flagshipserver.app.core.LivePodClients(okHttp, sessionStore),
                )
            }
        }

        // Architecture v2: bind this phone's identities to ML-DSA-65 keys ("PQ, hardware-wrapped")
        // at account creation, after a join or admin-root change, and after each unlock. Never
        // prompts; anything unfinished waits for the next unlock.
        // The unlock prompt opens the PQ session KEK (pq-suites.md §18): seeds made or rewrapped
        // under it sign for the whole unlocked session without a second prompt.
        com.flagshipserver.app.keystore.PqSessionKek.vault = com.flagshipserver.app.keystore.KeystorePqKekVault(applicationContext)
        val pqKeyStore = com.flagshipserver.app.keystore.PqKeyStore(
            com.flagshipserver.app.keystore.PqKeyPrefs(applicationContext),
            com.flagshipserver.app.keystore.SessionKekPqSeedWrapper(com.flagshipserver.app.keystore.KeystorePqSeedWrapper()),
        )
        com.flagshipserver.app.keystore.PqSessionKek.onOpened = { runCatching { pqKeyStore.rewrapUnderSessionKek() } }
        // Milestone 4: the servers this phone holds as strict, and the PQ tunnel to them.
        com.flagshipserver.app.keystore.QuantumSafetyService.attach(applicationContext, pqKeyStore, com.flagshipserver.app.core.BoxKeyPins.shared)
        com.flagshipserver.app.keystore.PqIdentityUpgrade.binder = if (!useLive) null else com.flagshipserver.app.core.pq.PqIdentityBinder(
            store = pqKeyStore,
            client = com.flagshipserver.app.core.pq.LivePqKeyBindingClient(
                OkHttpJsonTransport(okHttp), { com.flagshipserver.app.core.Endpoints.controlBaseUrl },
            ),
        )
        // Strict by default (pq-suites.md §21): after each unlock's binding pass, an admin phone moves
        // every server no owner has changed to strict, with the browser and AI exceptions, quietly.
        com.flagshipserver.app.keystore.PqIdentityUpgrade.afterBind = if (!useLive) null else { a ->
            val user = a.username.lowercase()
            val dev = a.deviceId?.lowercase()
            if (!a.isDemo && dev != null) {
                val vm = com.flagshipserver.app.viewmodels.QuantumSafetyViewModel(
                    transport = OkHttpJsonTransport(okHttp),
                    username = { user },
                    deviceId = { dev },
                    servers = { appState.pods.value.filter { !it.isRevoked && it.fqdn.isNotEmpty() }.map { it.fqdn to it.name } },
                    adminKey = { reason -> Keystore.adminRootKey(reason) },
                    deviceKey = { _ ->
                        if (!com.flagshipserver.app.keystore.SessionIrkAccess.isSessionUnlocked() || !Keystore.hasUmkSeed()) null
                        else Keystore.accountDeviceSigner(Keystore.currentUmkSeed(), user, dev)
                    },
                    irkKey = {
                        val irk = com.flagshipserver.app.keystore.KeystoreIrkAccess().resolve(FSStrings.get(R.string.quantum_safe_protection))
                        irk.signer to irk.pubHex
                    },
                )
                // After a rename (this pass runs right after the keys are bound again): carry each policy chain first,
                // so a strict server's protection can change again under the new name.
                vm.carryAfterRename()
                val moved = vm.applyDefaults()
                if (moved > 0 && Keystore.isAdminDevice() && appState.pods.value.count(com.flagshipserver.app.core.ServerOrderProtocol::orderable) >= 2) {
                    com.flagshipserver.app.core.ServerOrderSaver(
                        app = appState,
                        post = { u, wire -> liveMailbox.postServerOrder(u, wire) },
                        fetchOrder = { u -> liveMailbox.fetchPods(u).serverOrder },
                        signer = { reason -> Keystore.adminSigningKey(reason) },
                        pqSigner = { canonical, key ->
                            com.flagshipserver.app.keystore.QuantumSafetyService.pqSignature(user, "admin-root", canonical, key, Keystore.adminRootPubHex().orEmpty())
                        },
                        pqKeyIdFor = { u, pod ->
                            com.flagshipserver.app.core.BoxKeyPins.shared.verifiedBoxPqBinding(u, pod.fqdn)
                                ?.takeIf { it.ed25519PubHex == pod.identityPubKeyHex.lowercase() }?.keyIdHex
                        },
                        strict = { u -> com.flagshipserver.app.keystore.QuantumSafetyService.anyStrict(u) },
                        isDemo = { appState.isDemoAccountNow() },
                    ).reorder(appState.orderedPods.value.map { it.podId }, resign = true)
                }
            }
        }
        // A new server gets the same pass once it comes online (a change in which servers are up).
        lifecycleScope.launch {
            appState.pods
                .map { pods -> pods.filter { !it.isRevoked && it.fqdn.isNotEmpty() }.map { it.fqdn.lowercase() to it.status }.toSet() }
                .distinctUntilChanged()
                .collect { up -> if (up.isNotEmpty()) com.flagshipserver.app.keystore.PqIdentityUpgrade.trigger() }
        }
        com.flagshipserver.app.keystore.PqIdentityUpgrade.account = {
            val p = appState.activeProfile
            val user = appState.currentUser.value
            if (p == null || user == null) null
            else com.flagshipserver.app.keystore.PqIdentityUpgrade.Account(
                username = user,
                deviceId = p.deviceId.ifEmpty { null },
                isDemo = com.flagshipserver.app.core.AppState.isDemoAccount(p, appState.pods.value),
            )
        }
        // The app lock lifting (it need not open a new key session) also lets a waiting call join.
        lifecycleScope.launch {
            appState.isUnlocked.collect {
                if (!it) return@collect
                com.flagshipserver.app.calls.VoiciCallCenter.onUnlocked()
                if (gymMocks == null && appState.isPaired.value && com.flagshipserver.app.calls.RingReadiness.shouldAskOnUnlock(this@MainActivity)) {
                    com.flagshipserver.app.calls.RingReadiness.markAsked(this@MainActivity)
                    notificationPermission.launch(android.Manifest.permission.POST_NOTIFICATIONS)
                }
            }
        }
        // docs/account-key-rotation.md: a new account key from an admin device, a staged hop of this device's own,
        // the receive key and the random device key; none of it prompts.
        if (useLive) com.flagshipserver.app.keystore.AccountKeyService.rekeyDeps =
            com.flagshipserver.app.keystore.AccountKeyService.RekeyDeps(liveMailbox, sessionStore) { domain ->
                // A server's account-key status, over this device's own session there.
                sessionStore.sessionToken(forPodId = com.flagshipserver.app.core.PodInfo.podId(domain))?.let { token ->
                    val store = com.flagshipserver.app.api.InMemorySessionStore().apply { setPodBaseUrl("https://$domain"); setSessionToken(token) }
                    LiveScreensClient(client = okHttp, store = store).accountKeyStatus().status
                }
            }
        // docs/account-key-rotation.md "Other owners' servers": shares and joined apps move to the new keys.
        if (useLive) com.flagshipserver.app.keystore.AccountKeyService.rolloverDeps =
            com.flagshipserver.app.keystore.AccountKeyService.RolloverDeps(liveShares.client, { com.flagshipserver.app.core.InviteOwners.book }, { com.flagshipserver.app.core.Endpoints.dataApex })
        com.flagshipserver.app.core.AdminKeyBackupState.shared = com.flagshipserver.app.core.AdminKeyBackupState(
            { Keystore.deviceFlag(it) }, { k, v -> Keystore.setDeviceFlag(k, v) },
        )
        if (useLive) com.flagshipserver.app.keystore.AccountKeyService.adoptDeviceId = { id ->
            appState.adoptRegisteredDeviceId(id)
            com.flagshipserver.app.keystore.QuantumSafetyService.activate(appState.currentUser.value, id)
        }
        if (useLive) com.flagshipserver.app.keystore.AccountKeyService.wake = {
            if (!appState.isDemoAccountNow()) com.flagshipserver.app.keystore.AccountKeyService.onUnlockOrWake(
                liveFlagshipServer, appState.currentUser.value, appState.activeProfile?.deviceId?.lowercase(), appState.activeProfile?.deviceDisplayName,
            )
        }
        BiometricAuthority.onSessionUnlocked = {
            // Keep the account device key at hand for silent read tokens once the unlock opened the
            // sealed account seed (iOS keeps it the same way, docs/account-read-token.md).
            val keepUser = appState.currentUser.value
            val keepDevice = appState.activeProfile?.deviceId?.lowercase()
            if (!keepUser.isNullOrEmpty() && keepDevice != null && !appState.isDemoAccountNow()) {
                runCatching { Keystore.sessionAccountDeviceKey(keepUser, keepDevice) }
            }
            // Renewal on use: the unlock that opens the admin root delegates the serving renewal key once.
            com.flagshipserver.app.keystore.ServingRenewal.sessionUnlocked()
            // A call that rang while Flagship was locked joins its room now ("Open Flagship and unlock it to answer").
            com.flagshipserver.app.calls.VoiciCallCenter.onUnlocked()
            com.flagshipserver.app.keystore.PqIdentityUpgrade.trigger()
            // A name choice a crash left behind: finished (or dropped) now that the keys are open.
            if (com.flagshipserver.app.core.AccountNameChoice.pending() && appState.isPaired.value) {
                lifecycleScope.launch { com.flagshipserver.app.core.AccountNameChoice.resumeIfPending() }
            }
            com.flagshipserver.app.keystore.QuantumSafetyService.activate(appState.currentUser.value, appState.activeProfile?.deviceId)
            com.flagshipserver.app.keystore.AccountKeyService.request(lifecycleScope)
        }

        // Push-token registration is inherently a real-backend operation
        // (registering an FCM token + X25519 push key against .com), so it
        // always uses the live client; without a session it no-ops.
        val pushTransports = com.flagshipserver.app.push.PushTransportStore.from(this)
        val registrar = PushRegistrar(
            appState, liveFlagshipServer,
            isEnabled = { privacy.pushNotificationsEnabled.value },
            transports = pushTransports,
            requestUnifiedPushEndpoint = {
                val vapid = runCatching { liveFlagshipServer.vapidPublicKey() }.getOrNull()
                    ?.also { pushTransports.vapidPublicKey = it }
                    ?: pushTransports.vapidPublicKey
                com.flagshipserver.app.push.UnifiedPushTransport.register(this, vapid)
            },
            dropUnifiedPush = { com.flagshipserver.app.push.UnifiedPushTransport.unregister(this) },
        )
        PushHolder.registrar = registrar
        resolvePushTransport = {
            com.flagshipserver.app.push.UnifiedPushTransport.resolve(this, this) { transport, distributor ->
                val previous = pushTransports.transport
                pushTransports.setTransport(transport, distributor)
                if (previous == com.flagshipserver.app.push.PushTransport.UNIFIEDPUSH && transport != previous) {
                    pushTransports.unifiedPushToken = null
                    com.flagshipserver.app.push.UnifiedPushTransport.unregister(this)
                }
                if (privacy.pushNotificationsEnabled.value &&
                    (transport != previous || transport == com.flagshipserver.app.push.PushTransport.UNIFIEDPUSH)
                ) {
                    registrar.registerCurrentTokenAsync()
                }
            }
        }
        resolvePushTransport?.invoke()

        // Boot-secret RELAY: a `secret-request` push routes into the approval
        // list. The FCM service also synthesizes the deep link for the tap;
        // this bridge covers the foreground-receipt path.
        SecretRequestBridge.onSecretRequest = { deepLinker.enqueue(DeepLink.SecretRequests) }

        // Handle the intent that launched the activity (push tap, custom
        // URL scheme, app-link). The shell consumes the queue once the
        // composition is alive.
        intent?.let { handleIntent(it) }

        setContent {
            // Always the live clients, as iOS does; only a debug gym run swaps in
            // its mocks. A live account with no server (or no session yet) gets
            // the live client's "not paired" answer, which each screen turns
            // into its empty state, never fixtures.
            val sessionToken by sessionStore.sessionToken.collectAsState()
            val effectiveScreens: ScreensClient = mocks?.screens ?: liveScreens
            val effectiveBuild: BuildClient = mocks?.build ?: liveBuild
            val effectiveRelay: QrRelayClient = mocks?.relay ?: liveRelay
            val effectiveMailbox: SecretMailboxClient = mocks?.mailbox ?: liveMailbox
            val effectiveTransfer: ServerTransferClient = mocks?.transfer ?: liveTransfer
            val effectiveNameDibs: com.flagshipserver.app.api.NameDibsClient = mocks?.nameDibs ?: liveNameDibs
            val effectiveVoiciName: com.flagshipserver.app.api.VoiciNameClient = mocks?.voiciName ?: liveVoiciName
            val effectiveDirectNames: com.flagshipserver.app.api.DirectNamesClient = mocks?.directNames ?: liveDirectNames
            val effectiveFlagshipServer: FlagshipServerClient = mocks?.flagshipServer ?: liveFlagshipServer
            // Clients bound to one server's own base URL and session, for the
            // screens that work on a server other than the current one
            // (docs/app-placement.md).
            val podClients: com.flagshipserver.app.core.PodClients = remember {
                mocks?.podClients ?: com.flagshipserver.app.core.LivePodClients(okHttp, sessionStore)
            }
            // Renewal on use (serving-wiring.md section 4): opening the app on an admin device keeps
            // its servers serving. Re-runs once the account is known.
            val servingUser by appState.currentUser.collectAsState()
            LaunchedEffect(effectiveMailbox, servingUser) {
                com.flagshipserver.app.keystore.ServingRenewal.install(applicationContext, appState, effectiveMailbox, podClients)
                com.flagshipserver.app.keystore.ServingRenewal.appOpened()
        if (appState.isPaired.value) com.flagshipserver.app.keystore.AccountKeyService.request(lifecycleScope)
                // The phone's bare name (docs/architecture-v2/phone-route.md): foreground only, live clients only.
                if (mocks == null) {
                    com.flagshipserver.app.phoneroute.PhoneRouteController.install(applicationContext, appState, okHttp)
                    if (foreground.value) com.flagshipserver.app.phoneroute.PhoneRouteController.appForeground()
                }
            }

            // voi.ci: load this account's page and conversations, then refresh from `.com` (also on a switch).
            LaunchedEffect(servingUser) {
                if (!servingUser.isNullOrEmpty()) voiciCenter.start()
            }

            // Maintainer-trust check on launch (live only — the Mock control
            // server has no blessing to verify). Uses a NON-gated transport so
            // a re-check can still fetch to RECOVER out of an untrusted state.
            // A network/parse failure is a NON-verdict (never bricks offline).
            LaunchedEffect(useLive) {
                if (!useLive) return@LaunchedEffect
                when (val outcome = TrustChecker(OkHttpJsonTransport(okHttp)).check()) {
                    is TrustChecker.Outcome.Trusted -> trustCenter.markTrusted()
                    is TrustChecker.Outcome.Untrusted -> trustCenter.markUntrusted(listOf(outcome.failure))
                    is TrustChecker.Outcome.NoVerdict -> trustCenter.markNoVerdict()
                }
            }

            // #91 — AI-chat alert foreground poll. Live + paired only: the mock
            // client has no real box to drain. The poller self-gates on
            // paired+unlocked (mirrors the sliver's hide-under-lock). The
            // notifier routes through the FCM-channel local notification so a
            // tap deep-links to the chat, exactly like a real push wake.
            val aiChatPoller = remember {
                com.flagshipserver.app.core.AiChatAlertPoller(
                    operations = operations,
                    client = livePhoneAlerts,
                    isActiveGate = { appState.isPaired.value && appState.isUnlocked.value && !com.flagshipserver.app.core.UpdateLock.isLocked && !com.flagshipserver.app.core.AccountGone.isGone },
                    notify = { sessionId, request, server ->
                        FlagshipFcmService.showAiChatNotification(
                            appContext,
                            sessionId,
                            isEnvVar = request == com.flagshipserver.app.api.AiChatRequest.REQUEST_ENV_VAR,
                            server = server,
                        )
                    },
                    // The alert client reads the current server's session.
                    currentServer = { appState.sessionPod?.fqdn },
                    notifyStorageFull = { serviceId, server ->
                        toasts.error(com.flagshipserver.app.core.AppStorageText.ALERT)
                        FlagshipFcmService.showStorageFullNotification(appContext, serviceId, server)
                    },
                    notifyResetWindow = { server, at ->
                        FlagshipFcmService.showResetWindowNotification(appContext, server, at)
                    },
                    // Every box this device has a session on, so an alert
                    // from any of them names the box its chat is on.
                    sources = run {
                        val alertClients = HashMap<String, com.flagshipserver.app.api.PhoneAlertClient>()
                        val build: () -> List<com.flagshipserver.app.core.AiChatAlertPoller.AlertSource> = {
                            appState.pods.value.mapNotNull { pod ->
                                if (pod.fqdn.isEmpty() || pod.demoServer != null || pod.isRevoked) return@mapNotNull null
                                val token = sessionStore.sessionToken(forPodId = pod.podId) ?: return@mapNotNull null
                                val c = synchronized(alertClients) {
                                    alertClients.getOrPut("${pod.fqdn}|$token") {
                                        val store = com.flagshipserver.app.api.InMemorySessionStore().apply {
                                            setPodBaseUrl("https://${pod.fqdn}")
                                            setSessionToken(token)
                                        }
                                        com.flagshipserver.app.api.LivePhoneAlertClient(client = okHttp, store = store)
                                    }
                                }
                                com.flagshipserver.app.core.AiChatAlertPoller.AlertSource(pod.fqdn, c)
                            }
                        }
                        build
                    },
                )
            }
            val aiWakeScope = androidx.compose.runtime.rememberCoroutineScope()
            androidx.compose.runtime.DisposableEffect(aiChatPoller, useLive) {
                com.flagshipserver.app.core.AiChatAlertBridge.onWake = if (!useLive) null else {
                    {
                        if (appState.isPaired.value && appState.isUnlocked.value) {
                            aiWakeScope.launch { aiChatPoller.drainOnce() }
                        }
                    }
                }
                onDispose { com.flagshipserver.app.core.AiChatAlertBridge.onWake = null }
            }
            LaunchedEffect(useLive, sessionToken != null) {
                if (useLive && sessionToken != null) {
                    aiChatPoller.start(this)
                } else {
                    aiChatPoller.stop()
                }
            }

            // Internet-access alerts (§3a). Live only, like the AI-chat poller:
            // the mock has no real box. Every box the phone manages is asked
            // over its own paired session, on foreground, on a `generic`
            // push that lands while open, and on a slow foreground poll.
            val liveNow by androidx.compose.runtime.rememberUpdatedState(useLive)
            val accessBoxes: () -> List<com.flagshipserver.app.core.AccessBox> = remember {
                val clients = HashMap<String, ScreensClient>()
                val resolve: () -> List<com.flagshipserver.app.core.AccessBox> = {
                    if (!liveNow) emptyList() else appState.pods.value.mapNotNull { pod ->
                        if (pod.fqdn.isEmpty() || pod.demoServer != null) return@mapNotNull null
                        val token = sessionStore.sessionToken(forPodId = pod.podId) ?: return@mapNotNull null
                        val client = synchronized(clients) {
                            clients.getOrPut("${pod.fqdn}|$token") {
                                val store = com.flagshipserver.app.api.InMemorySessionStore().apply {
                                    setPodBaseUrl("https://${pod.fqdn}")
                                    setSessionToken(token)
                                }
                                LiveScreensClient(client = okHttp, store = store)
                            }
                        }
                        com.flagshipserver.app.core.AccessBox(pod.podId, pod.fqdn, client)
                    }
                }
                resolve
            }
            val accessCenter = remember {
                com.flagshipserver.app.core.AccessRequestCenter(
                    boxes = accessBoxes,
                    isActiveGate = {
                        foreground.value && appState.isPaired.value && appState.isUnlocked.value &&
                            !com.flagshipserver.app.core.UpdateLock.isLocked &&
                            !com.flagshipserver.app.core.AccountGone.isGone &&
                            !appState.isRestrictedDevice() &&
                            // Allow / Deny is an admin order: other devices see
                            // the requests on each app's page, read-only.
                            com.flagshipserver.app.core.AdminOrderGate.allows(appState)
                    },
                    alertsEnabled = { privacy.pushNotificationsEnabled.value },
                )
            }
            // Settings → Push notifications: one switch for this device's push
            // registration with .com and every box's access-request pushes.
            val pushSwitch = remember {
                com.flagshipserver.app.core.PushNotificationsSwitch(
                    enabled = privacy.pushNotificationsEnabled,
                    persist = privacy::setPushNotificationsEnabled,
                    boxes = accessBoxes,
                    register = { registrar.registerCurrentToken() },
                    revoke = { registrar.revoke(forgetOnFailure = false) },
                    isRegistered = { !Keystore.pushTokenId().isNullOrEmpty() },
                    dropProviderToken = { registrar.deleteProviderToken() },
                    scope = this@MainActivity.lifecycleScope,
                )
            }
            // A gym run: the same dialogs, fed by the mock box (one fetch).
            val smokeAccessCenter = remember {
                mocks?.accessBoxes?.let { boxes ->
                    com.flagshipserver.app.core.AccessRequestCenter(
                        boxes = { boxes(appState) },
                        isActiveGate = { appState.isPaired.value && appState.isUnlocked.value },
                    )
                }
            }
            LaunchedEffect(smokeAccessCenter) { smokeAccessCenter?.refresh() }
            // App chat requests (N08): the same boxes and triggers as access
            // requests; answering is an admin order, others read the list.
            val chatCenter = remember {
                val mockBoxes = mocks?.chatBoxes
                com.flagshipserver.app.core.ChatRequestCenter(
                    boxes = if (mockBoxes != null) ({ mockBoxes(appState) }) else accessBoxes,
                    isActiveGate = {
                        appState.isPaired.value && appState.isUnlocked.value &&
                            !com.flagshipserver.app.core.UpdateLock.isLocked &&
                            !com.flagshipserver.app.core.AccountGone.isGone &&
                            !appState.isRestrictedDevice()
                    },
                    canAnswer = { com.flagshipserver.app.core.AdminOrderGate.allows(appState) },
                    alertsEnabled = { privacy.pushNotificationsEnabled.value },
                )
            }
            // Browser access beyond a manifest (SEC-BROWSER-002): the same boxes and triggers.
            val browserGrantCenter = remember {
                val mockBoxes = mocks?.chatBoxes
                com.flagshipserver.app.core.BrowserGrantCenter(
                    boxes = if (mockBoxes != null) ({ mockBoxes(appState) }) else accessBoxes,
                    isActiveGate = {
                        appState.isPaired.value && appState.isUnlocked.value &&
                            !com.flagshipserver.app.core.UpdateLock.isLocked &&
                            !com.flagshipserver.app.core.AccountGone.isGone &&
                            !appState.isRestrictedDevice()
                    },
                    canAnswer = { com.flagshipserver.app.core.AdminOrderGate.allows(appState) },
                    alertsEnabled = { privacy.pushNotificationsEnabled.value },
                )
            }
            val accessScope = androidx.compose.runtime.rememberCoroutineScope()
            androidx.compose.runtime.DisposableEffect(accessCenter) {
                com.flagshipserver.app.core.AccessRequestBridge.onAccessRequest = {
                    accessScope.launch { accessCenter.refresh() }
                    accessScope.launch { chatCenter.refresh() }
                    accessScope.launch { browserGrantCenter.refresh() }
                }
                onDispose { com.flagshipserver.app.core.AccessRequestBridge.onAccessRequest = null }
            }
            val isForeground by foreground.collectAsState()
            val accessPaired by appState.isPaired.collectAsState()
            val accessUnlocked by appState.isUnlocked.collectAsState()
            LaunchedEffect(useLive, isForeground, accessPaired, accessUnlocked) {
                if (useLive && isForeground && accessPaired && accessUnlocked) {
                    accessCenter.start(this)
                } else {
                    accessCenter.stop()
                }
            }
            LaunchedEffect(useLive, isForeground, accessPaired, accessUnlocked) {
                if ((useLive || mocks?.chatBoxes != null) && isForeground && accessPaired && accessUnlocked) {
                    chatCenter.start(this)
                } else {
                    chatCenter.stop()
                }
            }
            LaunchedEffect(useLive, isForeground, accessPaired, accessUnlocked) {
                if ((useLive || mocks?.chatBoxes != null) && isForeground && accessPaired && accessUnlocked) {
                    browserGrantCenter.start(this)
                } else {
                    browserGrantCenter.stop()
                }
            }
            val pushOn by privacy.pushNotificationsEnabled.collectAsState()
            LaunchedEffect(pushOn) { accessCenter.refresh() }

            // Pending installs this device created: poll each order's status
            // while the app runs, so the setup notification and the watch
            // advance without a push or an open install screen.
            val currentFlagshipServer = androidx.compose.runtime.rememberUpdatedState(effectiveFlagshipServer)
            val pendingWatchers = remember {
                com.flagshipserver.app.core.PendingPodWatchers(
                    app = appState,
                    server = { currentFlagshipServer.value },
                    report = { u -> com.flagshipserver.app.companion.ProvisionProgressCenter.report(applicationContext, u) },
                )
            }
            val watchedPods by appState.pods.collectAsState()
            val watcherScope = androidx.compose.runtime.rememberCoroutineScope()
            LaunchedEffect(watchedPods, isForeground, accessPaired) {
                if (isForeground && accessPaired) pendingWatchers.sync(watcherScope) else pendingWatchers.stopAll()
            }
            LaunchedEffect(useLive, isForeground, accessPaired, accessUnlocked) {
                if (isForeground && accessPaired && accessUnlocked) runCatching { pushSwitch.resync() }
            }
            // Approve from watch renews itself while the app is unlocked, never with a prompt.
            LaunchedEffect(isForeground, accessPaired, accessUnlocked) {
                if (!(isForeground && accessPaired && accessUnlocked)) return@LaunchedEffect
                if (!Keystore.hasWatchDelegateKey()) return@LaunchedEffect
                val renewal = com.flagshipserver.app.core.WatchDelegateRenewal(
                    server = effectiveFlagshipServer,
                    username = { appState.currentUser.value },
                    delegatePubHex = { Keystore.watchDelegatePubHex() },
                    saveGrantId = { Keystore.setWatchDelegateGrantId(it) },
                    silentSigner = {
                        if (!com.flagshipserver.app.keystore.SessionIrkAccess.isSessionUnlocked()) null
                        else Keystore.adminSigningKey(FSStrings.get(R.string.allow_your_watch_to_approve_boots))
                    },
                    copies = com.flagshipserver.app.keystore.WatchBootWiring.optIn(
                        effectiveMailbox,
                        com.flagshipserver.app.keystore.SessionIrkAccess(),
                    ) { appState.currentUser.value },
                )
                runCatching { renewal.renewIfDue() }
                    .onFailure { com.flagshipserver.app.core.ErrorLog.caught("watch-renew", it, com.flagshipserver.app.core.NetworkErrorHumanizer.errorCode(it)) }
            }

            // First contact (docs/first-contact.md): Studio's report of the key it read on a VM's
            // console comes through the install's order status; a signed app-name grant goes to its
            // box through that box's own client.
            androidx.compose.runtime.SideEffect {
                com.flagshipserver.app.core.FirstContact.studioSeenSource = { serial ->
                    effectiveFlagshipServer.fetchProvisionStatus(serial)?.serverSeen.orEmpty()
                        .map { com.flagshipserver.app.core.ServerSeen(it.stkPubHex, it.macHex) }
                }
                com.flagshipserver.app.core.WildcardGrants.deliver = deliver@{ domain, issuedAt, sig ->
                    val pod = appState.pods.value.firstOrNull { it.fqdn.equals(domain, ignoreCase = true) } ?: return@deliver false
                    val client = podClients.screens(pod) ?: return@deliver false
                    client.postServerWildcardGrant(issuedAt, sig)
                    true
                }
            }
            // Grant upkeep: a pinned server that answers `granted: false` gets the grant waiting for
            // it, or (on an admin device, only while the session is unlocked) one signed silently.
            val podsForGrants by appState.pods.collectAsState()
            LaunchedEffect(isForeground, accessPaired, accessUnlocked, podsForGrants) {
                if (!(isForeground && accessPaired && accessUnlocked)) return@LaunchedEffect
                val user = appState.currentUser.value?.takeIf { it.isNotEmpty() } ?: return@LaunchedEffect
                val servers = podsForGrants
                    .filter { it.status == com.flagshipserver.app.core.PodInfo.Status.ONLINE && !it.isRevoked && it.fqdn.isNotEmpty() }
                    .mapNotNull { pod -> podClients.screens(pod)?.let { pod.fqdn to it } }
                if (servers.isEmpty()) return@LaunchedEffect
                val upkeep = com.flagshipserver.app.core.WildcardGrantUpkeep(
                    username = user,
                    isAdminDevice = {
                        Keystore.isAdminDevice() ||
                            com.flagshipserver.app.core.AppState.isDemoAccount(appState.activeProfile, appState.pods.value)
                    },
                    silentSigner = {
                        if (!com.flagshipserver.app.keystore.SessionIrkAccess.isSessionUnlocked()) null
                        else Keystore.adminSigningKey(FSStrings.get(R.string.let_server_hold_app_names))
                    },
                )
                runCatching { upkeep.run(servers) }
                    .onFailure { com.flagshipserver.app.core.ErrorLog.caught("wildcard-grant", it, com.flagshipserver.app.core.NetworkErrorHumanizer.errorCode(it)) }
            }

            // MULTI-POD (Fix B) — PodSessionSync. When the current/leader pod
            // changes, point the single active base-URL + token slots at THAT
            // pod's per-pod token (deterministic base URL `https://<fqdn>`).
            // First-activation also runs the legacy-single-token migration so a
            // box paired before the per-pod store attributes its existing token
            // to its pod (idempotent). A pod with no stored token activates with a
            // null token → the BFF 401s → "pair this device", never borrowing
            // another pod's token. Mirror of iOS PodSessionSync.
            val currentPodId by appState.currentPodId.collectAsState()
            val leaderPodId by appState.leaderPodId.collectAsState()
            val pods by appState.pods.collectAsState()
            LaunchedEffect(currentPodId, leaderPodId, pods, useLive) {
                // currentPod prefers an online leader this device has a
                // session for (docs/app-placement.md §1).
                val pod = appState.currentPod
                if (pod != null && pod.fqdn.isNotEmpty()) {
                    sessionStore.migrateSingleTokenToPod(pod.podId)
                    sessionStore.activatePod(pod.podId, "https://${pod.fqdn}")
                }
            }

            // LiveSync — the single app-scope live-update canal. ONE /stream
            // long-poll feeds AppState (pods + Box Request Inbox), collapsing the
            // per-screen Home pollers into one channel. It is wired HERE (at the
            // shell, not a tab) so it spans every screen, and self-gates on
            // paired+unlocked — locking on onStop (which clears isUnlocked) pauses
            // it, matching the iOS .background semantics (foreground-only). Falls
            // back to /pods when /stream is down, so behavior never degrades.
            val liveSync = remember(effectiveMailbox) {
                com.flagshipserver.app.core.LiveSyncCoordinator(
                    app = appState,
                    mailbox = effectiveMailbox,
                    isActiveGate = { appState.isPaired.value && appState.isUnlocked.value && !com.flagshipserver.app.core.UpdateLock.isLocked && !com.flagshipserver.app.core.AccountGone.isGone },
                    makeReconciler = {
                        // Same reconcile path Home uses, incl. the secret-free
                        // SWK/pairing deposit for newly-registered boxes
                        // (idempotent, best-effort, no-op unless owed).
                        val swkStore = com.flagshipserver.app.core.PendingSwkDepositStore.from(appContext)
                        val pairingStore = com.flagshipserver.app.core.PendingPairingDepositStore.from(appContext)
                        val cgkStore = com.flagshipserver.app.core.PendingCgkDepositStore.from(appContext)
                        val holdStore = com.flagshipserver.app.core.MigrationHoldStore.from(appContext)
                        com.flagshipserver.app.core.PendingServerReconciler(
                            app = appState,
                            mailbox = effectiveMailbox,
                            onRegistered = { fqdn, identityPubKeyHex ->
                                val user = appState.currentUser.value
                                if (!user.isNullOrEmpty()) {
                                    com.flagshipserver.app.core.SwkDepositCoordinator
                                        .live(user, effectiveMailbox, swkStore, pairingStore, cgkStore, holdStore)
                                        .depositIfNeeded(fqdn, identityPubKeyHex)
                                }
                            },
                            // Per-cert relay-trust aggregation (maintainer-trust
                            // Layer 3): verify each box's STK-signed box-trust-status
                            // and aggregate the untrusted ones BY failing relay
                            // cert-hash into the red sliver — one line + one override
                            // per DISTINCT authority. A warning + override source; it
                            // never gates `.com` I/O.
                            onDirectory = { pods ->
                                trustCenter.setRelayFailures(
                                    com.flagshipserver.app.core.RelayTrustAggregator.aggregate(pods),
                                )
                            },
                        )
                    },
                )
            }
            val liveSyncPaired by appState.isPaired.collectAsState()
            LaunchedEffect(liveSyncPaired) {
                if (liveSyncPaired) liveSync.start(this) else liveSync.stop()
            }
            com.flagshipserver.app.companion.CompanionSurfaces(appState, effectiveMailbox) { foreground.value }

            val sizeClass = calculateWindowSizeClass(this)

            // Appearance override (Settings → Appearance). AUTO follows the
            // system; LIGHT/DARK force the palette app-wide.
            val themeMode by privacy.themeMode.collectAsState()
            val useDark = when (themeMode) {
                ThemeMode.AUTO -> isSystemInDarkTheme()
                ThemeMode.LIGHT -> false
                ThemeMode.DARK -> true
            }
            // Status and navigation bar icons follow the APP's theme, not the
            // system's: a forced Light theme on a dark phone needs dark icons.
            LaunchedEffect(useDark) {
                val clear = android.graphics.Color.TRANSPARENT
                val style = if (useDark) {
                    androidx.activity.SystemBarStyle.dark(clear)
                } else {
                    androidx.activity.SystemBarStyle.light(clear, clear)
                }
                this@MainActivity.enableEdgeToEdge(statusBarStyle = style, navigationBarStyle = style)
            }

            // With the app lock on, Recents shows no snapshot of the account
            // (the lock screen only arrives after the app is already gone).
            val lockOn by privacy.requireBiometricAtLaunch.collectAsState()
            // Android 10 to 12 have no such switch: FLAG_SECURE while the lock is on keeps the
            // account out of Recents there (and also blocks screenshots of the app).
            DisposableEffect(lockOn) {
                if (AndroidVersionPolicy.hasRecentsScreenshotControl(Build.VERSION.SDK_INT)) {
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) setRecentsScreenshotEnabled(!lockOn)
                    onDispose { }
                } else if (lockOn && !com.flagshipserver.app.core.Variant.allowScreenCapture) {
                    val holder = Any()
                    WindowSecurity.hold(this@MainActivity, holder)
                    onDispose { WindowSecurity.release(this@MainActivity, holder) }
                } else {
                    onDispose { }
                }
            }

            FlagshipTheme(darkTheme = useDark) {
                CompositionLocalProvider(
                    LocalAppState provides appState,
                    LocalScreensClient provides effectiveScreens,
                    LocalBuildClient provides effectiveBuild,
                    LocalFlagshipServerClient provides effectiveFlagshipServer,
                    LocalQrRelayClient provides effectiveRelay,
                    LocalSecretMailboxClient provides effectiveMailbox,
                    LocalServerTransferClient provides effectiveTransfer,
                    com.flagshipserver.app.core.LocalNameDibsClient provides effectiveNameDibs,
                    com.flagshipserver.app.core.LocalVoiciNameClient provides effectiveVoiciName,
                    com.flagshipserver.app.core.LocalDirectNamesClient provides effectiveDirectNames,
                    com.flagshipserver.app.ui.screens.LocalVoiciCenter provides voiciCenter,
                    com.flagshipserver.app.ui.screens.LocalVoiciSignInFlows provides voiciSignInFlows,
                    LocalSessionStore provides sessionStore,
                    com.flagshipserver.app.core.LocalPodClients provides podClients,
                    com.flagshipserver.app.viewmodels.LocalServerShares provides (if (useLive) liveShares else mocks?.shares),
                    com.flagshipserver.app.viewmodels.LocalOrgs provides (mocks?.orgs ?: liveOrgs),
                    LocalToastCenter provides toasts,
                    LocalActiveOperationsCenter provides operations,
                    LocalTrustCenter provides trustCenter,
                    LocalDeepLinker provides deepLinker,
                    com.flagshipserver.app.core.LocalAccessRequestCenter provides
                        (if (useLive) accessCenter else smokeAccessCenter),
                    com.flagshipserver.app.core.LocalChatRequestCenter provides chatCenter,
                    com.flagshipserver.app.core.LocalBrowserGrantCenter provides browserGrantCenter,
                    LocalPrivacySettings provides privacy,
                    com.flagshipserver.app.core.LocalPushNotificationsSwitch provides pushSwitch,
                    // Real IRK signer for env changes (was the 128-zero
                    // placeholder, which the daemon always rejected).
                    LocalVibeCodeEnvelopeSigner provides { change ->
                        val bytes = change.canonicalBytes()
                        HexUtil.encode(
                            Keystore.deriveIRK(FSStrings.get(R.string.sign_service_configuration)).sign(bytes),
                        )
                    },
                ) {
                    Surface(color = FS.colors.bg, modifier = Modifier.fillMaxSize()) {
                        AppRoot(
                            widthSizeClass = mapWidth(sizeClass.widthSizeClass),
                            initialTab = smokeInitialTab,
                        )
                    }
                }
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handleIntent(intent)
    }

    private var registeredNetworkCallback: android.net.ConnectivityManager.NetworkCallback? = null

    /** Picks the push service (UnifiedPush distributor, else FCM) and registers its token when it changed. */
    private var resolvePushTransport: (() -> Unit)? = null

    override fun onDestroy() {
        super.onDestroy()
        com.flagshipserver.app.core.PendingBackupSave.launcher = null
        registeredNetworkCallback?.let { cb ->
            runCatching { getSystemService(android.net.ConnectivityManager::class.java)?.unregisterNetworkCallback(cb) }
        }
        registeredNetworkCallback = null
        PushHolder.registrar = null
        SecretRequestBridge.onSecretRequest = null
        BiometricAuthority.clearIf(biometric)
    }

    /** C12 — re-arm the lock-screen gate when the activity moves to
     *  background. onPause fires on transient interruptions (e.g. a
     *  pull-down notification center) which we DON'T want to lock on;
     *  onStop fires only when the activity is genuinely backgrounded.
     *  Tradeoff: locking on onPause is "more secure" but disruptive;
     *  locking on onStop matches the iOS .background semantics. */
    override fun onStart() {
        super.onStart()
        foreground.value = true
        // A page owner's ring-back rings until the app is opened (its ring shows again in the conversation).
        com.flagshipserver.app.calls.VoiciRingCenter.stopRinging()
        com.flagshipserver.app.core.SecurityNoticeCenter.shared?.onForeground()
        com.flagshipserver.app.core.AbuseNoticeCenter.shared?.let { c -> lifecycleScope.launch { runCatching { c.refresh() } } }
        // The voucher trickle: a foreground tick (never prompts; without the UMK it waits for the next unlock).
        com.flagshipserver.app.core.payments.LivePlayBilling.front = java.lang.ref.WeakReference(this)
        com.flagshipserver.app.core.payments.PaymentsCenter.shared?.let { c ->
            lifecycleScope.launch {
                runCatching { c.refresh(); c.tick() }
                // Each org this phone administers pays the same way, from the org's own wallet.
                runCatching { com.flagshipserver.app.viewmodels.OrgPlanCenters.tickAll() }
                // Store purchases paid but not yet in the wallet (an app killed mid-purchase) finish here.
                runCatching { com.flagshipserver.app.core.payments.VoucherShop.shared?.resume() }
            }
        }
        com.flagshipserver.app.keystore.ServingRenewal.appOpened()
        // Back from installing a UnifiedPush app (Settings, "Keep Google out of your notifications"): switch to it now.
        val pushStore = com.flagshipserver.app.push.PushTransportStore.from(this)
        if (pushStore.transport != com.flagshipserver.app.push.PushTransport.UNIFIEDPUSH &&
            com.flagshipserver.app.push.UnifiedPushTransport.distributors(this).isNotEmpty()
        ) resolvePushTransport?.invoke()
        com.flagshipserver.app.phoneroute.PhoneRouteController.appForeground()
        // voi.ci reply notices are checked on foreground only (no push, no background polling).
        com.flagshipserver.app.core.voici.VoiciCenter.shared?.let { c -> c.scope.launch { runCatching { c.checkReplies() } } }
        // The visible activity owns the biometric prompt (another instance's
        // onDestroy must never leave key use without one).
        if (::biometric.isInitialized) BiometricAuthority.set(biometric)
    }

    /** Android 10+ lets only the focused app read the clipboard: a copied secret's pending clear
     *  (kept on disk across process death) is settled whenever the window gains focus. */
    override fun onWindowFocusChanged(hasFocus: Boolean) {
        super.onWindowFocusChanged(hasFocus)
        // A call that rang while Flagship was locked: the app is in front again, join it if the keys are open now.
        if (hasFocus) com.flagshipserver.app.calls.VoiciCallCenter.onUnlocked()
        com.flagshipserver.app.core.SensitiveClipboard.appHasFocus = hasFocus
        if (hasFocus) runCatching { com.flagshipserver.app.core.SensitiveClipboard.settle(applicationContext) }
    }

    override fun onStop() {
        super.onStop()
        foreground.value = false
        com.flagshipserver.app.phoneroute.PhoneRouteController.appBackground()
        if (::appState.isInitialized) {
            appState.relockForBackground()
        }
    }

    /** Parse incoming launch intents (the https://flagshipserver.com
     *  App Links, incl. `/app/<…>`, and older builds' `flagship://…`). Push
     *  notifications surface their deepLink via the same path. The
     *  actual URI→DeepLink translation lives in core.AppLink so it
     *  can be unit-tested without an activity. */
    private fun handleIntent(intent: Intent) {
        // A page owner rang this account back and the person tapped Answer: dial out, and show Social's call panel.
        if (com.flagshipserver.app.calls.VoiciRingCenter.answer(this, intent)) {
            deepLinker.enqueue(com.flagshipserver.app.core.DeepLink.Messages())
            return
        }
        val uri = intent.data ?: return
        val link = com.flagshipserver.app.core.AppLink.resolve(uri) ?: return
        deepLinker.enqueue(link)
    }

    private fun mapWidth(w: MaterialWindowWidthSizeClass): WindowWidthSizeClass = when (w) {
        MaterialWindowWidthSizeClass.Expanded -> WindowWidthSizeClass.EXPANDED
        MaterialWindowWidthSizeClass.Medium -> WindowWidthSizeClass.MEDIUM
        else -> WindowWidthSizeClass.COMPACT
    }
}

@Composable
private fun AppRoot(
    widthSizeClass: WindowWidthSizeClass,
    /** GYM smoke-mode (§10 Phase-5) — opens the shell on this tab on first paint
     *  when set (the `flagship.smokeTab` selector). Null ⇒ Home, the production
     *  default. */
    initialTab: com.flagshipserver.app.core.RootDestination? = null,
) {
    val app = LocalAppState.current
    val isPaired by app.isPaired.collectAsState()
    val isUnlocked by app.isUnlocked.collectAsState()
    val toasts = LocalToastCenter.current
    val toastQueue by toasts.queue.collectAsState()
    val operations = LocalActiveOperationsCenter.current
    val pods by app.pods.collectAsState()

    val voiciIntroFor by app.pendingVoiciIntro.collectAsState()

    // Security notices (docs/security-notices.md): the banner above the content,
    // and the full-screen lock for a verified update-required notice. While the
    // person steps aside to unlock the account (to back up its key), the lock
    // hides until the app is unlocked again.
    val noticeCenter = com.flagshipserver.app.core.SecurityNoticeCenter.shared
    val noticeOutcome by remember(noticeCenter) {
        noticeCenter?.outcome ?: kotlinx.coroutines.flow.MutableStateFlow<com.flagshipserver.app.core.NoticeOutcome>(
            com.flagshipserver.app.core.NoticeOutcome.nothing,
        )
    }.collectAsState()
    val updateLock = noticeOutcome as? com.flagshipserver.app.core.NoticeOutcome.Lock
    var stepAsideToUnlock by remember { mutableStateOf(false) }
    LaunchedEffect(isUnlocked, isPaired, updateLock) {
        if (isUnlocked || !isPaired || updateLock == null) stepAsideToUnlock = false
    }
    val showUpdateLock = updateLock != null && !stepAsideToUnlock

    // docs/account-gone.md: .com says this device's own account no longer exists.
    val goneName by com.flagshipserver.app.core.AccountGone.gone.collectAsState()
    // An unlock found the sealed account key unreadable (the screen lock was removed): the same
    // full-screen treatment, leading to the account's recovery (AccountKeyLostScreen).
    val keyLost by com.flagshipserver.app.keystore.SeedVault.lost.collectAsState()
    val goneReason by com.flagshipserver.app.core.AccountGone.reason.collectAsState()
    val deviceRemoved = goneName != null && goneReason == com.flagshipserver.app.core.AccountGone.Reason.DEVICE_REMOVED
    // A removed device's keys are already erased, so it shows over the lock screen too (nothing is left to unlock).
    // A renamed account gets the same answer as a deleted one: ask first (core/AccountRenamed.kt); the screen waits.
    val renameChecking by com.flagshipserver.app.core.LiveAccountRenamed.checking.collectAsState()
    val renameSessions = LocalSessionStore.current
    LaunchedEffect(goneName, isUnlocked, deviceRemoved) {
        val name = goneName ?: return@LaunchedEffect
        if (!isUnlocked || deviceRemoved) return@LaunchedEffect
        com.flagshipserver.app.core.LiveAccountRenamed.checking.value = true
        val moved = runCatching {
            com.flagshipserver.app.core.LiveAccountRenamed.follow(name, app, com.flagshipserver.app.AppRuntime.okHttp(), renameSessions)
        }.getOrDefault(false)
        if (moved) com.flagshipserver.app.core.AccountGone.clear()
        com.flagshipserver.app.core.LiveAccountRenamed.checking.value = false
    }
    val showAccountGone = (goneName != null || keyLost) && isPaired && (isUnlocked || deviceRemoved) && !(renameChecking && !deviceRemoved && !keyLost)
    val suspendedShowing = com.flagshipserver.app.ui.components.abuseSuspendedShowing()

    // Keep the global operations sliver's deploy feeder in sync with the pod
    // list (mirror of iOS ContentView's syncDeployOperations on every pod
    // change). Cleared to empty while unpaired so a sign-out drops the sliver.
    LaunchedEffect(pods, isPaired) {
        operations.syncDeployOperations(if (isPaired) pods else emptyList())
    }

    // Trust-the-session model (mirror of iOS ContentView clearing the UMK cache
    // on isUnlocked/isPaired -> false): the biometric freshness latch lives only
    // while the app is unlocked + paired. The instant it re-locks (background
    // relock / explicit lock) or signs out, drop the latch so the next session
    // re-authenticates once — the biometric still gates each session, it just no
    // longer fires again mid-session (which is what stopped the random Face ID /
    // fingerprint prompts the periodic deposit refresh used to trigger).
    LaunchedEffect(isUnlocked, isPaired) {
        if (!isUnlocked || !isPaired) BiometricAuthority.current()?.invalidate()
    }

    // Slice B — AUTO-PAIR. On unlock (with pods loaded), silently provision this
    // device's per-box BFF session token for every ONLINE pod that lacks one,
    // behind ONE biometric (the coordinator derives the owner IRK once + reuses
    // it, and no-ops without a prompt when nothing is pending). A per-pod failure
    // retries on the next unlock. Removes the manual "Pair this device" step;
    // pairing-for-use is not sensitive, so it's admin-independent.
    val sessionStore = LocalSessionStore.current
    val server = LocalFlagshipServerClient.current
    LaunchedEffect(isPaired, isUnlocked, pods) {
        if (!isPaired || !isUnlocked) return@LaunchedEffect
        val onlinePods = pods.filter {
            it.status == com.flagshipserver.app.core.PodInfo.Status.ONLINE && it.fqdn.isNotEmpty()
        }
        if (onlinePods.isEmpty()) return@LaunchedEffect
        val username = app.currentUser.value ?: return@LaunchedEffect
        val demoPods = onlinePods.filter { it.demoServer != null }
        for (pod in demoPods) {
            runCatching {
                com.flagshipserver.app.core.DemoSessionPairer.ensurePaired(
                    username = username,
                    server = pod.demoServer!!,
                    client = server,
                    store = sessionStore,
                )
            }
        }
        val realPods = onlinePods.filter { it.demoServer == null }
        com.flagshipserver.app.viewmodels.PodAutoPairCoordinator(store = sessionStore)
            .pairAll(realPods) { reason -> Keystore.deriveIRK(reason) }
    }

    // Edge-to-edge (targetSdk 35 forces it): pad the status bar + landscape
    // side bars ONCE here so the slivers, shell, onboarding, and overlays all
    // clear them. The padding CONSUMES those insets, so inner Scaffolds don't
    // double-pad; the bottom is deliberately left to NavigationBar/Rail, which
    // pad their own systemBars insets.
    Box(
        Modifier
            .fillMaxSize()
            .windowInsetsPadding(
                WindowInsets.systemBars.only(WindowInsetsSides.Top + WindowInsetsSides.Horizontal),
            ),
    ) {
        // Sheets, dialogs and menus (their own windows) draw nothing while locked.
        androidx.compose.runtime.CompositionLocalProvider(
            com.flagshipserver.app.ui.components.LocalAppLocked provides ((isPaired && !isUnlocked) || showUpdateLock || showAccountGone),
        ) {
        // Under the update lock nothing behind it is reachable by TalkBack or a test.
        Box(
            Modifier
                .fillMaxSize()
                .then(if (showUpdateLock || showAccountGone) Modifier.clearAndSetSemantics { } else Modifier),
        ) {
        if (isPaired) {
            // The teal sliver sits ABOVE the shell in a Column so revealing it
            // physically pushes the whole shell down (it animates its own
            // height), exactly like WhatsApp's active-call bar.
            Column(Modifier.fillMaxSize()) {
                com.flagshipserver.app.ui.components.NoticeBanner(noticeCenter)
                com.flagshipserver.app.ui.components.AbuseSuspendedBanner()
                // The trust sliver sits ABOVE the operations sliver: a degraded
                // maintainer-trust state is higher priority than any running
                // operation, and both push the shell down from the top.
                GlobalTrustBar()
                GlobalOperationsBar()
                // The security sliver (SEC N14): one row per issue, and the answer to a waiting publisher key.
                com.flagshipserver.app.ui.components.SecuritySliverBar()
                // Android 10 to 12: this phone no longer gets security updates (calm, can be snoozed).
                com.flagshipserver.app.ui.components.OutdatedAndroidSliver()
                // The account key changed on another device: this one opens it at the next unlock.
                com.flagshipserver.app.ui.screens.AccountKeyBanner()
                RootShell(widthSizeClass = widthSizeClass, initialTab = initialTab)
            }
        } else {
            Column(Modifier.fillMaxSize()) {
                com.flagshipserver.app.ui.components.NoticeBanner(noticeCenter)
                com.flagshipserver.app.ui.components.OutdatedAndroidSliver()
                Box(Modifier.weight(1f)) {
                    OnboardingFlow(onFinished = { /* AppState.completeOnboarding flips isPaired */ })
                }
            }
        }
        // The one-time voi.ci intro (VoiciIntro): a created account, the one step after creating it, once per device,
        // and only on a device that can publish the page (it waits for the page state; never shown otherwise).
        voiciIntroFor?.let { username ->
            val ctx = androidx.compose.ui.platform.LocalContext.current
            val introStore = remember { com.flagshipserver.app.core.voici.VoiciIntroStore(ctx) }
            val deepLinker = LocalDeepLinker.current
            val voici = com.flagshipserver.app.ui.screens.LocalVoiciCenter.current
            val canPublish = voici?.page?.collectAsState()?.value?.canPublish == true
            LaunchedEffect(voici) { voici?.start() }
            val show = remember(username, isPaired, canPublish) {
                isPaired && com.flagshipserver.app.core.voici.VoiciIntro.shouldShow(
                    com.flagshipserver.app.core.voici.VoiciIntro.Path.Created, username, introStore.shown(username), canPublish,
                )
            }
            if (show) {
                LaunchedEffect(username) { introStore.markShown(username) }
                com.flagshipserver.app.ui.screens.VoiciIntroSheet(
                    username = username,
                    loadPromo = {
                        if (com.flagshipserver.app.core.Variant.usesMockClients) null else com.flagshipserver.app.core.voici.VoiciIntro.fetchPromo()
                    },
                    onTurnOn = {
                        app.clearVoiciIntro()
                        com.flagshipserver.app.ui.screens.SocialSection.current.value = com.flagshipserver.app.ui.screens.SocialSection.PROFILE
                        com.flagshipserver.app.ui.screens.SocialSection.goPublic.value = true
                        deepLinker.enqueue(com.flagshipserver.app.core.DeepLink.PageEditor)
                    },
                    onNo = { app.clearVoiciIntro() },
                )
            } else if (isPaired && introStore.shown(username)) {
                LaunchedEffect(username) { app.clearVoiciIntro() }
            }
        }
        }
        }
        // C12 — lock overlay above EVERYTHING whenever the in-memory
        // unlock latch is false. Conditional on isPaired so the Welcome
        // flow isn't gated (passkey auth is the gate on Welcome).
        //
        // The latch is false in two cases: (a) the user requires
        // biometric-at-launch and relockForBackground() re-armed it, or
        // (b) the user explicitly tapped Lock (AppState.lock()), which
        // re-gates regardless of the launch preference. Gating on the
        // latch ALONE (not also requireGate) is what lets an explicit
        // Lock work even when auto-lock is off — the latch starts `true`
        // when the preference is off, so nothing else flips it spuriously.
        // Internet-access requests (§3a): one dialog per request, never over
        // the lock screen. "View access list" opens the app's list on its box.
        val accessCenter = com.flagshipserver.app.core.LocalAccessRequestCenter.current
        val deepLinker = LocalDeepLinker.current
        if (isPaired && isUnlocked && !showUpdateLock && !showAccountGone && accessCenter != null) {
            com.flagshipserver.app.ui.screens.AccessRequestDialogHost(accessCenter) { alert ->
                deepLinker.enqueue(
                    DeepLink.AccessList(alert.request.serviceId, draft = alert.isDraft, podId = alert.box.podId),
                )
            }
        }
        val chatCenter = com.flagshipserver.app.core.LocalChatRequestCenter.current
        if (isPaired && isUnlocked && !showUpdateLock && !showAccountGone && chatCenter != null) {
            com.flagshipserver.app.ui.screens.ChatRequestDialogHost(chatCenter)
        }
        val browserGrantCenter = com.flagshipserver.app.core.LocalBrowserGrantCenter.current
        if (isPaired && isUnlocked && !showUpdateLock && !showAccountGone && browserGrantCenter != null) {
            com.flagshipserver.app.ui.screens.BrowserGrantDialogHost(browserGrantCenter)
        }
        // A recovery record from before `.com` checked its passkey: set it up again, offered once per account.
        if (isPaired && isUnlocked && !showUpdateLock && !showAccountGone) {
            com.flagshipserver.app.ui.screens.RecoveryUpdateHost()
        }
        // The authenticator code a cloud-recovery download asks for (also while signing in on a new device).
        if (!showUpdateLock) {
            com.flagshipserver.app.ui.screens.RecoveryCodePromptHost()
        }
        // The watch's Approve reached a session without its biometric yet.
        if (isPaired && isUnlocked && !showUpdateLock && !showAccountGone) {
            com.flagshipserver.app.ui.shell.WatchWaitingDialog()
        }
        if (isPaired && !isUnlocked && !showUpdateLock) {
            com.flagshipserver.app.ui.shell.BiometricLockScreen()
        }
        // docs/abuse-handling.md §5: every device of a suspended account; "Continue to my data" leaves a banner.
        if (isPaired && isUnlocked && !showUpdateLock && !showAccountGone && suspendedShowing) {
            com.flagshipserver.app.ui.components.AbuseSuspendedScreen()
        }
        val finishingName by com.flagshipserver.app.core.AccountNameChoice.finishing.collectAsState()
        if (isPaired && finishingName) com.flagshipserver.app.ui.screens.NameChoiceFinishingScreen()
        if (showAccountGone && !showUpdateLock) {
            val gone = goneName
            if (gone != null && deviceRemoved) com.flagshipserver.app.ui.shell.DeviceRemovedScreen(gone)
            else if (gone != null) com.flagshipserver.app.ui.shell.AccountGoneScreen(gone)
            else com.flagshipserver.app.ui.shell.AccountKeyLostScreen()
        }
        if (showUpdateLock && updateLock != null) {
            com.flagshipserver.app.ui.shell.UpdateLockScreen(
                notice = updateLock.notice,
                unlocked = isPaired && isUnlocked,
                onNeedUnlock = { stepAsideToUnlock = true },
            )
        }
        Toaster(queue = toastQueue, onDismiss = { toasts.dismiss(it) })
    }
}
