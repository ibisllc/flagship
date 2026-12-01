// Home tab: account-wide overview + drill-down into individual servers.
// Each NavHost is per-tab so the bottom-bar selection doesn't blow away
// the back-stack of the other tabs (matches iOS's per-tab
// NavigationStack(path:) behavior).

package com.flagshipserver.app.ui.shell.tabs

import com.flagshipserver.app.core.FSStrings
import androidx.compose.ui.res.stringResource
import com.flagshipserver.app.R
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.rememberNavController
import com.flagshipserver.app.core.AddServerGate
import com.flagshipserver.app.core.DeepLink
import com.flagshipserver.app.core.LocalAppState
import com.flagshipserver.app.core.LocalDeepLinker
import com.flagshipserver.app.core.LocalFlagshipServerClient
import com.flagshipserver.app.core.LocalScreensClient
import com.flagshipserver.app.core.LocalSecretMailboxClient
import com.flagshipserver.app.core.LocalToastCenter
import com.flagshipserver.app.core.BootApprovalWatcher
import com.flagshipserver.app.core.BoxRequest
import com.flagshipserver.app.core.SecretPurpose
import com.flagshipserver.app.core.PendingServerReconciler
import com.flagshipserver.app.core.PendingSwkDepositStore
import com.flagshipserver.app.core.PendingPairingDepositStore
import com.flagshipserver.app.core.SwkDepositCoordinator
import com.flagshipserver.app.core.decommissionServer
import com.flagshipserver.app.core.deleteServer
import com.flagshipserver.app.core.LocalServerTransferClient
import com.flagshipserver.app.core.RecoveryBannerStore
import com.flagshipserver.app.ui.screens.AddServerAdminOnlyScreen
import com.flagshipserver.app.ui.screens.DemoInstallProgressScreen
import com.flagshipserver.app.ui.screens.HomeScreen
import com.flagshipserver.app.ui.screens.PendingServerScreen
import com.flagshipserver.app.ui.screens.ServerDetailScreen
import com.flagshipserver.app.ui.screens.ShareAcceptScreen
import com.flagshipserver.app.ui.screens.SharedServerScreen
import com.flagshipserver.app.ui.screens.SharedWithMeSection
import com.flagshipserver.app.ui.screens.CreateServerScreen
import com.flagshipserver.app.ui.screens.InstallProgressScreen
import com.flagshipserver.app.ui.screens.TransferAcquirerScreen
import com.flagshipserver.app.viewmodels.HomeViewModel
import com.flagshipserver.app.viewmodels.TransferAcquirerViewModel
import androidx.navigation.NavType
import androidx.navigation.navArgument
import kotlinx.coroutines.launch
import java.net.URLEncoder
import java.net.URLDecoder

@Composable
fun HomeTab() {
    val nav = rememberNavController()
    val app = LocalAppState.current
    val client = LocalScreensClient.current
    val server = LocalFlagshipServerClient.current
    val toasts = LocalToastCenter.current
    val pods by app.pods.collectAsState()
    val orderedPods by app.orderedPods.collectAsState()
    val currentUser by app.currentUser.collectAsState()
    val currentPodId by app.currentPodId.collectAsState()
    val scope = rememberCoroutineScope()
    val orderSaver = com.flagshipserver.app.core.rememberServerOrderSaver()
    // Run a reorder: UNDISPATCHED so the new order is on screen in the same
    // frame the drag ends (the saver sets it before it first suspends).
    val saveOrder: (suspend () -> com.flagshipserver.app.core.ServerOrderSaver.Outcome) -> Unit = { block ->
        scope.launch(start = kotlinx.coroutines.CoroutineStart.UNDISPATCHED) {
            when (val outcome = block()) {
                is com.flagshipserver.app.core.ServerOrderSaver.Outcome.Failed -> toasts.warning(outcome.message)
                com.flagshipserver.app.core.ServerOrderSaver.Outcome.Superseded ->
                    toasts.info(FSStrings.get(R.string.another_device_changed_the_order_showing))
                else -> {}
            }
        }
    }
    val vm = remember(client) { HomeViewModel(client) }
    val mailbox = LocalSecretMailboxClient.current
    // #56 — reconcile the server list against ONE unauthenticated `/pods`
    // fetch (registered servers + active orders). Surfaces in-flight orders
    // (the never-ported "home2" fix) and ages out dead pending ghosts. A pure
    // read — NO biometric prompt; Face ID stays only on mutations.
    val reconcilerContext = LocalContext.current
    val reconciler = remember(mailbox) {
        // Secret-free recipe: deposit the SWK + the secret-free PAIRING order once
        // a box registered without them embedded. The coordinator no-ops unless a
        // deposit is owed (idempotent via the two stores), so this is safe on
        // every reconcile.
        val swkStore = PendingSwkDepositStore.from(reconcilerContext)
        val pairingStore = PendingPairingDepositStore.from(reconcilerContext)
        // Per-service leadership (Phase 6): the per-cloud CGK is NEVER embedded in
        // the recipe, so it is always deposited post-registration (on the same
        // biometric pass as the SWK). Idempotent via the store.
        val cgkStore = com.flagshipserver.app.core.PendingCgkDepositStore.from(reconcilerContext)
        val holdStore = com.flagshipserver.app.core.MigrationHoldStore.from(reconcilerContext)
        PendingServerReconciler(
            app = app,
            mailbox = mailbox,
            onRegistered = { fqdn, identityPubKeyHex ->
                val user = app.currentUser.value
                if (!user.isNullOrEmpty()) {
                    SwkDepositCoordinator.live(user, mailbox, swkStore, pairingStore, cgkStore, holdStore)
                        .depositIfNeeded(fqdn, identityPubKeyHex)
                }
            },
        )
    }
    // Account-level "what is each box asking me to approve?" poller. Populates
    // app.boxRequestInbox (the unified Box Request Inbox, docs/box-request-inbox.md)
    // so the list / detail / checklist read a per-server waiting state from ONE
    // fetch (no N pollers).
    val approvalWatcher = remember(mailbox) {
        BootApprovalWatcher(
            app = app,
            // DIRECTORY-DRIVEN, no biometric: build the unified inbox from the
            // cheap `pendingRequests` digest straight off the unauthenticated
            // `/pods` directory. (The old path derived the IRK to read the
            // mailbox, firing Face ID on a timer.) Best-effort: a blip returns the
            // prior inbox. Unknown/future purposes a not-yet-updated client can't
            // satisfy are dropped here, so the inbox only holds actionable rows.
            pollAwaiting = pollAwaiting@{
                val prior = app.boxRequestInbox.value
                val user = app.currentUser.value
                if (user.isNullOrEmpty()) return@pollAwaiting prior
                val dir = runCatching { mailbox.fetchPods(user) }.getOrElse { return@pollAwaiting prior }
                val inbox = mutableMapOf<String, List<BoxRequest>>()
                for (pod in dir.pods) {
                    val reqs = pod.pendingRequests.mapNotNull { r ->
                        val purpose = SecretPurpose.fromWire(r.type) ?: return@mapNotNull null
                        BoxRequest(
                            nonceHex = r.id,
                            serverDomain = pod.serverDomain,
                            type = purpose,
                            issuedAt = r.issuedAt,
                            expiresAt = r.expiresAt,
                        )
                    }
                    if (reqs.isNotEmpty()) inbox[pod.serverDomain.lowercase()] = reqs
                }
                inbox
            },
        )
    }
    // Direct (box-read) per-service leadership — `GET /api/leads` over the SAME
    // box-pinned pipe, preferred over the `.com` `/pods` relay when a box is
    // reachable. Best-effort + on-demand (the appearance reconcile + pull-to-
    // refresh, NOT a new always-on poller); the Live client rides
    // HttpClientFactory.build() (box cert-fingerprint pinning) under the hood.
    val leads = remember { com.flagshipserver.app.api.LiveLeadsClient() }
    // PREFER a live box-direct leadership read over the relay value the relay
    // reconcile just applied. For each ONLINE box, fetch `GET /api/leads`; the
    // FIRST box that answers gives a GLOBAL (slug → leaderFqdn) view of the whole
    // account, so one successful read covers every pod. Invert it into the per-pod
    // ("fqdn → slugs") model the badge renders and apply it, overriding the relay
    // value for matched pods. Any failure / 404 / gossip-off yields null and the
    // relay value stands — never a regression. Mirror of iOS HomeTab.preferDirectLeads.
    val preferDirectLeads: suspend () -> Unit = preferDirectLeads@{
        val current = app.pods.value
        val onlineFqdns = current
            .filter { it.status == com.flagshipserver.app.core.PodInfo.Status.ONLINE }
            .map { it.fqdn }
        if (onlineFqdns.isEmpty()) return@preferDirectLeads
        val knownFqdns = current.map { it.fqdn }
        for (fqdn in onlineFqdns) {
            val map = leads.fetchLeads(fqdn) ?: continue
            // A successful read is a complete account-wide view — invert + apply
            // and we're done (no need to poll the other boxes this pass).
            app.applyDirectLeads(
                com.flagshipserver.app.api.DirectLeadsInversion.invert(map.leads, knownFqdns),
            )
            return@preferDirectLeads
        }
    }
    val boxInbox by app.boxRequestInbox.collectAsState()
    val awaitingApproval = app.serversAwaiting(SecretPurpose.UNLOCK_KEY)
    val awaitingEntitlement = app.serversAwaiting(SecretPurpose.ENTITLEMENT)
    val ctx = LocalContext.current
    // Persistent dismiss for the post-creation backup-reminder banner
    // (mirror of webapp's flagship.recovery.banner.dismissed.v1). The
    // StateFlow is collected below so toggling `setDismissed(true)`
    // from "Not now" recomposes Home and the banner disappears.
    val recoveryBannerStore = remember { RecoveryBannerStore.fromContext(ctx) }
    val pageWelcomeStore = remember { com.flagshipserver.app.core.PageWelcomeCardStore.fromContext(ctx) }
    // Name dibs notice — shown while the window is open, until dismissed on
    // this device (a UI preference, so plain SharedPreferences).
    val nameDibsClient = com.flagshipserver.app.core.LocalNameDibsClient.current
    var dibsWindow by remember { mutableStateOf<com.flagshipserver.app.api.DibsWindow?>(null) }
    val dibsPrefs = remember { ctx.getSharedPreferences("flagship.ui", android.content.Context.MODE_PRIVATE) }
    var dibsDismissed by remember {
        mutableStateOf(dibsPrefs.getBoolean(com.flagshipserver.app.viewmodels.NameDibsViewModel.BANNER_DISMISS_KEY, false))
    }
    LaunchedEffect(nameDibsClient) { dibsWindow = runCatching { nameDibsClient.window() }.getOrNull() }

    LaunchedEffect(currentPodId, vm) { vm.load() }

    // The pod-list reconcile + the account-level "which boxes are waiting for
    // approval?" feed now ride the app-scope LiveSync canal (the `/stream`
    // long-poll feeds BOTH app.pods — via the reconciler — and
    // app.boxRequestInbox). So HomeTab no longer runs its own one-shot
    // reconcile on user-change NOR the standalone 5s approval poll — those would
    // be redundant second polls of the same data. One immediate reconcile on
    // sign-in keeps the first paint fresh even before LiveSync's first tick
    // lands; the `reconciler`/`approvalWatcher` objects stay for pull-to-refresh
    // (`onRefresh` below forces one immediate directory read).
    LaunchedEffect(currentUser) {
        reconciler.reconcile()
        // Prefer a live box-direct leadership read over the relay value the
        // reconcile applied — best-effort, on-demand (no new poller).
        preferDirectLeads()
    }

    // Refresh cloud-recovery enrolment state AND E7 account-reset
    // detection when the tab first appears AND whenever a pod
    // transitions to online. Mirrors iOS HomeTab.refreshRecoveryStatus.
    // Silent on failure — we'd rather under-nudge / under-warn than
    // flash a banner on a transient network blip.
    val hasOnlinePod = pods.any { it.status == com.flagshipserver.app.core.PodInfo.Status.ONLINE }
    LaunchedEffect(hasOnlinePod, currentUser) {
        val u = currentUser
        if (!u.isNullOrEmpty()) {
            runCatching { server.hasCloudRecovery(u) }
                .onSuccess { app.setHasCloudRecovery(it) }
        }
    }

    // Consume any deep link the shell already steered at this tab.
    val deepLinker = LocalDeepLinker.current
    val pending by deepLinker.pending.collectAsState()
    LaunchedEffect(pending, pods) {
        when (val link = pending) {
            is DeepLink.ServerDetail -> {
                deepLinker.consume()
                nav.navigate("server-detail/${link.podId}")
            }
            is DeepLink.InstallProgress -> {
                deepLinker.consume()
                val serial = link.serial
                val pod = if (serial != null) {
                    pods.firstOrNull { it.pendingAuthCodeSerial == serial }
                } else {
                    pods.singleOrNull { it.status == com.flagshipserver.app.core.PodInfo.Status.PENDING }
                }
                when {
                    pod != null -> nav.navigate("server-detail/${pod.podId}")
                    serial != null -> nav.navigate("install-progress/$serial")
                    else -> nav.popBackStack("home-root", inclusive = false)
                }
            }
            DeepLink.CreateServer -> {
                deepLinker.consume()
                nav.navigate("create-server")
            }
            is DeepLink.BuilderPair -> {
                deepLinker.consume()
                nav.navigate("create-server?builder=${URLEncoder.encode(link.rawLink, "UTF-8")}")
            }
            is DeepLink.ShareOffer -> {
                deepLinker.consume()
                nav.navigate("share-accept?s=${link.shareId}&k=${link.secretHex}")
            }
            is DeepLink.TransferOffer -> {
                // Slice C — a `/transfer?o=…` take-over link. Open the acquirer
                // flow with the giver's offer JSON pre-ingested (the VM verifies
                // the signature + expiry before the claim biometric).
                deepLinker.consume()
                val enc = URLEncoder.encode(link.offerJson, "UTF-8")
                nav.navigate("transfer-acquirer?offer=$enc")
            }
            else -> { /* not for this tab */ }
        }
    }

    NavHost(navController = nav, startDestination = "home-root",
        enterTransition = com.flagshipserver.app.ui.theme.FSMotion.enter,
        exitTransition = com.flagshipserver.app.ui.theme.FSMotion.exit,
        popEnterTransition = com.flagshipserver.app.ui.theme.FSMotion.popEnter,
        popExitTransition = com.flagshipserver.app.ui.theme.FSMotion.popExit,
    ) {
        composable("home-root") {
            // shouldShowRecoveryNudgeNow is a pure getter off
            // AppState; the StateFlows it reads are subscribed to via
            // collectAsState here so a transition (e.g. an enrolment
            // completing on another tab) re-renders Home.
            val hasRecovery by app.hasCloudRecovery.collectAsState()
            val dismissed by app.recoveryNudgeDismissedThisSession.collectAsState()
            val reset by app.accountWasReset.collectAsState()
            val capability by app.deviceCapability.collectAsState()
            // Read the snooze stamps so a tap on x re-renders; isDismissed() compares them with the clock.
            val bannerDismissedAt by recoveryBannerStore.dismissedAt.collectAsState()
            val backupFileDismissedAt by recoveryBannerStore.backupFileDismissedAt.collectAsState()
            val bannerDismissed = remember(bannerDismissedAt) { recoveryBannerStore.isDismissed() }
            val backupFileDismissed = remember(backupFileDismissedAt) { recoveryBannerStore.isBackupFileDismissed() }
            val profiles by app.profiles.collectAsState()
            val activeCloud by app.activeCloudName.collectAsState()
            // A demo session holds no account keys: backup and recovery nudges
            // are things it can never act on.
            val isDemoAccount = com.flagshipserver.app.core.AppState.isDemoAccount(
                profiles.firstOrNull { it.cloudName == activeCloud },
                pods,
            )
            val pausedFlow = remember {
                com.flagshipserver.app.core.AccountReadTokens.shared?.statusPaused
                    ?: kotlinx.coroutines.flow.MutableStateFlow(false)
            }
            val statusPaused by pausedFlow.collectAsState()
            val showNudge = !isDemoAccount && !hasRecovery && !dismissed && pods.any { it.status == com.flagshipserver.app.core.PodInfo.Status.ONLINE }
            val showBackupBanner = !isDemoAccount && RecoveryBannerStore.shouldShow(
                hasCloudRecovery = hasRecovery,
                dismissed = bannerDismissed,
            )
            // Read on every composition (a cheap preferences read), so a file saved from Home counts on return.
            val backupFileSaved = com.flagshipserver.app.core.KeyBackupStore.isWritten(ctx, app.currentUser.collectAsState().value)
            val showBackupFileReminder = !isDemoAccount && RecoveryBannerStore.shouldShowBackupFile(
                hasCloudRecovery = hasRecovery,
                recoverySnoozed = bannerDismissed,
                hasBackupFile = backupFileSaved,
                dismissed = backupFileDismissed,
            )
            // The voi.ci page welcome: only once `.com` said this account has no page (null center = no account open).
            val voiciCenter = com.flagshipserver.app.ui.screens.LocalVoiciCenter.current
            val noVoiciPage = remember { kotlinx.coroutines.flow.MutableStateFlow(com.flagshipserver.app.core.voici.VoiciPageUi()) }
            val voiciPage by (voiciCenter?.page ?: noVoiciPage).collectAsState()
            val pageWelcomeDismissed by pageWelcomeStore.dismissed.collectAsState()
            // A sample account's page is the operator's example, read like a visitor reads it.
            val homeUsername = app.currentUser.collectAsState().value.orEmpty()
            val noDemoPage = remember { kotlinx.coroutines.flow.MutableStateFlow<com.flagshipserver.app.core.voici.VoiciDemoPageUi?>(null) }
            val demoPage by (voiciCenter?.demoPage ?: noDemoPage).collectAsState()
            LaunchedEffect(isDemoAccount, homeUsername, voiciCenter) {
                if (isDemoAccount && homeUsername.isNotEmpty()) voiciCenter?.refreshDemoPage(homeUsername)
            }
            // Home points to the page at the top of the Messages tab: the welcome card, then a compact row.
            val pagePointer = if (isDemoAccount) {
                com.flagshipserver.app.core.PageWelcomeCardStore.pointer(
                    hasAccount = homeUsername.isNotEmpty(),
                    checked = demoPage?.checked == true && demoPage?.username == homeUsername.lowercase(),
                    published = demoPage?.isPublic == true,
                    everPublished = false,
                    pendingChanges = 0,
                    dismissed = false,
                    sampleAccount = true,
                )
            } else {
                com.flagshipserver.app.core.PageWelcomeCardStore.pointer(
                    hasAccount = voiciPage.username.isNotEmpty(),
                    checked = voiciPage.checked,
                    published = voiciPage.isPublic,
                    everPublished = voiciPage.publishedSeq > 0,
                    pendingChanges = voiciPage.pendingCount,
                    dismissed = voiciPage.username.lowercase() in pageWelcomeDismissed,
                )
            }
            val awaitingBackup by app.podsAwaitingBackup.collectAsState()
            val updateRequired by app.podsUpdateRequired.collectAsState()
            val proxyAlerts by app.podsProxyAlert.collectAsState()
            HomeScreen(
                state = vm.state.collectAsState().value,
                username = app.currentUser.collectAsState().value ?: "",
                accountDisplayName = profiles.firstOrNull { it.cloudName == activeCloud }?.accountDisplayName,
                deviceDisplayName = profiles.firstOrNull { it.cloudName == activeCloud }?.deviceDisplayName,
                pods = orderedPods,
                serverOrderIssuedAt = app.serverOrderIssuedAt.collectAsState().value,
                serverOrderAcks = app.serverOrderAcks.collectAsState().value,
                canAddServers = AddServerGate.allows(app),
                canChangeServers = com.flagshipserver.app.core.AdminOrderGate.allows(app),
                onOpenPod = { pod ->
                    // A server waiting for an approval (a fresh order's first boot included) opens the approval,
                    // not its install screen.
                    if (com.flagshipserver.app.core.SecondStepWatch.opensApprovals(
                            pod.fqdn,
                            neverOnline = pod.status == com.flagshipserver.app.core.PodInfo.Status.PENDING || !pod.cameOnline,
                            inbox = app.boxRequestInbox.value,
                        )) {
                        deepLinker.enqueue(DeepLink.SecretRequests)
                    } else {
                        nav.navigate("server-detail/${pod.podId}")
                    }
                },
                // "Create a new server" in the Add/Restore menu provisions a new
                // box. Pairing an existing box is automatic (Slice B); taking
                // over a transferred box is a link/QR ingestion (Slice C).
                onAddServer = { nav.navigate("create-server") },
                onBuildService = { deepLinker.enqueue(DeepLink.StartBuild) },
                onRestoreBackup = { nav.navigate("restore-backup") },
                onCoManage = { nav.navigate("share-accept") },
                onRetailBox = { nav.navigate("create-server?retail=true") },
                onMakeLeader = { pod -> saveOrder { orderSaver.makeLeader(pod.podId) } },
                onReorder = { ids -> saveOrder { orderSaver.reorder(ids) } },
                onDeleteServer = { pod ->
                    // The row's DeleteServerDialog already confirmed. On failure
                    // the pod is kept so the name never strands.
                    scope.launch {
                        if (pod.status == com.flagshipserver.app.core.PodInfo.Status.PENDING) {
                            decommissionServer(pod, app, server, toasts)
                        } else {
                            deleteServer(pod, app, server, mailbox, toasts)
                        }
                    }
                },
                onRefresh = {
                    scope.launch {
                        vm.load()
                        reconciler.reconcile()
                        // Prefer a fresher box-direct leadership read over the
                        // relay value the reconcile just applied (best-effort).
                        preferDirectLeads()
                        approvalWatcher.pollOnce()
                    }
                },
                showRecoveryNudge = showNudge,
                onSetUpRecovery = { deepLinker.enqueue(DeepLink.RecoverySetup) },
                onDismissRecoveryNudge = { app.dismissRecoveryNudgeForSession() },
                showRecoveryBackupBanner = showBackupBanner,
                onDismissRecoveryBackupBanner = { recoveryBannerStore.setDismissed(true) },
                showBackupFileReminder = showBackupFileReminder,
                onSaveBackupFile = { nav.navigate("keyfile-export") },
                onDismissBackupFileReminder = { recoveryBannerStore.setBackupFileDismissed(true) },
                showPageWelcome = pagePointer == com.flagshipserver.app.core.PagePointer.Welcome,
                pageRowPublic = (pagePointer as? com.flagshipserver.app.core.PagePointer.Row)?.isPublic,
                onSetUpPage = { deepLinker.enqueue(DeepLink.PageEditor) },
                onDismissPageWelcome = { pageWelcomeStore.dismiss(voiciPage.username) },
                dibsNoticeClosesAt = dibsWindow?.end?.takeIf {
                    !isDemoAccount && com.flagshipserver.app.viewmodels.NameDibsViewModel.shouldShowBanner(dibsWindow, dibsDismissed)
                },
                onClaimDibs = { nav.navigate("name-dibs") },
                onDismissDibs = {
                    dibsPrefs.edit().putBoolean(com.flagshipserver.app.viewmodels.NameDibsViewModel.BANNER_DISMISS_KEY, true).apply()
                    dibsDismissed = true
                },
                accountWasReset = reset,
                onSignInAgain = { app.signOut() },
                deviceCapability = capability,
                awaitingApproval = awaitingApproval,
                awaitingEntitlement = awaitingEntitlement,
                statusPaused = statusPaused,
                onShowServers = {
                    scope.launch {
                        // One prompt (biometric or the device's screen lock)
                        // opens the account key for this session; the read
                        // token then mints with it (docs/account-read-token.md).
                        val unlocked = runCatching {
                            com.flagshipserver.app.keystore.BiometricAuthority.current()
                                ?.ensureFresh(FSStrings.get(R.string.show_your_servers), FSStrings.get(R.string.confirm_its_you_to_load_your))
                        }.isSuccess
                        if (!unlocked) return@launch
                        com.flagshipserver.app.core.AccountReadTokens.shared?.keysUnlocked()
                        reconciler.reconcile()
                        vm.load()
                    }
                },
                sharedWithMe = {
                    SharedWithMeSection(
                        onOpen = { shareId -> nav.navigate("shared-server/$shareId") },
                    )
                },
                awaitingBackup = awaitingBackup,
                onSendBackup = { pod -> nav.navigate("import-backup?target=${URLEncoder.encode(pod.fqdn, "UTF-8")}") },
                updateRequired = updateRequired,
                proxyAlerts = proxyAlerts,
            )
        }
        composable("keyfile-export") { com.flagshipserver.app.ui.screens.KeyfileExportScreen(nav) }
        composable("restore-backup") {
            if (!AddServerGate.allows(app)) {
                AddServerAdminOnlyScreen(onBack = { nav.popBackStack() })
                return@composable
            }
            val paymentsState = com.flagshipserver.app.core.payments.PaymentsCenter.shared?.state?.collectAsState()
            com.flagshipserver.app.ui.screens.RestoreFromBackupScreen(
                onFile = { nav.navigate("import-backup") },
                onPeers = { nav.navigate("restore-peers") },
                onPhone = { nav.navigate("restore-phone") },
                onBack = { nav.popBackStack() },
                onCluster = { nav.navigate("restore-copies/cluster") },
                onVault = if (paymentsState?.value?.vaultOpen == true) ({ nav.navigate("restore-copies/vault") }) else null,
            )
        }
        composable("restore-phone") {
            if (!AddServerGate.allows(app)) {
                AddServerAdminOnlyScreen(onBack = { nav.popBackStack() })
                return@composable
            }
            com.flagshipserver.app.ui.screens.RestoreFromPhoneScreen(
                onPick = { copy -> nav.navigate("import-backup?copy=${URLEncoder.encode(copy.file.absolutePath, "UTF-8")}") },
                onBack = { nav.popBackStack() },
            )
        }
        composable("restore-copies/{kind}") { entry ->
            if (!AddServerGate.allows(app)) {
                AddServerAdminOnlyScreen(onBack = { nav.popBackStack() })
                return@composable
            }
            val vault = entry.arguments?.getString("kind") == "vault"
            val podClients = com.flagshipserver.app.core.LocalPodClients.current
            val context = androidx.compose.ui.platform.LocalContext.current
            val vm = androidx.compose.runtime.remember(vault) {
                com.flagshipserver.app.viewmodels.RestoreCopiesViewModel(
                    kind = if (vault) com.flagshipserver.app.viewmodels.RestoreCopiesViewModel.Kind.VAULT else com.flagshipserver.app.viewmodels.RestoreCopiesViewModel.Kind.CLUSTER,
                    servers = { app.pods.value.filter { it.fqdn.isNotEmpty() }.map { it.fqdn to runCatching { podClients.screens(it) }.getOrNull() } },
                    vault = com.flagshipserver.app.core.vault.VaultService.shared,
                    umk = { runCatching { com.flagshipserver.app.keystore.Keystore.currentUmkSeed() }.getOrNull() },
                    fetchUrl = com.flagshipserver.app.core.vault.VaultDownload::fetch,
                    dir = { java.io.File(context.cacheDir, "restore-copies") },
                )
            }
            com.flagshipserver.app.ui.screens.RestoreFromCopiesScreen(
                vm = vm,
                onFetched = { file -> nav.navigate("import-backup?copy=${URLEncoder.encode(file.absolutePath, "UTF-8")}&padded=${if (vault) "1" else "0"}") },
                onBack = { nav.popBackStack() },
            )
        }
        composable(
            "import-backup?target={target}&copy={copy}&padded={padded}",
            arguments = listOf(
                navArgument("target") { type = NavType.StringType; nullable = true; defaultValue = null },
                navArgument("copy") { type = NavType.StringType; nullable = true; defaultValue = null },
                navArgument("padded") { type = NavType.StringType; nullable = true; defaultValue = null },
            ),
        ) { entry ->
            if (!AddServerGate.allows(app)) {
                AddServerAdminOnlyScreen(onBack = { nav.popBackStack() })
                return@composable
            }
            // Import a backup onto a new server, or send it to a server waiting
            // for it (docs/server-backup-and-clone.md).
            val target = entry.arguments?.getString("target")?.let { URLDecoder.decode(it, "UTF-8") }
            val copy = entry.arguments?.getString("copy")?.let { URLDecoder.decode(it, "UTF-8") }
            com.flagshipserver.app.ui.screens.ImportBackupRoute(
                targetFqdn = target,
                phoneCopyPath = copy,
                paddedCopy = entry.arguments?.getString("padded") == "1",
                onServerCreated = { serverDomain, serial, name ->
                    // Like any new server: on Home at once, cancellable.
                    app.upsertPendingPod(name = name, fqdn = serverDomain, serial = serial)
                },
                onClose = { nav.popBackStack("home-root", inclusive = false) },
            )
        }
        composable("restore-peers") {
            if (!AddServerGate.allows(app)) {
                AddServerAdminOnlyScreen(onBack = { nav.popBackStack() })
                return@composable
            }
            // Restore from other servers: the lost server's backup comes back from
            // the pieces other accounts' servers keep (docs/peer-backup.md).
            com.flagshipserver.app.ui.screens.ImportBackupRoute(
                targetFqdn = null,
                fromPeers = true,
                onServerCreated = { serverDomain, serial, name ->
                    app.upsertPendingPod(name = name, fqdn = serverDomain, serial = serial)
                },
                onClose = { nav.popBackStack("home-root", inclusive = false) },
            )
        }
        composable(
            "share-accept?s={s}&k={k}",
            arguments = listOf(
                navArgument("s") { type = NavType.StringType; nullable = true; defaultValue = null },
                navArgument("k") { type = NavType.StringType; nullable = true; defaultValue = null },
            ),
        ) { entry ->
            // Only an admin device of this account accepts a co-manage share;
            // the shared server checks its admin key (docs/share-a-server.md §5.1).
            if (!AddServerGate.allows(app)) {
                AddServerAdminOnlyScreen(
                    onBack = { nav.popBackStack() },
                    message = com.flagshipserver.app.core.ServerShareClient.ACCEPT_ADMIN_ONLY,
                )
                return@composable
            }
            val s = entry.arguments?.getString("s")
            val k = entry.arguments?.getString("k")
            ShareAcceptScreen(
                initialLink = if (s != null && k != null) "s=$s&k=$k" else null,
                onOpenServer = { shareId ->
                    nav.popBackStack()
                    nav.navigate("shared-server/$shareId")
                },
                onDone = { nav.popBackStack() },
            )
        }
        composable("shared-server/{shareId}") { entry ->
            val shareId = entry.arguments?.getString("shareId") ?: return@composable
            SharedServerScreen(
                shareId = shareId,
                onBack = { nav.popBackStack() },
                onOpenApp = { serviceId -> nav.navigate(com.flagshipserver.app.ui.screens.sharedAppRoute(shareId, serviceId)) },
            )
        }
        composable("shared-app/{shareId}/{serviceId}") { entry ->
            val shareId = entry.arguments?.getString("shareId") ?: return@composable
            val serviceId = entry.arguments?.getString("serviceId") ?: return@composable
            com.flagshipserver.app.ui.screens.SharedAppScreen(shareId = shareId, serviceId = serviceId, onBack = { nav.popBackStack() })
        }
        composable("name-dibs") { com.flagshipserver.app.ui.screens.NameDibsScreen() }
        composable("local-ai/{podId}") { entry ->
            val podId = entry.arguments?.getString("podId") ?: return@composable
            com.flagshipserver.app.ui.screens.LocalAiRouteScreen(podId = podId, onBack = { nav.popBackStack() })
        }
        composable("server-detail/{podId}") { entry ->
            val podId = entry.arguments?.getString("podId") ?: return@composable
            val pod = pods.firstOrNull { it.podId == podId }
            if (pod == null) {
                Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) { CircularProgressIndicator() }
                return@composable
            }
            if (pod.status == com.flagshipserver.app.core.PodInfo.Status.PENDING) {
                // A demo server still installing gets the install-progress
                // detail (bar + step list + device info + "Cancel this
                // device"); a QR-relay order gets the pending placeholder.
                if (pod.demoServer != null) {
                    DemoInstallProgressScreen(
                        podId = podId,
                        onAfterCancel = { nav.popBackStack() },
                    )
                } else {
                    PendingServerScreen(
                        pod = pod,
                        // Needed only for the serial-less directory fallback
                        // (a pod surfaced from `/pods` on a non-creating
                        // device polls pending[].phase by username + fqdn).
                        username = app.currentUser.collectAsState().value,
                        onCancel = {
                            app.removePod(pod.podId)
                            nav.popBackStack()
                        },
                        onBack = { nav.popBackStack() },
                    )
                }
            } else {
                // The unified Box Request Inbox (docs/box-request-inbox.md),
                // refreshed by the watcher — collected so the serve-auth card
                // arms/clears on its own as the entitlement lane changes.
                val inbox by app.boxRequestInbox.collectAsState()
                val awaitingEnt = inbox[pod.fqdn.lowercase()]
                    ?.any { it.type == SecretPurpose.ENTITLEMENT } ?: false
                ServerDetailScreen(
                    podId = podId,
                    // The directory's cheap `awaitingUnlock` flag (no biometric)
                    // arms the inline Approve-unlock card so a rebooted box
                    // waiting to release its disk key is actionable from its own
                    // page even when its BFF can't load (a locked box can't
                    // answer its daemon).
                    awaitingUnlock = pod.awaitingUnlock,
                    awaitingEntitlement = awaitingEnt,
                    serverFqdn = pod.fqdn,
                    health = pod.health,
                    onBack = { nav.popBackStack() },
                    onOpenLocalAi = { nav.navigate(com.flagshipserver.app.ui.screens.localAiRoute(podId)) },
                    onOpenOfflineControl = { nav.navigate("offline-control/" + android.net.Uri.encode(pod.fqdn)) },
                )
            }
        }
        composable("offline-control/{focus}") { entry ->
            val app = com.flagshipserver.app.core.LocalAppState.current
            val user by app.currentUser.collectAsState()
            com.flagshipserver.app.ui.screens.OfflineControlScreen(
                username = user.orEmpty(),
                focus = entry.arguments?.getString("focus")?.let(android.net.Uri::decode),
                onBack = { nav.popBackStack() },
            )
        }
        composable(
            "transfer-acquirer?offer={offer}",
            arguments = listOf(navArgument("offer") { type = NavType.StringType; nullable = true; defaultValue = null }),
        ) { entry ->
            if (!AddServerGate.allows(app)) {
                AddServerAdminOnlyScreen(onBack = { nav.popBackStack() })
                return@composable
            }
            // Slice C — take over a transferred box. Mounted with the giver's
            // signed offer JSON pre-ingested (from a `/transfer?o=…` deep link or
            // the "Process a link" paste); the VM Ed25519-verifies the offer
            // signature + expiry before the claim biometric.
            val offer = entry.arguments?.getString("offer")?.let { URLDecoder.decode(it, "UTF-8") }
            val transferClient = LocalServerTransferClient.current
            val user = app.currentUser.collectAsState().value ?: ""
            val acquirerVm = remember(user) { TransferAcquirerViewModel(username = user, client = transferClient) }
            TransferAcquirerScreen(vm = acquirerVm, preIngestedOffer = offer, onBack = { nav.popBackStack() })
        }
        composable(
            route = "create-server?builder={builder}&retail={retail}",
            arguments = listOf(
                navArgument("builder") { type = NavType.StringType; defaultValue = "" },
                navArgument("retail") { type = NavType.BoolType; defaultValue = false },
            ),
        ) { entry ->
            if (!AddServerGate.allows(app)) {
                AddServerAdminOnlyScreen(onBack = { nav.popBackStack() })
                return@composable
            }
            val builderLink = entry.arguments?.getString("builder")
                ?.let { URLDecoder.decode(it, "UTF-8") }?.takeIf { it.isNotEmpty() }
            CreateServerScreen(
                builderLink = builderLink,
                retailBox = entry.arguments?.getBoolean("retail") == true,
                onDeliveredVisible = { serverDomain, serial, name, description ->
                    // The recipe is out (builder-pair delivered) but the pairing
                    // screen stays open for consent prompts — surface the pending
                    // pod on Home now WITHOUT navigating away. Mirrors iOS
                    // CreateServerStubScreen.onDeliveredVisible.
                    app.upsertPendingPod(
                        name = name,
                        description = description,
                        fqdn = serverDomain,
                        serial = serial,
                    )
                },
                onDelivered = { serverDomain, serial, name, description ->
                    // QR-relay delivered. Surface the pod on Home RIGHT NOW
                    // (pending, keyed on the fqdn, carrying this device's
                    // serial) — waiting for the progress screen to finish
                    // left a just-created server invisible until a
                    // pull-down reconcile, which also stranded it
                    // serial-less. The upsert also re-attaches the serial
                    // to a serial-less twin the reconciler may have
                    // surfaced first.
                    app.upsertPendingPod(
                        name = name,
                        description = description,
                        fqdn = serverDomain,
                        serial = serial,
                    )
                    val encoded = URLEncoder.encode(name, "UTF-8")
                    nav.navigate("install-progress/$serial?name=$encoded&fqdn=${URLEncoder.encode(serverDomain, "UTF-8")}")
                },
                onCancel = { nav.popBackStack() },
            )
        }
        composable(
            route = "install-progress/{serial}?name={name}&fqdn={fqdn}",
            arguments = listOf(
                navArgument("serial") { type = NavType.StringType },
                navArgument("name") { type = NavType.StringType; defaultValue = "" },
                navArgument("fqdn") { type = NavType.StringType; defaultValue = "" },
            ),
        ) { entry ->
            val serial = entry.arguments?.getString("serial") ?: return@composable
            val name = URLDecoder.decode(entry.arguments?.getString("name") ?: "", "UTF-8")
            val fqdn = URLDecoder.decode(entry.arguments?.getString("fqdn") ?: "", "UTF-8")
            InstallProgressScreen(
                serial = serial,
                podName = name,
                onFinish = { resolvedFqdn, live ->
                    // The pod is already on Home (upserted at delivery).
                    // Leaving the screen just re-upserts idempotently —
                    // registration is authoritative for online, so only a
                    // canonical `live` flips it; "Run in background" keeps
                    // it pending (no more fake-ONLINE random-id pod) and
                    // the reconciler flips it when the box registers.
                    val final = com.flagshipserver.app.core.InstallFinishTarget.fqdn(
                        resolved = resolvedFqdn,
                        fromRoute = fqdn,
                        serial = serial,
                        pods = app.pods.value,
                    )
                    if (final != null) {
                        if (live) {
                            app.upsertRegisteredPod(fqdn = final, name = name)
                        } else {
                            app.upsertPendingPod(name = name, fqdn = final, serial = serial)
                        }
                    }
                    nav.popBackStack(route = "home-root", inclusive = false)
                },
            )
        }
    }
}
