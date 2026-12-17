// Settings tab: providers, recovery, paired devices, developer pane.

package com.flagshipserver.app.ui.shell.tabs

import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.navigation.NavType
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.rememberNavController
import androidx.navigation.navArgument
import com.flagshipserver.app.core.DeepLink
import com.flagshipserver.app.core.LocalDeepLinker
import com.flagshipserver.app.ui.screens.AccountSecurityScreen
import com.flagshipserver.app.ui.screens.AddDeviceScreen
import com.flagshipserver.app.ui.screens.CompanionDockScreen
import com.flagshipserver.app.ui.screens.CompanionRequestsScreen
import com.flagshipserver.app.ui.screens.JoinDeviceScreen
import com.flagshipserver.app.ui.screens.KeyfileExportScreen
import java.net.URLDecoder
import java.net.URLEncoder
import com.flagshipserver.app.ui.screens.AiKeysManagerScreen
import com.flagshipserver.app.ui.screens.PairedSessionsScreen
import com.flagshipserver.app.ui.screens.PeerBackupScreen
import com.flagshipserver.app.ui.screens.PostRecoveryScreen
import com.flagshipserver.app.ui.screens.PrivacyScreen
import com.flagshipserver.app.ui.screens.ProfilesScreen
import com.flagshipserver.app.ui.screens.SecuredSessionsScreen
import com.flagshipserver.app.ui.screens.ProvidersScreen
import com.flagshipserver.app.ui.screens.RecoveryScreen
import com.flagshipserver.app.ui.screens.AccountDeletionScreen
import com.flagshipserver.app.ui.screens.ReplaceDeviceFinalizeScreen
import com.flagshipserver.app.ui.screens.SettingsScreen
import com.flagshipserver.app.ui.screens.TrustedDevicesScreen

@Composable
fun SettingsTab() {
    val nav = rememberNavController()
    val deepLinker = LocalDeepLinker.current
    val pending by deepLinker.pending.collectAsState()
    val context = androidx.compose.ui.platform.LocalContext.current
    // Consume DeepLink.RecoverySetup when it lands on this tab. The
    // RootShell already routed the user to .settings; we just push
    // onto the local nav stack here.
    LaunchedEffect(pending) {
        if (pending == DeepLink.RecoverySetup) {
            deepLinker.consume()
            nav.navigate("recovery")
        }
        // Phase 3b — a JoinDevice deeplink that lands here (already paired
        // ⇒ adding a 2nd profile). Route into the incoming join surface.
        val link = pending
        if (link is DeepLink.JoinDevice) {
            deepLinker.consume()
            nav.navigate("join-device-link/" + URLEncoder.encode(link.link, "UTF-8"))
        }
        if (link is DeepLink.DeskJoin) {
            deepLinker.consume()
            com.flagshipserver.app.desk.DeskActivity.join(context, link.link)
        }
        if (link is DeepLink.OrgJoin) {
            deepLinker.consume()
            nav.navigate("org-join?o=${link.orgId}&s=${link.seatId}&k=${link.keyHex}")
        }
        if (link is DeepLink.CompanionDockApproval) {
            deepLinker.consume()
            nav.navigate("companion-dock?link=" + URLEncoder.encode(link.rawLink, "UTF-8"))
        }
        val accountRoute = when (link) {
            DeepLink.AccountSecurity -> "account-security"
            DeepLink.TrustedDevices -> "trusted-devices"
            DeepLink.Settings -> "settings-root"
            else -> null
        }
        if (accountRoute != null) {
            deepLinker.consume()
            nav.popBackStack("settings-root", inclusive = false)
            if (accountRoute != "settings-root") nav.navigate(accountRoute)
        }
    }
    NavHost(navController = nav, startDestination = "settings-root",
        enterTransition = com.flagshipserver.app.ui.theme.FSMotion.enter,
        exitTransition = com.flagshipserver.app.ui.theme.FSMotion.exit,
        popEnterTransition = com.flagshipserver.app.ui.theme.FSMotion.popEnter,
        popExitTransition = com.flagshipserver.app.ui.theme.FSMotion.popExit,
    ) {
        composable("settings-root") { SettingsScreen(nav) }
        composable(
            "org-join?o={o}&s={s}&k={k}",
            arguments = listOf(
                navArgument("o") { type = NavType.StringType; defaultValue = "" },
                navArgument("s") { type = NavType.StringType; defaultValue = "" },
                navArgument("k") { type = NavType.StringType; defaultValue = "" },
            ),
        ) { e ->
            val a = e.arguments
            com.flagshipserver.app.ui.screens.OrgJoinScreen(
                a?.getString("o") ?: "", a?.getString("s") ?: "", a?.getString("k") ?: "",
                onDone = { nav.popBackStack("settings-root", inclusive = false) },
            )
        }
        composable("organizations") {
            com.flagshipserver.app.ui.screens.OrgListScreen(onOpen = { nav.navigate("organization/${it.orgId}/${it.seatId}") })
        }
        composable("organization/{o}/{s}") { e ->
            val rt = com.flagshipserver.app.viewmodels.LocalOrgs.current
            val seat = rt?.keys?.seats()?.firstOrNull { it.orgId == e.arguments?.getString("o") && it.seatId == e.arguments?.getString("s") }
            if (seat != null) com.flagshipserver.app.ui.screens.OrgDetailScreen(seat, onOpenPlan = { nav.navigate("organization/${seat.orgId}/${seat.seatId}/plan") },
                onOpenDesks = if (seat.orgId in com.flagshipserver.app.ui.screens.desk.rememberCallsOrgs(listOf(seat.orgId))) {
                    { nav.navigate("organization/${seat.orgId}/${seat.seatId}/desks") }
                } else null)
        }
        composable("organization/{o}/{s}/desks") { e ->
            val rt = com.flagshipserver.app.viewmodels.LocalOrgs.current
            val seat = rt?.keys?.seats()?.firstOrNull { it.orgId == e.arguments?.getString("o") && it.seatId == e.arguments?.getString("s") }
            if (seat != null) com.flagshipserver.app.ui.screens.desk.DeskPhonesRoute(seat, onBack = { nav.popBackStack() })
        }
        composable("organization/{o}/{s}/plan") { e ->
            val rt = com.flagshipserver.app.viewmodels.LocalOrgs.current
            val seat = rt?.keys?.seats()?.firstOrNull { it.orgId == e.arguments?.getString("o") && it.seatId == e.arguments?.getString("s") }
            if (seat != null) com.flagshipserver.app.ui.screens.OrgPlanScreen(seat, nav)
        }
        composable("delete-account") { AccountDeletionScreen(nav) }
        composable("trusted-devices") { TrustedDevicesScreen(nav) }
        composable("rotate-account-key/{deviceId}") { e ->
            com.flagshipserver.app.ui.screens.RotateAccountKeyScreen(nav, e.arguments?.getString("deviceId").orEmpty())
        }
        // After the admin key came back from the escrow: the lost device held the bare root, which rotates too.
        composable("rotate-account-key-lost/{deviceId}") { e ->
            com.flagshipserver.app.ui.screens.RotateAccountKeyScreen(nav, e.arguments?.getString("deviceId").orEmpty(), removedHoldsRoot = true)
        }
        // H5 — Replace-device FINALIZE (24h grace countdown + Complete).
        // Reached when initiate returns Pending OR from the M4 banner's
        // "Finalize now"; carries the server-reported completesAt (Unix ms).
        composable(
            route = "replace-finalize/{completesAt}",
            arguments = listOf(navArgument("completesAt") { type = NavType.LongType }),
        ) { entry ->
            val completesAt = entry.arguments?.getLong("completesAt") ?: 0L
            ReplaceDeviceFinalizeScreen(nav, completesAt = completesAt)
        }
        // A key-file takeover this phone's key started, reopened from Trusted devices (KeyfileSignIn.ownTakeover).
        composable(
            route = "keyfile-takeover/{version}/{completesAt}/{newIrkPub}",
            arguments = listOf(
                navArgument("version") { type = NavType.IntType },
                navArgument("completesAt") { type = NavType.LongType },
                navArgument("newIrkPub") { type = NavType.StringType },
            ),
        ) { entry ->
            val user = com.flagshipserver.app.core.LocalAppState.current.currentUser.collectAsState().value.orEmpty()
            com.flagshipserver.app.ui.screens.KeyfileTakeoverScreen(
                nav,
                com.flagshipserver.app.core.KeyfileSignIn.OwnTakeover(
                    username = user,
                    version = entry.arguments?.getInt("version") ?: 0,
                    newIrkPubHex = entry.arguments?.getString("newIrkPub").orEmpty(),
                    completesAt = entry.arguments?.getLong("completesAt") ?: 0L,
                ),
            )
        }
        // Phase 3b — admin cross-device pairing (Add device).
        composable("add-device") {
            AddDeviceScreen(
                onDone = { nav.popBackStack("trusted-devices", inclusive = false) },
                onCancel = { nav.popBackStack() },
            )
        }
        // Settings → "Scan a code or enter a link": the camera, or a pasted
        // link or code. A /join code comes back here as a JoinDevice deep link.
        composable("join-device-scan") { com.flagshipserver.app.ui.screens.ScanOrLinkScreen(nav) }
        // Phase 3b — incoming join via App-Links deeplink while paired
        // (adds a 2nd profile to this phone).
        composable(
            route = "join-device-link/{link}",
            arguments = listOf(navArgument("link") { type = NavType.StringType }),
        ) { entry ->
            val link = URLDecoder.decode(entry.arguments?.getString("link") ?: "", "UTF-8")
            JoinDeviceScreen(
                initialLink = link,
                onJoined = { nav.popBackStack("settings-root", inclusive = false) },
                onCancel = { nav.popBackStack() },
            )
        }
        composable("account-security") { AccountSecurityScreen(nav) }
        composable("offline-control") {
            val app = com.flagshipserver.app.core.LocalAppState.current
            val user by app.currentUser.collectAsState()
            com.flagshipserver.app.ui.screens.OfflineControlScreen(username = user.orEmpty(), onBack = { nav.popBackStack() })
        }
        composable("quantum-safety") { com.flagshipserver.app.ui.screens.QuantumSafetyScreen(nav) }
        // Settings → "Change your account name" (core/ChangeAccountName.kt): the sign-up name screen in its settings mode.
        composable("change-account-name") {
            val app = com.flagshipserver.app.core.LocalAppState.current
            val user by app.currentUser.collectAsState()
            val server = com.flagshipserver.app.core.LocalFlagshipServerClient.current
            val mailbox = com.flagshipserver.app.core.LocalSecretMailboxClient.current
            val direct = com.flagshipserver.app.core.LocalDirectNamesClient.current
            val voici = com.flagshipserver.app.ui.screens.LocalVoiciCenter.current?.client
            val sessions = com.flagshipserver.app.core.LocalSessionStore.current
            val podClients = com.flagshipserver.app.core.LocalPodClients.current
            val commander = com.flagshipserver.app.core.LocalBoxCommander.current
            val live = androidx.compose.runtime.remember { com.flagshipserver.app.core.AccountNameChoice.ops?.invoke() as? com.flagshipserver.app.core.LiveNameChoiceOps }
            // The name at the start: the screen keeps it while the app takes the new name after the rename.
            val u = androidx.compose.runtime.remember { user }
            if (u == null || live == null) {
                androidx.compose.runtime.LaunchedEffect(Unit) { nav.popBackStack() }
                return@composable
            }
            val ops = androidx.compose.runtime.remember(u) {
                com.flagshipserver.app.core.LiveSettingsRename.ops(
                    live, app, server, com.flagshipserver.app.core.OkHttpJsonTransport(com.flagshipserver.app.AppRuntime.okHttp()),
                    voici, mailbox, direct, sessions, podClients, commander,
                )
            }
            com.flagshipserver.app.ui.screens.ChooseOwnNameScreen(
                suggested = u,
                ops = ops,
                grant = null,
                onOpened = { nav.popBackStack("settings-root", inclusive = false) },
                onBack = { nav.popBackStack() },
                settings = true,
            )
        }
        composable("paired-sessions") { PairedSessionsScreen(nav) }
        composable("recovery") { RecoveryScreen(nav) }
        composable("post-recovery") { PostRecoveryScreen(nav) }
        composable("keyfile-export") { KeyfileExportScreen(nav) }
        composable("providers") { ProvidersScreen(nav) }
        composable("ai-keys") { AiKeysManagerScreen(nav) }
        composable("privacy") { PrivacyScreen(nav) }
        composable("profiles") { ProfilesScreen(nav) }
        // Plan and payments (docs/payments-privacy-and-rails.md "As built").
        composable("plan") { com.flagshipserver.app.ui.screens.PlanScreen(nav) }
        // Web-experience gating — the browser QR-logins this phone authorized.
        composable("secured-sessions") { SecuredSessionsScreen(nav) }
        // The authorize target "Scan a code or enter a link" hands off to (same route shape as the
        // ServicesTab deep-link target; svc is an optional query arg).
        composable(
            route = "knock-authorize/{server}/{ref}/{page}?svc={svc}",
            arguments = listOf(
                navArgument("server") { type = NavType.StringType },
                navArgument("ref") { type = NavType.StringType },
                navArgument("page") { type = NavType.StringType },
                navArgument("svc") { type = NavType.StringType; defaultValue = "" },
            ),
        ) { entry ->
            val server = URLDecoder.decode(entry.arguments?.getString("server") ?: "", "UTF-8")
            val ref = URLDecoder.decode(entry.arguments?.getString("ref") ?: "", "UTF-8")
            val page = URLDecoder.decode(entry.arguments?.getString("page") ?: "", "UTF-8")
            val svc = URLDecoder.decode(entry.arguments?.getString("svc") ?: "", "UTF-8")
            com.flagshipserver.app.ui.screens.KnockAuthorizeScreen(
                serverId = server,
                svc = svc,
                serviceRef = ref,
                pageId = page,
                onDone = { nav.popBackStack() },
            )
        }
        // P9 — peer-backup management.
        composable("peer-backup") { PeerBackupScreen(nav) }
        // P14 — companion-dock (dock a browser).
        composable(
            route = "companion-dock?link={link}",
            arguments = listOf(navArgument("link") { type = NavType.StringType; defaultValue = "" }),
        ) { entry ->
            CompanionDockScreen(nav, initialLink = URLDecoder.decode(entry.arguments?.getString("link") ?: "", "UTF-8"))
        }
        // P14 Phase 2 — companion-requests inbox.
        composable("companion-requests") { CompanionRequestsScreen(nav) }
    }
}
