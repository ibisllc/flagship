// The "This account was removed" screen (docs/account-gone.md): a full-screen
// overlay over whatever is on screen when `.com` says this device's own account
// no longer exists. Like the update lock it is an overlay, not a screen: the
// sheets, menus and dialogs behind it are closed first (LocalAppLocked) and the
// app under it is hidden from TalkBack.
//
// A line says a saved backup of the servers can be restored into a new
// account. The two ways out remove this device's copy of the account, and both
// show a warning in place of the buttons first while the device holds an admin
// key or a server session, because removing them removes the key that signs in
// to the servers. "Save my account key first" opens the account-key export;
// only "Remove anyway" removes.

package com.flagshipserver.app.ui.shell

import android.app.Activity
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.background
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.paneTitle
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.navigation.NavController
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.rememberNavController
import com.flagshipserver.app.api.SessionStoring
import com.flagshipserver.app.core.AccountGone
import com.flagshipserver.app.core.AccountGoneCopy
import com.flagshipserver.app.core.AdminKeyWarning
import com.flagshipserver.app.core.DeviceRemovedCopy
import com.flagshipserver.app.core.AppState
import com.flagshipserver.app.core.LocalAppState
import com.flagshipserver.app.core.LocalSessionStore
import com.flagshipserver.app.core.Variant
import com.flagshipserver.app.keystore.Keystore
import com.flagshipserver.app.ui.components.FSDangerButton
import com.flagshipserver.app.ui.components.FSGhostButton
import com.flagshipserver.app.ui.components.FSPrimaryButton
import com.flagshipserver.app.ui.components.FSSecondaryButton
import androidx.compose.ui.res.stringResource
import com.flagshipserver.app.R
import com.flagshipserver.app.ui.screens.KeyfileExportScreen
import com.flagshipserver.app.ui.theme.FS

/**
 * Erase this device's copy of the account's keys: the UMK, the IRK, the account device key, the admin root, the PQ
 * seeds, read tokens, server sessions and pins ([Keystore.wipe]). No prompt and no server call: used when `.com`
 * has said this device was removed (docs/revocation-ui.md), and by the removals below. Leaves the signed-in state,
 * so the removed screen can still say which account it was.
 */
fun eraseAccountKeysFromDevice(context: android.content.Context, username: String?, sessions: SessionStoring) {
    runCatching { com.flagshipserver.app.core.KeyBackupStore.forget(context, username) }
    runCatching { Keystore.wipe() }
    runCatching { com.flagshipserver.app.desk.DeskSession.forget(context) }
    runCatching { Keystore.setPushTokenId(null) }
    runCatching { com.flagshipserver.app.core.AccountReadTokens.shared?.clear() }
    runCatching {
        sessions.podTokenIds().forEach { sessions.setSessionToken(null, forPodId = it) }
        sessions.clear()
    }
}

/** Forget this device's copy of the gone account. Talks to no server. */
fun removeGoneAccountFromDevice(context: android.content.Context, app: AppState, sessions: SessionStoring) {
    eraseAccountKeysFromDevice(context, app.currentUser.value, sessions)
    app.signOut()
}

@Composable
fun AccountGoneScreen(name: String) {
    val ctx = LocalContext.current
    BackHandler(enabled = true) { (ctx as? Activity)?.moveTaskToBack(true) }
    Box(
        Modifier
            .fillMaxSize()
            .background(FS.colors.bg)
            .windowInsetsPadding(WindowInsets.safeDrawing)
            .pointerInput(Unit) { detectTapGestures { } }
            .semantics { paneTitle = AccountGoneCopy.TITLE }
            .testTag("account-gone"),
    ) {
        val nav = rememberNavController()
        NavHost(navController = nav, startDestination = "gone") {
            composable("gone") { GoneCard(name, nav) }
            // "Save my account key first" opens the account-key export.
            composable("keyfile-export") { KeyfileExportScreen(nav) }
            composable("offline-control") { com.flagshipserver.app.ui.screens.OfflineControlScreen(username = name, onBack = { nav.popBackStack() }) }
        }
    }
}

@Composable
private fun GoneCard(name: String, nav: NavController) {
    val ctx = LocalContext.current
    val app = LocalAppState.current
    val sessions = LocalSessionStore.current
    // Set while the removal warning stands in place of the buttons: true = after "Create a new account".
    var warning by remember { mutableStateOf<Boolean?>(null) }
    val needsWarning = remember {
        AdminKeyWarning.needsRemovalWarning(
            holdsAdminRoot = Variant.forceAdminRoot || runCatching { Keystore.hasAdminRoot() }.getOrDefault(false),
            holdsServerSession = sessions.podTokenIds().isNotEmpty(),
        )
    }
    val holdsRescueKey = remember {
        runCatching { Keystore.hasAdminRoot() || com.flagshipserver.app.core.ServerKeyPins.shared.domains().isNotEmpty() }.getOrDefault(false)
    }
    fun leave(thenCreate: Boolean) {
        AccountGone.createNext = thenCreate
        removeGoneAccountFromDevice(ctx, app, sessions)
    }

    Box(Modifier.fillMaxSize().padding(horizontal = FS.space.s6), contentAlignment = Alignment.Center) {
        Column(
            Modifier
                .widthIn(max = 440.dp)
                .fillMaxWidth()
                .verticalScroll(rememberScrollState())
                .padding(vertical = FS.space.s6),
            verticalArrangement = Arrangement.spacedBy(FS.space.s3),
        ) {
            Text(
                AccountGoneCopy.TITLE,
                color = FS.colors.text,
                style = MaterialTheme.typography.headlineMedium.copy(fontSize = 28.sp, fontWeight = FontWeight.Medium),
                modifier = Modifier.semantics { heading() }.testTag("account-gone-title"),
            )
            Text(
                AccountGoneCopy.BODY,
                color = FS.colors.text,
                style = TextStyle(fontSize = 17.sp, lineHeight = 24.sp),
                modifier = Modifier.testTag("account-gone-body"),
            )
            Text(
                AccountGoneCopy.account(name),
                color = FS.colors.textMuted,
                style = TextStyle(fontFamily = FontFamily.Monospace, fontSize = 12.sp),
                modifier = Modifier.testTag("account-gone-name"),
            )
            val thenCreate = warning
            if (thenCreate == null) {
                Text(
                    AccountGoneCopy.RESTORE_HINT,
                    color = FS.colors.text,
                    style = TextStyle(fontSize = 17.sp, lineHeight = 24.sp),
                    modifier = Modifier.testTag("account-gone-restore-hint"),
                )
                // First: the keys on this device can still take a copy of each server's data over the
                // local network, and both buttons below can erase them (docs/data-sovereignty.md 4.1).
                if (holdsRescueKey) {
                    FSSecondaryButton(
                        label = stringResource(R.string.offline_save_data),
                        onClick = { nav.navigate("offline-control") },
                        block = true,
                        large = true,
                        modifier = Modifier.testTag("account-gone-save"),
                    )
                }
                FSPrimaryButton(
                    label = AccountGoneCopy.CREATE,
                    onClick = { if (needsWarning) warning = true else leave(true) },
                    block = true,
                    large = true,
                    modifier = Modifier.testTag("account-gone-create"),
                )
                FSGhostButton(
                    label = AccountGoneCopy.REMOVE,
                    onClick = { if (needsWarning) warning = false else leave(false) },
                    block = true,
                    modifier = Modifier.testTag("account-gone-remove"),
                )
            } else {
                // In place of the buttons; only "Remove anyway" removes (back and taps elsewhere do nothing).
                Text(
                    AdminKeyWarning.REMOVE_TITLE,
                    color = FS.colors.text,
                    style = MaterialTheme.typography.titleMedium,
                    modifier = Modifier.semantics { heading() }.testTag("account-gone-warning-title"),
                )
                Text(
                    AdminKeyWarning.REMOVE_MESSAGE,
                    color = FS.colors.text,
                    style = TextStyle(fontSize = 15.sp, lineHeight = 21.sp),
                    modifier = Modifier.testTag("account-gone-warning-text"),
                )
                FSPrimaryButton(
                    label = AdminKeyWarning.SAVE_FIRST,
                    onClick = { warning = null; nav.navigate("keyfile-export") },
                    block = true,
                    large = true,
                    modifier = Modifier.testTag("account-gone-save-first"),
                )
                FSDangerButton(
                    label = AdminKeyWarning.REMOVE_ANYWAY,
                    onClick = { leave(thenCreate) },
                    block = true,
                    modifier = Modifier.testTag("account-gone-remove-anyway"),
                )
            }
        }
    }
}

/**
 * "This device was removed from your account" (docs/revocation-ui.md). The account's keys are already erased (on
 * `.com`'s `403 device-removed`, before this shows); both ways out only drop what is left of the signed-in state.
 * Unlike the account-gone screen there is no rescue: the account still exists and another device removed this one.
 */
@Composable
fun DeviceRemovedScreen(name: String) {
    val ctx = LocalContext.current
    val app = LocalAppState.current
    val sessions = LocalSessionStore.current
    BackHandler(enabled = true) { (ctx as? Activity)?.moveTaskToBack(true) }
    fun leave(thenJoin: Boolean) {
        AccountGone.joinNext = thenJoin
        removeGoneAccountFromDevice(ctx, app, sessions)
    }
    Box(
        Modifier
            .fillMaxSize()
            .background(FS.colors.bg)
            .windowInsetsPadding(WindowInsets.safeDrawing)
            .pointerInput(Unit) { detectTapGestures { } }
            .semantics { paneTitle = DeviceRemovedCopy.TITLE }
            .testTag("device-removed"),
        contentAlignment = Alignment.Center,
    ) {
        Column(
            Modifier
                .padding(horizontal = FS.space.s6)
                .widthIn(max = 440.dp)
                .fillMaxWidth()
                .verticalScroll(rememberScrollState())
                .padding(vertical = FS.space.s6),
            verticalArrangement = Arrangement.spacedBy(FS.space.s3),
        ) {
            Text(
                DeviceRemovedCopy.TITLE,
                color = FS.colors.text,
                style = MaterialTheme.typography.headlineMedium.copy(fontSize = 28.sp, fontWeight = FontWeight.Medium),
                modifier = Modifier.semantics { heading() }.testTag("device-removed-title"),
            )
            Text(
                DeviceRemovedCopy.BODY,
                color = FS.colors.text,
                style = TextStyle(fontSize = 17.sp, lineHeight = 24.sp),
                modifier = Modifier.testTag("device-removed-body"),
            )
            Text(
                AccountGoneCopy.account(name),
                color = FS.colors.textMuted,
                style = TextStyle(fontFamily = FontFamily.Monospace, fontSize = 12.sp),
                modifier = Modifier.testTag("device-removed-name"),
            )
            FSPrimaryButton(
                label = DeviceRemovedCopy.JOIN,
                onClick = { leave(true) },
                block = true,
                large = true,
                modifier = Modifier.testTag("device-removed-join"),
            )
            FSGhostButton(
                label = DeviceRemovedCopy.REMOVE,
                onClick = { leave(false) },
                block = true,
                modifier = Modifier.testTag("device-removed-remove"),
            )
        }
    }
}
