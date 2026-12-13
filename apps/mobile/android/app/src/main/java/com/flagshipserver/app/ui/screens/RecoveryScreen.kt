// Recovery management (Settings): configure cloud recovery on this device —
// create a passkey for flagshipserver.com, run a PRF-extension assertion to
// derive a 32-byte secret, wrap the UMK seed under it, save the envelope to
// Block Store + post a copy to /api/recovery/register so a fresh device can
// fetch. Restoring happens on the new device, from "I already have an
// account" (RecoverAccountViewModel), never from here: this device already
// holds the account key.
//
// MIRRORS: apps/mobile/ios/Sources/FlagshipUI/Screens/RecoveryScreen.swift +
// apps/mobile/ios/Sources/Flagship/Recovery.swift.

package com.flagshipserver.app.ui.screens

import androidx.compose.ui.res.stringResource
import com.flagshipserver.app.core.fsString
import com.flagshipserver.app.core.FSStrings
import com.flagshipserver.app.R
import android.app.Activity
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.height
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.unit.sp
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.size
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.HelpOutline
import androidx.compose.material.icons.outlined.Info
import androidx.compose.material.icons.outlined.Sync
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.testTag
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.navigation.NavController
import com.flagshipserver.app.core.LocalAppState
import com.flagshipserver.app.core.LocalFlagshipServerClient
import com.flagshipserver.app.core.LocalScreensClient
import com.flagshipserver.app.core.LocalToastCenter
import com.flagshipserver.app.core.NetworkErrorHumanizer
import com.flagshipserver.app.keystore.CloudRecoveryEnrollment
import com.flagshipserver.app.ui.components.PassphraseStrengthNote
import com.flagshipserver.app.ui.components.FSCard
import com.flagshipserver.app.ui.components.FSField
import com.flagshipserver.app.ui.components.FSGroup
import com.flagshipserver.app.ui.components.FSPill
import com.flagshipserver.app.ui.components.FSPillKind
import com.flagshipserver.app.ui.components.FSPrimaryButton
import com.flagshipserver.app.ui.components.FSRow
import com.flagshipserver.app.ui.components.FSScreen
import com.flagshipserver.app.ui.components.FSSecondaryButton
import com.flagshipserver.app.ui.theme.FS
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

private enum class RecoveryMode { Choose, Setup }
private enum class CloudStatus { Unknown, NotConfigured, Configured, Failed }

@Composable
fun RecoveryScreen(nav: NavController) {
    val app = LocalAppState.current
    val flagshipServer = LocalFlagshipServerClient.current
    val screensClient = LocalScreensClient.current
    val toasts = LocalToastCenter.current
    val ctx = LocalContext.current
    val activity = ctx as? Activity
    val scope = rememberCoroutineScope()

    var mode by remember { mutableStateOf(RecoveryMode.Choose) }
    var cloudStatus by remember { mutableStateOf(CloudStatus.Unknown) }
    var showReattachProgress by remember { mutableStateOf(false) }
    var working by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }
    var passphrase by remember { mutableStateOf("") }
    var passphraseConfirm by remember { mutableStateOf("") }
    // Why a second passkey prompt follows the create (see createPasskey).
    var note by remember { mutableStateOf<String?>(null) }
    var savedIn by remember { mutableStateOf(RecoveryProviderStore.read(ctx)) }
    // The account's record on `.com` (null = none): a record from before the passkey check can't be
    // downloaded (a "Set up cloud recovery again" row), and the admin's code check shows by it.
    var record by remember { mutableStateOf<com.flagshipserver.app.core.RecoveryRecordState?>(null) }
    var recordReads by remember { mutableStateOf(0) }
    val currentUser by app.currentUser.collectAsState()
    val totpVm = remember(flagshipServer) { com.flagshipserver.app.viewmodels.RecoveryTotpViewModel(flagshipServer, { app.currentUser.value }) }
    LaunchedEffect(currentUser, recordReads) {
        val u = currentUser
        if (u == null) {
            record = null
            cloudStatus = CloudStatus.Unknown
            totpVm.show(false)
            return@LaunchedEffect
        }
        try {
            record = com.flagshipserver.app.core.RecoveryStatusCache.state(u, flagshipServer)
            cloudStatus = if (record == null) CloudStatus.NotConfigured else CloudStatus.Configured
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (_: Throwable) {
            record = null
            cloudStatus = CloudStatus.Failed
        }
        totpVm.show(record?.totpRequired == true)
    }

    LaunchedEffect(screensClient) {
        while (true) {
            showReattachProgress = runCatching {
                screensClient.postRecoveryStatus().report?.hasActiveReattach == true
            }.getOrDefault(false)
            delay(5_000)
        }
    }

    var showHowItWorks by remember { mutableStateOf(false) }
    if (showHowItWorks) {
        com.flagshipserver.app.ui.components.AlertDialog(
            onDismissRequest = { showHowItWorks = false },
            title = { Text(stringResource(R.string.how_this_works)) },
            text = { Text(RECOVERY_HOW_IT_WORKS) },
            confirmButton = {
                com.flagshipserver.app.ui.components.TextButton(onClick = { showHowItWorks = false }) { Text(stringResource(R.string.close)) }
            },
        )
    }
    FSScreen(
        title = stringResource(R.string.cloud_recovery),
        onBack = { nav.popBackStack() },
        // "How this works" sits behind the (?) at the top right, as on iOS.
        actions = {
            androidx.compose.material3.IconButton(
                onClick = { showHowItWorks = true },
                modifier = Modifier.semantics { testTag = "recovery-how-it-works" },
            ) {
                Icon(
                    Icons.AutoMirrored.Outlined.HelpOutline,
                    contentDescription = stringResource(R.string.how_this_works),
                )
            }
        },
    ) {
        if (showReattachProgress) {
            FSGroup {
                FSRow(
                    title = stringResource(R.string.re_attach_progress),
                    subtitle = stringResource(R.string.see_per_app_re_anchoring_after),
                    icon = Icons.Outlined.Sync,
                    onClick = { nav.navigate("post-recovery") },
                    modifier = Modifier.semantics { testTag = "recovery-open-reattach-progress" },
                )
            }
        }

        if (error != null) {
            ErrorCard(error!!)
        }
        if (working && note != null) {
            FSCard(padding = PaddingValues(FS.space.s3), modifier = Modifier.semantics { testTag = "recovery-second-prompt" }) {
                Text(note!!, color = FS.colors.textMuted, style = MaterialTheme.typography.bodySmall)
            }
            Spacer(Modifier.height(FS.space.s2))
        }

        when (mode) {
            RecoveryMode.Choose -> {
                ChooseCard(
                    cloudStatus = cloudStatus,
                    savedIn = savedIn,
                    onSetup = { mode = RecoveryMode.Setup },
                )
                val rec = record
                if (rec?.passkeyMissing == true) {
                    // `.com` will never release this record: set-up runs again from scratch.
                    Spacer(Modifier.height(FS.space.s3))
                    FSGroup {
                        FSRow(
                            title = stringResource(R.string.recovery_set_up_again_title),
                            subtitle = stringResource(R.string.recovery_set_up_again_body),
                            icon = Icons.Outlined.Sync,
                            onClick = { mode = RecoveryMode.Setup },
                            modifier = Modifier.semantics { testTag = "recovery-update-row" },
                        )
                    }
                } else if (rec != null) {
                    Spacer(Modifier.height(FS.space.s3))
                    RecoveryTotpCard(totpVm, canChange = com.flagshipserver.app.keystore.Keystore.isAdminDevice())
                }
            }
            RecoveryMode.Setup -> SetupCard(
                working = working,
                passphrase = passphrase,
                onPassphrase = { passphrase = it },
                passphraseConfirm = passphraseConfirm,
                onPassphraseConfirm = { passphraseConfirm = it },
                onConfigure = {
                    if (activity == null) {
                        error = FSStrings.get(R.string.open_this_screen_from_the_foreground_2)
                        return@SetupCard
                    }
                    scope.launch {
                        working = true; error = null; note = null
                        try {
                            val done = CloudRecoverySetup.enroll(
                                activity = activity,
                                server = flagshipServer,
                                app = app,
                                passphrase = passphrase,
                                passphraseConfirm = passphraseConfirm,
                                onSecondPrompt = { note = SECOND_PASSKEY_PROMPT },
                            )
                            passphrase = ""; passphraseConfirm = ""
                            cloudStatus = CloudStatus.Configured
                            recordReads += 1
                            savedIn = done.provider
                            toasts.success(FSStrings.get(R.string.cloud_recovery_configured))
                            mode = RecoveryMode.Choose
                        } catch (t: Throwable) {
                            error = if (t is CloudRecoveryEnrollment.ValidationError) t.message
                            else NetworkErrorHumanizer.humanize(t, "cloud-recovery-setup")
                        } finally {
                            working = false; note = null
                        }
                    }
                },
                onCancel = {
                    passphrase = ""; passphraseConfirm = ""
                    mode = RecoveryMode.Choose
                },
            )
        }
    }
}

@Composable
private fun ChooseCard(
    cloudStatus: CloudStatus,
    savedIn: String?,
    onSetup: () -> Unit,
) {
    FSCard {
        Column(verticalArrangement = Arrangement.spacedBy(FS.space.s3)) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(FS.space.s3)) {
                Text(stringResource(R.string.cloud_recovery), style = MaterialTheme.typography.titleMedium, modifier = Modifier.weight(1f))
                FSPill(
                    when (cloudStatus) {
                        CloudStatus.Configured -> stringResource(R.string.configured)
                        CloudStatus.NotConfigured -> stringResource(R.string.not_set_up)
                        CloudStatus.Failed -> stringResource(R.string.couldnt_check)
                        CloudStatus.Unknown -> stringResource(R.string.checking)
                    },
                    kind = if (cloudStatus == CloudStatus.Configured) FSPillKind.Online else FSPillKind.Idle,
                )
            }
            if (cloudStatus == CloudStatus.Configured) {
                Text(
                    stringResource(R.string.recovery_active),
                    color = MaterialTheme.colorScheme.onSurface,
                    style = MaterialTheme.typography.titleSmall,
                    modifier = Modifier.semantics { testTag = "recovery-active" },
                )
                if (savedIn != null) {
                    Text(
                        fsString(R.string.your_passkey_is_saved_in, savedIn),
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        style = MaterialTheme.typography.bodyMedium,
                    )
                }
                Text(
                    RECOVER_ON_NEW_DEVICE,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    style = MaterialTheme.typography.bodyMedium,
                    modifier = Modifier.semantics { testTag = "recovery-new-device-hint" },
                )
            } else {
                Text(
                    stringResource(R.string.cloud_recovery_explainer),
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    style = MaterialTheme.typography.bodyMedium,
                    modifier = Modifier.semantics { testTag = "recovery-explainer" },
                )
                FSPrimaryButton(
                    label = stringResource(R.string.set_up_cloud_recovery),
                    onClick = onSetup,
                    block = true,
                    modifier = Modifier.semantics { testTag = "recovery-setup" },
                )
            }
        }
    }
}

@Composable
private fun SetupCard(
    working: Boolean,
    passphrase: String,
    onPassphrase: (String) -> Unit,
    passphraseConfirm: String,
    onPassphraseConfirm: (String) -> Unit,
    onConfigure: () -> Unit,
    onCancel: () -> Unit,
) {
    val canSubmit = !working &&
        passphrase.length >= CloudRecoveryEnrollment.MIN_PASSPHRASE &&
        passphrase == passphraseConfirm
    FSCard {
        Column(verticalArrangement = Arrangement.spacedBy(FS.space.s3)) {
            Text(stringResource(R.string.set_up_cloud_recovery), style = MaterialTheme.typography.titleMedium)
            Text(
                stringResource(R.string.pick_a_passphrase_8_characters_treat),
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                style = MaterialTheme.typography.bodyMedium,
            )
            FSField(
                value = passphrase,
                onValueChange = onPassphrase,
                label = stringResource(R.string.recovery_passphrase),
                helper = recoveryPassphraseHelper(passphrase),
                visualTransformation = PasswordVisualTransformation(),
                modifier = Modifier.semantics { testTag = "recovery-passphrase" },
            )
            PassphraseStrengthNote(passphrase)
            FSField(
                value = passphraseConfirm,
                onValueChange = onPassphraseConfirm,
                label = stringResource(R.string.confirm_passphrase),
                visualTransformation = PasswordVisualTransformation(),
            )
            FSPrimaryButton(
                label = if (working) stringResource(R.string.configuring) else stringResource(R.string.configure),
                onClick = onConfigure,
                enabled = canSubmit,
                block = true,
            )
            FSSecondaryButton(label = stringResource(R.string.cancel), onClick = onCancel, enabled = !working, block = true)
        }
    }
}

/** Provider-neutral: on Android the passkey may land in Google Password
 *  Manager, Samsung Pass or another passkey app. */
internal val RECOVERY_HOW_IT_WORKS get() =
    FSStrings.get(R.string.recovery_needs_both_your_recovery_passphrase)

/** Shown while the passkey app asks a second time right after the create. */
internal val SECOND_PASSKEY_PROMPT get() =
    FSStrings.get(R.string.your_passkey_app_needs_one_more)

/** Where restoring happens (iOS RecoveryScreen's line). */
internal val RECOVER_ON_NEW_DEVICE get() =
    FSStrings.get(R.string.if_you_lose_this_device_install)
