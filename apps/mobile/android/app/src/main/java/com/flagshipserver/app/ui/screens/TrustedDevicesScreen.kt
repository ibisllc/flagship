// Trusted devices = peer-class devices on the user's account (push-
// token holders). Mirror of FlagshipUI/Screens/SettingsScreen.swift's
// "TRUSTED DEVICES" section, extracted into its own NavHost
// destination on Android because the Material 3 idiom is a list
// screen + ModalBottomSheet for per-row actions, rather than a
// stacked section inside Settings.

package com.flagshipserver.app.ui.screens

import com.flagshipserver.app.core.FSStrings
import androidx.compose.ui.res.stringResource
import com.flagshipserver.app.core.fsString
import com.flagshipserver.app.R
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.ui.platform.testTag
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.AccessTime
import androidx.compose.material.icons.outlined.AccountCircle
import androidx.compose.material.icons.outlined.Edit
import androidx.compose.material.icons.outlined.Laptop
import androidx.compose.material.icons.outlined.LockOpen
import androidx.compose.material.icons.outlined.MoreVert
import androidx.compose.material.icons.outlined.PhonelinkErase
import androidx.compose.material.icons.outlined.QrCode2
import androidx.compose.material.icons.outlined.Refresh
import androidx.compose.material.icons.outlined.Shield
import androidx.compose.material.icons.outlined.Sync
import androidx.compose.material.icons.outlined.Devices
import androidx.compose.material.icons.outlined.Language
import androidx.compose.material.icons.outlined.PhoneAndroid
import androidx.compose.material.icons.outlined.PhoneIphone
import com.flagshipserver.app.ui.components.AlertDialog
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.IconButton
import com.flagshipserver.app.ui.components.ModalBottomSheet
import com.flagshipserver.app.ui.components.OutlinedTextField
import androidx.compose.material3.Checkbox
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import com.flagshipserver.app.ui.components.TextButton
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
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.viewmodel.compose.viewModel
import androidx.lifecycle.viewmodel.viewModelFactory
import androidx.lifecycle.viewmodel.initializer
import androidx.navigation.NavController
import com.flagshipserver.app.api.PendingRePairSnapshot
import com.flagshipserver.app.core.LocalAppState
import com.flagshipserver.app.core.LocalFlagshipServerClient
import com.flagshipserver.app.keystore.Keystore
import com.flagshipserver.app.ui.components.FSCard
import com.flagshipserver.app.ui.components.FSSecondaryButton
import com.flagshipserver.app.ui.components.FSBarAction
import com.flagshipserver.app.ui.components.FSDivider
import com.flagshipserver.app.ui.components.FSGroup
import com.flagshipserver.app.ui.components.FSPill
import com.flagshipserver.app.ui.components.FSPillKind
import com.flagshipserver.app.ui.components.FSPrimaryButton
import com.flagshipserver.app.ui.components.FSRow
import com.flagshipserver.app.ui.components.FSScreen
import com.flagshipserver.app.ui.components.FSSectionHeader
import com.flagshipserver.app.ui.theme.FS
import com.flagshipserver.app.viewmodels.ReplaceDeviceViewModel
import com.flagshipserver.app.viewmodels.TrustedDevicesViewModel
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import com.flagshipserver.app.core.FlagshipDateFormat
import java.util.Date
import java.util.Locale

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun TrustedDevicesScreen(nav: NavController) {
    val app = LocalAppState.current
    val server = LocalFlagshipServerClient.current
    val vm: TrustedDevicesViewModel = viewModel(
        factory = viewModelFactory {
            initializer {
                TrustedDevicesViewModel(
                    server = server,
                    username = { app.currentUser.value },
                    profile = { app.activeProfile },
                    cacheNames = { accountName, deviceName ->
                        app.cachePresentationNames(accountName, deviceName)
                    },
                )
            }
        },
    )
    val state = vm.state.collectAsState().value
    val pendingRePair = vm.pendingRePair.collectAsState().value
    val keyfileTakeover = vm.keyfileTakeover.collectAsState().value
    val accountDisplayName = vm.accountDisplayName.collectAsState().value
    val currentUser = app.currentUser.collectAsState().value
    val scope = rememberCoroutineScope()
    var confirmReject by remember { mutableStateOf(false) }
    var rejectMessage by remember { mutableStateOf<String?>(null) }
    var sheetTarget by remember { mutableStateOf<TrustedDevicesViewModel.DirectoryDevice?>(null) }
    var confirmRemove by remember { mutableStateOf<TrustedDevicesViewModel.DirectoryDevice?>(null) }
    var removeFailure by remember { mutableStateOf<String?>(null) }
    var permissionTarget by remember { mutableStateOf<TrustedDevicesViewModel.DirectoryDevice?>(null) }
    var permissionKeep by remember { mutableStateOf(setOf<String>()) }
    var rotationAdvice by remember { mutableStateOf<String?>(null) }
    val keyProgress = vm.keyProgress.collectAsState().value
    var snackbarMsg by remember { mutableStateOf<String?>(null) }
    var nameEditMode by remember { mutableStateOf<String?>(null) }
    var nameEditTarget by remember { mutableStateOf<TrustedDevicesViewModel.DirectoryDevice?>(null) }
    var nameDraft by remember { mutableStateOf("") }
    val canManageNames = Keystore.isAdminDevice()
    // P15: a credential renames the account with `com.profile-write` (order:lifecycle) under its directory key.
    val canEditAccountName = canManageNames || remember {
        runCatching { com.flagshipserver.app.keystore.PhoneCredentialStore.shared.session()?.let { it.holds("order:lifecycle") && it.holds("use:directory") } }.getOrNull() == true
    }
    val podClients = com.flagshipserver.app.core.LocalPodClients.current
    LaunchedEffect(Unit) {
        vm.load()
        if (canManageNames) vm.loadKeyProgress(app.pods.value) { pod -> podClients.screens(pod) }
    }

    FSScreen(
        title = stringResource(R.string.trusted_devices),
        onBack = { nav.popBackStack() },
        actions = { FSBarAction(Icons.Outlined.Refresh, stringResource(R.string.refresh), onClick = { vm.load() }) },
    ) {
        FSGroup(header = stringResource(R.string.account)) {
            FSRow(
                title = accountDisplayName ?: "@${currentUser.orEmpty()}",
                subtitle = "@${currentUser.orEmpty()}",
                icon = Icons.Outlined.AccountCircle,
                iconTint = FS.colors.accent,
                onClick = if (canEditAccountName) ({
                    nameEditMode = "account"
                    nameDraft = accountDisplayName.orEmpty()
                }) else null,
                trailing = if (canEditAccountName) ({
                    Icon(Icons.Outlined.Edit, contentDescription = stringResource(R.string.edit_display_name), tint = MaterialTheme.colorScheme.onSurfaceVariant)
                }) else null,
            )
        }
        // M4 — pending re-pair banner. A replace started on THIS or ANY
        // other device surfaces here with a grace countdown and a
        // "Finalize now" entry into the finalize screen.
        // A key-file takeover this phone's key started: its own card, in place of the review and Replace cards.
        if (keyfileTakeover != null) {
            KeyfileTakeoverCard(onOpen = {
                nav.navigate("keyfile-takeover/${keyfileTakeover.version}/${keyfileTakeover.completesAt}/${keyfileTakeover.newIrkPubHex}")
            })
        } else {
            RecoveryReviewCard(
                snapshot = pendingRePair,
                canReject = canManageNames,
                message = rejectMessage,
                onReject = { confirmReject = true },
            )
            PendingRePairBanner(
                snapshot = pendingRePair,
                onFinalize = { completesAt -> nav.navigate("replace-finalize/$completesAt") },
            )
        }
        // Recovering the admin key after its device is lost (docs/account-key-rotation.md).
        AdminKeyRecoveryCard(vm, nav, (state as? TrustedDevicesViewModel.State.Loaded)?.devices.orEmpty())
        keyProgress?.takeIf { !it.complete }?.let { p ->
            AccountKeyProgressCard(p, onRetry = { scope.launch { vm.loadKeyProgress(app.pods.value) { pod -> podClients.screens(pod) } } })
        }
        Column(verticalArrangement = Arrangement.spacedBy(FS.space.s2)) {
            FSSectionHeader(stringResource(R.string.trusted_devices))
            Text(
                stringResource(R.string.phones_and_tablets_that_hold_your),
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                style = MaterialTheme.typography.bodyMedium,
                modifier = Modifier.padding(horizontal = FS.space.s1),
            )
            when (state) {
                is TrustedDevicesViewModel.State.Idle,
                is TrustedDevicesViewModel.State.Loading -> LoadingRow()
                is TrustedDevicesViewModel.State.Failed -> ErrorRow(message = state.reason, onRetry = { vm.load() })
                is TrustedDevicesViewModel.State.Loaded -> {
                    if (state.devices.isEmpty()) {
                        EmptyRow()
                    } else {
                        FSGroup {
                            state.devices.forEachIndexed { idx, d ->
                                TrustedDeviceRow(device = d, onMenu = { sheetTarget = d })
                                if (idx < state.devices.size - 1) FSDivider()
                            }
                        }
                    }
                }
            }
        }
        // Phase 3b — admin entry to the cross-device pairing QR. Adds a
        // collaborator's OWN phone (no shared iCloud); the added device
        // lands quarantined + non-admin.
        val canAddDevice = com.flagshipserver.app.core.AddServerGate.allowsAddDevice(app)
        Column(verticalArrangement = Arrangement.spacedBy(FS.space.s2)) {
            FSGroup {
                FSRow(
                    title = stringResource(R.string.add_a_device),
                    icon = Icons.Outlined.QrCode2,
                    iconTint = if (canAddDevice) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant,
                    titleColor = if (canAddDevice) FS.colors.accentText else MaterialTheme.colorScheme.onSurfaceVariant,
                    onClick = { nav.navigate("add-device") },
                    enabled = canAddDevice,
                    modifier = Modifier.semantics { contentDescription = "trusted-devices-add" },
                )
            }
            if (!canAddDevice) {
                Text(
                    com.flagshipserver.app.core.AddServerGate.ADD_DEVICE_ADMIN_ONLY,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    style = MaterialTheme.typography.bodySmall,
                    modifier = Modifier.padding(horizontal = FS.space.s1).semantics { contentDescription = "trusted-devices-add-admin-only" },
                )
            }
            Text(
                stringResource(R.string.for_your_own_phones_and_tablets),
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                style = MaterialTheme.typography.bodySmall,
                modifier = Modifier.padding(horizontal = FS.space.s1),
            )
        }
        snackbarMsg?.let {
            Text(it, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodyMedium)
        }
    }

    // Per-device actions: ModalBottomSheet is the Android idiom for
    // "tap a row, see options" — feels more native than an iOS-style
    // contextual menu.
    //
    // Each device: its name items and "Remove from account" (docs/revocation-ui.md). Resetting the account's
    // keys is account-wide and lives in Account security; this device leaves through Settings' "Remove this device".
    sheetTarget?.let { target ->
        ModalBottomSheet(onDismissRequest = { sheetTarget = null }) {
            Column(Modifier.padding(bottom = FS.space.s6)) {
                Column(
                    Modifier.padding(horizontal = FS.space.s6, vertical = FS.space.s2),
                    verticalArrangement = Arrangement.spacedBy(2.dp),
                ) {
                    Text(target.displayName, style = MaterialTheme.typography.titleLarge)
                    Text(
                        fsString(R.string.device, platformDisplay(target.platformClass), target.supportCode),
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        style = MaterialTheme.typography.bodyMedium,
                    )
                }
                if (target.isCurrent) {
                    FSRow(
                        title = stringResource(R.string.rename_this_device),
                        icon = Icons.Outlined.Edit,
                        onClick = {
                            nameEditMode = "self"
                            nameEditTarget = target
                            nameDraft = target.displayName
                            sheetTarget = null
                        },
                    )
                }
                if (canManageNames && !target.isCurrent) {
                    FSRow(
                        title = if (target.isManaged) stringResource(R.string.edit_managed_name) else stringResource(R.string.set_managed_name),
                        icon = Icons.Outlined.Shield,
                        onClick = {
                            nameEditMode = "managed"
                            nameEditTarget = target
                            nameDraft = target.displayName
                            sheetTarget = null
                        },
                    )
                    if (target.isManaged) {
                        FSRow(
                            title = stringResource(R.string.remove_managed_name),
                            icon = Icons.Outlined.LockOpen,
                            iconTint = MaterialTheme.colorScheme.error,
                            titleColor = MaterialTheme.colorScheme.error,
                            onClick = {
                                sheetTarget = null
                                scope.launch {
                                    if (!vm.removeManagedName(target.deviceId)) snackbarMsg = FSStrings.get(R.string.couldnt_remove_the_managed_name)
                                }
                            },
                        )
                    }
                    FSRow(
                        title = stringResource(R.string.edit_permissions),
                        icon = Icons.Outlined.Edit,
                        onClick = {
                            permissionTarget = target
                            permissionKeep = target.permissions.toSet()
                            sheetTarget = null
                        },
                        modifier = Modifier.semantics { contentDescription = "trusted-device-permissions" },
                    )
                    HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                }
                if (!target.isCurrent) {
                    FSRow(
                        title = stringResource(R.string.remove_from_account),
                        icon = Icons.Outlined.PhonelinkErase,
                        iconTint = MaterialTheme.colorScheme.error,
                        titleColor = MaterialTheme.colorScheme.error,
                        onClick = {
                            confirmRemove = target
                            sheetTarget = null
                        },
                        modifier = Modifier.semantics { contentDescription = "trusted-device-remove" },
                    )
                }
            }
        }
    }

    if (confirmReject) {
        AlertDialog(
            onDismissRequest = { confirmReject = false },
            title = { Text(com.flagshipserver.app.core.RecoveryReviewCopy.CONFIRM_TITLE) },
            text = { Text(com.flagshipserver.app.core.RecoveryReviewCopy.CONFIRM_MESSAGE) },
            confirmButton = {
                TextButton(onClick = {
                    confirmReject = false
                    scope.launch {
                        rejectMessage = when (val out = vm.vetoPendingRecovery()) {
                            is TrustedDevicesViewModel.RecoveryVetoOutcome.Rejected -> null
                            is TrustedDevicesViewModel.RecoveryVetoOutcome.AlreadyOver -> FSStrings.get(R.string.this_recovery_was_already_cancelled_or)
                            is TrustedDevicesViewModel.RecoveryVetoOutcome.Failed -> out.reason
                        }
                    }
                }) { Text(stringResource(R.string.reject_recovery)) }
            },
            dismissButton = { TextButton(onClick = { confirmReject = false }) { Text(stringResource(R.string.keep_waiting)) } },
        )
    }

    nameEditMode?.let { mode ->
        AlertDialog(
            onDismissRequest = { nameEditMode = null },
            title = {
                Text(when (mode) {
                    "account" -> stringResource(R.string.edit_display_name)
                    "self" -> stringResource(R.string.rename_this_device)
                    else -> stringResource(R.string.managed_device_name)
                })
            },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(FS.space.s3)) {
                    OutlinedTextField(
                        value = nameDraft,
                        onValueChange = { nameDraft = it },
                        label = { Text(stringResource(R.string.display_name)) },
                        singleLine = true,
                    )
                    Text(
                        stringResource(R.string.names_are_encrypted_and_apply_only),
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        style = MaterialTheme.typography.bodySmall,
                    )
                }
            },
            confirmButton = {
                TextButton(
                    enabled = nameDraft.isNotBlank(),
                    onClick = {
                        val target = nameEditTarget
                        nameEditMode = null
                        scope.launch {
                            val ok = when (mode) {
                                "account" -> vm.renameAccount(nameDraft)
                                "self" -> vm.renameCurrentDevice(nameDraft)
                                else -> target?.let { vm.setManagedName(it.deviceId, nameDraft) } ?: false
                            }
                            if (!ok) snackbarMsg = FSStrings.get(R.string.couldnt_save_the_encrypted_name_check)
                        }
                    },
                ) { Text(stringResource(R.string.save)) }
            },
            dismissButton = { TextButton(onClick = { nameEditMode = null }) { Text(stringResource(R.string.cancel)) } },
        )
    }

    permissionTarget?.let { target ->
        AlertDialog(
            onDismissRequest = { permissionTarget = null },
            title = { Text(stringResource(R.string.edit_permissions)) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(FS.space.s2)) {
                    Text(stringResource(R.string.tick_what_it_may_do_widen), style = MaterialTheme.typography.bodySmall)
                    permissionChoices(target).forEach { p ->
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Checkbox(checked = p in permissionKeep, onCheckedChange = { on -> permissionKeep = if (on) permissionKeep + p else permissionKeep - p })
                            Text(com.flagshipserver.app.viewmodels.EnrolText.permission(p))
                        }
                    }
                }
            },
            confirmButton = {
                TextButton(
                    enabled = permissionKeep.isNotEmpty() && permissionKeep != target.permissions.toSet(),
                    onClick = {
                        val keep = permissionChoices(target).filter { it in permissionKeep }
                        permissionTarget = null
                        scope.launch {
                            val outcome = vm.setPermissions(target, keep)
                            if (outcome is TrustedDevicesViewModel.RemoveOutcome.Failed) removeFailure = outcome.reason
                        }
                    },
                ) { Text(stringResource(R.string.save)) }
            },
            dismissButton = { TextButton(onClick = { permissionTarget = null }) { Text(stringResource(R.string.cancel)) } },
        )
    }

    rotationAdvice?.let { advice ->
        // O-1 (pq-suites §33.1). P27: start `umk-rotate` from here; until it lands the dialog is its entry point.
        AlertDialog(
            onDismissRequest = { rotationAdvice = null },
            title = { Text(stringResource(R.string.akr_change_account_key)) },
            text = { Text(stringResource(if (advice == "required") R.string.removed_device_held_key_in_software else R.string.removed_device_held_key)) },
            confirmButton = { TextButton(onClick = { rotationAdvice = null }) { Text(stringResource(R.string.done)) } },
        )
    }

    confirmRemove?.let { target ->
        AlertDialog(
            onDismissRequest = { confirmRemove = null },
            title = { Text(fsString(R.string.remove_device_from_account_title, target.displayName)) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(FS.space.s3)) {
                    Text(stringResource(R.string.remove_device_from_account_message))
                    // What it may still hold (pq-suites §33.1 R2): only an account-key change ends those copies.
                    val held = heldLines(target)
                    if (held.isNotEmpty()) {
                        Text(stringResource(R.string.it_may_still_have_copies_of))
                        held.forEach { Text("• $it", style = MaterialTheme.typography.bodySmall) }
                    }
                }
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        confirmRemove = null
                        scope.launch {
                            when (val outcome = vm.removeFromAccount(target)) {
                                is TrustedDevicesViewModel.RemoveOutcome.Failed -> removeFailure = outcome.reason
                                is TrustedDevicesViewModel.RemoveOutcome.Removed -> rotationAdvice = outcome.rotation
                            }
                        }
                    },
                    modifier = Modifier.testTag("trusted-device-remove-confirm"),
                ) {
                    Text(stringResource(R.string.remove_from_account), color = MaterialTheme.colorScheme.error)
                }
            },
            dismissButton = {
                TextButton(onClick = { confirmRemove = null }) { Text(stringResource(R.string.cancel)) }
            },
        )
    }

    removeFailure?.let { reason ->
        AlertDialog(
            onDismissRequest = { removeFailure = null },
            title = { Text(stringResource(R.string.couldnt_change_the_device)) },
            text = { Text(reason, modifier = Modifier.testTag("trusted-device-remove-failure")) },
            confirmButton = { TextButton(onClick = { removeFailure = null }) { Text(stringResource(R.string.done)) } },
        )
    }
}

@Composable
private fun LoadingRow() {
    FSCard {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(FS.space.s3)) {
            CircularProgressIndicator(strokeWidth = 2.dp, modifier = Modifier.size(20.dp))
            Text(stringResource(R.string.loading_devices), color = MaterialTheme.colorScheme.onSurfaceVariant, style = MaterialTheme.typography.bodyMedium)
        }
    }
}

@Composable
private fun ErrorRow(message: String, onRetry: () -> Unit) {
    FSCard(modifier = Modifier.testTag("trusted-devices-error")) {
        Column(verticalArrangement = Arrangement.spacedBy(FS.space.s3)) {
            Text(message, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodyMedium)
            com.flagshipserver.app.ui.components.FSSecondaryButton(label = stringResource(R.string.try_again), onClick = onRetry, modifier = Modifier.testTag("trusted-devices-retry"))
        }
    }
}

@Composable
private fun EmptyRow() {
    FSGroup {
        FSRow(
            title = stringResource(R.string.just_this_device),
            subtitle = stringResource(R.string.sign_in_on_another_phone_or),
            icon = Icons.Outlined.PhoneAndroid,
        )
    }
}

/** N04: a recovery of this account is waiting. An admin device can reject it; the new device
 *  has no admin authority until the wait ends. */
@Composable
private fun RecoveryReviewCard(
    snapshot: PendingRePairSnapshot?,
    canReject: Boolean,
    message: String?,
    onReject: () -> Unit,
) {
    val pending = snapshot?.pending ?: return
    if (!canReject || pending.objectedAt != null) return
    FSCard {
        Column(verticalArrangement = Arrangement.spacedBy(FS.space.s2)) {
            Text(
                stringResource(R.string.a_recovery_of_this_account_is),
                style = MaterialTheme.typography.titleMedium,
                modifier = Modifier.semantics { contentDescription = "recovery-review-card" },
            )
            Text(
                fsString(R.string.a_new_device_asked_to_take, formatCompletesAt(pending.completesAt)),
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                style = MaterialTheme.typography.bodyMedium,
            )
            Text(
                com.flagshipserver.app.core.RecoveryReviewCopy.UNUSUAL_NOTE,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                style = MaterialTheme.typography.bodyMedium,
            )
            if (message != null) Text(message, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodyMedium)
            FSPrimaryButton(
                label = stringResource(R.string.reject_recovery),
                onClick = onReject,
                block = true,
                modifier = Modifier.semantics { contentDescription = "recovery-review-reject-btn" },
            )
        }
    }
}

/** A key-file takeover this phone's key started is still pending on `.com` (webapp renderKeyfileTakeoverCard). */
@Composable
private fun KeyfileTakeoverCard(onOpen: () -> Unit) {
    FSCard {
        Column(verticalArrangement = Arrangement.spacedBy(FS.space.s2)) {
            Text(
                stringResource(R.string.your_key_file_request_is_pending),
                style = MaterialTheme.typography.titleMedium,
                modifier = Modifier.semantics { contentDescription = "keyfile-takeover-card" },
            )
            Text(
                stringResource(R.string.keyfile_takeover_card_body),
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                style = MaterialTheme.typography.bodyMedium,
            )
            FSSecondaryButton(
                label = stringResource(R.string.open_the_request),
                onClick = onOpen,
                block = true,
                modifier = Modifier.semantics { contentDescription = "keyfile-takeover-open" },
            )
        }
    }
}

/** M4 — the "Replace pending" banner. Renders only when the GET /re-pair
 *  snapshot carries an un-objected pending row (mirrors the webapp's
 *  shouldRenderBanner + iOS). The countdown ticks live; "Finalize now" is
 *  gated on the grace having elapsed and routes into the finalize screen. */
@Composable
private fun PendingRePairBanner(
    snapshot: PendingRePairSnapshot?,
    onFinalize: (Long) -> Unit,
) {
    if (!ReplaceDeviceViewModel.shouldRenderPendingBanner(snapshot)) return
    val pending = snapshot?.pending ?: return

    var nowTick by remember { mutableStateOf(System.currentTimeMillis()) }
    LaunchedEffect(Unit) {
        while (true) {
            nowTick = System.currentTimeMillis()
            delay(1000)
        }
    }
    val elapsed = ReplaceDeviceViewModel.graceElapsed(pending.completesAt, nowTick)

    FSCard {
        Column(verticalArrangement = Arrangement.spacedBy(FS.space.s2)) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(FS.space.s2)) {
                Icon(Icons.Outlined.Sync, contentDescription = null, tint = FS.colors.accent)
                Text(
                    stringResource(R.string.replace_pending),
                    style = MaterialTheme.typography.titleMedium,
                    modifier = Modifier.semantics { contentDescription = "pending-re-pair-banner" },
                )
            }
            Text(
                if (elapsed) {
                    stringResource(R.string.the_grace_window_has_elapsed_finalize)
                } else {
                    fsString(R.string.replace_pending_finalize_when_the_3, formatCompletesAt(pending.completesAt))
                },
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                style = MaterialTheme.typography.bodyMedium,
                modifier = Modifier.semantics { contentDescription = "pending-re-pair-banner-body" },
            )
            FSPrimaryButton(
                label = stringResource(R.string.finalize_now),
                onClick = { onFinalize(pending.completesAt) },
                enabled = elapsed,
                block = true,
                modifier = Modifier.semantics { contentDescription = "pending-re-pair-finalize-btn" },
            )
        }
    }
}

/** Absolute locale timestamp for the pending-re-pair banner's unlock time
 *  (mirrors the webapp's formatCompletesAt). Kept top-level so a test can
 *  assert the exact shape without Compose scaffolding. */
internal fun formatCompletesAt(ms: Long): String =
    FlagshipDateFormat.format(ms, includeTime = true)

@Composable
private fun TrustedDeviceRow(device: TrustedDevicesViewModel.DirectoryDevice, onMenu: () -> Unit) {
    val lines = buildList {
        add(fsString(R.string.device, platformDisplay(device.platformClass), device.supportCode))
        // Architecture v2: this phone's post-quantum key and how it is held ("PQ, hardware-wrapped").
        if (device.isCurrent) {
            com.flagshipserver.app.keystore.QuantumSafetyService.pqKeys?.entry("device", device.deviceId.lowercase())?.let {
                add(fsString(R.string.post_quantum_key, it.label.text))
            }
        }
        if (device.isManaged) {
            add(stringResource(R.string.administrator_managed))
        } else if (device.lastSeenAt > device.createdAt) {
            add(fsString(R.string.last_seen, relative(device.lastSeenAt)))
        }
    }
    FSRow(
        title = device.displayName,
        subtitle = lines.joinToString("\n"),
        icon = platformIcon(device.platformClass),
        iconTint = FS.colors.accent,
        onClick = onMenu,
        trailing = {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(FS.space.s1)) {
                if (device.isCurrent) FSPill(stringResource(R.string.this_device), FSPillKind.Online)
                IconButton(
                    onClick = onMenu,
                    modifier = Modifier.semantics {
                        contentDescription = "trusted-device-menu-${device.deviceId}"
                    },
                ) {
                    Icon(Icons.Outlined.MoreVert, contentDescription = null, tint = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
        },
    )
}

private fun platformIcon(raw: String?): ImageVector = when (raw) {
    "ios" -> Icons.Outlined.PhoneIphone
    "android" -> Icons.Outlined.PhoneAndroid
    "web" -> Icons.Outlined.Language
    "macos" -> Icons.Outlined.Laptop
    else      -> Icons.Outlined.Devices
}

private fun platformDisplay(raw: String?): String = when (raw) {
    "ios" -> "iPhone / iPad"
    "android" -> "Android"
    "web" -> FSStrings.get(R.string.web)
    "macos" -> FSStrings.get(R.string.mac)
    else -> FSStrings.get(R.string.device_2)
}

private fun relative(ms: Long): String = FlagshipDateFormat.format(ms)

/** The lines of what a removed credential may still hold (pq-suites §33.1 R2), deduplicated. */
private fun heldLines(d: TrustedDevicesViewModel.DirectoryDevice): List<String> =
    com.flagshipserver.app.core.pq.Revocation.report(d.kind, d.custody, d.permissions).items.mapNotNull { i ->
        when (i.item) {
            "umk", "srk" -> R.string.your_account_key
            "visitor-root" -> R.string.signing_in_to_your_apps_as_you
            "directory-key" -> R.string.your_devices_names
            "household-key" -> R.string.your_households_shared_key
            "thread-seed-root" -> R.string.your_voici_calls_and_messages
            "vault-root" -> R.string.your_vault
            "wallet-key" -> R.string.your_voucher_wallet
            else -> null
        }
    }.distinct().map { FSStrings.get(it) }

/** What an admin may grant beyond the current set (P28 follow-up: widening within the kind's limits, §28.4). */
private val WIDEN_CANDIDATES = listOf(
    "admin", "restore-unlock", "order:lifecycle", "order:apps", "order:members", "order:debug", "unlock:*", "backup-open:*",
    "wallet", "use:apps", "use:directory", "use:household", "use:calls", "use:vault",
)

/** The editor's list: the credential's permissions, then what it may still be given. */
private fun permissionChoices(d: TrustedDevicesViewModel.DirectoryDevice): List<String> =
    d.permissions + WIDEN_CANDIDATES.filter { it !in d.permissions && com.flagshipserver.app.core.pq.Revocation.permissionAllowed(d.kind, d.personLevel, it) }
