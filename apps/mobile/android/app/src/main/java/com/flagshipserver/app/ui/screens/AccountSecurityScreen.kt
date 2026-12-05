// v1.2 Phase 4 — Settings → Account security. Kotlin/Compose mirror
// of iOS AccountSecurityScreen.swift. Surfaces the account-type badge
// + the four-step enrollment flow + a disable affordance.

package com.flagshipserver.app.ui.screens

import com.flagshipserver.app.core.FSStrings
import androidx.compose.ui.res.stringResource
import com.flagshipserver.app.core.fsString
import com.flagshipserver.app.R
import androidx.compose.foundation.selection.toggleable
import android.app.Activity
import android.graphics.BitmapFactory
import android.util.Base64
import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.ExpandLess
import androidx.compose.material.icons.outlined.ExpandMore
import androidx.compose.material.icons.outlined.Key
import androidx.compose.material.icons.outlined.Shield
import androidx.compose.material.icons.outlined.VerifiedUser
import com.flagshipserver.app.ui.components.AlertDialog
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CircularProgressIndicator
import com.flagshipserver.app.ui.components.OutlinedTextField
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
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.foundation.text.KeyboardOptions
import androidx.lifecycle.viewmodel.compose.viewModel
import androidx.lifecycle.viewmodel.initializer
import androidx.lifecycle.viewmodel.viewModelFactory
import androidx.navigation.NavController
import com.flagshipserver.app.core.LocalAppState
import com.flagshipserver.app.core.LocalFlagshipServerClient
import com.flagshipserver.app.keystore.CloudRecoveryEnrollment
import com.flagshipserver.app.core.Variant
import com.flagshipserver.app.keystore.Keystore
import com.flagshipserver.app.keystore.KeystoreIrkAccess
import com.flagshipserver.app.keystore.PasskeyCeremonyAdapter
import com.flagshipserver.app.keystore.PasskeyRecoveryManager
import com.flagshipserver.app.ui.components.FSCard
import com.flagshipserver.app.ui.components.FSDangerButton
import com.flagshipserver.app.ui.components.FSPrimaryButton
import com.flagshipserver.app.ui.components.FSScreen
import com.flagshipserver.app.ui.components.FSSecondaryButton
import com.flagshipserver.app.ui.components.FSSectionHeader
import com.flagshipserver.app.ui.theme.FS
import com.flagshipserver.app.viewmodels.AccountSecurityPhase
import com.flagshipserver.app.viewmodels.AccountSecurityViewModel
import com.flagshipserver.app.viewmodels.RotateAdminRootPhase
import com.flagshipserver.app.viewmodels.RotateAdminRootViewModel
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import com.flagshipserver.app.core.FlagshipDateFormat

@Composable
fun AccountSecurityScreen(nav: NavController) {
    val app = LocalAppState.current
    val server = LocalFlagshipServerClient.current
    val ctx = LocalContext.current
    val vm: AccountSecurityViewModel = viewModel(
        factory = viewModelFactory {
            initializer {
                AccountSecurityViewModel(
                    server = server,
                    username = { app.currentUser.value },
                    canChange = { com.flagshipserver.app.core.AddServerGate.allows(app) },
                    isOrganization = { runCatching { com.flagshipserver.app.keystore.KeystoreOrgSeatKeys(ctx.applicationContext).seats().isNotEmpty() }.getOrDefault(false) },
                )
            }
        },
    )
    // Code protection is an admin order (`.com` refuses any other key with
    // `totp-admin-only`): any other device sees it read-only, with the line.
    val canChange = vm.canChange()
    val phase = vm.phase.collectAsState().value
    val accountType = vm.accountType.collectAsState().value
    val totpEnrolledAt = vm.totpEnrolledAt.collectAsState().value
    val scope = rememberCoroutineScope()

    var showDisableDialog by remember { mutableStateOf(false) }
    var disableCode by remember { mutableStateOf("") }
    var showEnableSheet by remember { mutableStateOf(false) }

    val adminKey = rememberAdminKeyBackupController(server, app.currentUser.value)
    var advancedOpen by remember { mutableStateOf(false) }
    LaunchedEffect(Unit) {
        adminKey.refresh()
        vm.load()
        if (vm.isMultiDevice) advancedOpen = true
    }

    val multi = accountType == "multi"
    FSScreen(
        title = stringResource(R.string.account_security),
        onBack = { nav.popBackStack() },
    ) {
        FSCard {
            Row(verticalAlignment = Alignment.Top, horizontalArrangement = Arrangement.spacedBy(FS.space.s3)) {
                Icon(
                    if (multi) Icons.Outlined.VerifiedUser else Icons.Outlined.Shield,
                    contentDescription = null,
                    tint = if (multi) FS.colors.success else MaterialTheme.colorScheme.primary,
                    modifier = Modifier.size(24.dp),
                )
                Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Text(
                        stringResource(vm.badgeTitleRes),
                        style = MaterialTheme.typography.titleMedium,
                        modifier = Modifier.semantics { contentDescription = "account-security-badge" },
                    )
                    Text(
                        stringResource(vm.badgeDetailRes),
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        style = MaterialTheme.typography.bodyMedium,
                    )
                }
            }
        }

        AdminKeyBackupCard(adminKey)

        val codeProtection: @Composable () -> Unit = {
            Column(verticalArrangement = Arrangement.spacedBy(FS.space.s2)) {
                FSSectionHeader(if (multi) stringResource(R.string.currently_enabled) else stringResource(R.string.why_enable_this))
                Text(
                    if (multi)
                        fsString(R.string.your_totp_secret_was_generated_on, formatDate(totpEnrolledAt))
                    else
                        stringResource(R.string.a_second_factor_outside_googles_account),
                    style = MaterialTheme.typography.bodyMedium,
                    modifier = Modifier.padding(horizontal = FS.space.s4),
                )
            }

            Column(verticalArrangement = Arrangement.spacedBy(FS.space.s3)) {
                if (multi) {
                    FSDangerButton(
                        label = stringResource(R.string.turn_off_code_protection),
                        onClick = { showDisableDialog = true },
                        enabled = canChange,
                        block = true,
                        modifier = Modifier.semantics { contentDescription = "account-security-disable-btn" },
                    )
                } else {
                    FSPrimaryButton(
                        label = stringResource(R.string.turn_on_code_protection),
                        onClick = { showEnableSheet = true },
                        enabled = canChange,
                        block = true,
                        large = true,
                        modifier = Modifier.semantics { contentDescription = "account-security-enable-btn" },
                    )
                }
                if (!canChange) {
                    Text(
                        stringResource(R.string.only_an_admin_device_can_change_code_protection),
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        style = MaterialTheme.typography.bodySmall,
                        modifier = Modifier.semantics { contentDescription = "account-security-admin-only" },
                    )
                }
                if (phase is AccountSecurityPhase.Failed) {
                    Text(
                        phase.message,
                        color = MaterialTheme.colorScheme.error,
                        style = MaterialTheme.typography.bodyMedium,
                        modifier = Modifier.semantics { contentDescription = "account-security-failed-msg" },
                    )
                }
            }
        }
        when (vm.codeProtectionPlacement) {
            AccountSecurityViewModel.CodeProtectionPlacement.VISIBLE -> codeProtection()
            AccountSecurityViewModel.CodeProtectionPlacement.ADVANCED -> {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier
                        .fillMaxWidth()
                        .toggleable(value = advancedOpen, onValueChange = { advancedOpen = it })
                        .semantics { contentDescription = "account-security-advanced" },
                ) {
                    Text(stringResource(R.string.advanced), style = MaterialTheme.typography.titleMedium, modifier = Modifier.weight(1f))
                    Icon(
                        if (advancedOpen) Icons.Outlined.ExpandLess else Icons.Outlined.ExpandMore,
                        contentDescription = null,
                    )
                }
                if (advancedOpen) {
                    Text(
                        stringResource(R.string.code_protection_advanced_note),
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        style = MaterialTheme.typography.bodySmall,
                        modifier = Modifier.semantics { contentDescription = "account-security-advanced-note" },
                    )
                    codeProtection()
                }
            }
        }

        WatchQuickApproveCard(server = server, app = app)

        // Slice D (§5) — "Rotate admin key". Shown ONLY on a device that holds
        // the admin master root (greyed/absent otherwise).
        if (Variant.forceAdminRoot || Keystore.hasAdminRoot()) {
            AdminRootRotateCard(server = server, username = app.currentUser.value ?: "")
        }

        ResetAccountKeysCard(server = server, app = app)
    }

    if (showEnableSheet) {
        AccountSecurityEnableSheet(
            vm = vm,
            onDone = {
                showEnableSheet = false
                scope.launch { vm.load() }
            },
        )
    }

    if (showDisableDialog) {
        AlertDialog(
            onDismissRequest = { showDisableDialog = false },
            title = { Text(stringResource(R.string.turn_off_code_protection_2)) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(FS.space.s2)) {
                    Text(
                        stringResource(R.string.drops_your_totp_secret_recovery_codes),
                    )
                    OutlinedTextField(
                        value = disableCode,
                        onValueChange = { disableCode = it },
                        label = { Text(stringResource(R.string.n_6_digit_code_or_recovery_code)) },
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.NumberPassword),
                    )
                }
            },
            confirmButton = {
                TextButton(onClick = {
                    val code = disableCode
                    disableCode = ""
                    showDisableDialog = false
                    scope.launch { vm.disableEnrollment(code) }
                }) {
                    Text(stringResource(R.string.disable), color = FS.colors.danger)
                }
            },
            dismissButton = {
                TextButton(onClick = {
                    disableCode = ""
                    showDisableDialog = false
                }) { Text(stringResource(R.string.cancel)) }
            },
        )
    }
}

/** Slice D (§5) — the owner-facing "Rotate admin key" control. Mints a fresh
 *  admin master root, signs the old→new proof, submits it, and re-pins the new
 *  root locally. Type-to-confirm gate + a hard warning that rotation cuts off
 *  every OTHER admin device that held only the old bare root. When cloud
 *  recovery is enrolled, a follow-up step collects the recovery passphrase and
 *  re-wraps the NEW root under the existing credential (D-3 re-escrow) —
 *  otherwise a post-rotation recovery would restore the dead OLD root. */
@Composable
private fun AdminRootRotateCard(
    server: com.flagshipserver.app.api.FlagshipServerClient,
    username: String,
) {
    val ctx = LocalContext.current
    val activity = ctx as? Activity
    val passkeys = remember(ctx) { PasskeyRecoveryManager(ctx.applicationContext) }
    val vm: RotateAdminRootViewModel = viewModel(
        key = "rotate-admin-root",
        factory = viewModelFactory {
            initializer {
                RotateAdminRootViewModel(
                    server = server,
                    username = username,
                    // D-3 re-escrow — same ceremony wiring as RecoveryScreen's
                    // enroll(): biometric IRK consent up front, Argon2id + the
                    // wrap math off the main thread, the passkey PRF assert via
                    // the Activity-bound adapter.
                    reEscrow = { passphrase, newSeed ->
                        val act = activity
                            ?: throw IllegalStateException(FSStrings.get(R.string.open_this_screen_from_the_foreground))
                        val irkMaterial = KeystoreIrkAccess().resolve(FSStrings.get(R.string.update_your_recovery_backup))
                        withContext(Dispatchers.Default) {
                            CloudRecoveryEnrollment.reEscrowAdminRoot(
                                server = server,
                                passkeys = PasskeyCeremonyAdapter(passkeys, act),
                                irk = irkMaterial.signer,
                                irkPubHex = irkMaterial.pubHex,
                                username = username,
                                passphrase = passphrase,
                                newAdminRootSeed = newSeed,
                                now = System.currentTimeMillis(),
                            )
                        }
                    },
                )
            }
        },
    )
    val phase = vm.phase.collectAsState().value
    val scope = rememberCoroutineScope()
    var showConfirm by remember { mutableStateOf(false) }
    var confirmText by remember { mutableStateOf("") }
    var reEscrowPassphrase by remember { mutableStateOf("") }
    var skippedRecoveryUpdate by remember { mutableStateOf(false) }

    FSCard {
        Column(verticalArrangement = Arrangement.spacedBy(FS.space.s3)) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(FS.space.s3)) {
                Icon(Icons.Outlined.Key, contentDescription = null, tint = FS.colors.danger, modifier = Modifier.size(24.dp))
                Text(
                    stringResource(R.string.admin_key),
                    style = MaterialTheme.typography.titleMedium,
                    modifier = Modifier.semantics { contentDescription = "admin-root-rotate-title" },
                )
            }
            Text(
                stringResource(R.string.rotating_your_admin_key_mints_a),
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                style = MaterialTheme.typography.bodyMedium,
            )
            when (phase) {
                is RotateAdminRootPhase.Rotating -> Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(FS.space.s2),
                ) {
                    CircularProgressIndicator(modifier = Modifier.size(20.dp), strokeWidth = 2.dp)
                    Text(stringResource(R.string.rotating), color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
                is RotateAdminRootPhase.Done -> {
                    Text(
                        stringResource(R.string.admin_key_rotated_your_servers_adopt),
                        color = FS.colors.success,
                        style = MaterialTheme.typography.bodyMedium,
                        modifier = Modifier.semantics { contentDescription = "admin-root-rotate-done" },
                    )
                    if (skippedRecoveryUpdate) {
                        Text(
                            stringResource(R.string.your_recovery_backup_still_holds_your),
                            color = MaterialTheme.colorScheme.error,
                            style = MaterialTheme.typography.bodyMedium,
                            modifier = Modifier.semantics { contentDescription = "admin-root-reescrow-skipped-warning" },
                        )
                    }
                }
                is RotateAdminRootPhase.DoneNeedsRecoveryUpdate -> {
                    Text(
                        stringResource(R.string.your_admin_key_changed_enter_your),
                        style = MaterialTheme.typography.bodyMedium,
                        modifier = Modifier.semantics { contentDescription = "admin-root-reescrow-explainer" },
                    )
                    OutlinedTextField(
                        value = reEscrowPassphrase,
                        onValueChange = { reEscrowPassphrase = it },
                        label = { Text(stringResource(R.string.recovery_passphrase)) },
                        visualTransformation = PasswordVisualTransformation(),
                        enabled = !phase.updating,
                        modifier = Modifier
                            .fillMaxWidth()
                            .semantics { contentDescription = "admin-root-reescrow-passphrase" },
                    )
                    if (phase.errorMessage != null) {
                        Text(
                            phase.errorMessage,
                            color = MaterialTheme.colorScheme.error,
                            style = MaterialTheme.typography.bodyMedium,
                            modifier = Modifier.semantics { contentDescription = "admin-root-reescrow-error" },
                        )
                    }
                    if (phase.updating) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(FS.space.s2),
                        ) {
                            CircularProgressIndicator(modifier = Modifier.size(20.dp), strokeWidth = 2.dp)
                            Text(stringResource(R.string.updating_recovery_backup), color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                    } else {
                        FSPrimaryButton(
                            label = stringResource(R.string.update_recovery_backup),
                            onClick = {
                                val passphrase = reEscrowPassphrase
                                scope.launch {
                                    vm.updateRecoveryBackup(passphrase)
                                    if (vm.phase.value is RotateAdminRootPhase.Done) {
                                        reEscrowPassphrase = ""
                                    }
                                }
                            },
                            block = true,
                            modifier = Modifier.semantics { contentDescription = "admin-root-reescrow-btn" },
                        )
                        FSSecondaryButton(
                            label = stringResource(R.string.skip_for_now),
                            onClick = {
                                reEscrowPassphrase = ""
                                skippedRecoveryUpdate = true
                                vm.skipRecoveryUpdate()
                            },
                            block = true,
                            modifier = Modifier.semantics { contentDescription = "admin-root-reescrow-skip" },
                        )
                    }
                }
                is RotateAdminRootPhase.Failed -> Text(
                    phase.message,
                    color = MaterialTheme.colorScheme.error,
                    style = MaterialTheme.typography.bodyMedium,
                    modifier = Modifier.semantics { contentDescription = "admin-root-rotate-failed" },
                )
                RotateAdminRootPhase.Idle -> Unit
            }
            FSDangerButton(
                label = stringResource(R.string.rotate_admin_key),
                onClick = { showConfirm = true },
                block = true,
                modifier = Modifier.semantics { contentDescription = "admin-root-rotate-btn" },
            )
        }
    }

    if (showConfirm) {
        AlertDialog(
            onDismissRequest = { showConfirm = false; confirmText = "" },
            title = { Text(stringResource(R.string.rotate_admin_key_2)) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(FS.space.s2)) {
                    Text(
                        stringResource(R.string.this_cuts_off_every_other_admin),
                    )
                    OutlinedTextField(
                        value = confirmText,
                        onValueChange = { confirmText = it },
                        label = { Text(stringResource(R.string.type_rotate)) },
                        modifier = Modifier.semantics { contentDescription = "admin-root-rotate-confirm-field" },
                    )
                }
            },
            confirmButton = {
                TextButton(
                    enabled = confirmText.trim().equals("ROTATE", ignoreCase = true),
                    onClick = {
                        showConfirm = false
                        confirmText = ""
                        scope.launch { vm.rotate() }
                    },
                ) { Text(stringResource(R.string.rotate), color = FS.colors.danger) }
            },
            dismissButton = {
                TextButton(onClick = { showConfirm = false; confirmText = "" }) { Text(stringResource(R.string.cancel)) }
            },
        )
    }
}

/** Four-step enrollment dialog. Step indices follow the spec literally:
 *  1. Explainer + Continue.
 *  2. POST /enroll-begin → QR + manual key.
 *  3. Sample code → POST /enroll-confirm.
 *  4. Recovery codes display, gated by "I've saved these".
 */
@Composable
private fun AccountSecurityEnableSheet(
    vm: AccountSecurityViewModel,
    onDone: () -> Unit,
) {
    val phase = vm.phase.collectAsState().value
    val scope = rememberCoroutineScope()
    var sampleCode by remember { mutableStateOf("") }
    var savedRecoveryCodes by remember { mutableStateOf(false) }

    AlertDialog(
        onDismissRequest = {
            // Step-4 (Confirmed) MUST gate dismissal — losing the
            // codes is too dangerous to let a stray tap drop them.
            if (phase !is AccountSecurityPhase.Confirmed || savedRecoveryCodes) {
                vm.dismissEnrollment()
                onDone()
            }
        },
        title = { Text(stringResource(R.string.turn_on_code_protection)) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(FS.space.s3)) {
                when (phase) {
                    is AccountSecurityPhase.Idle, AccountSecurityPhase.Beginning ->
                        Step1(beginning = phase is AccountSecurityPhase.Beginning)
                    is AccountSecurityPhase.Staged -> Step2(
                        staged = phase,
                        sampleCode = sampleCode,
                        onSampleCodeChange = { sampleCode = it },
                    )
                    AccountSecurityPhase.Confirming -> Step3Pending()
                    is AccountSecurityPhase.Confirmed -> Step4(
                        codes = phase.recoveryCodes,
                        saved = savedRecoveryCodes,
                        onSavedChange = { savedRecoveryCodes = it },
                    )
                    is AccountSecurityPhase.Failed -> FailedRow(phase.message)
                    AccountSecurityPhase.Disabling, AccountSecurityPhase.Disabled -> Unit
                }
            }
        },
        confirmButton = {
            when (phase) {
                is AccountSecurityPhase.Idle, AccountSecurityPhase.Beginning -> TextButton(
                    onClick = { scope.launch { vm.beginEnrollment() } },
                    enabled = phase !is AccountSecurityPhase.Beginning,
                    modifier = Modifier.semantics { contentDescription = "account-security-step1-continue" },
                ) { Text(stringResource(R.string.continue_label)) }
                is AccountSecurityPhase.Staged -> TextButton(
                    onClick = { scope.launch { vm.confirmEnrollment(sampleCode) } },
                    enabled = sampleCode.trim().length == 6,
                    modifier = Modifier.semantics { contentDescription = "account-security-verify-btn" },
                ) { Text(stringResource(R.string.verify_code)) }
                AccountSecurityPhase.Confirming -> Unit
                is AccountSecurityPhase.Confirmed -> TextButton(
                    onClick = { vm.dismissEnrollment(); onDone() },
                    enabled = savedRecoveryCodes,
                    modifier = Modifier.semantics { contentDescription = "account-security-done-btn" },
                ) { Text(stringResource(R.string.done)) }
                is AccountSecurityPhase.Failed -> TextButton(
                    onClick = { vm.dismissEnrollment(); sampleCode = "" },
                ) { Text(stringResource(R.string.start_over)) }
                AccountSecurityPhase.Disabling, AccountSecurityPhase.Disabled -> Unit
            }
        },
        dismissButton = {
            TextButton(
                onClick = {
                    if (phase !is AccountSecurityPhase.Confirmed || savedRecoveryCodes) {
                        vm.dismissEnrollment()
                        onDone()
                    }
                },
                enabled = phase !is AccountSecurityPhase.Confirmed || savedRecoveryCodes,
            ) { Text(stringResource(R.string.cancel)) }
        },
    )
}

@Composable
private fun Step1(beginning: Boolean) {
    Text(
        stringResource(R.string.step_1_of_4),
        color = MaterialTheme.colorScheme.onSurfaceVariant,
        style = MaterialTheme.typography.labelLarge,
    )
    Text(
        stringResource(R.string.youll_need_an_authenticator_app_like),
    )
    Text(
        stringResource(R.string.with_code_protection_on_recovery_needs),
        color = MaterialTheme.colorScheme.onSurfaceVariant,
        style = MaterialTheme.typography.bodyMedium,
    )
    if (beginning) {
        CircularProgressIndicator()
    }
}

@Composable
private fun Step2(
    staged: AccountSecurityPhase.Staged,
    sampleCode: String,
    onSampleCodeChange: (String) -> Unit,
) {
    Text(
        stringResource(R.string.step_2_of_4_scan_or),
        color = MaterialTheme.colorScheme.onSurfaceVariant,
        style = MaterialTheme.typography.labelLarge,
    )
    FSCard {
        val image = decodeBase64Png(staged.qrPngBase64)
        if (image != null) {
            Image(
                bitmap = image.asImageBitmap(),
                contentDescription = stringResource(R.string.totp_qr_code),
                modifier = Modifier
                    .size(200.dp)
                    .semantics { contentDescription = "account-security-qr" },
            )
        } else {
            Text(
                staged.otpauthUrl,
                style = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
            )
        }
    }
    Text(
        stringResource(R.string.or_paste_this_manual_key),
        color = MaterialTheme.colorScheme.onSurfaceVariant,
        style = MaterialTheme.typography.bodyMedium,
    )
    Text(
        staged.secret,
        style = MaterialTheme.typography.bodyMedium.copy(fontFamily = FontFamily.Monospace),
        modifier = Modifier.semantics { contentDescription = "account-security-manual-secret" },
    )
    OutlinedTextField(
        value = sampleCode,
        onValueChange = onSampleCodeChange,
        label = { Text(stringResource(R.string.n_6_digit_code)) },
        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.NumberPassword),
        modifier = Modifier
            .fillMaxWidth()
            .semantics { contentDescription = "account-security-sample-code" },
    )
}

@Composable
private fun Step3Pending() {
    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(FS.space.s2)) {
        CircularProgressIndicator()
        Text(stringResource(R.string.verifying_your_code), color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}

@Composable
private fun Step4(
    codes: List<String>,
    saved: Boolean,
    onSavedChange: (Boolean) -> Unit,
) {
    Text(
        stringResource(R.string.step_4_of_4_save_your),
        style = MaterialTheme.typography.titleSmall,
    )
    Text(
        stringResource(R.string.print_these_or_store_them_in),
    )
    FSCard {
        Column(
            verticalArrangement = Arrangement.spacedBy(4.dp),
            modifier = Modifier.semantics { contentDescription = "account-security-recovery-codes" },
        ) {
            codes.forEach { code ->
                Text(
                    code,
                    style = MaterialTheme.typography.bodyMedium.copy(fontFamily = FontFamily.Monospace),
                )
            }
        }
    }
    Row(
        verticalAlignment = Alignment.CenterVertically,
        modifier = Modifier
            // The whole line is the control, so tapping its words ticks it too.
            .toggleable(value = saved, onValueChange = onSavedChange, role = androidx.compose.ui.semantics.Role.Checkbox)
            .semantics { contentDescription = "account-security-saved-toggle" },
    ) {
        Checkbox(checked = saved, onCheckedChange = null)
        Text(stringResource(R.string.ive_saved_these_somewhere_safe))
    }
}

@Composable
private fun FailedRow(message: String) {
    Text(
        stringResource(R.string.something_went_wrong),
        color = MaterialTheme.colorScheme.error,
        style = MaterialTheme.typography.titleSmall,
    )
    Text(
        message,
        style = MaterialTheme.typography.bodyMedium,
        modifier = Modifier.semantics { contentDescription = "account-security-failed-msg" },
    )
}

// The QR is displayed at a fixed 200.dp — well under this cap on every
// density — so downsampling never visibly softens it, but it keeps memory
// bounded if the server ever hands back a much larger PNG.
private const val QR_MAX_DECODED_DIMENSION_PX = 800

internal fun decodeBase64Png(base64: String): android.graphics.Bitmap? {
    return try {
        val bytes = Base64.decode(base64, Base64.DEFAULT)
        val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
        BitmapFactory.decodeByteArray(bytes, 0, bytes.size, bounds)
        var sample = 1
        while ((bounds.outWidth / (sample * 2)) >= QR_MAX_DECODED_DIMENSION_PX ||
            (bounds.outHeight / (sample * 2)) >= QR_MAX_DECODED_DIMENSION_PX
        ) {
            sample *= 2
        }
        val opts = BitmapFactory.Options().apply { inSampleSize = sample }
        BitmapFactory.decodeByteArray(bytes, 0, bytes.size, opts)
    } catch (_: Throwable) {
        null
    }
}

private fun formatDate(ms: Long?): String {
    if (ms == null) return FSStrings.get(R.string.an_unknown_date)
    return FlagshipDateFormat.format(ms)
}


/**
 * "Reset account keys" (docs/wipe-restart.md, docs/revocation-ui.md): the account-wide Wipe & restart ceremony, moved
 * here from each device's menu because it changes the whole account, not one device. New UMK, IRK and recovery
 * passkey; every other device and server must pair again; servers keep their data; this device keeps the account.
 */
@Composable
private fun ResetAccountKeysCard(
    server: com.flagshipserver.app.api.FlagshipServerClient,
    app: com.flagshipserver.app.core.AppState,
) {
    val ctx = LocalContext.current
    val toasts = com.flagshipserver.app.core.LocalToastCenter.current
    // The ceremony rotates the recovery passkey, so it runs the REAL CredentialManager provider: under the mock the
    // new UMK would be sealed to a passkey that does not exist and the account could not be recovered.
    val passkeys = remember(ctx) { PasskeyRecoveryManager(ctx.applicationContext) }
    val wipeVm: com.flagshipserver.app.viewmodels.WipeRestartViewModel = viewModel(
        factory = viewModelFactory {
            initializer {
                com.flagshipserver.app.viewmodels.WipeRestartViewModel(
                    server = server,
                    webAuthn = com.flagshipserver.app.keystore.PlatformWebAuthnProvider(
                        activity = { ctx as? Activity },
                        username = { app.currentUser.value },
                        manager = passkeys,
                    ),
                    username = { app.currentUser.value },
                )
            }
        },
    )
    val scope = rememberCoroutineScope()
    var confirm by remember { mutableStateOf(false) }
    var failure by remember { mutableStateOf<String?>(null) }
    var running by remember { mutableStateOf(false) }
    // The new account key is escrowed for cloud recovery under the recovery passkey AND this
    // passphrase (Q01 P11: no fixed PRF salt any more).
    var resetPassphrase by remember { mutableStateOf("") }

    Column(verticalArrangement = Arrangement.spacedBy(FS.space.s2)) {
        FSSectionHeader(stringResource(R.string.reset_account_keys))
        Text(
            stringResource(R.string.reset_account_keys_explanation),
            style = MaterialTheme.typography.bodyMedium,
            modifier = Modifier.padding(horizontal = FS.space.s4).semantics { contentDescription = "account-security-reset-keys-text" },
        )
        FSDangerButton(
            label = stringResource(R.string.reset_account_keys),
            onClick = { failure = null; confirm = true },
            enabled = !running,
            block = true,
            modifier = Modifier.semantics { contentDescription = "account-security-reset-keys" },
        )
        failure?.let {
            Text(it, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodyMedium)
        }
    }

    if (confirm) {
        AlertDialog(
            onDismissRequest = { confirm = false; resetPassphrase = "" },
            title = { Text(stringResource(R.string.reset_your_account_keys)) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(FS.space.s2)) {
                    Text(stringResource(R.string.reset_account_keys_confirm_message))
                    OutlinedTextField(
                        value = resetPassphrase,
                        onValueChange = { resetPassphrase = it },
                        label = { Text(stringResource(R.string.recovery_passphrase)) },
                        visualTransformation = PasswordVisualTransformation(),
                        modifier = Modifier
                            .fillMaxWidth()
                            .semantics { contentDescription = "account-security-reset-keys-passphrase" },
                    )
                }
            },
            confirmButton = {
                TextButton(enabled = resetPassphrase.length >= com.flagshipserver.app.keystore.CloudRecoveryEnrollment.MIN_PASSPHRASE, onClick = {
                    confirm = false
                    running = true
                    val passphrase = resetPassphrase
                    resetPassphrase = ""
                    scope.launch {
                        // The devices-list ETag fence is optional: the rate limit and the signature gate still apply.
                        wipeVm.run(currentEtag = null, passphrase = passphrase)
                        running = false
                        when (val phase = wipeVm.phase.value) {
                            com.flagshipserver.app.viewmodels.WipeRestartPhase.Completed -> {
                                toasts.success(FSStrings.get(R.string.done_all_other_devices_are_now))
                                // The account's identity just rotated: the in-memory session is stale.
                                app.signOut()
                            }
                            is com.flagshipserver.app.viewmodels.WipeRestartPhase.Failed -> failure = phase.message
                            else -> Unit
                        }
                    }
                }) {
                    Text(stringResource(R.string.reset_account_keys), color = FS.colors.danger)
                }
            },
            dismissButton = { TextButton(onClick = { confirm = false; resetPassphrase = "" }) { Text(stringResource(R.string.cancel)) } },
        )
    }
}
