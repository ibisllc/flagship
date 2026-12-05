// "Ask for a code when recovering", by cloud recovery (Settings → Cloud recovery): the admin's
// optional authenticator code on the recovery download (RecoveryTotpViewModel). Only an admin device
// changes it; any other device sees it disabled with the admin-only sentence.

package com.flagshipserver.app.ui.screens

import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Key
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import com.flagshipserver.app.R
import com.flagshipserver.app.core.FSStrings
import com.flagshipserver.app.core.LocalToastCenter
import com.flagshipserver.app.ui.components.AlertDialog
import com.flagshipserver.app.ui.components.FSCard
import com.flagshipserver.app.ui.components.FSField
import com.flagshipserver.app.ui.components.FSRow
import com.flagshipserver.app.ui.components.Switch
import com.flagshipserver.app.ui.components.TextButton
import com.flagshipserver.app.ui.theme.FS
import com.flagshipserver.app.viewmodels.RecoveryTotpPhase
import com.flagshipserver.app.viewmodels.RecoveryTotpViewModel
import kotlinx.coroutines.launch

@Composable
fun RecoveryTotpCard(vm: RecoveryTotpViewModel, canChange: Boolean) {
    val phase by vm.phase.collectAsState()
    val enabled by vm.enabled.collectAsState()
    val scope = rememberCoroutineScope()
    val toasts = LocalToastCenter.current
    var confirmOff by remember { mutableStateOf(false) }
    val working = phase is RecoveryTotpPhase.Working

    FSCard(padding = PaddingValues(0.dp)) {
        Column {
            FSRow(
                title = stringResource(R.string.recovery_totp_row_title),
                subtitle = stringResource(R.string.recovery_totp_row_explainer),
                icon = Icons.Outlined.Key,
                enabled = canChange,
                trailing = {
                    Switch(
                        checked = enabled,
                        enabled = canChange && !working,
                        onCheckedChange = { want ->
                            if (want) scope.launch { vm.begin() } else confirmOff = true
                        },
                        modifier = Modifier.testTag("recovery-totp-toggle"),
                    )
                },
                modifier = Modifier.testTag("recovery-totp-row"),
            )
            if (!canChange) {
                Text(
                    stringResource(R.string.recovery_totp_admin_only),
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    style = MaterialTheme.typography.bodySmall,
                    modifier = Modifier.padding(horizontal = FS.space.s4, vertical = FS.space.s2).testTag("recovery-totp-admin-only"),
                )
            }
            (phase as? RecoveryTotpPhase.Failed)?.let {
                Text(
                    it.message,
                    color = MaterialTheme.colorScheme.error,
                    style = MaterialTheme.typography.bodyMedium,
                    modifier = Modifier.padding(horizontal = FS.space.s4, vertical = FS.space.s2).testTag("recovery-totp-error"),
                )
            }
        }
    }

    (phase as? RecoveryTotpPhase.Setup)?.let { setup ->
        RecoveryTotpSetupDialog(
            setup = setup,
            onConfirm = { code ->
                scope.launch {
                    vm.confirm(code)
                    if (vm.enabled.value) toasts.success(FSStrings.get(R.string.recovery_totp_on_done))
                }
            },
            onCancel = { vm.cancelSetup() },
        )
    }

    if (confirmOff) {
        AlertDialog(
            onDismissRequest = { confirmOff = false },
            title = { Text(stringResource(R.string.recovery_totp_off_title)) },
            text = { Text(stringResource(R.string.recovery_totp_off_body)) },
            confirmButton = {
                TextButton(
                    onClick = {
                        confirmOff = false
                        scope.launch {
                            vm.turnOff()
                            if (!vm.enabled.value && vm.phase.value is RecoveryTotpPhase.Idle) {
                                toasts.success(FSStrings.get(R.string.recovery_totp_off_done))
                            }
                        }
                    },
                    modifier = Modifier.testTag("recovery-totp-off-confirm"),
                ) { Text(stringResource(R.string.turn_off), color = FS.colors.danger) }
            },
            dismissButton = {
                TextButton(onClick = { confirmOff = false }) { Text(stringResource(R.string.cancel)) }
            },
            modifier = Modifier.testTag("recovery-totp-off"),
        )
    }
}

/** The secret, shown once (QR + the text key), then one code from the authenticator app. */
@Composable
private fun RecoveryTotpSetupDialog(
    setup: RecoveryTotpPhase.Setup,
    onConfirm: (String) -> Unit,
    onCancel: () -> Unit,
) {
    var code by remember(setup.begin.pending) { mutableStateOf("") }
    AlertDialog(
        onDismissRequest = onCancel,
        title = { Text(stringResource(R.string.recovery_totp_setup_title)) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(FS.space.s3)) {
                Text(stringResource(R.string.recovery_totp_setup_body), style = MaterialTheme.typography.bodyMedium)
                val image = remember(setup.begin.qrPngBase64) {
                    setup.begin.qrPngBase64.takeIf { it.isNotEmpty() }?.let { decodeBase64Png(it) }
                }
                if (image != null) {
                    Image(
                        bitmap = image.asImageBitmap(),
                        contentDescription = stringResource(R.string.totp_qr_code),
                        modifier = Modifier.size(200.dp).testTag("recovery-totp-qr"),
                    )
                }
                Text(
                    stringResource(R.string.or_paste_this_manual_key),
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    style = MaterialTheme.typography.bodyMedium,
                )
                Text(
                    setup.begin.secret,
                    style = MaterialTheme.typography.bodyMedium.copy(fontFamily = FontFamily.Monospace),
                    modifier = Modifier.testTag("recovery-totp-secret"),
                )
                FSField(
                    value = code,
                    onValueChange = { v -> code = v.filter { it.isDigit() }.take(6) },
                    label = stringResource(R.string.n_6_digit_code),
                    keyboardType = KeyboardType.NumberPassword,
                    error = setup.error,
                    modifier = Modifier.testTag("recovery-totp-code"),
                )
            }
        },
        confirmButton = {
            TextButton(
                enabled = code.length == 6,
                onClick = { onConfirm(code) },
                modifier = Modifier.testTag("recovery-totp-turn-on"),
            ) { Text(stringResource(R.string.turn_on)) }
        },
        dismissButton = {
            TextButton(onClick = onCancel) { Text(stringResource(R.string.cancel)) }
        },
        modifier = Modifier.testTag("recovery-totp-setup"),
    )
}
