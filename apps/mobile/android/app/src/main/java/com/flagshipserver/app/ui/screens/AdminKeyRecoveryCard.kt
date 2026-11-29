package com.flagshipserver.app.ui.screens

import android.app.Activity
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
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
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.navigation.NavController
import com.flagshipserver.app.R
import com.flagshipserver.app.core.LocalAppState
import com.flagshipserver.app.core.fsString
import com.flagshipserver.app.keystore.PasskeyRecoveryManager
import com.flagshipserver.app.keystore.PlatformWebAuthnProvider
import com.flagshipserver.app.ui.components.AlertDialog
import com.flagshipserver.app.ui.components.FSCard
import com.flagshipserver.app.ui.components.FSPrimaryButton
import com.flagshipserver.app.ui.components.FSSecondaryButton
import com.flagshipserver.app.ui.components.OutlinedTextField
import com.flagshipserver.app.ui.components.TextButton
import com.flagshipserver.app.ui.theme.FS
import com.flagshipserver.app.viewmodels.TrustedDevicesViewModel
import kotlinx.coroutines.launch

/**
 * Recovering the admin key after the device that held it is lost (docs/account-key-rotation.md): the asker's wait and
 * Finish (then the account-key change with the lost device removed), an admin's Reject, and on a phone without the
 * admin key the way in, or the plain answer when the cloud recovery holds no copy of it.
 */
@Composable
fun AdminKeyRecoveryCard(vm: TrustedDevicesViewModel, nav: NavController, devices: List<TrustedDevicesViewModel.DirectoryDevice>) {
    val ui = vm.adminKeyRecovery.collectAsState().value
    val scope = rememberCoroutineScope()
    val ctx = LocalContext.current
    val app = LocalAppState.current
    var message by remember { mutableStateOf<String?>(null) }
    var askPassphrase by remember { mutableStateOf(false) }
    var passphrase by remember { mutableStateOf("") }
    var noEscrow by remember { mutableStateOf(false) }
    var chooseLost by remember { mutableStateOf(false) }
    var confirmReject by remember { mutableStateOf<com.flagshipserver.app.core.AdminKeyRecovery.Status?>(null) }
    var busy by remember { mutableStateOf(false) }
    LaunchedEffect(Unit) { vm.loadAdminKeyRecovery() }

    when (ui) {
        null -> Unit
        is TrustedDevicesViewModel.AdminKeyRecoveryUi.Mine -> FSCard(modifier = Modifier.testTag("akrec-mine")) {
            Column(verticalArrangement = Arrangement.spacedBy(FS.space.s2)) {
                Text(stringResource(R.string.akrec_waiting_title), style = MaterialTheme.typography.titleMedium)
                Text(
                    if (ui.status.ready) stringResource(R.string.akrec_ready_line) else fsString(R.string.akrec_waiting_line, formatCompletesAt(ui.status.completesAt)),
                    style = MaterialTheme.typography.bodyMedium,
                )
                message?.let { Text(it, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodyMedium) }
                if (ui.status.ready) {
                    FSPrimaryButton(stringResource(R.string.akrec_finish), onClick = { chooseLost = true }, modifier = Modifier.testTag("akrec-finish"))
                }
                FSSecondaryButton(stringResource(R.string.akrec_cancel), onClick = { scope.launch { vm.cancelAdminKeyRecovery() } })
            }
        }
        TrustedDevicesViewModel.AdminKeyRecoveryUi.Over -> FSCard(modifier = Modifier.testTag("akrec-over")) {
            Text(stringResource(R.string.akrec_vetoed_line), style = MaterialTheme.typography.bodyMedium)
        }
        is TrustedDevicesViewModel.AdminKeyRecoveryUi.Review -> FSCard(modifier = Modifier.testTag("akrec-review")) {
            Column(verticalArrangement = Arrangement.spacedBy(FS.space.s2)) {
                Text(stringResource(R.string.akrec_review_title), style = MaterialTheme.typography.titleMedium)
                Text(fsString(R.string.akrec_review_line, formatCompletesAt(ui.status.completesAt)), style = MaterialTheme.typography.bodyMedium)
                message?.let { Text(it, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodyMedium) }
                FSPrimaryButton(stringResource(R.string.akrec_reject), onClick = { confirmReject = ui.status }, modifier = Modifier.testTag("akrec-reject"))
            }
        }
        TrustedDevicesViewModel.AdminKeyRecoveryUi.Entry -> FSCard(modifier = Modifier.testTag("akrec-entry")) {
            Column(verticalArrangement = Arrangement.spacedBy(FS.space.s2)) {
                Text(stringResource(R.string.akrec_entry), style = MaterialTheme.typography.titleMedium)
                Text(stringResource(R.string.akrec_entry_line), style = MaterialTheme.typography.bodyMedium)
                message?.let { Text(it, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodyMedium) }
                FSSecondaryButton(stringResource(R.string.akrec_start), onClick = {
                    scope.launch { if (vm.hasAdminKeyEscrow()) askPassphrase = true else noEscrow = true }
                }, modifier = Modifier.testTag("akrec-start"))
            }
        }
    }

    if (askPassphrase) {
        AlertDialog(
            onDismissRequest = { askPassphrase = false },
            title = { Text(stringResource(R.string.akrec_start)) },
            text = {
                OutlinedTextField(
                    value = passphrase,
                    onValueChange = { passphrase = it },
                    label = { Text(stringResource(R.string.recovery_passphrase)) },
                    singleLine = true,
                    visualTransformation = PasswordVisualTransformation(),
                )
            },
            confirmButton = {
                TextButton(onClick = {
                    askPassphrase = false
                    if (busy) return@TextButton
                    busy = true
                    val pp = passphrase
                    passphrase = ""
                    scope.launch {
                        val webauthn = PlatformWebAuthnProvider(
                            activity = { ctx as? Activity },
                            username = { app.currentUser.value },
                            manager = PasskeyRecoveryManager(ctx.applicationContext),
                        )
                        when (val r = vm.askForAdminKey(pp, webauthn)) {
                            TrustedDevicesViewModel.AdminKeyAsk.Started -> message = null
                            TrustedDevicesViewModel.AdminKeyAsk.NoEscrow -> noEscrow = true
                            is TrustedDevicesViewModel.AdminKeyAsk.Failed -> message = r.reason
                        }
                        busy = false
                    }
                }) { Text(stringResource(R.string.akrec_start)) }
            },
            dismissButton = { TextButton(onClick = { askPassphrase = false; passphrase = "" }) { Text(stringResource(R.string.cancel)) } },
        )
    }

    if (noEscrow) {
        AlertDialog(
            onDismissRequest = { noEscrow = false },
            title = { Text(stringResource(R.string.akrec_no_escrow_title)) },
            text = { Text(stringResource(R.string.akrec_no_escrow_line), modifier = Modifier.testTag("akrec-no-escrow")) },
            confirmButton = { TextButton(onClick = { noEscrow = false }) { Text(stringResource(R.string.done)) } },
        )
    }

    if (chooseLost) {
        val others = devices.filter { !it.isCurrent }
        AlertDialog(
            onDismissRequest = { chooseLost = false },
            title = { Text(stringResource(R.string.akrec_choose_lost)) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(FS.space.s1)) {
                    for (d in others) {
                        TextButton(onClick = {
                            chooseLost = false
                            scope.launch {
                                val failed = vm.finishAdminKeyRecovery()
                                if (failed != null) {
                                    message = failed
                                } else {
                                    // At once: the lost device out, the account key and the admin key changed.
                                    nav.navigate("rotate-account-key-lost/${d.deviceId}")
                                }
                            }
                        }) { Text(d.displayName) }
                    }
                }
            },
            confirmButton = {},
            dismissButton = { TextButton(onClick = { chooseLost = false }) { Text(stringResource(R.string.cancel)) } },
        )
    }

    confirmReject?.let { s ->
        AlertDialog(
            onDismissRequest = { confirmReject = null },
            title = { Text(stringResource(R.string.akrec_review_title)) },
            text = { Text(fsString(R.string.akrec_review_line, formatCompletesAt(s.completesAt))) },
            confirmButton = {
                TextButton(onClick = {
                    confirmReject = null
                    scope.launch { message = vm.rejectAdminKeyRecovery(s) }
                }) { Text(stringResource(R.string.akrec_reject)) }
            },
            dismissButton = { TextButton(onClick = { confirmReject = null }) { Text(stringResource(R.string.keep_waiting)) } },
        )
    }
}
