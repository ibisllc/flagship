package com.flagshipserver.app.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.lifecycle.viewmodel.compose.viewModel
import com.flagshipserver.app.R
import com.flagshipserver.app.core.LocalAppState
import com.flagshipserver.app.ui.components.FSCard
import com.flagshipserver.app.ui.components.FSField
import com.flagshipserver.app.ui.components.FSPrimaryButton
import com.flagshipserver.app.ui.components.FSScreen
import com.flagshipserver.app.ui.components.FSSecondaryButton
import com.flagshipserver.app.ui.components.SecureWindow
import com.flagshipserver.app.ui.theme.FS
import com.flagshipserver.app.viewmodels.JoinDevicePhase
import com.flagshipserver.app.viewmodels.JoinDeviceViewModel
import kotlinx.coroutines.launch

/**
 * Join an account from this phone (Q01 P08). Scan the admin's QR pipe v3 code (or arrive with a `/join#v=3…` link),
 * compare the six digits and give this phone's name together, then wait while the admin approves on the other device.
 * No screenshots (FLAG_SECURE); leaving the screen ends the session for both devices. Port of iOS `JoinAccountScreen.swift`.
 */
@Composable
fun JoinDeviceScreen(initialLink: String?, onJoined: () -> Unit, onCancel: () -> Unit) {
    SecureWindow()
    val app = LocalAppState.current
    val vm: JoinDeviceViewModel = viewModel { JoinDeviceViewModel(app) }
    val phase by vm.phase.collectAsState()
    val scope = rememberCoroutineScope()
    var scanError by remember { mutableStateOf<String?>(null) }
    val badCode = stringResource(R.string.enrol_refusal_bad_code)
    LaunchedEffect(initialLink) { if (initialLink != null) vm.connect(initialLink) }
    DisposableEffect(Unit) { onDispose { vm.invalidate(); vm.cancel() } }

    FSScreen(
        title = stringResource(R.string.enrol_join_title),
        onBack = { vm.cancel(); onCancel() },
        modifier = Modifier.semantics { contentDescription = "join-device" },
    ) {
        when (val p = phase) {
            JoinDevicePhase.Idle -> Column(
                verticalArrangement = Arrangement.spacedBy(FS.space.s3),
                modifier = Modifier.semantics { contentDescription = "join-device-scan" },
            ) {
                Text(stringResource(R.string.enrol_point_camera), color = MaterialTheme.colorScheme.onSurfaceVariant, style = MaterialTheme.typography.bodyMedium)
                QRScanner(onScanned = { raw ->
                    if (vm.phase.value == JoinDevicePhase.Idle) {
                        if (JoinDeviceViewModel.isJoinLink(raw)) scope.launch { vm.connect(raw) } else scanError = badCode
                    }
                })
                scanError?.let { Text(it, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall) }
            }
            JoinDevicePhase.Connecting ->
                StatusPanel(stringResource(R.string.enrol_connecting), stringResource(R.string.enrol_connecting_detail), spinner = true)
            is JoinDevicePhase.ConfirmCode -> CodePanel(vm, p.code)
            JoinDevicePhase.WaitingForApproval ->
                StatusPanel(stringResource(R.string.enrol_waiting_approval), stringResource(R.string.enrol_waiting_approval_detail), spinner = true)
            JoinDevicePhase.Finishing ->
                StatusPanel(stringResource(R.string.enrol_joining), stringResource(R.string.enrol_joining_detail), spinner = true)
            is JoinDevicePhase.Joined -> {
                StatusPanel(
                    stringResource(R.string.enrol_joined, p.account),
                    stringResource(if (p.admin) R.string.enrol_joined_admin else R.string.enrol_joined_member),
                )
                FSPrimaryButton(label = stringResource(R.string.enrol_continue), onClick = onJoined, block = true, modifier = Modifier.testTag("join-device-continue"))
            }
            is JoinDevicePhase.Failed -> {
                StatusPanel(stringResource(R.string.enrol_couldnt_join), p.message, danger = true)
                FSSecondaryButton(label = stringResource(R.string.enrol_try_again), onClick = onCancel, block = true)
            }
            is JoinDevicePhase.Invalidated -> {
                StatusPanel(stringResource(R.string.enrol_cancelled), p.message, danger = true)
                FSSecondaryButton(label = stringResource(R.string.enrol_close), onClick = onCancel, block = true)
            }
        }
    }
}

@Composable
private fun CodePanel(vm: JoinDeviceViewModel, code: String) {
    var name by remember { mutableStateOf(android.os.Build.MODEL ?: "") }
    var nameError by remember { mutableStateOf<String?>(null) }
    val lengthError = stringResource(R.string.enrol_name_length)
    FSCard {
        Column(verticalArrangement = Arrangement.spacedBy(FS.space.s2)) {
            Text(stringResource(R.string.enrol_compare_codes), style = MaterialTheme.typography.titleMedium)
            Text(stringResource(R.string.enrol_both_screens), color = MaterialTheme.colorScheme.onSurfaceVariant, style = MaterialTheme.typography.bodyMedium)
            Text(
                formatSas(code),
                style = MaterialTheme.typography.displaySmall.copy(fontFamily = FontFamily.Monospace),
                modifier = Modifier.semantics { contentDescription = "join-device-sas" },
            )
            FSField(
                value = name,
                onValueChange = { name = it; nameError = null },
                label = stringResource(R.string.enrol_device_name),
                helper = stringResource(R.string.enrol_device_name_hint),
                error = nameError,
            )
        }
    }
    FSPrimaryButton(
        label = stringResource(R.string.enrol_codes_match_join),
        enabled = name.isNotBlank(),
        onClick = {
            val n = name.trim()
            if (n.isEmpty() || n.toByteArray(Charsets.UTF_8).size > 64) nameError = lengthError else vm.answerCode(true, n)
        },
        block = true,
        modifier = Modifier.testTag("join-device-codes-match"),
    )
    FSSecondaryButton(label = stringResource(R.string.enrol_no_they_differ), onClick = { vm.answerCode(false) }, block = true)
}
