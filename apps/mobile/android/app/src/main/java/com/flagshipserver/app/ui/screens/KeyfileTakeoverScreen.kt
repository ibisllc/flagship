// The countdown of a key-file takeover this phone's key started (an older build's key-file import), reopened from
// Settings, Trusted devices: Finish now once the wait is over, Close (the request stays pending), or Cancel this
// request (the re-pair objection, signed by the key the request would install). Mirror of the webapp's
// runImportGraceCountdown.

package com.flagshipserver.app.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.size
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Schedule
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
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import androidx.navigation.NavController
import com.flagshipserver.app.R
import com.flagshipserver.app.core.FSStrings
import com.flagshipserver.app.core.KeyfileSignIn
import com.flagshipserver.app.core.LocalFlagshipServerClient
import com.flagshipserver.app.core.fsString
import com.flagshipserver.app.ui.components.AlertDialog
import com.flagshipserver.app.ui.components.FSCard
import com.flagshipserver.app.ui.components.FSDangerButton
import com.flagshipserver.app.ui.components.FSPrimaryButton
import com.flagshipserver.app.ui.components.FSScreen
import com.flagshipserver.app.ui.components.FSSecondaryButton
import com.flagshipserver.app.ui.components.TextButton
import com.flagshipserver.app.ui.theme.FS
import com.flagshipserver.app.viewmodels.KeyfileTakeoverPhase
import com.flagshipserver.app.viewmodels.KeyfileTakeoverViewModel
import kotlinx.coroutines.launch

@Composable
fun KeyfileTakeoverScreen(nav: NavController, takeover: KeyfileSignIn.OwnTakeover) {
    val server = LocalFlagshipServerClient.current
    val scope = rememberCoroutineScope()
    val vm = remember(takeover) { KeyfileTakeoverViewModel(server, takeover) }
    val phase by vm.phase.collectAsState()
    var confirmCancel by remember { mutableStateOf(false) }

    FSScreen(
        title = stringResource(R.string.bringing_this_device_in),
        onBack = { nav.popBackStack() },
        modifier = Modifier.semantics { contentDescription = "keyfile-takeover-countdown" },
    ) {
        when (phase) {
            KeyfileTakeoverPhase.Cancelled -> Done(stringResource(R.string.request_cancelled_your_account_keeps_its_key)) { nav.popBackStack() }
            KeyfileTakeoverPhase.Finished -> Done(stringResource(R.string.keyfile_takeover_finished)) { nav.popBackStack() }
            else -> Countdown(
                completesAt = vm.completesAt,
                busy = phase == KeyfileTakeoverPhase.Busy,
                failure = (phase as? KeyfileTakeoverPhase.Failed)?.message,
                onFinish = { scope.launch { vm.finish() } },
                onClose = { nav.popBackStack() },
                onCancel = { confirmCancel = true },
            )
        }
    }

    if (confirmCancel) {
        AlertDialog(
            onDismissRequest = { confirmCancel = false },
            title = { Text(stringResource(R.string.cancel_this_request_q)) },
            text = { Text(stringResource(R.string.keyfile_takeover_cancel_message)) },
            confirmButton = {
                TextButton(
                    onClick = {
                        confirmCancel = false
                        scope.launch { vm.cancel() }
                    },
                    modifier = Modifier.semantics { contentDescription = "keyfile-takeover-cancel-confirm" },
                ) { Text(stringResource(R.string.cancel_this_request), color = MaterialTheme.colorScheme.error) }
            },
            dismissButton = {
                TextButton(onClick = { confirmCancel = false }) { Text(stringResource(R.string.keep_waiting)) }
            },
        )
    }
}

@Composable
private fun Countdown(
    completesAt: Long,
    busy: Boolean,
    failure: String?,
    onFinish: () -> Unit,
    onClose: () -> Unit,
    onCancel: () -> Unit,
) {
    var nowMs by remember { mutableStateOf(System.currentTimeMillis()) }
    LaunchedEffect(completesAt) {
        while (true) {
            nowMs = System.currentTimeMillis()
            kotlinx.coroutines.delay(1000)
        }
    }
    val remaining = (completesAt - nowMs).coerceAtLeast(0L)
    val elapsed = remaining == 0L
    Column(verticalArrangement = Arrangement.spacedBy(FS.space.s4)) {
        FSCard {
            Column(verticalArrangement = Arrangement.spacedBy(FS.space.s2)) {
                Row(verticalAlignment = Alignment.Top, horizontalArrangement = Arrangement.spacedBy(FS.space.s3)) {
                    Icon(Icons.Outlined.Schedule, contentDescription = null, tint = FS.colors.accent, modifier = Modifier.size(24.dp))
                    Text(
                        if (elapsed) stringResource(R.string.the_grace_period_has_elapsed_you_2)
                        else fsString(R.string.this_device_takes_over_in_your_2, formatRemaining(remaining)),
                        style = MaterialTheme.typography.bodyMedium,
                    )
                }
                Text(stringResource(R.string.keyfile_takeover_when_it_finishes), style = MaterialTheme.typography.bodyMedium)
                Text(
                    stringResource(R.string.keyfile_takeover_close_note),
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    style = MaterialTheme.typography.bodySmall,
                )
            }
        }
        if (failure != null) {
            Text(failure, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodyMedium,
                modifier = Modifier.semantics { contentDescription = "keyfile-takeover-error" })
        }
        FSPrimaryButton(
            label = stringResource(R.string.finish_now),
            onClick = onFinish,
            enabled = elapsed && !busy,
            block = true,
            large = true,
            modifier = Modifier.semantics { contentDescription = "keyfile-takeover-finish" },
        )
        FSSecondaryButton(
            label = stringResource(R.string.close),
            onClick = onClose,
            enabled = !busy,
            block = true,
            modifier = Modifier.semantics { contentDescription = "keyfile-takeover-close" },
        )
        FSDangerButton(
            label = stringResource(R.string.cancel_this_request),
            onClick = onCancel,
            enabled = !busy,
            block = true,
            modifier = Modifier.semantics { contentDescription = "keyfile-takeover-cancel" },
        )
    }
}

@Composable
private fun Done(message: String, onDone: () -> Unit) {
    Column(verticalArrangement = Arrangement.spacedBy(FS.space.s4)) {
        FSCard {
            Text(message, style = MaterialTheme.typography.bodyMedium,
                modifier = Modifier.semantics { contentDescription = "keyfile-takeover-done" })
        }
        FSPrimaryButton(label = stringResource(R.string.done), onClick = onDone, block = true)
    }
}

private fun formatRemaining(ms: Long): String {
    val s = ms / 1000
    val d = s / 86400; val h = (s % 86400) / 3600; val m = (s % 3600) / 60; val sec = s % 60
    return when {
        d > 0 -> FSStrings.get(R.string.d_h, d, h)
        h > 0 -> FSStrings.get(R.string.h_m, h, m)
        m > 0 -> FSStrings.get(R.string.m_s, m, sec)
        else -> "${sec}s"
    }
}
