// The server page's "Direct paths for strangers" (docs/overlay-network.md §10). Hidden on a box that
// doesn't serve it. Mirrors iOS OverlayStrangerCard.swift and the webapp's views/overlay-stranger.js.

package com.flagshipserver.app.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.material3.CircularProgressIndicator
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
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import com.flagshipserver.app.R
import com.flagshipserver.app.api.ScreensClient
import com.flagshipserver.app.core.AdminOrderGate
import com.flagshipserver.app.core.LocalAppState
import com.flagshipserver.app.ui.components.AlertDialog
import com.flagshipserver.app.ui.components.FSCard
import com.flagshipserver.app.ui.components.FSDangerButton
import com.flagshipserver.app.ui.components.FSPrimaryButton
import com.flagshipserver.app.ui.components.FSSectionHeader
import com.flagshipserver.app.ui.components.TextButton
import com.flagshipserver.app.ui.theme.FS
import com.flagshipserver.app.viewmodels.OverlayStrangerViewModel
import kotlinx.coroutines.launch

@Composable
internal fun OverlayStrangerCard(serverDomain: String, box: ScreensClient) {
    val app = LocalAppState.current
    val canManage = AdminOrderGate.allows(app)
    val vm = remember(serverDomain, box, canManage) { OverlayStrangerViewModel(serverDomain, box, canManage) }
    LaunchedEffect(vm) { vm.load() }
    val state by vm.state.collectAsState()
    if (!state.supported) return
    val scope = rememberCoroutineScope()
    var confirm by remember { mutableStateOf<Boolean?>(null) }

    Column(Modifier.testTag("sd-stranger"), verticalArrangement = Arrangement.spacedBy(FS.space.s3)) {
        FSSectionHeader(stringResource(R.string.ov_stranger_title))
        FSCard(padding = PaddingValues(FS.space.s4)) {
            if (!state.loaded) {
                CircularProgressIndicator()
                return@FSCard
            }
            Column(verticalArrangement = Arrangement.spacedBy(FS.space.s3)) {
                Text(
                    stringResource(if (vm.isOn) R.string.ov_stranger_on_line else R.string.ov_stranger_off_line),
                    color = if (vm.isOn) FS.colors.text else FS.colors.textMuted,
                    style = MaterialTheme.typography.bodyMedium.copy(fontWeight = if (vm.isOn) FontWeight.SemiBold else FontWeight.Normal),
                    modifier = Modifier.testTag("sd-stranger-state"),
                )
                Text(stringResource(R.string.ov_stranger_warning), color = FS.colors.textMuted, style = MaterialTheme.typography.bodySmall)
                if (!vm.canManage) {
                    Text(
                        stringResource(R.string.ov_stranger_admin_only),
                        color = FS.colors.textMuted,
                        style = MaterialTheme.typography.bodySmall,
                        modifier = Modifier.testTag("sd-stranger-admin-only"),
                    )
                } else if (vm.isOn) {
                    FSDangerButton(
                        label = stringResource(R.string.turn_off),
                        onClick = { confirm = false },
                        enabled = !state.busy,
                        block = true,
                        modifier = Modifier.testTag("sd-stranger-toggle"),
                    )
                } else {
                    FSPrimaryButton(
                        label = stringResource(R.string.turn_on),
                        onClick = { confirm = true },
                        enabled = !state.busy,
                        block = true,
                        modifier = Modifier.testTag("sd-stranger-toggle"),
                    )
                }
                state.error?.let {
                    Text(it, color = FS.colors.danger, style = MaterialTheme.typography.bodySmall, modifier = Modifier.testTag("sd-stranger-error"))
                } ?: state.notice?.let {
                    Text(it, color = FS.colors.textMuted, style = MaterialTheme.typography.bodySmall, modifier = Modifier.testTag("sd-stranger-notice"))
                }
            }
        }
    }

    confirm?.let { on ->
        AlertDialog(
            onDismissRequest = { confirm = null },
            title = { Text(stringResource(if (on) R.string.ov_stranger_confirm_on_title else R.string.ov_stranger_confirm_off_title)) },
            text = { Text(stringResource(if (on) R.string.ov_stranger_warning else R.string.ov_stranger_confirm_off_body)) },
            confirmButton = {
                TextButton(
                    onClick = {
                        confirm = null
                        scope.launch { vm.set(on) }
                    },
                    modifier = Modifier.testTag("sd-stranger-confirm"),
                ) { Text(stringResource(if (on) R.string.turn_on else R.string.turn_off)) }
            },
            dismissButton = { TextButton(onClick = { confirm = null }) { Text(stringResource(R.string.cancel)) } },
        )
    }
}
