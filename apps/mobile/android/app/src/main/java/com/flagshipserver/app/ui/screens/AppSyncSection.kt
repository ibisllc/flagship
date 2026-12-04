package com.flagshipserver.app.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.testTag
import androidx.compose.ui.unit.dp
import com.flagshipserver.app.R
import com.flagshipserver.app.ui.components.FSDivider
import com.flagshipserver.app.ui.components.FSGhostButton
import com.flagshipserver.app.ui.components.FSGroup
import com.flagshipserver.app.ui.components.FSPill
import com.flagshipserver.app.ui.components.FSPillKind
import com.flagshipserver.app.ui.components.FSRow
import com.flagshipserver.app.ui.theme.FS
import com.flagshipserver.app.viewmodels.AppSyncViewModel
import kotlinx.coroutines.launch

/**
 * "Keep this app's data on every server" (docs/app-sync-and-failover.md §2, §7):
 * one switch, the rule in one sentence, who turned it on, why it is held back,
 * and one row per server with the app: Master / Copy / Copying… / Off and its
 * last error.
 */
@Composable
fun AppSyncSection(
    vm: AppSyncViewModel,
    /** The app's definition turns sync on (`data.sync: true`). */
    syncRequested: Boolean,
    canChange: Boolean,
    readOnlyNote: String,
) {
    val rows by vm.rows.collectAsState()
    val busy by vm.busy.collectAsState()
    val message by vm.message.collectAsState()
    val scope = rememberCoroutineScope()
    val on = vm.isOn(syncRequested)
    val fromApp = vm.turnedOnByApp(syncRequested)
    val blocked = vm.blocked

    Column(verticalArrangement = Arrangement.spacedBy(FS.space.s2)) {
        FSGroup(header = stringResource(R.string.app_sync_header)) {
            FSRow(
                title = stringResource(R.string.app_sync_keep_everywhere),
                subtitle = stringResource(R.string.app_sync_rule),
                trailing = {
                    Switch(
                        checked = on,
                        enabled = canChange && !busy && rows.isNotEmpty(),
                        onCheckedChange = { want -> scope.launch { vm.setOn(want) } },
                        modifier = Modifier.semantics { testTag = "app-sync-switch" },
                    )
                },
            )
            if (fromApp && on) {
                Note(stringResource(R.string.app_sync_from_app), tag = "app-sync-from-app")
            }
            if (blocked != null) {
                Note(blocked, tag = "app-sync-blocked", error = true)
            }
            PlanRightCaption("sync.apps", Modifier.padding(horizontal = FS.space.s4, vertical = FS.space.s1))
            if (rows.isNotEmpty()) FSDivider(inset = 16.dp)
            rows.forEach { row -> StatusRow(row) }
        }
        if (message != null) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(
                    message!!,
                    color = MaterialTheme.colorScheme.error,
                    style = MaterialTheme.typography.bodyMedium,
                    modifier = Modifier.weight(1f).padding(start = FS.space.s1).semantics { testTag = "app-sync-message" },
                )
                FSGhostButton(label = stringResource(R.string.app_sync_ok), onClick = { vm.dismissMessage() })
            }
        }
        if (!canChange) {
            Text(
                readOnlyNote,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                style = MaterialTheme.typography.bodySmall,
                modifier = Modifier.padding(horizontal = FS.space.s4),
            )
        }
    }
}

@Composable
private fun Note(text: String, tag: String, error: Boolean = false) {
    Text(
        text,
        color = if (error) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurfaceVariant,
        style = MaterialTheme.typography.bodyMedium,
        modifier = Modifier
            .padding(horizontal = FS.space.s4, vertical = FS.space.s1)
            .semantics { testTag = tag },
    )
}

@Composable
private fun StatusRow(row: AppSyncViewModel.Row) {
    val status = (row.seen as? AppSyncViewModel.Seen.Answered)?.status
    val error: String? = when (val s = row.sent) {
        is AppSyncViewModel.Sent.Failed -> s.reason
        else -> (row.seen as? AppSyncViewModel.Seen.Unknown)?.reason ?: status?.lastError?.takeIf { it.isNotEmpty() }?.let(AppSyncViewModel::blockedText)
    }
    Row(
        verticalAlignment = Alignment.CenterVertically,
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = FS.space.s4, vertical = FS.space.s2)
            .semantics { testTag = "app-sync-status-${row.pod.podId}" },
    ) {
        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text(row.pod.name, style = MaterialTheme.typography.bodyLarge)
            if (error != null) Text(error, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodyMedium)
        }
        when {
            row.sent is AppSyncViewModel.Sent.Sending -> FSPill(label = stringResource(R.string.app_sync_sending), kind = FSPillKind.Idle)
            row.seen is AppSyncViewModel.Seen.Loading -> Unit
            row.seen is AppSyncViewModel.Seen.Unknown -> FSPill(label = stringResource(R.string.unknown), kind = FSPillKind.Idle)
            else -> FSPill(
                label = AppSyncViewModel.roleText(status),
                kind = when {
                    status == null || !status.on -> FSPillKind.Idle
                    status.role == "primary" -> FSPillKind.Online
                    status.role == "standby" && status.cloned -> FSPillKind.Online
                    status.role == "off" -> FSPillKind.Idle
                    else -> FSPillKind.Provisioning
                },
            )
        }
    }
}
