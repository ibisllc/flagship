package com.flagshipserver.app.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Checkbox
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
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
import com.flagshipserver.app.ui.components.FSPrimaryButton
import com.flagshipserver.app.ui.components.FSRow
import com.flagshipserver.app.ui.theme.FS
import com.flagshipserver.app.viewmodels.AppSyncViewModel
import kotlinx.coroutines.launch

/**
 * "Keep running if a server goes down" (docs/app-sync-and-failover.md §7): the
 * switch, the servers it names (preferred primary first), the plan line, and
 * each server's part (Serving / Live copy / Copying…) or its error.
 */
@Composable
fun AppSyncSection(
    vm: AppSyncViewModel,
    syncRequested: Boolean,
    canChange: Boolean,
    readOnlyNote: String,
) {
    val rows by vm.rows.collectAsState()
    val draft by vm.draft.collectAsState()
    val editing by vm.editing.collectAsState()
    val busy by vm.busy.collectAsState()
    val message by vm.message.collectAsState()
    val scope = rememberCoroutineScope()
    val enabled = rows.isNotEmpty() && vm.enabled

    Column(verticalArrangement = Arrangement.spacedBy(FS.space.s2)) {
        FSGroup(header = stringResource(R.string.app_sync_header)) {
            if (syncRequested && !enabled && !editing) {
                FSRow(
                    title = stringResource(R.string.app_sync_requested),
                    titleColor = FS.colors.accentText,
                    trailing = if (canChange) ({
                        TextButton(onClick = { vm.startEditing() }, modifier = Modifier.semantics { testTag = "app-sync-requested-review" }) {
                            Text(stringResource(R.string.app_sync_review))
                        }
                    }) else null,
                    modifier = Modifier.semantics { testTag = "app-sync-requested" },
                )
                FSDivider(inset = 16.dp)
            }
            FSRow(
                title = stringResource(R.string.app_sync_switch),
                subtitle = stringResource(R.string.app_sync_plan),
                trailing = {
                    Switch(
                        checked = enabled || editing,
                        enabled = canChange && !busy && rows.isNotEmpty(),
                        onCheckedChange = { on ->
                            when {
                                on -> vm.startEditing()
                                editing && !enabled -> vm.cancelEditing()
                                else -> scope.launch { vm.turnOff() }
                            }
                        },
                        modifier = Modifier.semantics { testTag = "app-sync-switch" },
                    )
                },
            )
            if (editing) {
                FSDivider(inset = 16.dp)
                Text(
                    stringResource(R.string.app_sync_pick_servers),
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    style = MaterialTheme.typography.bodyMedium,
                    modifier = Modifier.padding(horizontal = FS.space.s4, vertical = FS.space.s2),
                )
                rows.forEach { row ->
                    val fqdn = row.pod.fqdn.lowercase()
                    val picked = fqdn in draft
                    val first = draft.firstOrNull() == fqdn
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        modifier = Modifier.fillMaxWidth().padding(start = FS.space.s2, end = FS.space.s4),
                    ) {
                        Checkbox(
                            checked = picked,
                            enabled = !busy,
                            onCheckedChange = { vm.toggle(fqdn) },
                            modifier = Modifier.semantics { testTag = "app-sync-pick-${row.pod.podId}" },
                        )
                        Text(
                            row.pod.name,
                            style = MaterialTheme.typography.bodyLarge,
                            modifier = Modifier.weight(1f).padding(start = FS.space.s2),
                        )
                        if (first) FSPill(label = stringResource(R.string.app_sync_main), kind = FSPillKind.Online)
                        else if (picked) {
                            TextButton(onClick = { vm.makePreferred(fqdn) }, enabled = !busy) {
                                Text(stringResource(R.string.app_sync_make_main))
                            }
                        }
                    }
                }
                if (rows.size < 2) {
                    Text(
                        AppSyncViewModel.NEEDS_TWO,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        style = MaterialTheme.typography.bodyMedium,
                        modifier = Modifier.padding(horizontal = FS.space.s4, vertical = FS.space.s2),
                    )
                }
                Row(
                    horizontalArrangement = Arrangement.spacedBy(FS.space.s2),
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier.padding(FS.space.s4),
                ) {
                    FSPrimaryButton(
                        label = stringResource(if (enabled) R.string.app_sync_save else R.string.app_sync_turn_on),
                        enabled = !busy && draft.size >= 2,
                        onClick = { scope.launch { vm.turnOn() } },
                        modifier = Modifier.semantics { testTag = "app-sync-send" },
                    )
                    FSGhostButton(label = stringResource(R.string.cancel), onClick = { vm.cancelEditing() })
                }
            } else if (enabled) {
                FSDivider(inset = 16.dp)
                FSRow(
                    title = stringResource(R.string.app_sync_change_servers),
                    onClick = if (canChange && !busy) ({ vm.startEditing() }) else null,
                    enabled = canChange && !busy,
                    titleColor = FS.colors.accentText,
                )
            }
            val shown = rows.filter { r ->
                r.sent != null || (r.seen as? AppSyncViewModel.Seen.Answered)?.status?.enabled == true ||
                    (enabled && r.seen is AppSyncViewModel.Seen.Unknown)
            }
            if (shown.isNotEmpty()) FSDivider(inset = 16.dp)
            shown.forEach { row -> StatusRow(row) }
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
private fun StatusRow(row: AppSyncViewModel.Row) {
    val status = (row.seen as? AppSyncViewModel.Seen.Answered)?.status
    val role = AppSyncViewModel.roleText(status)
    val error: String? = when (val s = row.sent) {
        is AppSyncViewModel.Sent.Failed -> s.reason
        else -> (row.seen as? AppSyncViewModel.Seen.Unknown)?.reason ?: status?.lastError?.takeIf { it.isNotEmpty() }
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
            role != null -> FSPill(
                label = role,
                kind = when (status?.role) {
                    "primary" -> FSPillKind.Online
                    "standby" -> if (status.cloned) FSPillKind.Online else FSPillKind.Provisioning
                    else -> FSPillKind.Provisioning
                },
            )
            row.seen is AppSyncViewModel.Seen.Unknown -> FSPill(label = stringResource(R.string.unknown), kind = FSPillKind.Idle)
        }
    }
}
