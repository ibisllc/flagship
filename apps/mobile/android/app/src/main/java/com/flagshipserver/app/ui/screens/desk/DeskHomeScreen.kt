package com.flagshipserver.app.ui.screens.desk

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import com.flagshipserver.app.R
import com.flagshipserver.app.desk.CallRecord
import com.flagshipserver.app.desk.DeskHomeUi
import com.flagshipserver.app.ui.components.FSPrimaryButton
import com.flagshipserver.app.ui.components.FSScreen
import com.flagshipserver.app.ui.components.FSSecondaryButton
import com.flagshipserver.app.ui.components.FSSectionHeader
import com.flagshipserver.app.ui.theme.FS

@Composable
fun DeskHomeScreen(ui: DeskHomeUi, onClock: (Boolean) -> Unit) {
    val on = ui.clockedInSince != null
    val org = ui.org?.name.orEmpty()
    FSScreen(
        title = org,
        largeTitle = false,
        bottomBar = {
            Box(Modifier.fillMaxWidth().padding(FS.space.s4)) {
                val label = stringResource(if (ui.busy) R.string.desk_clocking else if (on) R.string.desk_clock_out else R.string.desk_clock_in)
                if (on) {
                    FSSecondaryButton(label, { onClock(false) }, Modifier.testTag("desk-clock"), enabled = !ui.busy, block = true, large = true)
                } else {
                    FSPrimaryButton(label, { onClock(true) }, Modifier.testTag("desk-clock"), enabled = !ui.busy, block = true, large = true)
                }
            }
        },
    ) {
        Column(Modifier.padding(vertical = FS.space.s6), verticalArrangement = Arrangement.spacedBy(FS.space.s2)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Box(Modifier.size(12.dp).background(if (on) FS.colors.success else FS.colors.textMuted.copy(alpha = 0.4f), CircleShape))
                Spacer(Modifier.width(FS.space.s3))
                Text(
                    stringResource(if (on) R.string.desk_on_title else R.string.desk_off_title),
                    style = MaterialTheme.typography.headlineMedium,
                )
            }
            Text(
                ui.clockedInSince?.let { stringResource(R.string.desk_on_since, clock(it)) }
                    ?: stringResource(R.string.desk_off_body, org),
                style = MaterialTheme.typography.bodyLarge,
                color = FS.colors.textMuted,
            )
            if (ui.failed) Text(stringResource(R.string.desk_clock_failed), color = FS.colors.danger, style = MaterialTheme.typography.bodyMedium)
        }
        if (on) {
            Row(Modifier.fillMaxWidth()) {
                BigCount(ui.queue.waiting, pluralStringResource(R.plurals.desk_waiting, ui.queue.waiting), Modifier.weight(1f))
                BigCount(ui.queue.onDesk, pluralStringResource(R.plurals.desk_on_desk, ui.queue.onDesk), Modifier.weight(1f))
            }
        }
        FSSectionHeader(stringResource(R.string.desk_recent_calls))
        if (ui.calls.isEmpty()) Text(stringResource(R.string.desk_no_calls), color = FS.colors.textMuted)
        ui.calls.take(4).forEach { CallRow(it, showRep = false) }
    }
}

@Composable
private fun BigCount(n: Int, label: String, modifier: Modifier) {
    Column(modifier) {
        Text("$n", style = MaterialTheme.typography.displaySmall)
        Text(label, style = MaterialTheme.typography.bodyMedium, color = FS.colors.textMuted)
    }
}

@Composable
internal fun CallRow(call: CallRecord, showRep: Boolean) {
    Row(Modifier.fillMaxWidth().padding(vertical = FS.space.s2), verticalAlignment = Alignment.CenterVertically) {
        Column(Modifier.weight(1f)) {
            Text(call.caller ?: stringResource(R.string.desk_anonymous), style = MaterialTheme.typography.titleMedium)
            val detail = listOfNotNull(if (showRep) call.rep else null, call.outcome).joinToString(" · ")
            if (call.missed) {
                Text(stringResource(R.string.desk_missed), style = MaterialTheme.typography.bodyMedium, color = FS.colors.danger)
            } else if (detail.isNotEmpty()) {
                Text(detail, style = MaterialTheme.typography.bodyMedium, color = FS.colors.textMuted)
            }
        }
        Column(horizontalAlignment = Alignment.End) {
            Text(clock(call.startedAt), style = MaterialTheme.typography.bodyMedium, color = FS.colors.textMuted)
            if (!call.missed) Text(elapsed(call.durationSeconds), style = MaterialTheme.typography.bodyMedium, color = FS.colors.textMuted)
        }
    }
}
