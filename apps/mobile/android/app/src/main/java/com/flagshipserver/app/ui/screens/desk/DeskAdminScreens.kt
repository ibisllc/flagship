package com.flagshipserver.app.ui.screens.desk

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import com.flagshipserver.app.R
import com.flagshipserver.app.desk.CallRecord
import com.flagshipserver.app.desk.Shift
import com.flagshipserver.app.ui.components.FSChipItem
import com.flagshipserver.app.ui.components.FSChipRow
import com.flagshipserver.app.ui.components.FSDivider
import com.flagshipserver.app.ui.components.FSScreen
import com.flagshipserver.app.ui.components.FSSectionHeader
import com.flagshipserver.app.ui.theme.FS

/** [rep] null shows everyone. A missed call rang nobody, so it is listed only there. */
@Composable
fun DeskCallsScreen(calls: List<CallRecord>, rep: String?, onRep: (String?) -> Unit, onBack: () -> Unit) {
    val reps = calls.mapNotNull { it.rep }.distinct()
    val everyone = stringResource(R.string.desk_all_reps)
    FSScreen(title = stringResource(R.string.desk_calls), onBack = onBack) {
        FSChipRow(listOf(FSChipItem<String?>(null, everyone)) + reps.map { FSChipItem<String?>(it, it) }, rep, onRep)
        val shown = calls.filter { rep == null || it.rep == rep }
        if (shown.isEmpty()) Text(stringResource(R.string.desk_no_calls), color = FS.colors.textMuted)
        Column {
            shown.forEachIndexed { i, call ->
                if (i > 0) FSDivider(inset = 0.dp)
                CallRow(call, showRep = rep == null)
            }
        }
    }
}

/** One bar per shift on a shared time axis from [from] to [to]. */
@Composable
fun DeskTimesheetScreen(shifts: List<Shift>, from: Long, to: Long, onBack: () -> Unit) {
    FSScreen(title = stringResource(R.string.desk_who_clocked), onBack = onBack) {
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
            for (i in 0..3) Text(clock(from + (to - from) * i / 3), style = MaterialTheme.typography.labelMedium, color = FS.colors.textMuted)
        }
        shifts.groupBy { it.rep }.forEach { (rep, mine) ->
            Column(verticalArrangement = Arrangement.spacedBy(FS.space.s2), modifier = Modifier.padding(bottom = FS.space.s2)) {
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                    Text(rep, style = MaterialTheme.typography.titleMedium)
                    val answered = mine.sumOf { it.answered }
                    Text(pluralStringResource(R.plurals.desk_answered, answered, answered), style = MaterialTheme.typography.bodyMedium, color = FS.colors.textMuted)
                }
                val track = FS.colors.border.copy(alpha = 0.5f)
                val on = FS.colors.fill
                val lost = FS.colors.warning
                Canvas(Modifier.fillMaxWidth().height(14.dp)) {
                    val radius = CornerRadius(size.height / 2)
                    drawRoundRect(track, cornerRadius = radius)
                    val span = (to - from).toFloat()
                    mine.forEach { s ->
                        val x0 = ((s.startedAt - from) / span).coerceIn(0f, 1f) * size.width
                        val x1 = (((s.endedAt ?: to) - from) / span).coerceIn(0f, 1f) * size.width
                        drawRoundRect(if (s.endedBySystem) lost else on, Offset(x0, 0f), Size((x1 - x0).coerceAtLeast(size.height), size.height), radius)
                    }
                }
                mine.forEach { s ->
                    val end = s.endedAt?.let { clock(it) } ?: stringResource(R.string.desk_still_on)
                    Text("${clock(s.startedAt)} – $end", style = MaterialTheme.typography.bodySmall, color = FS.colors.textMuted)
                    if (s.endedBySystem) Text(stringResource(R.string.desk_ended_by_system), style = MaterialTheme.typography.bodySmall, color = FS.colors.warning)
                }
            }
        }
        Text(stringResource(R.string.desk_timesheet_note), style = MaterialTheme.typography.bodyMedium, color = FS.colors.textMuted)
    }
}
