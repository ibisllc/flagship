package com.flagshipserver.app.ui.screens.desk

import android.text.format.DateUtils
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.ChevronLeft
import androidx.compose.material.icons.outlined.ChevronRight
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import com.flagshipserver.app.R
import com.flagshipserver.app.desk.CallRecord
import com.flagshipserver.app.desk.Shift
import com.flagshipserver.app.ui.components.FSChipItem
import com.flagshipserver.app.ui.components.FSChipRow
import com.flagshipserver.app.ui.components.FSDivider
import com.flagshipserver.app.ui.components.FSScreen
import com.flagshipserver.app.ui.theme.FS
import java.util.Calendar

/** [rep] null shows everyone, with one bar per person on a shared scale. [now] decides what "Today" means. */
@Composable
fun DeskCallsScreen(calls: List<CallRecord>, rep: String?, now: Long, onRep: (String?) -> Unit, onCallBack: (String) -> Unit, onBack: () -> Unit) {
    val reps = calls.mapNotNull { it.rep }.distinct()
    val everyone = stringResource(R.string.desk_all_people)
    FSScreen(title = stringResource(R.string.desk_calls), onBack = onBack) {
        FSChipRow(listOf(FSChipItem<String?>(null, everyone)) + reps.map { FSChipItem<String?>(it, it) }, rep, onRep)
        val shown = calls.filter { rep == null || it.rep == rep }
        if (shown.isEmpty()) Text(stringResource(R.string.desk_no_calls), style = MaterialTheme.typography.bodyLarge, color = FS.colors.textMuted)
        if (rep == null) {
            val most = reps.maxOfOrNull { who -> calls.count { it.rep == who } } ?: 0
            reps.forEach { who -> Tally(who, calls.filter { it.rep == who }, most) }
        }
        val today = startOfDay(now)
        shown.groupBy { startOfDay(it.startedAt) }.toSortedMap(reverseOrder()).forEach { (day, list) ->
            DeskHeading(
                when (day) {
                    today -> stringResource(R.string.desk_today)
                    startOfDay(today - 1) -> stringResource(R.string.desk_yesterday)
                    else -> date(day)
                },
            )
            Column {
                list.forEachIndexed { i, call ->
                    if (i > 0) FSDivider(inset = 0.dp)
                    CallRow(call, showRep = rep == null, onCallBack = onCallBack)
                }
            }
        }
    }
}

private fun startOfDay(at: Long): Long = Calendar.getInstance().apply {
    timeInMillis = at
    set(Calendar.HOUR_OF_DAY, 0); set(Calendar.MINUTE, 0); set(Calendar.SECOND, 0); set(Calendar.MILLISECOND, 0)
}.timeInMillis

@Composable
private fun date(day: Long): String = DateUtils.formatDateTime(
    LocalContext.current, day,
    DateUtils.FORMAT_SHOW_DATE or DateUtils.FORMAT_SHOW_WEEKDAY or DateUtils.FORMAT_ABBREV_ALL or DateUtils.FORMAT_NO_YEAR,
)

@Composable
private fun Tally(who: String, mine: List<CallRecord>, most: Int) {
    val missed = mine.count { it.missed }
    val answered = mine.size - missed
    val track = FS.colors.border.copy(alpha = 0.5f)
    val done = FS.colors.fill
    val lost = FS.colors.warning
    Column(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(FS.space.s1)) {
        Row(Modifier.fillMaxWidth()) {
            Text(who, style = MaterialTheme.typography.titleMedium, modifier = Modifier.weight(1f))
            Text(pluralStringResource(R.plurals.desk_answered, answered, answered), style = MaterialTheme.typography.bodyMedium)
        }
        Canvas(Modifier.fillMaxWidth().height(10.dp)) {
            val radius = CornerRadius(size.height / 2)
            drawRoundRect(track, cornerRadius = radius)
            if (most > 0) {
                val unit = size.width / most
                drawRoundRect(done, size = Size(unit * answered, size.height), cornerRadius = radius)
                if (missed > 0) drawRoundRect(lost, Offset(unit * answered, 0f), Size(unit * missed, size.height), radius)
            }
        }
        if (missed > 0) Text(pluralStringResource(R.plurals.desk_missed_count, missed, missed), style = MaterialTheme.typography.bodyMedium, color = FS.colors.warning)
    }
}

/** One bar per person on a shared time axis from [from] to [to]; nothing is drawn after [now]. */
@Composable
fun DeskTimesheetScreen(shifts: List<Shift>, from: Long, to: Long, now: Long, onDay: (Int) -> Unit, onBack: () -> Unit) {
    FSScreen(title = stringResource(R.string.desk_hours), onBack = onBack) {
        Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
            IconButton(onClick = { onDay(-1) }) { Icon(Icons.Outlined.ChevronLeft, contentDescription = stringResource(R.string.desk_previous_day)) }
            Text(date(from), style = MaterialTheme.typography.titleMedium, textAlign = TextAlign.Center, modifier = Modifier.weight(1f))
            IconButton(onClick = { onDay(1) }, enabled = to <= now) { Icon(Icons.Outlined.ChevronRight, contentDescription = stringResource(R.string.desk_next_day)) }
        }
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
            for (i in 0..3) Text(clock(from + (to - from) * i / 3), style = MaterialTheme.typography.bodyMedium, color = FS.colors.textMuted)
        }
        val today = now in from until to
        if (today) Text(stringResource(R.string.desk_now_line, clock(now)), style = MaterialTheme.typography.bodyMedium)
        shifts.groupBy { it.rep }.forEach { (rep, mine) ->
            Column(verticalArrangement = Arrangement.spacedBy(FS.space.s1), modifier = Modifier.padding(bottom = FS.space.s2)) {
                Row(Modifier.fillMaxWidth()) {
                    Text(rep, style = MaterialTheme.typography.titleMedium, modifier = Modifier.weight(1f))
                    val answered = mine.sumOf { it.answered }
                    Text(pluralStringResource(R.plurals.desk_answered, answered, answered), style = MaterialTheme.typography.bodyMedium, color = FS.colors.textMuted)
                }
                val track = FS.colors.border.copy(alpha = 0.5f)
                val on = FS.colors.fill
                val lost = FS.colors.warning
                val mark = FS.colors.text
                Canvas(Modifier.fillMaxWidth().height(20.dp)) {
                    val span = (to - from).toFloat()
                    fun x(at: Long) = ((at - from) / span).coerceIn(0f, 1f) * size.width
                    val bar = 12.dp.toPx()
                    val top = (size.height - bar) / 2
                    val radius = CornerRadius(3.dp.toPx())
                    drawRoundRect(track, Offset(0f, top), Size(size.width, bar), radius)
                    mine.forEach { s ->
                        val x0 = x(s.startedAt)
                        val x1 = x(minOf(s.endedAt ?: now, now))
                        if (x1 > x0) drawRoundRect(on, Offset(x0, top), Size(x1 - x0, bar), radius)
                        if (s.endedBySystem) drawRoundRect(lost, Offset(x1 - 6.dp.toPx(), top), Size(6.dp.toPx(), bar), radius)
                    }
                    if (today) drawRect(mark, Offset(x(now), 0f), Size(2.dp.toPx(), size.height))
                }
                val ranges = mine.map { s -> "${clock(s.startedAt)} – ${s.endedAt?.let { clock(it) } ?: stringResource(R.string.desk_still_on)}" }
                Text(ranges.joinToString(", "), style = MaterialTheme.typography.bodyMedium)
                mine.filter { it.endedBySystem }.forEach { s ->
                    s.endedAt?.let { Text(stringResource(R.string.desk_ended_by_system, clock(it)), style = MaterialTheme.typography.bodyMedium, color = FS.colors.warning) }
                }
            }
        }
    }
}
