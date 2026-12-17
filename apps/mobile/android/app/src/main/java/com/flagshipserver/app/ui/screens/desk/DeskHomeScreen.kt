package com.flagshipserver.app.ui.screens.desk

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.ChevronRight
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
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
import com.flagshipserver.app.desk.Colleague
import com.flagshipserver.app.desk.ColleagueStatus
import com.flagshipserver.app.desk.DeskHomeUi
import com.flagshipserver.app.ui.components.FSDivider
import com.flagshipserver.app.ui.components.FSPrimaryButton
import com.flagshipserver.app.ui.components.FSScreen
import com.flagshipserver.app.ui.components.FSSecondaryButton
import com.flagshipserver.app.ui.theme.FS

data class DeskHomeActions(
    val onClock: (Boolean) -> Unit = {},
    val onCallBack: (String) -> Unit = {},
    val onCalls: () -> Unit = {},
    val onHours: () -> Unit = {},
    val onPage: () -> Unit = {},
    /** The page is edited from the Social tab; the desk links to it only in the example build. */
    val showPage: Boolean = true,
)

@Composable
fun DeskHomeScreen(ui: DeskHomeUi, actions: DeskHomeActions) {
    val on = ui.clockedInSince != null
    val org = ui.org?.name.orEmpty()
    FSScreen(
        title = org,
        largeTitle = false,
        bottomBar = {
            if (!on) {
                Box(Modifier.fillMaxWidth().background(FS.colors.bg).padding(FS.space.s4)) {
                    FSPrimaryButton(
                        stringResource(if (ui.busy) R.string.desk_one_moment else R.string.desk_start_work), { actions.onClock(true) },
                        Modifier.testTag("desk-clock"), enabled = !ui.busy, block = true, large = true,
                    )
                }
            }
        },
    ) {
        if (on && ui.queue.waiting > 0) WaitingBanner(ui)
        Surface(
            shape = MaterialTheme.shapes.medium,
            color = MaterialTheme.colorScheme.surfaceContainerLowest,
            border = BorderStroke(1.dp, FS.colors.border),
            modifier = Modifier.fillMaxWidth(),
        ) {
            Column(Modifier.padding(FS.space.s4), verticalArrangement = Arrangement.spacedBy(FS.space.s2)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Box(Modifier.size(12.dp).background(if (on) FS.colors.success else FS.colors.textMuted.copy(alpha = 0.4f), CircleShape))
                    Spacer(Modifier.width(FS.space.s3))
                    Text(stringResource(if (on) R.string.desk_ready_title else R.string.desk_off_title), style = MaterialTheme.typography.titleLarge)
                }
                Text(
                    if (on) stringResource(R.string.desk_ready_body) else stringResource(R.string.desk_off_body, org),
                    style = MaterialTheme.typography.bodyLarge,
                )
                ui.clockedInSince?.let {
                    Text(stringResource(R.string.desk_working_since, clock(it)), style = MaterialTheme.typography.bodyMedium, color = FS.colors.textMuted)
                    FSSecondaryButton(
                        stringResource(if (ui.busy) R.string.desk_one_moment else R.string.desk_stop_work), { actions.onClock(false) },
                        Modifier.testTag("desk-clock"), enabled = !ui.busy, block = true, large = true,
                    )
                }
                if (ui.failed) Text(stringResource(R.string.desk_clock_failed), color = FS.colors.danger, style = MaterialTheme.typography.bodyMedium)
            }
        }
        if (on) Text(stringResource(R.string.desk_personal_calls), style = MaterialTheme.typography.bodyMedium, color = FS.colors.textMuted)
        val back = ui.calls.filter { it.toCallBack }
        if (back.isNotEmpty()) {
            DeskHeading(stringResource(R.string.desk_to_call_back))
            Column {
                back.forEachIndexed { i, call ->
                    if (i > 0) FSDivider(inset = 0.dp)
                    CallRow(call, showRep = false, onCallBack = actions.onCallBack)
                }
            }
        }
        if (ui.team.isNotEmpty()) {
            DeskHeading(stringResource(R.string.desk_team))
            Column { ui.team.sortedBy { it.status == ColleagueStatus.OFF }.forEach { TeamRow(it) } }
        }
        FSDivider(inset = 0.dp)
        Column {
            NavRow(R.string.desk_calls, "desk-nav-calls", actions.onCalls)
            NavRow(R.string.desk_hours, "desk-nav-hours", actions.onHours)
            if (actions.showPage) NavRow(R.string.desk_page, "desk-nav-page", actions.onPage)
        }
    }
}

@Composable
private fun WaitingBanner(ui: DeskHomeUi) {
    Column(Modifier.fillMaxWidth().background(FS.colors.warning.copy(alpha = 0.14f), MaterialTheme.shapes.medium).padding(FS.space.s4)) {
        Text(
            pluralStringResource(R.plurals.desk_people_waiting, ui.queue.waiting, ui.queue.waiting, elapsed(ui.queue.longestWaitSeconds)),
            style = MaterialTheme.typography.titleMedium,
        )
        Text(
            ui.queue.ringing?.let { stringResource(R.string.desk_phone_ringing, it) } ?: stringResource(R.string.desk_your_turn),
            style = MaterialTheme.typography.bodyLarge,
        )
    }
}

@Composable
private fun TeamRow(who: Colleague) {
    Row(Modifier.fillMaxWidth().padding(vertical = FS.space.s2), verticalAlignment = Alignment.CenterVertically) {
        Initials(who.name)
        Spacer(Modifier.width(FS.space.s3))
        Text(who.name, style = MaterialTheme.typography.bodyLarge, modifier = Modifier.weight(1f))
        Text(
            stringResource(
                when (who.status) {
                    ColleagueStatus.READY -> R.string.desk_status_ready
                    ColleagueStatus.ON_CALL -> R.string.desk_status_on_call
                    ColleagueStatus.OFF -> R.string.desk_status_off
                },
            ),
            style = MaterialTheme.typography.bodyMedium,
            color = if (who.status == ColleagueStatus.OFF) FS.colors.textMuted else FS.colors.text,
        )
    }
}

@Composable
private fun NavRow(label: Int, tag: String, onClick: () -> Unit) {
    Row(Modifier.fillMaxWidth().clickable(onClick = onClick).heightIn(min = 56.dp).testTag(tag), verticalAlignment = Alignment.CenterVertically) {
        Text(stringResource(label), style = MaterialTheme.typography.titleMedium, modifier = Modifier.weight(1f))
        Icon(Icons.Outlined.ChevronRight, null, tint = FS.colors.textMuted)
    }
}

@Composable
internal fun CallRow(call: CallRecord, showRep: Boolean, onCallBack: (String) -> Unit) {
    Column(Modifier.fillMaxWidth().padding(vertical = FS.space.s2)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(call.caller ?: call.phone ?: stringResource(R.string.desk_anonymous), style = MaterialTheme.typography.titleMedium, modifier = Modifier.weight(1f))
            Text(clock(call.startedAt), style = MaterialTheme.typography.bodyMedium, color = FS.colors.textMuted)
        }
        val who = call.rep.takeIf { showRep }
        val detail = listOfNotNull(
            who,
            if (call.missed) null else stringResource(R.string.desk_lasted, (call.durationSeconds + 59) / 60),
            call.note,
        ).joinToString(" · ")
        if (call.missed) {
            Text(
                who?.let { stringResource(R.string.desk_missed_on, it) } ?: stringResource(R.string.desk_missed),
                style = MaterialTheme.typography.bodyMedium, color = FS.colors.danger,
            )
        } else {
            Text(detail, style = MaterialTheme.typography.bodyMedium, color = FS.colors.textMuted)
        }
        val phone = call.phone
        if (call.toCallBack && phone != null) {
            FSSecondaryButton(stringResource(R.string.desk_call_back), { onCallBack(phone) }, Modifier.padding(top = FS.space.s2).testTag("desk-callback-${call.id}"))
        }
    }
}
