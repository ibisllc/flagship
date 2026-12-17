package com.flagshipserver.app.ui.screens.desk

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.CallEnd
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Mic
import androidx.compose.material.icons.filled.MicOff
import androidx.compose.material.icons.filled.Videocam
import androidx.compose.material.icons.filled.VideocamOff
import androidx.compose.material.icons.outlined.Visibility
import androidx.compose.material3.FilledIconButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButtonDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Tab
import androidx.compose.material3.TabRow
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.selected
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.flagshipserver.app.R
import com.flagshipserver.app.desk.CallBackDay
import com.flagshipserver.app.desk.CallOutcome
import com.flagshipserver.app.desk.CallTab
import com.flagshipserver.app.desk.FieldKind
import com.flagshipserver.app.desk.FormField
import com.flagshipserver.app.desk.OperatorUi
import com.flagshipserver.app.ui.components.FSPrimaryButton
import com.flagshipserver.app.ui.components.FSScreen
import com.flagshipserver.app.ui.components.FSSecondaryButton
import com.flagshipserver.app.ui.components.OutlinedTextField
import com.flagshipserver.app.ui.components.TextButton
import com.flagshipserver.app.ui.theme.FS

data class OperatorActions(
    val onTab: (CallTab) -> Unit = {},
    val onStep: (Int) -> Unit = {},
    val onPreview: (String) -> Unit = {},
    val onShow: (String) -> Unit = {},
    val onShowForm: () -> Unit = {},
    val onSuggest: (String, String) -> Unit = { _, _ -> },
    val onNotes: (String) -> Unit = {},
    val onMic: () -> Unit = {},
    val onCamera: () -> Unit = {},
    val onHangUp: () -> Unit = {},
    val onOutcome: (CallOutcome) -> Unit = {},
    val onCallBackDay: (CallBackDay) -> Unit = {},
    val onDone: () -> Unit = {},
)

/** The caller's first name, which the screen addresses them by. */
@Composable
private fun firstName(ui: OperatorUi): String = ui.caller?.substringBefore(' ') ?: stringResource(R.string.desk_the_caller)

/** [video] draws the caller's picture; the area exists only while there is one. */
@Composable
fun OperatorScreen(ui: OperatorUi, actions: OperatorActions, video: (@Composable () -> Unit)? = null) {
    if (ui.ended) {
        AfterCall(ui, actions)
        return
    }
    Surface(Modifier.fillMaxSize(), color = FS.colors.bg, contentColor = FS.colors.text) { Column(Modifier.statusBarsPadding().navigationBarsPadding()) {
        if (video != null) Box(Modifier.fillMaxWidth().height(180.dp)) { video() }
        CallHeader(ui, actions)
        TabRow(selectedTabIndex = ui.tab.ordinal, containerColor = FS.colors.bg) {
            listOf(R.string.desk_tab_script, R.string.desk_tab_slides, R.string.desk_tab_form).forEachIndexed { i, label ->
                Tab(
                    selected = ui.tab.ordinal == i,
                    onClick = { actions.onTab(CallTab.entries[i]) },
                    modifier = Modifier.testTag("desk-tab-${CallTab.entries[i].name}"),
                    selectedContentColor = FS.colors.text,
                    unselectedContentColor = FS.colors.textMuted,
                    text = { Text(stringResource(label), style = MaterialTheme.typography.titleSmall) },
                )
            }
        }
        SeesLine(ui)
        Box(Modifier.weight(1f)) {
            when (ui.tab) {
                CallTab.SCRIPT -> ScriptTab(ui, actions)
                CallTab.SLIDES -> SlidesTab(ui, actions)
                CallTab.FORM -> FormTab(ui, actions)
            }
        }
    } }
}

@Composable
private fun CallHeader(ui: OperatorUi, actions: OperatorActions) {
    Row(Modifier.fillMaxWidth().padding(horizontal = FS.space.s4, vertical = FS.space.s2), verticalAlignment = Alignment.Top) {
        Column(Modifier.weight(1f).padding(top = FS.space.s1)) {
            Text(ui.caller ?: stringResource(R.string.desk_anonymous), style = MaterialTheme.typography.titleMedium, maxLines = 2)
            Text(elapsed(ui.seconds), style = MaterialTheme.typography.bodyLarge, color = FS.colors.textMuted)
        }
        Control(
            if (ui.micOn) Icons.Filled.Mic else Icons.Filled.MicOff,
            stringResource(if (ui.micOn) R.string.desk_mute else R.string.desk_muted), !ui.micOn, "desk-mic", actions.onMic,
        )
        Control(
            if (ui.cameraOn) Icons.Filled.Videocam else Icons.Filled.VideocamOff,
            stringResource(if (ui.cameraOn) R.string.desk_camera else R.string.desk_camera_is_off), false, "desk-camera", actions.onCamera,
        )
        Control(Icons.Filled.CallEnd, stringResource(R.string.desk_end), false, "desk-end", actions.onHangUp, danger = true)
    }
}

@Composable
private fun Control(icon: ImageVector, label: String, engaged: Boolean, tag: String, onClick: () -> Unit, danger: Boolean = false) {
    val container = when {
        danger -> FS.colors.danger
        engaged -> FS.colors.text
        else -> MaterialTheme.colorScheme.surfaceContainerHigh
    }
    val content = if (danger || engaged) FS.colors.bg else FS.colors.text
    Column(Modifier.width(76.dp), horizontalAlignment = Alignment.CenterHorizontally) {
        FilledIconButton(
            onClick = onClick,
            modifier = Modifier.size(48.dp).testTag(tag),
            colors = IconButtonDefaults.filledIconButtonColors(containerColor = container, contentColor = content),
        ) { Icon(icon, contentDescription = label) }
        Text(label, style = MaterialTheme.typography.bodyMedium, textAlign = TextAlign.Center, maxLines = 2)
    }
}

@Composable
private fun SeesLine(ui: OperatorUi) {
    val name = firstName(ui)
    val slide = ui.content?.slides?.firstOrNull { it.id == ui.slideId }
    Row(
        Modifier.fillMaxWidth().background(MaterialTheme.colorScheme.surfaceContainerHigh).padding(horizontal = FS.space.s4, vertical = FS.space.s3),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Icon(Icons.Outlined.Visibility, null, Modifier.size(20.dp))
        Spacer(Modifier.width(FS.space.s2))
        Text(
            slide?.let { stringResource(R.string.desk_sees, name, it.title) } ?: stringResource(R.string.desk_sees_nothing, name),
            style = MaterialTheme.typography.bodyLarge, maxLines = 2, overflow = TextOverflow.Ellipsis,
            modifier = Modifier.testTag("desk-sees"),
        )
    }
}

@Composable
private fun ScriptTab(ui: OperatorUi, actions: OperatorActions) {
    val content = ui.content ?: return
    val step = content.script.getOrNull(ui.step) ?: return
    val next = content.script.getOrNull(ui.step + 1)
    val changes = next?.slideId != null && next.slideId != ui.slideId
    Column(Modifier.fillMaxSize().padding(FS.space.s4)) {
        Column(Modifier.weight(1f).verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(FS.space.s3)) {
            Text(stringResource(R.string.desk_step_of, ui.step + 1, content.script.size), style = MaterialTheme.typography.bodyLarge, color = FS.colors.textMuted)
            Text(step.say, style = MaterialTheme.typography.headlineSmall.copy(lineHeight = 34.sp))
        }
        Row(horizontalArrangement = Arrangement.spacedBy(FS.space.s3)) {
            if (ui.step > 0) FSSecondaryButton(stringResource(R.string.back), { actions.onStep(ui.step - 1) }, large = true)
            FSPrimaryButton(
                stringResource(if (changes) R.string.desk_next_step_show else R.string.desk_next_step), { actions.onStep(ui.step + 1) },
                Modifier.weight(1f).testTag("desk-next-step"), enabled = next != null, large = true,
            )
        }
    }
}

@Composable
private fun SlidesTab(ui: OperatorUi, actions: OperatorActions) {
    val content = ui.content ?: return
    val looking = content.slides.firstOrNull { it.id == (ui.previewId ?: ui.slideId) }
    val name = firstName(ui)
    Column(Modifier.fillMaxSize().padding(vertical = FS.space.s3), horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(FS.space.s3)) {
        Box(Modifier.weight(1f), contentAlignment = Alignment.Center) {
            if (looking != null) SlideCanvas(looking, content.theme, content.businessName, Modifier.width(232.dp), fitHeight = true)
        }
        Box(Modifier.fillMaxWidth().padding(horizontal = FS.space.s4).heightIn(min = 52.dp), contentAlignment = Alignment.Center) {
            val preview = ui.previewId
            if (preview != null) {
                FSPrimaryButton(stringResource(R.string.desk_show_to, name), { actions.onShow(preview) }, Modifier.testTag("desk-show"), block = true, large = true)
            } else {
                Text(stringResource(R.string.desk_is_seeing, name), style = MaterialTheme.typography.bodyLarge, textAlign = TextAlign.Center)
            }
        }
        Row(Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()).padding(horizontal = FS.space.s4), horizontalArrangement = Arrangement.spacedBy(FS.space.s3)) {
            content.slides.forEach { slide ->
                val picked = slide.id == (ui.previewId ?: ui.slideId)
                Column(
                    Modifier.width(120.dp)
                        .border(if (picked) 2.dp else 1.dp, if (picked) FS.colors.primary else FS.colors.border, RoundedCornerShape(10.dp))
                        .clip(RoundedCornerShape(10.dp)).clickable { actions.onPreview(slide.id) }.semantics { selected = picked }
                        .heightIn(min = 56.dp).padding(FS.space.s2).testTag("desk-slide-${slide.id}"),
                ) {
                    if (slide.id == ui.slideId) Icon(Icons.Outlined.Visibility, null, Modifier.size(16.dp), tint = FS.colors.accentText)
                    Text(slide.title, style = MaterialTheme.typography.bodyMedium, maxLines = 2, overflow = TextOverflow.Ellipsis)
                }
            }
        }
    }
}

@Composable
private fun FormTab(ui: OperatorUi, actions: OperatorActions) {
    val fields = ui.content?.slides?.flatMap { it.fields }.orEmpty()
    val name = firstName(ui)
    var open by remember { mutableStateOf<String?>(null) }
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(FS.space.s4), verticalArrangement = Arrangement.spacedBy(FS.space.s2)) {
        if (ui.formShown) {
            Text(stringResource(R.string.desk_form_open, name), style = MaterialTheme.typography.bodyLarge)
        } else {
            FSPrimaryButton(stringResource(R.string.desk_show_form, name), actions.onShowForm, Modifier.testTag("desk-show-form"), block = true, large = true)
        }
        fields.forEach { field ->
            FieldRow(field, ui, name, open == field.id, { open = if (open == field.id) null else field.id }) {
                actions.onSuggest(field.id, it)
                open = null
            }
        }
        NotesField(ui, actions)
    }
}

@Composable
private fun NotesField(ui: OperatorUi, actions: OperatorActions) {
    OutlinedTextField(
        value = ui.notes,
        onValueChange = actions.onNotes,
        label = { Text(stringResource(R.string.desk_notes)) },
        supportingText = {
            Text(stringResource(if (ui.noteSaved) R.string.desk_notes_saved else R.string.desk_notes_hint), style = MaterialTheme.typography.bodyMedium)
        },
        minLines = 2,
        modifier = Modifier.fillMaxWidth().testTag("desk-notes"),
    )
}

@Composable
private fun FieldRow(field: FormField, ui: OperatorUi, name: String, open: Boolean, onToggle: () -> Unit, onSend: (String) -> Unit) {
    val got = ui.received[field.id]
    val typed = ui.suggested[field.id]
    val consent = field.kind == FieldKind.CONSENT
    Column(Modifier.fillMaxWidth().padding(vertical = FS.space.s2)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text(field.label, style = MaterialTheme.typography.bodyMedium, color = FS.colors.textMuted)
                (got ?: typed)?.let { Text(it, style = MaterialTheme.typography.titleMedium) }
                Row(verticalAlignment = Alignment.CenterVertically) {
                    if (got != null) {
                        Icon(Icons.Filled.CheckCircle, null, Modifier.size(16.dp), tint = FS.colors.success)
                        Spacer(Modifier.width(FS.space.s1))
                    }
                    Text(
                        when {
                            got != null -> stringResource(R.string.desk_sent_it, name)
                            typed != null -> stringResource(R.string.desk_typed_check, name)
                            consent -> stringResource(R.string.desk_consent_only_caller)
                            ui.formShown -> stringResource(R.string.desk_waiting_for_caller, name)
                            else -> stringResource(R.string.desk_not_filled)
                        },
                        style = MaterialTheme.typography.bodyMedium,
                        color = if (got == null && typed != null) FS.colors.warning else FS.colors.textMuted,
                    )
                }
            }
            if (!consent) {
                TextButton(onClick = onToggle, modifier = Modifier.testTag("desk-type-${field.id}")) {
                    Text(if (got == null && typed == null) stringResource(R.string.desk_type_for, name) else stringResource(R.string.desk_change))
                }
            }
        }
        if (open) {
            var value by remember { mutableStateOf(got ?: typed ?: "") }
            OutlinedTextField(value = value, onValueChange = { value = it }, singleLine = true, modifier = Modifier.fillMaxWidth())
            FSSecondaryButton(stringResource(R.string.desk_put_on_screen), { onSend(value) }, enabled = value.isNotBlank())
        }
    }
}

@Composable
private fun AfterCall(ui: OperatorUi, actions: OperatorActions) {
    FSScreen(
        title = stringResource(R.string.desk_call_ended),
        largeTitle = false,
        bottomBar = {
            Box(Modifier.fillMaxWidth().background(FS.colors.bg).padding(FS.space.s4)) {
                FSPrimaryButton(stringResource(R.string.done), actions.onDone, Modifier.testTag("desk-done"), block = true, large = true)
            }
        },
    ) {
        Text(
            (ui.caller ?: stringResource(R.string.desk_anonymous)) + " · " + elapsed(ui.seconds),
            style = MaterialTheme.typography.bodyLarge, color = FS.colors.textMuted,
        )
        DeskHeading(stringResource(R.string.desk_how_did_it_go))
        CallOutcome.entries.forEach { outcome ->
            Choice(
                stringResource(
                    when (outcome) {
                        CallOutcome.SOLD -> R.string.desk_sold
                        CallOutcome.CALL_BACK -> R.string.desk_call_back
                        CallOutcome.NOT_SOLD -> R.string.desk_not_sold
                    },
                ),
                ui.outcome == outcome, "desk-outcome-${outcome.name}",
            ) { actions.onOutcome(outcome) }
        }
        if (ui.outcome == CallOutcome.CALL_BACK) {
            DeskHeading(stringResource(R.string.desk_call_back_when))
            CallBackDay.entries.forEach { day ->
                Choice(
                    stringResource(
                        when (day) {
                            CallBackDay.TODAY -> R.string.desk_today
                            CallBackDay.TOMORROW -> R.string.desk_tomorrow
                            CallBackDay.LATER -> R.string.desk_pick_day
                        },
                    ),
                    ui.callBackDay == day, "desk-day-${day.name}",
                ) { actions.onCallBackDay(day) }
            }
        }
        NotesField(ui, actions)
    }
}

@Composable
private fun Choice(label: String, picked: Boolean, tag: String, onClick: () -> Unit) {
    Surface(
        selected = picked,
        onClick = onClick,
        shape = MaterialTheme.shapes.medium,
        color = if (picked) FS.colors.fill.copy(alpha = 0.12f) else MaterialTheme.colorScheme.surfaceContainerLowest,
        border = androidx.compose.foundation.BorderStroke(if (picked) 2.dp else 1.dp, if (picked) FS.colors.primary else FS.colors.border),
        modifier = Modifier.fillMaxWidth().testTag(tag),
    ) {
        Row(Modifier.heightIn(min = 52.dp).padding(horizontal = FS.space.s4), verticalAlignment = Alignment.CenterVertically) {
            Text(label, style = MaterialTheme.typography.titleMedium, modifier = Modifier.weight(1f))
            if (picked) Icon(Icons.Filled.Check, null, tint = FS.colors.accentText)
        }
    }
}
