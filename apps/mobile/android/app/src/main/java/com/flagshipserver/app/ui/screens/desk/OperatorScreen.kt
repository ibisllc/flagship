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
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.CallEnd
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
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.flagshipserver.app.R
import com.flagshipserver.app.desk.CallTab
import com.flagshipserver.app.desk.FieldKind
import com.flagshipserver.app.desk.FormField
import com.flagshipserver.app.desk.OperatorUi
import com.flagshipserver.app.ui.components.FSPrimaryButton
import com.flagshipserver.app.ui.components.FSSecondaryButton
import com.flagshipserver.app.ui.components.OutlinedTextField
import com.flagshipserver.app.ui.components.TextButton
import com.flagshipserver.app.ui.theme.FS
import com.flagshipserver.app.ui.theme.fsInitials

data class OperatorActions(
    val onTab: (CallTab) -> Unit = {},
    val onStep: (Int) -> Unit = {},
    val onShow: (String) -> Unit = {},
    val onSuggest: (String, String) -> Unit = { _, _ -> },
    val onNotes: (String) -> Unit = {},
    val onMic: () -> Unit = {},
    val onCamera: () -> Unit = {},
    val onHangUp: () -> Unit = {},
)

/** [video] draws the caller's picture; without one the tile shows their initials. */
@Composable
fun OperatorScreen(ui: OperatorUi, actions: OperatorActions, video: (@Composable () -> Unit)? = null) {
    Column(Modifier.fillMaxSize().background(FS.colors.bg)) {
        CallTile(ui, actions, video)
        TabRow(selectedTabIndex = ui.tab.ordinal, containerColor = FS.colors.bg) {
            listOf(R.string.desk_tab_script, R.string.desk_tab_slides, R.string.desk_tab_form).forEachIndexed { i, label ->
                Tab(
                    selected = ui.tab.ordinal == i,
                    onClick = { actions.onTab(CallTab.entries[i]) },
                    modifier = Modifier.testTag("desk-tab-${CallTab.entries[i].name}"),
                    selectedContentColor = FS.colors.text,
                    unselectedContentColor = FS.colors.textMuted,
                    text = { Text(stringResource(label)) },
                )
            }
        }
        Box(Modifier.weight(1f)) {
            when (ui.tab) {
                CallTab.SCRIPT -> ScriptTab(ui, actions)
                CallTab.SLIDES -> SlidesTab(ui, actions)
                CallTab.FORM -> FormTab(ui, actions)
            }
        }
    }
}

@Composable
private fun CallTile(ui: OperatorUi, actions: OperatorActions, video: (@Composable () -> Unit)?) {
    val ink = Color(0xFF161512)
    val cream = Color(0xFFECE7D6)
    Box(Modifier.fillMaxWidth().padding(horizontal = FS.space.s3, vertical = FS.space.s2).height(212.dp).clip(RoundedCornerShape(16.dp)).background(ink)) {
        if (video != null) video() else {
            Box(Modifier.align(Alignment.Center).padding(bottom = 40.dp).size(72.dp).background(cream.copy(alpha = 0.14f), CircleShape), contentAlignment = Alignment.Center) {
                Text(fsInitials(ui.caller ?: "?"), color = cream, style = MaterialTheme.typography.headlineSmall)
            }
        }
        Column(Modifier.align(Alignment.TopStart).padding(FS.space.s3).background(ink.copy(alpha = 0.72f), RoundedCornerShape(8.dp)).padding(horizontal = 10.dp, vertical = 6.dp)) {
            Text(ui.caller ?: stringResource(R.string.desk_anonymous), color = cream, style = MaterialTheme.typography.titleSmall)
            Text(elapsed(ui.seconds), color = cream.copy(alpha = 0.75f), style = MaterialTheme.typography.bodySmall)
        }
        Row(Modifier.align(Alignment.BottomCenter).padding(FS.space.s3), horizontalArrangement = Arrangement.spacedBy(FS.space.s4)) {
            TileButton(
                if (ui.micOn) Icons.Filled.Mic else Icons.Filled.MicOff,
                stringResource(if (ui.micOn) R.string.desk_mute else R.string.desk_unmute),
                if (ui.micOn) cream.copy(alpha = 0.18f) else cream, if (ui.micOn) cream else ink, actions.onMic,
            )
            TileButton(
                if (ui.cameraOn) Icons.Filled.Videocam else Icons.Filled.VideocamOff,
                stringResource(if (ui.cameraOn) R.string.desk_camera_off else R.string.desk_camera_on),
                if (ui.cameraOn) cream.copy(alpha = 0.18f) else cream, if (ui.cameraOn) cream else ink, actions.onCamera,
            )
            TileButton(Icons.Filled.CallEnd, stringResource(R.string.desk_hang_up), Color(0xFFB91C1C), Color(0xFFF7F6F2), actions.onHangUp)
        }
    }
}

@Composable
private fun TileButton(icon: ImageVector, label: String, container: Color, content: Color, onClick: () -> Unit) {
    FilledIconButton(
        onClick = onClick,
        modifier = Modifier.size(52.dp),
        colors = IconButtonDefaults.filledIconButtonColors(containerColor = container, contentColor = content),
    ) { Icon(icon, label) }
}

@Composable
private fun ScriptTab(ui: OperatorUi, actions: OperatorActions) {
    val content = ui.content ?: return
    val step = content.script.getOrNull(ui.step) ?: return
    val slide = content.slides.firstOrNull { it.id == ui.slideId }
    Column(Modifier.fillMaxSize().padding(FS.space.s4)) {
        Column(Modifier.weight(1f).verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(FS.space.s4)) {
            Text(stringResource(R.string.desk_step_of, ui.step + 1, content.script.size), style = MaterialTheme.typography.labelLarge, color = FS.colors.textMuted)
            Text(step.say, style = MaterialTheme.typography.headlineSmall.copy(lineHeight = 34.sp))
            if (slide != null) {
                Row(
                    Modifier.clickable { actions.onTab(CallTab.SLIDES) },
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    SlideCanvas(slide, content.theme, Modifier.width(52.dp), corner = 6)
                    Spacer(Modifier.width(FS.space.s3))
                    Column {
                        Text(stringResource(R.string.desk_caller_sees), style = MaterialTheme.typography.bodySmall, color = FS.colors.textMuted)
                        Text(slide.title, style = MaterialTheme.typography.titleSmall)
                    }
                }
            }
        }
        Row(horizontalArrangement = Arrangement.spacedBy(FS.space.s3)) {
            if (ui.step > 0) FSSecondaryButton(stringResource(R.string.back), { actions.onStep(ui.step - 1) }, large = true)
            FSPrimaryButton(
                stringResource(R.string.desk_next_step), { actions.onStep(ui.step + 1) },
                Modifier.weight(1f).testTag("desk-next-step"), enabled = ui.step + 1 < content.script.size, large = true,
            )
        }
    }
}

@Composable
private fun SlidesTab(ui: OperatorUi, actions: OperatorActions) {
    val content = ui.content ?: return
    val current = content.slides.firstOrNull { it.id == ui.slideId }
    Column(Modifier.fillMaxSize().padding(vertical = FS.space.s3), horizontalAlignment = Alignment.CenterHorizontally) {
        Box(Modifier.weight(1f), contentAlignment = Alignment.Center) {
            if (current != null) SlideCanvas(current, content.theme, Modifier.width(240.dp))
        }
        Row(Modifier.padding(vertical = FS.space.s2), verticalAlignment = Alignment.CenterVertically) {
            Icon(Icons.Outlined.Visibility, null, Modifier.size(18.dp), tint = FS.colors.accentText)
            Spacer(Modifier.width(FS.space.s2))
            Text(stringResource(R.string.desk_caller_sees), style = MaterialTheme.typography.labelLarge, color = FS.colors.accentText)
        }
        Row(Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()).padding(horizontal = FS.space.s4), horizontalArrangement = Arrangement.spacedBy(FS.space.s3)) {
            content.slides.forEach { slide ->
                val selected = slide.id == ui.slideId
                Box(
                    Modifier.border(if (selected) 3.dp else 0.dp, if (selected) FS.colors.primary else Color.Transparent, RoundedCornerShape(10.dp))
                        .padding(3.dp).clickable { actions.onShow(slide.id) }.testTag("desk-slide-${slide.id}"),
                ) { SlideCanvas(slide, content.theme, Modifier.width(68.dp), corner = 8) }
            }
        }
    }
}

@Composable
private fun FormTab(ui: OperatorUi, actions: OperatorActions) {
    val fields = ui.content?.slides?.flatMap { it.fields }.orEmpty()
    var open by remember { mutableStateOf<String?>(null) }
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(FS.space.s4), verticalArrangement = Arrangement.spacedBy(FS.space.s2)) {
        fields.forEach { field ->
            FieldRow(field, ui, open == field.id, { open = if (open == field.id) null else field.id }) {
                actions.onSuggest(field.id, it)
                open = null
            }
        }
        Spacer(Modifier.size(FS.space.s2))
        OutlinedTextField(
            value = ui.notes,
            onValueChange = actions.onNotes,
            label = { Text(stringResource(R.string.desk_notes)) },
            supportingText = { Text(stringResource(R.string.desk_notes_hint)) },
            minLines = 2,
            modifier = Modifier.fillMaxWidth(),
        )
    }
}

@Composable
private fun FieldRow(field: FormField, ui: OperatorUi, open: Boolean, onToggle: () -> Unit, onSend: (String) -> Unit) {
    val got = ui.received[field.id]
    val suggested = ui.suggested[field.id]
    val consent = field.kind == FieldKind.CONSENT
    Column(Modifier.fillMaxWidth().padding(vertical = FS.space.s1)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text(field.label, style = MaterialTheme.typography.bodySmall, color = FS.colors.textMuted)
                Text(
                    got ?: suggested ?: stringResource(R.string.desk_not_sent),
                    style = MaterialTheme.typography.titleMedium,
                    color = if (got != null) FS.colors.text else FS.colors.textMuted,
                )
                if (got == null && suggested != null) {
                    Text(stringResource(R.string.desk_suggested), style = MaterialTheme.typography.bodySmall, color = FS.colors.warning)
                }
                if (got == null && consent) {
                    Text(stringResource(R.string.desk_consent_only_caller), style = MaterialTheme.typography.bodySmall, color = FS.colors.textMuted)
                }
            }
            if (got != null) {
                Icon(Icons.Filled.CheckCircle, stringResource(R.string.desk_from_caller), tint = FS.colors.success)
            } else if (!consent) {
                TextButton(onClick = onToggle) { Text(stringResource(R.string.desk_suggest)) }
            }
        }
        if (open) {
            var value by remember { mutableStateOf("") }
            OutlinedTextField(value = value, onValueChange = { value = it }, singleLine = true, modifier = Modifier.fillMaxWidth())
            FSSecondaryButton(stringResource(R.string.desk_suggest_send), { onSend(value) }, enabled = value.isNotBlank())
        }
    }
}
