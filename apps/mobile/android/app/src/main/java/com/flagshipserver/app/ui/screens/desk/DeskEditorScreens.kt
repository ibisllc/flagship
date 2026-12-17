package com.flagshipserver.app.ui.screens.desk

import android.app.TimePickerDialog
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Switch
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.input.KeyboardType
import com.flagshipserver.app.calls.VoiciCallSettings
import com.flagshipserver.app.core.voici.VoiciCallHours
import com.flagshipserver.app.desk.DeskContent
import com.flagshipserver.app.desk.PageFailure
import com.flagshipserver.app.desk.PageProblem
import java.time.DayOfWeek
import java.time.format.TextStyle
import java.util.Calendar
import java.util.TimeZone
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.gestures.detectDragGestures
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.outlined.Call
import androidx.compose.material.icons.outlined.Close
import androidx.compose.material.icons.outlined.DragHandle
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.CustomAccessibilityAction
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.customActions
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.flagshipserver.app.R
import com.flagshipserver.app.desk.EditorUi
import com.flagshipserver.app.desk.FieldKind
import com.flagshipserver.app.desk.FormField
import com.flagshipserver.app.desk.PageBlock
import com.flagshipserver.app.desk.PageTheme
import com.flagshipserver.app.desk.Slide
import com.flagshipserver.app.desk.SlideLayout
import com.flagshipserver.app.ui.components.FSChip
import com.flagshipserver.app.ui.components.FSDivider
import com.flagshipserver.app.ui.components.FSGroup
import com.flagshipserver.app.ui.components.FSPrimaryButton
import com.flagshipserver.app.ui.components.FSScreen
import com.flagshipserver.app.ui.components.FSSecondaryButton
import com.flagshipserver.app.ui.components.OutlinedTextField
import com.flagshipserver.app.ui.components.TextButton
import com.flagshipserver.app.ui.screens.VoiciPageTheme
import com.flagshipserver.app.ui.screens.appIsDark
import com.flagshipserver.app.ui.theme.FS

data class EditorActions(
    val onBack: () -> Unit = {},
    val onName: (String) -> Unit = {},
    val onAbout: (String) -> Unit = {},
    val onHours: (VoiciCallHours?) -> Unit = {},
    val onLimits: (Int, Int, Int) -> Unit = { _, _, _ -> },
    val onRetry: () -> Unit = {},
    val onCopyLink: () -> Unit = {},
    val onShareLink: () -> Unit = {},
    val onBlock: (PageBlock) -> Unit = {},
    val onTheme: (PageTheme) -> Unit = {},
    val onOpenSlide: (String) -> Unit = {},
    val onAddSlide: (SlideLayout) -> Unit = {},
    val onMove: (String, Int) -> Unit = { _, _ -> },
    val onPreview: () -> Unit = {},
    val onPublish: () -> Unit = {},
)

@Composable
private fun layoutName(layout: SlideLayout): String = stringResource(
    when (layout) {
        SlideLayout.COVER -> R.string.desk_layout_cover
        SlideLayout.PICTURE -> R.string.desk_layout_picture
        SlideLayout.LIST -> R.string.desk_layout_list
        SlideLayout.FORM -> R.string.desk_layout_form
        SlideLayout.CLOSING -> R.string.desk_layout_closing
    },
)

private fun failureText(failure: PageFailure): Int = when (failure) {
    PageFailure.NOT_ALLOWED -> R.string.desk_page_not_allowed
    PageFailure.NEEDS_ADMIN -> R.string.desk_page_needs_admin
    PageFailure.CHANGED -> R.string.desk_page_changed
    PageFailure.LOCKED -> R.string.desk_page_locked
    PageFailure.UNVERIFIED -> R.string.desk_page_unverified
    PageFailure.TOO_BIG -> R.string.desk_page_too_big
    PageFailure.OFFLINE -> R.string.desk_page_offline
}

private fun problemText(problem: PageProblem): Int = when (problem) {
    PageProblem.NAME -> R.string.desk_need_name
    PageProblem.SLIDE_TITLE -> R.string.desk_need_slide_title
    PageProblem.POINTS -> R.string.desk_need_point
    PageProblem.QUESTIONS -> R.string.desk_need_question
    PageProblem.HOURS -> R.string.desk_need_hours
    PageProblem.LIMITS -> R.string.desk_need_limits
}

/** Nothing to publish, nothing to show: the bar exists only while there is something to say. */
@Composable
private fun PublishBar(ui: EditorUi, onPublish: () -> Unit, onReload: () -> Unit) {
    if (!ui.dirty && !ui.justPublished) return
    val failure = ui.failure
    val problem = ui.problem
    Column(Modifier.fillMaxWidth().background(MaterialTheme.colorScheme.surfaceContainerHigh).padding(FS.space.s4), verticalArrangement = Arrangement.spacedBy(FS.space.s2)) {
        Text(
            stringResource(
                when {
                    failure != null -> failureText(failure)
                    ui.failed -> R.string.desk_publish_failed
                    ui.dirty && problem != null -> problemText(problem)
                    ui.dirty -> R.string.desk_not_published
                    else -> R.string.desk_published_now
                },
            ),
            style = MaterialTheme.typography.bodyLarge,
            color = if (ui.failed) FS.colors.danger else FS.colors.text,
            modifier = Modifier.testTag("desk-publish-state"),
        )
        if (failure == PageFailure.CHANGED) {
            FSSecondaryButton(stringResource(R.string.desk_page_reload), onReload, Modifier.testTag("desk-page-reload"))
        } else if (ui.dirty) {
            FSPrimaryButton(stringResource(R.string.desk_publish), onPublish, Modifier.testTag("desk-publish"), enabled = !ui.publishing && problem == null, block = true, large = true)
        }
    }
}

@Composable
fun DeskPageEditorScreen(ui: EditorUi, address: String, actions: EditorActions) {
    val draft = ui.draft
    if (draft == null) {
        FSScreen(title = stringResource(R.string.desk_page), onBack = actions.onBack) {
            val failure = ui.failure
            if (failure == null) {
                CircularProgressIndicator()
            } else {
                Text(stringResource(failureText(failure)), style = MaterialTheme.typography.bodyLarge, modifier = Modifier.testTag("desk-page-failure"))
                if (failure != PageFailure.NOT_ALLOWED) FSSecondaryButton(stringResource(R.string.desk_page_reload), actions.onRetry)
            }
        }
        return
    }
    var adding by remember { mutableStateOf(false) }
    FSScreen(
        title = stringResource(R.string.desk_page),
        onBack = actions.onBack,
        actions = { TextButton(onClick = actions.onPreview, modifier = Modifier.testTag("desk-preview")) { Text(stringResource(R.string.desk_preview)) } },
        bottomBar = { PublishBar(ui, actions.onPublish, actions.onRetry) },
    ) {
        if (ui.access.needsReview) {
            Text(stringResource(R.string.desk_page_review), style = MaterialTheme.typography.bodyLarge, color = FS.colors.danger, modifier = Modifier.testTag("desk-page-review"))
        }
        if (!ui.access.settings) {
            Text(stringResource(R.string.desk_page_editor_note), style = MaterialTheme.typography.bodyMedium, color = FS.colors.textMuted, modifier = Modifier.testTag("desk-page-editor-note"))
        }
        OutlinedTextField(
            value = draft.businessName, onValueChange = actions.onName,
            label = { Text(stringResource(R.string.desk_business_name)) }, enabled = ui.access.settings,
            modifier = Modifier.fillMaxWidth().testTag("desk-page-name"),
        )
        OutlinedTextField(
            value = draft.about, onValueChange = actions.onAbout,
            label = { Text(stringResource(R.string.desk_about)) }, modifier = Modifier.fillMaxWidth(),
        )
        Column {
            Text(address, style = MaterialTheme.typography.titleMedium)
            Row(horizontalArrangement = Arrangement.spacedBy(FS.space.s3), modifier = Modifier.padding(top = FS.space.s2)) {
                FSSecondaryButton(stringResource(R.string.desk_copy_link), actions.onCopyLink)
                FSSecondaryButton(stringResource(R.string.desk_share), actions.onShareLink)
            }
        }
        DeskHeading(stringResource(R.string.desk_under_call))
        Row(horizontalArrangement = Arrangement.spacedBy(FS.space.s3)) {
            PickCard(stringResource(R.string.desk_block_slides), draft.block == PageBlock.SLIDESHOW, Modifier.weight(1f), { actions.onBlock(PageBlock.SLIDESHOW) }) { SlidesPicture() }
            PickCard(stringResource(R.string.desk_block_comments), draft.block == PageBlock.COMMENTS, Modifier.weight(1f), { actions.onBlock(PageBlock.COMMENTS) }) { CommentsPicture() }
        }
        DeskHeading(stringResource(R.string.desk_look))
        Row(horizontalArrangement = Arrangement.spacedBy(FS.space.s3)) {
            PageTheme.entries.forEach { theme ->
                PickCard(VoiciPageTheme.label(theme.id()), draft.theme == theme, Modifier.weight(1f), { actions.onTheme(theme) }) { ThemePicture(theme) }
            }
        }
        if (draft.block == PageBlock.SLIDESHOW) {
            DeskHeading(stringResource(R.string.desk_slides))
            FSGroup {
                draft.slides.forEachIndexed { i, slide ->
                    key(slide.id) {
                        if (i > 0) FSDivider(inset = 76.dp)
                        SlideRow(slide, draft.theme, draft.businessName, actions)
                    }
                }
            }
            Box {
                TextButton(onClick = { adding = true }, modifier = Modifier.testTag("desk-add-slide")) {
                    Icon(Icons.Filled.Add, null)
                    Spacer(Modifier.width(FS.space.s2))
                    Text(stringResource(R.string.desk_add_slide))
                }
                DropdownMenu(expanded = adding, onDismissRequest = { adding = false }) {
                    SlideLayout.entries.forEach { layout ->
                        DropdownMenuItem(text = { Text(layoutName(layout)) }, onClick = { adding = false; actions.onAddSlide(layout) })
                    }
                }
            }
        }
        if (ui.access.settings) CallSettings(draft, actions)
    }
}

@Composable
private fun SlideRow(slide: Slide, theme: PageTheme, brand: String, actions: EditorActions) {
    val move by rememberUpdatedState(actions.onMove)
    val up = stringResource(R.string.desk_move_up)
    val down = stringResource(R.string.desk_move_down)
    val reorder = stringResource(R.string.desk_reorder)
    Row(
        Modifier.fillMaxWidth().clickable { actions.onOpenSlide(slide.id) }.padding(FS.space.s3).testTag("desk-row-${slide.id}"),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        SlideCanvas(slide, theme, brand, Modifier.width(48.dp), corner = 6)
        Spacer(Modifier.width(FS.space.s3))
        Column(Modifier.weight(1f)) {
            Text(slide.title, style = MaterialTheme.typography.titleMedium, maxLines = 2, overflow = TextOverflow.Ellipsis)
            Text(layoutName(slide.layout), style = MaterialTheme.typography.bodyMedium, color = FS.colors.textMuted)
        }
        Box(
            Modifier.size(48.dp)
                .semantics {
                    contentDescription = reorder
                    customActions = listOf(
                        CustomAccessibilityAction(up) { move(slide.id, -1); true },
                        CustomAccessibilityAction(down) { move(slide.id, 1); true },
                    )
                }
                .pointerInput(slide.id) {
                    var dragged = 0f
                    val row = 88.dp.toPx()
                    detectDragGestures(onDragStart = { dragged = 0f }) { change, amount ->
                        change.consume()
                        dragged += amount.y
                        if (dragged > row) { move(slide.id, 1); dragged -= row }
                        if (dragged < -row) { move(slide.id, -1); dragged += row }
                    }
                },
            contentAlignment = Alignment.Center,
        ) { Icon(Icons.Outlined.DragHandle, null, tint = FS.colors.textMuted) }
    }
}

@Composable
private fun PickCard(label: String, picked: Boolean, modifier: Modifier, onClick: () -> Unit, picture: @Composable () -> Unit) {
    Surface(
        selected = picked,
        onClick = onClick,
        modifier = modifier,
        shape = MaterialTheme.shapes.medium,
        color = if (picked) FS.colors.fill.copy(alpha = 0.12f) else MaterialTheme.colorScheme.surfaceContainerLowest,
        border = BorderStroke(if (picked) 2.dp else 1.dp, if (picked) FS.colors.primary else FS.colors.border),
    ) {
        Column(Modifier.padding(FS.space.s2), verticalArrangement = Arrangement.spacedBy(FS.space.s2), horizontalAlignment = Alignment.CenterHorizontally) {
            picture()
            Row(verticalAlignment = Alignment.CenterVertically) {
                if (picked) Icon(Icons.Filled.Check, null, Modifier.size(16.dp), tint = FS.colors.accentText)
                Text(label, style = MaterialTheme.typography.titleSmall, textAlign = TextAlign.Center, maxLines = 2)
            }
        }
    }
}

@Composable
private fun SlidesPicture() {
    Column(horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(6.dp), modifier = Modifier.height(72.dp)) {
        Box(Modifier.width(72.dp).height(56.dp).background(FS.colors.textMuted.copy(alpha = 0.35f), RoundedCornerShape(6.dp)))
        Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
            repeat(3) { Box(Modifier.size(6.dp).background(FS.colors.textMuted.copy(alpha = if (it == 0) 1f else 0.35f), CircleShape)) }
        }
    }
}

@Composable
private fun CommentsPicture() {
    Column(verticalArrangement = Arrangement.spacedBy(8.dp, Alignment.CenterVertically), modifier = Modifier.height(72.dp)) {
        repeat(3) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Box(Modifier.size(14.dp).background(FS.colors.textMuted.copy(alpha = 0.5f), CircleShape))
                Spacer(Modifier.width(6.dp))
                Box(Modifier.width(if (it == 1) 40.dp else 56.dp).height(10.dp).background(FS.colors.textMuted.copy(alpha = 0.35f), RoundedCornerShape(3.dp)))
            }
        }
    }
}

@Composable
private fun ThemePicture(theme: PageTheme) {
    val t = VoiciPageTheme.of(theme.id(), appIsDark())
    Column(
        Modifier.width(64.dp).height(80.dp).clip(RoundedCornerShape(8.dp)).background(t.canvas).border(1.dp, t.rule, RoundedCornerShape(8.dp)).padding(8.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(6.dp),
    ) {
        Box(Modifier.size(18.dp).background(t.fill, CircleShape))
        Box(Modifier.width(40.dp).height(6.dp).background(t.ink, RoundedCornerShape(3.dp)))
        Box(Modifier.width(48.dp).height(12.dp).background(t.fill, CircleShape))
        Box(Modifier.width(48.dp).height(14.dp).background(t.surface, RoundedCornerShape(3.dp)).border(1.dp, t.rule, RoundedCornerShape(3.dp)))
    }
}

@Composable
fun DeskSlideEditScreen(slide: Slide, theme: PageTheme, brand: String, onChange: (Slide) -> Unit, onDelete: () -> Unit, onDone: () -> Unit) {
    FSScreen(
        title = stringResource(R.string.desk_edit_slide),
        onBack = onDone,
        actions = { TextButton(onClick = onDone, modifier = Modifier.testTag("desk-slide-done")) { Text(stringResource(R.string.done)) } },
    ) {
        Column(Modifier.fillMaxWidth(), horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(FS.space.s1)) {
            SlideCanvas(slide, theme, brand, Modifier.width(232.dp))
            Text(stringResource(R.string.desk_example), style = MaterialTheme.typography.bodyMedium, color = FS.colors.textMuted)
        }
        OutlinedTextField(
            value = slide.title, onValueChange = { onChange(slide.copy(title = it)) },
            label = { Text(stringResource(R.string.desk_field_title)) }, modifier = Modifier.fillMaxWidth().testTag("desk-slide-title"),
        )
        when (slide.layout) {
            SlideLayout.LIST -> {
                slide.bullets.forEachIndexed { i, point ->
                    OutlinedTextField(
                        value = point,
                        onValueChange = { v -> onChange(slide.copy(bullets = slide.bullets.mapIndexed { n, old -> if (n == i) v else old })) },
                        label = { Text(stringResource(R.string.desk_field_point, i + 1)) },
                        modifier = Modifier.fillMaxWidth(),
                    )
                }
                if (slide.bullets.size < 4) TextButton(onClick = { onChange(slide.copy(bullets = slide.bullets + "")) }) { Text(stringResource(R.string.desk_add_point)) }
            }
            SlideLayout.FORM -> FieldsEditor(slide, onChange)
            else -> OutlinedTextField(
                value = slide.body, onValueChange = { onChange(slide.copy(body = it)) },
                label = { Text(stringResource(R.string.desk_field_text)) }, minLines = 2, modifier = Modifier.fillMaxWidth(),
            )
        }
        TextButton(onClick = onDelete) { Text(stringResource(R.string.desk_delete_slide), color = FS.colors.danger) }
    }
}

@Composable
private fun kindName(kind: FieldKind): String = stringResource(
    when (kind) {
        FieldKind.TEXT -> R.string.desk_field_text
        FieldKind.PHONE -> R.string.desk_kind_phone
        FieldKind.CHOICE -> R.string.desk_kind_choice
        FieldKind.CONSENT -> R.string.desk_kind_consent
    },
)

@Composable
private fun FieldsEditor(slide: Slide, onChange: (Slide) -> Unit) {
    DeskHeading(stringResource(R.string.desk_form_fields))
    fun replace(field: FormField) = onChange(slide.copy(fields = slide.fields.map { if (it.id == field.id) field else it }))
    slide.fields.forEach { field ->
        Column(verticalArrangement = Arrangement.spacedBy(FS.space.s1)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                OutlinedTextField(
                    value = field.label, onValueChange = { replace(field.copy(label = it)) },
                    label = { Text(stringResource(R.string.desk_field_label)) }, maxLines = 3, modifier = Modifier.weight(1f),
                )
                IconButton(onClick = { onChange(slide.copy(fields = slide.fields.filterNot { it.id == field.id })) }) {
                    Icon(Icons.Outlined.Close, contentDescription = stringResource(R.string.desk_remove_field))
                }
            }
            var menu by remember { mutableStateOf(false) }
            Box {
                FSChip(stringResource(R.string.desk_answer_type, kindName(field.kind)), selected = false, onClick = { menu = true })
                DropdownMenu(expanded = menu, onDismissRequest = { menu = false }) {
                    FieldKind.entries.filter { it != FieldKind.CHOICE }.forEach { kind ->
                        DropdownMenuItem(text = { Text(kindName(kind)) }, onClick = { menu = false; replace(field.copy(kind = kind)) })
                    }
                }
            }
        }
    }
    if (slide.fields.size < 4) {
        TextButton(onClick = { onChange(slide.copy(fields = slide.fields + FormField("f${System.nanoTime()}", "", FieldKind.TEXT))) }) {
            Text(stringResource(R.string.desk_add_field))
        }
    }
}

/** When callers may join the line and how long it gets. */
@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun CallSettings(draft: DeskContent, actions: EditorActions) {
    DeskHeading(stringResource(R.string.desk_calls_heading))
    val hours = VoiciCallSettings.CallHours.from(draft.hours)
    fun change(h: VoiciCallSettings.CallHours) = actions.onHours(h.toHours())
    Row(verticalAlignment = Alignment.CenterVertically) {
        Text(stringResource(R.string.desk_any_time), style = MaterialTheme.typography.titleMedium, modifier = Modifier.weight(1f))
        Switch(
            checked = draft.hours == null,
            onCheckedChange = { any -> actions.onHours(if (any) null else VoiciCallSettings.CallHours.default(TimeZone.getDefault().id).toHours()) },
            modifier = Modifier.testTag("desk-any-time"),
        )
    }
    if (hours != null) {
        val locale = LocalConfiguration.current.locales[0]
        FlowRow(horizontalArrangement = Arrangement.spacedBy(FS.space.s2)) {
            (0..6).forEach { day ->
                FSChip(
                    DayOfWeek.of(day + 1).getDisplayName(TextStyle.SHORT_STANDALONE, locale),
                    selected = day in hours.days,
                    onClick = { val days = if (day in hours.days) hours.days - day else hours.days + day; if (days.isNotEmpty()) change(hours.copy(days = days)) },
                )
            }
        }
        TimeRow(stringResource(R.string.desk_opens), hours.start, "desk-opens") { change(hours.copy(start = it)) }
        TimeRow(stringResource(R.string.desk_closes), hours.end, "desk-closes") { change(hours.copy(end = it)) }
        Text(stringResource(R.string.desk_time_zone, hours.zone), style = MaterialTheme.typography.bodyMedium, color = FS.colors.textMuted)
    }
    NumberField(stringResource(R.string.desk_max_queue), draft.maxQueue, "desk-max-queue") { actions.onLimits(it, draft.maxWaitMin, draft.smsDailyMax) }
    NumberField(stringResource(R.string.desk_max_wait), draft.maxWaitMin, "desk-max-wait") { actions.onLimits(draft.maxQueue, it, draft.smsDailyMax) }
    NumberField(stringResource(R.string.desk_sms_daily), draft.smsDailyMax, "desk-sms-daily") { actions.onLimits(draft.maxQueue, draft.maxWaitMin, it) }
}

@Composable
private fun TimeRow(label: String, minutes: Int, tag: String, onPick: (Int) -> Unit) {
    val context = LocalContext.current
    val format = android.text.format.DateFormat.getTimeFormat(context)
    val at = Calendar.getInstance().apply { set(Calendar.HOUR_OF_DAY, minutes / 60); set(Calendar.MINUTE, minutes % 60) }
    Row(verticalAlignment = Alignment.CenterVertically) {
        Text(label, style = MaterialTheme.typography.bodyLarge, modifier = Modifier.weight(1f))
        FSSecondaryButton(
            format.format(at.time),
            {
                TimePickerDialog(context, { _, h, m -> onPick(h * 60 + m) }, minutes / 60, minutes % 60, android.text.format.DateFormat.is24HourFormat(context)).show()
            },
            Modifier.testTag(tag),
        )
    }
}

@Composable
private fun NumberField(label: String, value: Int, tag: String, onValue: (Int) -> Unit) {
    OutlinedTextField(
        // An emptied field stays empty; -1 is out of range, so the bar says what to fix.
        value = if (value < 0) "" else value.toString(),
        onValueChange = { t -> onValue(t.filter(Char::isDigit).take(5).toIntOrNull() ?: -1) },
        label = { Text(label) },
        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
        modifier = Modifier.fillMaxWidth().testTag(tag),
    )
}

/** The caller's page as it will be drawn: the same pieces, in the same order, without the form slides. */
@Composable
fun DeskPreviewScreen(ui: EditorUi, index: Int, onIndex: (Int) -> Unit, onBack: () -> Unit) {
    val draft = ui.draft ?: return
    val t = VoiciPageTheme.of(draft.theme.id(), appIsDark())
    val deck = draft.slides.filter { it.layout != SlideLayout.FORM }
    FSScreen(title = stringResource(R.string.desk_preview_title), onBack = onBack) {
        Column(
            Modifier.fillMaxWidth().background(t.surface, MaterialTheme.shapes.large).padding(FS.space.s4),
            verticalArrangement = Arrangement.spacedBy(FS.space.s3),
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            val french = LocalConfiguration.current.locales[0].language == "fr"
            Row(Modifier.align(Alignment.End), horizontalArrangement = Arrangement.spacedBy(FS.space.s4)) {
                listOf("EN" to !french, "FR" to french).forEach { (code, on) ->
                    Text(code, style = MaterialTheme.typography.titleSmall, color = if (on) t.ink else t.muted)
                }
            }
            Box(Modifier.size(72.dp).background(t.fill, CircleShape), contentAlignment = Alignment.Center) {
                Text(deskInitials(draft.businessName), style = MaterialTheme.typography.titleLarge, color = t.onFill)
            }
            Text(draft.businessName, style = MaterialTheme.typography.headlineSmall, color = t.ink, textAlign = TextAlign.Center)
            Text(draft.about, style = MaterialTheme.typography.bodyLarge, color = t.inkSoft, textAlign = TextAlign.Center)
            Row(
                Modifier.fillMaxWidth().background(t.fill, CircleShape).heightIn(min = 52.dp),
                horizontalArrangement = Arrangement.spacedBy(FS.space.s2, Alignment.CenterHorizontally),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Icon(Icons.Outlined.Call, null, Modifier.size(20.dp), tint = t.onFill)
                Text(stringResource(R.string.desk_call_us), color = t.onFill, style = MaterialTheme.typography.titleMedium)
            }
            Text(stringResource(R.string.desk_no_charges), style = MaterialTheme.typography.bodyMedium, color = t.muted, textAlign = TextAlign.Center)
            if (draft.block == PageBlock.SLIDESHOW && deck.isNotEmpty()) {
                val at = index.coerceIn(0, deck.size - 1)
                SlideCanvas(deck[at], draft.theme, draft.businessName)
                Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                    TextButton(onClick = { onIndex(at - 1) }, enabled = at > 0) { Text(stringResource(R.string.desk_previous)) }
                    Text("${at + 1} / ${deck.size}", style = MaterialTheme.typography.bodyMedium, color = t.muted, textAlign = TextAlign.Center, modifier = Modifier.weight(1f))
                    TextButton(onClick = { onIndex(at + 1) }, enabled = at + 1 < deck.size) { Text(stringResource(R.string.desk_next)) }
                }
            }
        }
    }
}
