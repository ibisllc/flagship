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
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.KeyboardArrowDown
import androidx.compose.material.icons.filled.KeyboardArrowUp
import androidx.compose.material.icons.outlined.ChevronRight
import androidx.compose.material.icons.outlined.Close
import androidx.compose.material.icons.outlined.Forum
import androidx.compose.material.icons.outlined.Slideshow
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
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
import com.flagshipserver.app.ui.components.FSChipItem
import com.flagshipserver.app.ui.components.FSChipRow
import com.flagshipserver.app.ui.components.FSDivider
import com.flagshipserver.app.ui.components.FSGroup
import com.flagshipserver.app.ui.components.FSPrimaryButton
import com.flagshipserver.app.ui.components.FSScreen
import com.flagshipserver.app.ui.components.FSSectionHeader
import com.flagshipserver.app.ui.components.OutlinedTextField
import com.flagshipserver.app.ui.components.TextButton
import com.flagshipserver.app.ui.screens.VoiciPageTheme
import com.flagshipserver.app.ui.theme.FS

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

@Composable
private fun PublishBar(ui: EditorUi, onPublish: () -> Unit) {
    Column(Modifier.fillMaxWidth().background(FS.colors.bg).padding(FS.space.s4), verticalArrangement = Arrangement.spacedBy(FS.space.s2)) {
        Text(
            stringResource(if (ui.failed) R.string.desk_publish_failed else R.string.desk_publish_body),
            style = MaterialTheme.typography.bodySmall,
            color = if (ui.failed) FS.colors.danger else FS.colors.textMuted,
        )
        FSPrimaryButton(
            stringResource(if (ui.dirty) R.string.desk_publish else R.string.desk_published),
            onPublish, Modifier.testTag("desk-publish"), enabled = ui.dirty && !ui.publishing, block = true, large = true,
        )
    }
}

@Composable
fun DeskPageEditorScreen(
    ui: EditorUi,
    onBack: () -> Unit,
    onBlock: (PageBlock) -> Unit,
    onTheme: (PageTheme) -> Unit,
    onOpenSlide: (String) -> Unit,
    onAddSlide: (SlideLayout) -> Unit,
    onPreview: () -> Unit,
    onPublish: () -> Unit,
) {
    val draft = ui.draft ?: return
    var adding by remember { mutableStateOf(false) }
    FSScreen(
        title = stringResource(R.string.desk_page),
        onBack = onBack,
        actions = { TextButton(onClick = onPreview, modifier = Modifier.testTag("desk-preview")) { Text(stringResource(R.string.desk_preview)) } },
        bottomBar = { PublishBar(ui, onPublish) },
    ) {
        FSSectionHeader(stringResource(R.string.desk_page_shows))
        Row(horizontalArrangement = Arrangement.spacedBy(FS.space.s3)) {
            BlockChoice(Icons.Outlined.Slideshow, R.string.desk_block_slides, R.string.desk_block_slides_body, draft.block == PageBlock.SLIDESHOW, Modifier.weight(1f)) { onBlock(PageBlock.SLIDESHOW) }
            BlockChoice(Icons.Outlined.Forum, R.string.desk_block_comments, R.string.desk_block_comments_body, draft.block == PageBlock.COMMENTS, Modifier.weight(1f)) { onBlock(PageBlock.COMMENTS) }
        }
        FSSectionHeader(stringResource(R.string.desk_look))
        FSChipRow(PageTheme.entries.map { FSChipItem(it, VoiciPageTheme.label(it.id())) }, draft.theme, onTheme)
        if (draft.block == PageBlock.SLIDESHOW) {
            FSSectionHeader(stringResource(R.string.desk_slides))
            FSGroup {
                draft.slides.forEachIndexed { i, slide ->
                    if (i > 0) FSDivider(inset = 76.dp)
                    Row(
                        Modifier.fillMaxWidth().clickable { onOpenSlide(slide.id) }.padding(FS.space.s3).testTag("desk-row-${slide.id}"),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        SlideCanvas(slide, draft.theme, Modifier.width(48.dp), corner = 6)
                        Spacer(Modifier.width(FS.space.s4))
                        Column(Modifier.weight(1f)) {
                            Text(slide.title, style = MaterialTheme.typography.titleMedium, maxLines = 1, overflow = TextOverflow.Ellipsis)
                            Text(layoutName(slide.layout), style = MaterialTheme.typography.bodySmall, color = FS.colors.textMuted)
                        }
                        Icon(Icons.Outlined.ChevronRight, null, tint = FS.colors.textMuted)
                    }
                }
            }
            Box {
                TextButton(onClick = { adding = true }) {
                    Icon(Icons.Filled.Add, null)
                    Spacer(Modifier.width(FS.space.s2))
                    Text(stringResource(R.string.desk_add_slide))
                }
                DropdownMenu(expanded = adding, onDismissRequest = { adding = false }) {
                    SlideLayout.entries.forEach { layout ->
                        DropdownMenuItem(text = { Text(layoutName(layout)) }, onClick = { adding = false; onAddSlide(layout) })
                    }
                }
            }
        }
    }
}

@Composable
private fun BlockChoice(icon: ImageVector, title: Int, body: Int, selected: Boolean, modifier: Modifier, onClick: () -> Unit) {
    Surface(
        onClick = onClick,
        modifier = modifier,
        shape = MaterialTheme.shapes.medium,
        color = if (selected) FS.colors.fill.copy(alpha = 0.12f) else MaterialTheme.colorScheme.surfaceContainerLowest,
        border = BorderStroke(if (selected) 2.dp else 1.dp, if (selected) FS.colors.primary else FS.colors.border),
    ) {
        Column(Modifier.padding(FS.space.s4).height(116.dp), verticalArrangement = Arrangement.spacedBy(FS.space.s2)) {
            Icon(icon, null, Modifier.size(28.dp), tint = if (selected) FS.colors.accentText else FS.colors.textMuted)
            Text(stringResource(title), style = MaterialTheme.typography.titleMedium)
            Text(stringResource(body), style = MaterialTheme.typography.bodySmall, color = FS.colors.textMuted)
        }
    }
}

@Composable
fun DeskSlideEditScreen(
    slide: Slide,
    theme: PageTheme,
    canMoveUp: Boolean,
    canMoveDown: Boolean,
    onChange: (Slide) -> Unit,
    onMove: (Int) -> Unit,
    onDelete: () -> Unit,
    onBack: () -> Unit,
) {
    FSScreen(
        title = stringResource(R.string.desk_edit_slide),
        onBack = onBack,
        actions = {
            IconButton(onClick = { onMove(-1) }, enabled = canMoveUp) { Icon(Icons.Filled.KeyboardArrowUp, contentDescription = stringResource(R.string.desk_move_up)) }
            IconButton(onClick = { onMove(1) }, enabled = canMoveDown) { Icon(Icons.Filled.KeyboardArrowDown, contentDescription = stringResource(R.string.desk_move_down)) }
        },
    ) {
        Box(Modifier.fillMaxWidth(), contentAlignment = Alignment.Center) { SlideCanvas(slide, theme, Modifier.width(232.dp)) }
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
    FSSectionHeader(stringResource(R.string.desk_form_fields))
    fun replace(field: FormField) = onChange(slide.copy(fields = slide.fields.map { if (it.id == field.id) field else it }))
    slide.fields.forEach { field ->
        Column(verticalArrangement = Arrangement.spacedBy(FS.space.s1)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                OutlinedTextField(
                    value = field.label, onValueChange = { replace(field.copy(label = it)) },
                    label = { Text(stringResource(R.string.desk_field_label)) }, modifier = Modifier.weight(1f),
                )
                IconButton(onClick = { onChange(slide.copy(fields = slide.fields.filterNot { it.id == field.id })) }) {
                    Icon(Icons.Outlined.Close, contentDescription = stringResource(R.string.desk_remove_field))
                }
            }
            var menu by remember { mutableStateOf(false) }
            Box {
                FSChip(kindName(field.kind), selected = false, onClick = { menu = true })
                DropdownMenu(expanded = menu, onDismissRequest = { menu = false }) {
                    FieldKind.entries.forEach { kind ->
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

@Composable
fun DeskPreviewScreen(ui: EditorUi, index: Int, orgName: String, onIndex: (Int) -> Unit, onBack: () -> Unit) {
    val draft = ui.draft ?: return
    val t = VoiciPageTheme.of(draft.theme.id(), com.flagshipserver.app.ui.screens.appIsDark())
    FSScreen(title = stringResource(R.string.desk_preview), onBack = onBack) {
        Column(Modifier.fillMaxWidth().background(t.surface, MaterialTheme.shapes.large).padding(FS.space.s4), verticalArrangement = Arrangement.spacedBy(FS.space.s4), horizontalAlignment = Alignment.CenterHorizontally) {
            Text(orgName, style = MaterialTheme.typography.headlineSmall, color = t.ink)
            Box(Modifier.fillMaxWidth().background(t.fill, CircleShape).padding(FS.space.s3), contentAlignment = Alignment.Center) {
                Text(stringResource(R.string.desk_preview_call), color = t.onFill, style = MaterialTheme.typography.titleMedium)
            }
            draft.slides.getOrNull(index)?.let { SlideCanvas(it, draft.theme) }
            Row(horizontalArrangement = Arrangement.spacedBy(FS.space.s2)) {
                draft.slides.indices.forEach { i ->
                    Box(Modifier.size(24.dp).clickable { onIndex(i) }, contentAlignment = Alignment.Center) {
                        Box(Modifier.size(if (i == index) 10.dp else 8.dp).background(if (i == index) t.fill else t.ruleStrong, CircleShape))
                    }
                }
            }
        }
    }
}
