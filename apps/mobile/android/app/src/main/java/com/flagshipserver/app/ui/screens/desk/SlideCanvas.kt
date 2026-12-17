package com.flagshipserver.app.ui.screens.desk

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Density
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.flagshipserver.app.R
import com.flagshipserver.app.desk.PageTheme
import com.flagshipserver.app.desk.Slide
import com.flagshipserver.app.desk.SlideLayout
import com.flagshipserver.app.ui.screens.VoiciPageTheme
import com.flagshipserver.app.ui.screens.appIsDark

fun PageTheme.id(): String = name.lowercase()

/**
 * A slide as the caller sees it. It is laid out on a fixed 320 x 400 canvas and scaled to the space given, so the
 * editor's preview, the rep's thumbnail and the caller's screen break lines in the same places.
 */
@Composable
fun SlideCanvas(slide: Slide, theme: PageTheme, modifier: Modifier = Modifier, corner: Int = 16) {
    val t = VoiciPageTheme.of(theme.id(), appIsDark())
    BoxWithConstraints(
        modifier.fillMaxWidth().aspectRatio(0.8f).clip(RoundedCornerShape(corner.dp)).background(t.canvas)
            .border(1.dp, t.rule, RoundedCornerShape(corner.dp)),
    ) {
        val density = LocalDensity.current
        val scale = constraints.maxWidth / (320f * density.density)
        androidx.compose.runtime.CompositionLocalProvider(LocalDensity provides Density(density.density * scale, 1f)) {
            SlideBody(slide, t)
        }
    }
}

@Composable
private fun SlideBody(slide: Slide, t: VoiciPageTheme) {
    val title = MaterialTheme.typography.headlineMedium.copy(color = t.ink, fontWeight = FontWeight.SemiBold, lineHeight = 34.sp)
    val body = MaterialTheme.typography.bodyLarge.copy(color = t.inkSoft, lineHeight = 24.sp)
    val accent: @Composable () -> Unit = { Box(Modifier.width(32.dp).height(4.dp).background(t.fill)) }
    when (slide.layout) {
        SlideLayout.COVER -> Box(Modifier.fillMaxSize()) {
            Art(t, Modifier.fillMaxWidth().height(196.dp))
            Column(Modifier.align(Alignment.BottomStart).padding(28.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                accent()
                Text(slide.title, style = title.copy(fontSize = 34.sp, lineHeight = 39.sp))
                Text(slide.body, style = body)
            }
        }
        SlideLayout.PICTURE -> Column(Modifier.fillMaxSize()) {
            Art(t, Modifier.fillMaxWidth().height(200.dp))
            Column(Modifier.padding(28.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                Text(slide.title, style = title)
                Text(slide.body, style = body)
            }
        }
        SlideLayout.LIST -> Column(Modifier.fillMaxSize().padding(28.dp), verticalArrangement = Arrangement.spacedBy(20.dp)) {
            accent()
            Text(slide.title, style = title)
            slide.bullets.forEachIndexed { i, point ->
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Box(Modifier.size(32.dp).background(t.fill, CircleShape), contentAlignment = Alignment.Center) {
                        Text("${i + 1}", style = body.copy(color = t.onFill, fontWeight = FontWeight.SemiBold))
                    }
                    Spacer(Modifier.width(14.dp))
                    Text(point, style = body.copy(color = t.ink))
                }
            }
        }
        SlideLayout.FORM -> Column(Modifier.fillMaxSize().padding(28.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Text(slide.title, style = title)
            slide.fields.take(4).forEach { field ->
                Column(
                    Modifier.fillMaxWidth().background(t.surface, RoundedCornerShape(8.dp))
                        .border(1.dp, t.ruleStrong, RoundedCornerShape(8.dp)).padding(horizontal = 14.dp, vertical = 12.dp),
                ) {
                    Text(field.label, style = body.copy(color = t.muted, fontSize = 15.sp), maxLines = 1, overflow = TextOverflow.Ellipsis)
                }
            }
            Spacer(Modifier.weight(1f))
            Box(Modifier.fillMaxWidth().background(t.fill, CircleShape).padding(14.dp), contentAlignment = Alignment.Center) {
                Text(stringResource(R.string.desk_send), style = body.copy(color = t.onFill, fontWeight = FontWeight.SemiBold))
            }
        }
        SlideLayout.CLOSING -> Column(
            Modifier.fillMaxSize().padding(32.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(16.dp, Alignment.CenterVertically),
        ) {
            accent()
            Text(slide.title, style = title.copy(textAlign = TextAlign.Center))
            Text(slide.body, style = body.copy(textAlign = TextAlign.Center))
        }
    }
}

/** Stands where the slide's picture goes until one is picked. */
@Composable
private fun Art(t: VoiciPageTheme, modifier: Modifier) {
    Canvas(modifier.background(t.fill.copy(alpha = 0.14f))) {
        drawCircle(t.fill.copy(alpha = 0.55f), size.height * 0.42f, Offset(size.width * 0.74f, size.height * 0.42f))
        drawCircle(t.ink.copy(alpha = 0.10f), size.height * 0.62f, Offset(size.width * 0.16f, size.height * 1.02f))
    }
}
