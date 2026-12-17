package com.flagshipserver.app.ui.screens.desk

import android.text.format.DateFormat
import android.text.format.DateUtils
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import com.flagshipserver.app.ui.theme.FS
import java.util.Date

@Composable
internal fun clock(at: Long): String = DateFormat.getTimeFormat(LocalContext.current).format(Date(at))

internal fun elapsed(seconds: Int): String = DateUtils.formatElapsedTime(seconds.toLong())

internal fun deskInitials(name: String): String =
    name.split(' ', '-').mapNotNull { w -> w.firstOrNull { it.isLetterOrDigit() } }.take(2).joinToString("").uppercase().ifEmpty { "?" }

@Composable
internal fun Initials(name: String, size: Dp = 40.dp) {
    Box(Modifier.size(size).background(FS.colors.fill.copy(alpha = 0.14f), CircleShape).clearAndSetSemantics {}, contentAlignment = Alignment.Center) {
        Text(deskInitials(name), style = MaterialTheme.typography.titleSmall, color = FS.colors.accentText)
    }
}

/** A plain section heading: these screens keep the accent colour for things that can be tapped. */
@Composable
internal fun DeskHeading(text: String) {
    Text(text, style = MaterialTheme.typography.titleMedium, modifier = Modifier.padding(top = FS.space.s3).semantics { heading() })
}
