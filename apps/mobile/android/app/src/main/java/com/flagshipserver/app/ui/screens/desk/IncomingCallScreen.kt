package com.flagshipserver.app.ui.screens.desk

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.systemBarsPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Call
import androidx.compose.material.icons.filled.CallEnd
import androidx.compose.material3.FilledIconButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButtonDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import com.flagshipserver.app.R
import com.flagshipserver.app.desk.IncomingCall
import com.flagshipserver.app.ui.theme.FS

@Composable
fun IncomingCallScreen(call: IncomingCall, orgName: String, onAnswer: () -> Unit, onDecline: () -> Unit) {
    Surface(Modifier.fillMaxSize(), color = FS.colors.bg, contentColor = FS.colors.text) { Column(Modifier.systemBarsPadding().padding(FS.space.s6), horizontalAlignment = Alignment.CenterHorizontally) {
        Column(
            Modifier.weight(1f).verticalScroll(rememberScrollState()),
            verticalArrangement = Arrangement.spacedBy(FS.space.s3, Alignment.CenterVertically),
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            Text(stringResource(R.string.desk_call_for, orgName), style = MaterialTheme.typography.titleMedium, color = FS.colors.textMuted)
            val caller = call.caller ?: stringResource(R.string.desk_anonymous)
            Initials(call.caller ?: "?", 72.dp)
            Text(caller, style = MaterialTheme.typography.titleLarge, textAlign = TextAlign.Center)
            call.reason?.let { Text(it, style = MaterialTheme.typography.headlineMedium, textAlign = TextAlign.Center) }
            Text(
                stringResource(if (call.wantsVideo) R.string.desk_waiting_video else R.string.desk_waiting_for, elapsed(call.waitedSeconds)),
                style = MaterialTheme.typography.bodyLarge, color = FS.colors.textMuted, textAlign = TextAlign.Center,
            )
        }
        Row(Modifier.fillMaxWidth().padding(top = FS.space.s4), horizontalArrangement = Arrangement.SpaceEvenly, verticalAlignment = Alignment.Top) {
            RoundAction(Icons.Filled.CallEnd, stringResource(R.string.desk_decline), stringResource(R.string.desk_decline_goes), FS.colors.danger, FS.colors.bg, "desk-decline", onDecline, Modifier.weight(1f))
            RoundAction(Icons.Filled.Call, stringResource(R.string.desk_answer), null, FS.colors.fill, FS.colors.onAccent, "desk-answer", onAnswer, Modifier.weight(1f))
        }
    } }
}

@Composable
private fun RoundAction(icon: ImageVector, label: String, caption: String?, container: Color, content: Color, tag: String, onClick: () -> Unit, modifier: Modifier) {
    Column(modifier, horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(FS.space.s1)) {
        FilledIconButton(
            onClick = onClick,
            modifier = Modifier.size(76.dp).testTag(tag),
            colors = IconButtonDefaults.filledIconButtonColors(containerColor = container, contentColor = content),
        ) { Icon(icon, null, Modifier.size(32.dp)) }
        Text(label, style = MaterialTheme.typography.titleMedium)
        caption?.let { Text(it, style = MaterialTheme.typography.bodyMedium, color = FS.colors.textMuted, textAlign = TextAlign.Center) }
    }
}
