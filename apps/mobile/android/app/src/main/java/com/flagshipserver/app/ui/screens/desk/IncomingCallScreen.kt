package com.flagshipserver.app.ui.screens.desk

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Call
import androidx.compose.material.icons.filled.CallEnd
import androidx.compose.material.icons.filled.Person
import androidx.compose.material3.FilledIconButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButtonDefaults
import androidx.compose.material3.MaterialTheme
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
    Column(
        Modifier.fillMaxSize().background(FS.colors.bg).padding(FS.space.s8),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Spacer(Modifier.weight(1f))
        Text(stringResource(R.string.desk_call_for, orgName), style = MaterialTheme.typography.titleMedium, color = FS.colors.accentText)
        Spacer(Modifier.size(FS.space.s8))
        Column(
            Modifier.size(120.dp).background(FS.colors.fill.copy(alpha = 0.14f), CircleShape),
            verticalArrangement = Arrangement.Center,
            horizontalAlignment = Alignment.CenterHorizontally,
        ) { Icon(Icons.Filled.Person, null, Modifier.size(64.dp), tint = FS.colors.accentText) }
        Spacer(Modifier.size(FS.space.s6))
        Text(
            call.caller ?: stringResource(R.string.desk_anonymous),
            style = MaterialTheme.typography.headlineMedium,
            textAlign = TextAlign.Center,
        )
        Spacer(Modifier.size(FS.space.s2))
        Text(stringResource(R.string.desk_waited, elapsed(call.waitedSeconds)), style = MaterialTheme.typography.bodyLarge, color = FS.colors.textMuted)
        Spacer(Modifier.weight(1.4f))
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceEvenly) {
            RoundAction(Icons.Filled.CallEnd, stringResource(R.string.desk_decline), FS.colors.danger, FS.colors.bg, "desk-decline", onDecline)
            RoundAction(Icons.Filled.Call, stringResource(R.string.desk_answer), FS.colors.fill, FS.colors.onAccent, "desk-answer", onAnswer)
        }
        Spacer(Modifier.size(FS.space.s8))
    }
}

@Composable
private fun RoundAction(icon: ImageVector, label: String, container: Color, content: Color, tag: String, onClick: () -> Unit) {
    Column(horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(FS.space.s2)) {
        FilledIconButton(
            onClick = onClick,
            modifier = Modifier.size(80.dp).testTag(tag),
            colors = IconButtonDefaults.filledIconButtonColors(containerColor = container, contentColor = content),
        ) { Icon(icon, label, Modifier.size(34.dp)) }
        Text(label, style = MaterialTheme.typography.titleSmall)
    }
}
