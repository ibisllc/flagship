package com.flagshipserver.app.ui.screens.desk

import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import com.flagshipserver.app.R
import com.flagshipserver.app.core.qrImageBitmap
import com.flagshipserver.app.desk.DeskEntry
import com.flagshipserver.app.ui.components.FSCard
import com.flagshipserver.app.ui.components.FSPrimaryButton
import com.flagshipserver.app.ui.components.FSScreen
import com.flagshipserver.app.ui.components.FSSecondaryButton
import com.flagshipserver.app.ui.theme.FS
import com.flagshipserver.app.viewmodels.DeskPhonesUi

private fun codeText(code: String) = code.take(3) + "\u00a0" + code.drop(3)

/** An admin's rep phones. [invite] is the code a new rep's phone scans. */
@Composable
fun DeskPhonesScreen(ui: DeskPhonesUi, invite: String, onAdd: (DeskEntry) -> Unit, onRemove: (String) -> Unit, onBack: () -> Unit) {
    var adding by remember { mutableStateOf(false) }
    var removing by remember { mutableStateOf<DeskEntry?>(null) }
    FSScreen(title = stringResource(R.string.desk_phones_title), onBack = onBack) {
        if (ui.failed) Text(stringResource(R.string.desk_phones_failed), color = FS.colors.danger, style = MaterialTheme.typography.bodyLarge)
        val roster = ui.roster
        if (roster != null) {
            if (roster.waiting.isNotEmpty()) {
                DeskHeading(stringResource(R.string.desk_phones_waiting))
                roster.waiting.forEach { p ->
                    FSCard {
                        Column(verticalArrangement = androidx.compose.foundation.layout.Arrangement.spacedBy(FS.space.s2)) {
                            Text(p.name, style = MaterialTheme.typography.titleMedium)
                            Text(stringResource(R.string.desk_phones_check_code, codeText(p.code)), style = MaterialTheme.typography.bodyLarge)
                            FSPrimaryButton(stringResource(R.string.desk_phones_add_named, p.name), { onAdd(p) }, Modifier.testTag("desk-add-${p.desk}"), enabled = !ui.busy, block = true)
                        }
                    }
                }
            }
            DeskHeading(stringResource(R.string.desk_phones_on))
            if (roster.desks.isEmpty()) Text(stringResource(R.string.desk_phones_none), style = MaterialTheme.typography.bodyLarge, color = FS.colors.textMuted)
            roster.desks.forEach { p ->
                FSCard {
                    Column(verticalArrangement = androidx.compose.foundation.layout.Arrangement.spacedBy(FS.space.s2)) {
                        Text(p.name, style = MaterialTheme.typography.titleMedium)
                        FSSecondaryButton(stringResource(R.string.desk_phones_remove), { removing = p }, Modifier.testTag("desk-remove-${p.desk}"), enabled = !ui.busy)
                    }
                }
            }
        }
        if (ui.withoutNotes) Text(stringResource(R.string.desk_phones_no_notes), style = MaterialTheme.typography.bodyMedium, color = FS.colors.textMuted)
        if (!adding) {
            FSSecondaryButton(stringResource(R.string.desk_phones_new), { adding = true }, Modifier.testTag("desk-new-phone"), block = true)
        } else {
            DeskHeading(stringResource(R.string.desk_phones_new))
            Text(stringResource(R.string.desk_phones_new_body), style = MaterialTheme.typography.bodyLarge)
            Box(Modifier.fillMaxWidth(), contentAlignment = Alignment.Center) {
                // Always black on white: cameras read it in the dark theme too.
                Image(qrImageBitmap(invite), stringResource(R.string.desk_phones_code_description), Modifier.background(Color.White).padding(FS.space.s3).size(220.dp).testTag("desk-invite-qr"))
            }
        }
    }
    removing?.let { p ->
        AlertDialog(
            onDismissRequest = { removing = null },
            title = { Text(stringResource(R.string.desk_phones_remove_title, p.name)) },
            text = { Text(stringResource(R.string.desk_phones_remove_body)) },
            confirmButton = { TextButton(onClick = { onRemove(p.desk); removing = null }, Modifier.testTag("desk-remove-confirm")) { Text(stringResource(R.string.desk_phones_remove), color = FS.colors.danger) } },
            dismissButton = { TextButton(onClick = { removing = null }) { Text(stringResource(R.string.desk_cancel)) } },
        )
    }
}

/** A rep's phone before it is on a helpdesk: scan the admin's code, give a name, wait to be added. */
data class DeskJoinUi(
    /** The helpdesk scanned, once one is. */
    val account: String? = null,
    /** Set once the request is sent: the six digits the admin checks. */
    val code: String? = null,
    val busy: Boolean = false,
    val failed: Boolean = false,
)

@Composable
fun DeskJoinScreen(ui: DeskJoinUi, scanner: @Composable () -> Unit, onSend: (String) -> Unit, onStartOver: () -> Unit, onBack: () -> Unit) {
    var name by remember { mutableStateOf("") }
    FSScreen(title = stringResource(R.string.desk_start_work), onBack = onBack) {
        if (ui.failed) Text(stringResource(R.string.desk_join_failed), color = FS.colors.danger, style = MaterialTheme.typography.bodyLarge)
        when {
            ui.code != null -> {
                Text(stringResource(R.string.desk_join_waiting, ui.account.orEmpty()), style = MaterialTheme.typography.bodyLarge)
                Text(codeText(ui.code), style = MaterialTheme.typography.displayMedium, textAlign = TextAlign.Center, modifier = Modifier.fillMaxWidth().testTag("desk-join-code"))
                Text(stringResource(R.string.desk_join_waiting_body), style = MaterialTheme.typography.bodyLarge, color = FS.colors.textMuted)
                FSSecondaryButton(stringResource(R.string.desk_join_start_over), onStartOver, block = true)
            }
            ui.account != null -> {
                Text(stringResource(R.string.desk_join_name_body, ui.account), style = MaterialTheme.typography.bodyLarge)
                OutlinedTextField(name, { name = it.take(40) }, label = { Text(stringResource(R.string.desk_join_name)) }, singleLine = true, modifier = Modifier.fillMaxWidth().testTag("desk-join-name"))
                FSPrimaryButton(
                    stringResource(if (ui.busy) R.string.desk_one_moment else R.string.desk_join_send), { onSend(name.trim()) },
                    Modifier.testTag("desk-join-send"), enabled = !ui.busy && name.isNotBlank(), block = true, large = true,
                )
            }
            else -> {
                Text(stringResource(R.string.desk_join_scan_body), style = MaterialTheme.typography.bodyLarge)
                scanner()
            }
        }
    }
}
