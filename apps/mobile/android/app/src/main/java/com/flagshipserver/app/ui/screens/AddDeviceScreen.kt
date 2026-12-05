package com.flagshipserver.app.ui.screens

import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.WarningAmber
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.lifecycle.viewmodel.compose.viewModel
import com.flagshipserver.app.R
import com.flagshipserver.app.core.PairingQr
import com.flagshipserver.app.core.pq.EnrolApproveV3
import com.flagshipserver.app.ui.components.FSCard
import com.flagshipserver.app.ui.components.FSPrimaryButton
import com.flagshipserver.app.ui.components.FSScreen
import com.flagshipserver.app.ui.components.FSSecondaryButton
import com.flagshipserver.app.ui.components.SecureWindow
import com.flagshipserver.app.ui.components.Switch
import com.flagshipserver.app.ui.theme.FS
import com.flagshipserver.app.viewmodels.AddDevicePhase
import com.flagshipserver.app.viewmodels.AddDeviceViewModel
import com.flagshipserver.app.viewmodels.EnrolText

/**
 * Settings → Trusted devices → Add a device (Q01 P08). This admin phone shows a QR pipe v3 code; once the new device
 * has scanned it and asked, the review shows its name, kind, key fingerprint, custody and a line and switch per
 * permission beside the code. Member level is on by default; "Make this an admin phone" adds the admin-level
 * permissions. Approve opens only after the codes were confirmed and a short pause. No screenshots (FLAG_SECURE);
 * leaving the screen ends the session for both devices. Port of iOS `AddDeviceScreen.swift`.
 */
@Composable
fun AddDeviceScreen(onDone: () -> Unit, onCancel: () -> Unit) {
    SecureWindow()
    val vm: AddDeviceViewModel = viewModel { AddDeviceViewModel() }
    val phase by vm.phase.collectAsState()
    LaunchedEffect(Unit) { vm.start() }
    val leftReason = stringResource(R.string.enrol_screen_left_add)
    DisposableEffect(Unit) { onDispose { vm.invalidate(leftReason); vm.cancel() } }

    FSScreen(
        title = stringResource(R.string.enrol_add_title),
        onBack = { vm.cancel(); onCancel() },
        modifier = Modifier.semantics { contentDescription = "add-device" },
    ) {
        RiskWarning(stringResource(R.string.enrol_add_only_own_body), title = stringResource(R.string.enrol_only_own_title))
        when (val p = phase) {
            AddDevicePhase.Preparing ->
                StatusPanel(stringResource(R.string.enrol_preparing_code), stringResource(R.string.enrol_setting_up_channel), spinner = true)
            is AddDevicePhase.WaitingForDevice -> QrPanel(p.qrUrl)
            is AddDevicePhase.Review -> ReviewPanel(vm, p.request, p.gateExpired)
            AddDevicePhase.Approving ->
                StatusPanel(stringResource(R.string.enrol_approving), stringResource(R.string.enrol_approving_detail), spinner = true)
            is AddDevicePhase.Added -> {
                StatusPanel(
                    stringResource(R.string.enrol_device_added),
                    if (p.name.isEmpty()) stringResource(R.string.enrol_added_detail) else stringResource(R.string.enrol_added_detail_named, p.name),
                )
                FSPrimaryButton(label = stringResource(R.string.done), onClick = onDone, block = true)
            }
            is AddDevicePhase.Failed -> {
                StatusPanel(stringResource(R.string.enrol_couldnt_add), p.message, danger = true)
                FSSecondaryButton(label = stringResource(R.string.enrol_try_again), onClick = { vm.start() }, block = true, modifier = Modifier.testTag("add-device-retry"))
            }
            is AddDevicePhase.Invalidated -> {
                StatusPanel(stringResource(R.string.enrol_pairing_cancelled), p.message, danger = true)
                FSSecondaryButton(label = stringResource(R.string.enrol_start_again), onClick = { vm.start() }, block = true)
            }
            is AddDevicePhase.Unavailable -> {
                StatusPanel(stringResource(R.string.enrol_needs_admin_device), p.message, danger = true)
                FSSecondaryButton(label = stringResource(R.string.enrol_close), onClick = onCancel, block = true)
            }
        }
    }
}

@Composable
private fun ReviewPanel(vm: AddDeviceViewModel, req: EnrolApproveV3.Request, gateExpired: Boolean) {
    val kept by vm.kept.collectAsState()
    val makeAdmin by vm.makeAdmin.collectAsState()
    val codesMatch by vm.codesMatch.collectAsState()
    FSCard {
        Column(verticalArrangement = Arrangement.spacedBy(FS.space.s2)) {
            Text(stringResource(R.string.enrol_check_codes), style = MaterialTheme.typography.titleMedium)
            Text(
                formatSas(req.sas),
                style = MaterialTheme.typography.displaySmall.copy(fontFamily = FontFamily.Monospace),
                modifier = Modifier.semantics { contentDescription = "add-device-sas" },
            )
            SwitchRow(stringResource(R.string.enrol_same_code), codesMatch, "add-device-codes-match") { vm.setCodesMatch(it) }
        }
    }
    FSCard {
        Column(verticalArrangement = Arrangement.spacedBy(FS.space.s1)) {
            Text(req.label, style = MaterialTheme.typography.titleMedium)
            Text(EnrolText.kind(req.kind), color = MaterialTheme.colorScheme.onSurfaceVariant, style = MaterialTheme.typography.bodyMedium)
            Text(
                stringResource(R.string.enrol_key_fingerprint, req.fingerprint),
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                style = MaterialTheme.typography.bodyMedium.copy(fontFamily = FontFamily.Monospace),
            )
            Text(EnrolText.custody(req.custody), color = MaterialTheme.colorScheme.onSurfaceVariant, style = MaterialTheme.typography.bodySmall)
        }
    }
    FSCard {
        Column(verticalArrangement = Arrangement.spacedBy(FS.space.s2)) {
            Text(stringResource(R.string.enrol_what_it_may_do), style = MaterialTheme.typography.titleMedium)
            for (perm in req.requested.filter { it !in EnrolApproveV3.ADMIN_LEVEL }) {
                SwitchRow(EnrolText.permission(perm), perm in kept, "add-device-perm-$perm") { vm.setKept(perm, it) }
            }
            if (req.offersAdmin) {
                SwitchRow(stringResource(R.string.enrol_make_admin_phone), makeAdmin, "add-device-make-admin", danger = makeAdmin) { vm.setMakeAdmin(it) }
                Text(stringResource(R.string.enrol_admin_warning), color = MaterialTheme.colorScheme.onSurfaceVariant, style = MaterialTheme.typography.bodySmall)
                if (makeAdmin) {
                    for (perm in req.requested.filter { it in EnrolApproveV3.ADMIN_LEVEL }) {
                        Text("• " + EnrolText.permission(perm), color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
                    }
                }
            }
        }
    }
    FSPrimaryButton(
        label = stringResource(R.string.enrol_approve),
        onClick = { vm.approve() },
        enabled = gateExpired && codesMatch && vm.granted(req).isNotEmpty(),
        block = true,
        modifier = Modifier.testTag("add-device-approve"),
    )
    FSSecondaryButton(label = stringResource(R.string.enrol_no_stop), onClick = { vm.deny() }, block = true, modifier = Modifier.testTag("add-device-deny"))
}

@Composable
internal fun SwitchRow(label: String, checked: Boolean, tag: String, danger: Boolean = false, onChange: (Boolean) -> Unit) {
    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(FS.space.s3)) {
        Text(
            label,
            color = if (danger) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurface,
            style = MaterialTheme.typography.bodyMedium,
            modifier = Modifier.weight(1f),
        )
        Switch(checked = checked, onCheckedChange = onChange, modifier = Modifier.testTag(tag))
    }
}

@Composable
private fun QrPanel(url: String) {
    val bitmap = remember(url) { PairingQr.encode(url) }
    val context = LocalContext.current
    val chooserTitle = stringResource(R.string.enrol_share_link)
    FSCard(padding = PaddingValues(FS.space.s6)) {
        Column(horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(FS.space.s4), modifier = Modifier.fillMaxWidth()) {
            Image(
                bitmap = bitmap.asImageBitmap(),
                contentDescription = "device-pairing-qr",
                modifier = Modifier.widthIn(max = 280.dp).fillMaxWidth().aspectRatio(1f),
            )
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(FS.space.s2)) {
                CircularProgressIndicator(strokeWidth = 2.dp, modifier = Modifier.size(18.dp))
                Text(stringResource(R.string.enrol_waiting_for_scan), color = MaterialTheme.colorScheme.onSurfaceVariant, style = MaterialTheme.typography.bodyMedium)
            }
            Text(
                stringResource(R.string.enrol_no_camera_hint),
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                style = MaterialTheme.typography.bodySmall,
                textAlign = TextAlign.Center,
            )
            FSSecondaryButton(
                label = chooserTitle,
                onClick = {
                    val send = android.content.Intent(android.content.Intent.ACTION_SEND).setType("text/plain").putExtra(android.content.Intent.EXTRA_TEXT, url)
                    context.startActivity(android.content.Intent.createChooser(send, chooserTitle))
                },
                block = true,
                modifier = Modifier.testTag("add-device-share-link"),
            )
        }
    }
}

@Composable
internal fun StatusPanel(title: String, message: String, spinner: Boolean = false, danger: Boolean = false) {
    FSCard {
        Column(verticalArrangement = Arrangement.spacedBy(FS.space.s2)) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(FS.space.s2)) {
                if (spinner) CircularProgressIndicator(strokeWidth = 2.dp, modifier = Modifier.size(20.dp))
                Text(title, style = MaterialTheme.typography.titleMedium)
            }
            Text(
                message,
                color = if (danger) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurfaceVariant,
                style = MaterialTheme.typography.bodyMedium,
            )
        }
    }
}

/** The always-on safeguard card: a warning icon, a title and the risk. */
@Composable
internal fun RiskWarning(text: String, title: String) {
    FSCard {
        Row(horizontalArrangement = Arrangement.spacedBy(FS.space.s3)) {
            Icon(Icons.Outlined.WarningAmber, contentDescription = null, tint = FS.colors.warning)
            Column(modifier = Modifier.weight(1f).padding(end = FS.space.s1), verticalArrangement = Arrangement.spacedBy(FS.space.s1)) {
                Text(title, style = MaterialTheme.typography.titleSmall)
                Text(text, color = MaterialTheme.colorScheme.onSurfaceVariant, style = MaterialTheme.typography.bodyMedium)
            }
        }
    }
}

/** 6-digit SAS rendered with a space after the third digit. */
internal fun formatSas(code: String): String = if (code.length == 6) "${code.substring(0, 3)} ${code.substring(3)}" else code
