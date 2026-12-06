// The server page's Backups section (docs/server-backup-and-clone.md, "Backup
// policy" and "Scheduled backups"): the policy and the space it lets the apps
// use, the saved backups and their schedule, Back up now into the list,
// downloading one, and this phone's own copy. The one-off Backup/clone and
// Migrate buttons stay below it. MIRRORS the iOS ServerBackupsSection.

package com.flagshipserver.app.ui.screens

import com.flagshipserver.app.core.FSStrings
import androidx.compose.ui.res.stringResource
import com.flagshipserver.app.core.fsString
import com.flagshipserver.app.R
import androidx.compose.material3.MaterialTheme
import android.content.Context
import android.os.StatFs
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import com.flagshipserver.app.ui.components.AlertDialog
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.LinearProgressIndicator
import com.flagshipserver.app.ui.components.Switch
import androidx.compose.material3.Text
import com.flagshipserver.app.ui.components.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.sp
import com.flagshipserver.app.api.SavedBackup
import com.flagshipserver.app.core.AdminOrderGate
import com.flagshipserver.app.core.BackupsText
import com.flagshipserver.app.core.LocalAppState
import com.flagshipserver.app.core.LocalPodClients
import com.flagshipserver.app.core.LocalScreensClient
import com.flagshipserver.app.core.PhoneBackupCopies
import com.flagshipserver.app.keystore.Keystore
import com.flagshipserver.app.ui.components.FSCard
import com.flagshipserver.app.ui.components.FSPrimaryButton
import com.flagshipserver.app.ui.components.FSSecondaryButton
import com.flagshipserver.app.ui.theme.FS
import com.flagshipserver.app.viewmodels.ServerBackupsViewModel
import com.flagshipserver.app.viewmodels.RestoreMergeViewModel
import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.coroutines.launch
import java.io.File

private val caption: TextStyle @Composable get() = MaterialTheme.typography.bodySmall
private val body: TextStyle @Composable get() = MaterialTheme.typography.bodyMedium

internal fun phoneFreeBytes(context: Context): Long = runCatching { StatFs(context.filesDir.path).availableBytes }.getOrDefault(0L)

@Composable
internal fun ServerBackupsSection(serverDomain: String) {
    val context = LocalContext.current
    val app = LocalAppState.current
    val podClients = LocalPodClients.current
    val screens = LocalScreensClient.current
    val commander = com.flagshipserver.app.core.LocalBoxCommander.current
    val isAdmin = AdminOrderGate.allows(app)
    val client = remember(serverDomain) {
        val pod = app.pods.value.firstOrNull { it.fqdn.equals(serverDomain, ignoreCase = true) }
        pod?.let { podClients.screens(it) } ?: screens
    }
    val vm = remember(serverDomain, isAdmin) {
        ServerBackupsViewModel(
            serverFqdn = serverDomain,
            client = client,
            commander = commander,
            isAdmin = isAdmin,
            sign = { bytes -> Keystore.adminSigningKey(FSStrings.get(R.string.approve_backups_for, serverDomain)).sign(bytes) },
            mintKeys = { n -> Keystore.mintServerArchiveKeys(n, FSStrings.get(R.string.approve_backups_for, serverDomain)) },
            signingNeedsPrompt = { Keystore.sensitiveSigningNeedsPrompt() },
            downloadDir = { File(context.cacheDir, "saved-backups") },
            planInfo = {
                com.flagshipserver.app.core.payments.PaymentsCenter.shared?.let { c ->
                    c.refresh()
                    val s = c.state.value
                    (s.plan != null) to s.vaultOpen
                }
            },
            openVault = { writerPub ->
                // P15: the Vault root (`use:vault`); a profile without its own credential keeps its UMK.
                val umk = if (com.flagshipserver.app.keystore.SessionSubRoots.hasCredential()) com.flagshipserver.app.keystore.SessionSubRoots.root(com.flagshipserver.app.core.pq.SubRoots.VAULT)
                else Keystore.currentUmkSeed()
                val keys = com.flagshipserver.app.core.vault.FlagshipVault.keys(umk, serverDomain)
                val service = com.flagshipserver.app.core.vault.VaultService.shared ?: throw com.flagshipserver.app.core.vault.VaultError("vault-off")
                service.openFor(keys, keys.slot!!, writerPub)
                keys.vaultId to keys.slot!!
            },
        )
    }
    val restoreVm = remember(serverDomain, isAdmin) { restoreMergeViewModel(serverDomain, client, isAdmin) }
    LaunchedEffect(vm) { vm.load() }
    LaunchedEffect(restoreVm) { restoreVm.loadUndoPoints() }
    ServerBackupsContent(
        vm = vm,
        copies = remember { PhoneBackupCopies.from(context) },
        phoneFreeBytes = remember { phoneFreeBytes(context) },
        restoreVm = restoreVm,
        newRestore = { restoreMergeViewModel(serverDomain, client, isAdmin) },
    )
}

/** Restore into a running server: every order is signed with the admin root behind the biometric. */
internal fun restoreMergeViewModel(serverDomain: String, client: com.flagshipserver.app.api.ScreensClient, isAdmin: Boolean) =
    RestoreMergeViewModel(
        serverFqdn = serverDomain,
        client = client,
        isAdmin = isAdmin,
        sign = { reason, bytes ->
            val key = Keystore.adminSigningKey(reason)
            val admin = Keystore.hasAdminRoot()
            val user = serverDomain.lowercase().split('.').getOrNull(1).orEmpty()
            // The hybrid half only while a server of the account is quantum-safe (pqSignature checks).
            val pq = com.flagshipserver.app.keystore.QuantumSafetyService.pqSignature(
                user,
                if (admin) "admin-root" else "account-irk",
                bytes,
                key,
                if (admin) Keystore.adminRootPubHex().orEmpty() else Keystore.irkPubHex(),
            )
            RestoreMergeViewModel.OrderSignature(key.sign(bytes), pq)
        },
        accountKek = { id -> Keystore.deriveServerArchiveKey(id, FSStrings.get(R.string.rm_reason_open)) },
    )

@Composable
@OptIn(androidx.compose.foundation.layout.ExperimentalLayoutApi::class)
internal fun ServerBackupsContent(
    vm: ServerBackupsViewModel,
    copies: PhoneBackupCopies?,
    phoneFreeBytes: Long,
    /** The server's earlier copies a restore kept (Undo, Delete now). */
    restoreVm: RestoreMergeViewModel? = null,
    /** A fresh flow for each restore into this server. */
    newRestore: (() -> RestoreMergeViewModel)? = null,
) {
    val scope = rememberCoroutineScope()
    val context = LocalContext.current
    var restoring by remember { mutableStateOf<Pair<RestoreMergeViewModel, RestoreMergeViewModel.Source>?>(null) }
    val pickBackup = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri: Uri? ->
        val make = newRestore
        if (uri != null && make != null) {
            scope.launch {
                val file = withContext(Dispatchers.IO) { SafPickedFile(context, uri) }
                restoring = make() to RestoreMergeViewModel.Source.FileSource(file)
            }
        }
    }
    var editSchedule by remember { mutableStateOf(false) }
    var editPolicy by remember { mutableStateOf(false) }
    var confirmDelete by remember { mutableStateOf<SavedBackup?>(null) }
    var downloaded by remember { mutableStateOf<Map<String, File>>(emptyMap()) }
    var saving by remember { mutableStateOf(false) }
    var saveNote by remember { mutableStateOf<String?>(null) }
    var saveTarget by remember { mutableStateOf<File?>(null) }
    var keepCopy by remember { mutableStateOf(copies?.keepCopy(vm.serverFqdn) ?: true) }
    val saver = rememberSaveBackupLauncher(
        file = { saveTarget },
        onSaving = { saving = it },
        onResult = { ok -> saveNote = if (ok) FSStrings.get(R.string.saved) else FSStrings.get(R.string.couldnt_save_the_backup_there_pick) },
    )

    Column(verticalArrangement = Arrangement.spacedBy(FS.space.s2)) {
    com.flagshipserver.app.ui.components.FSSectionHeader(stringResource(R.string.backups))
    FSCard(padding = PaddingValues(FS.space.s4), modifier = Modifier.testTag("sd-backups")) {
        Column(verticalArrangement = Arrangement.spacedBy(FS.space.s3)) {
            // ── Policy ──
            val p = vm.policy
            if (p != null) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        BackupsText.policyLine(p.policy),
                        color = FS.colors.text,
                        style = body,
                        modifier = Modifier.weight(1f).testTag("sd-backups-policy"),
                    )
                    TextButton(
                        onClick = { editPolicy = true },
                        enabled = vm.isAdmin,
                        modifier = Modifier.testTag("sd-backups-policy-change"),
                    ) { Text(if (p.policy.policy == "unset") stringResource(R.string.choose) else stringResource(R.string.change)) }
                }
                BackupsText.usageLine(p.policy.policy, p.cap)?.let { line ->
                    Text(line, color = FS.colors.textMuted, style = caption, modifier = Modifier.testTag("sd-backups-usage"))
                    val used = p.cap.usedBytes ?: 0
                    p.cap.limitBytes?.takeIf { it > 0 }?.let { limit ->
                        LinearProgressIndicator(
                            progress = { (used.toDouble() / limit).coerceIn(0.0, 1.0).toFloat() },
                            color = if (p.cap.overLimit) FS.colors.danger else FS.colors.primary,
                            modifier = Modifier.fillMaxWidth(),
                        )
                    }
                }
                vm.storageNotes.forEachIndexed { i, note ->
                    Text(note, color = FS.colors.danger, style = caption, modifier = Modifier.testTag("sd-backups-storage-$i"))
                }
                if (p.cap.overLimit) {
                    p.cap.overReason?.let { Text(it, color = FS.colors.danger, style = caption, modifier = Modifier.testTag("sd-backups-over")) }
                }
                com.flagshipserver.app.core.VaultText.clusterLines(p.clusterJson).takeIf { it.isNotEmpty() }?.let { lines ->
                    Column(Modifier.testTag("sd-backups-cluster")) { lines.forEach { Text(it, color = FS.colors.textMuted, style = caption) } }
                }
                com.flagshipserver.app.core.VaultText.vaultLines(p.vaultJson).takeIf { it.isNotEmpty() }?.let { lines ->
                    Column(Modifier.testTag("sd-backups-vault")) { lines.forEach { Text(it, color = FS.colors.textMuted, style = caption) } }
                }
                if (p.policy.policy == "peer") {
                    p.peer?.let { peer ->
                        Column(Modifier.testTag("sd-backups-peer")) {
                            BackupsText.peerLines(peer).forEach { Text(it, color = FS.colors.textMuted, style = caption) }
                        }
                    }
                }
                vm.policyError?.takeIf { !editPolicy }?.let { Text(it, color = FS.colors.danger, style = caption, modifier = Modifier.testTag("sd-backups-policy-error")) }
                HorizontalDivider(color = FS.colors.border)
            }

            vm.loadError?.let { Text(it, color = FS.colors.danger, style = caption, modifier = Modifier.testTag("sd-backups-load-error")) }
            val v = vm.view
            if (v != null) {
                // ── Status ──
                Text(BackupsText.statusLine(v), color = FS.colors.text, style = body, modifier = Modifier.testTag("sd-backups-status"))
                v.running?.let { r ->
                    if (r.progress.total > 0) {
                        LinearProgressIndicator(progress = { r.progress.done.toFloat() / r.progress.total }, modifier = Modifier.fillMaxWidth())
                    } else {
                        LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
                    }
                }
                BackupsText.failedLine(v)?.let { Text(it, color = FS.colors.danger, style = caption, modifier = Modifier.testTag("sd-backups-failed")) }

                // ── Next and the schedule (not while the policy is "No backups") ──
                if (v.scheduleActive) {
                    BackupsText.nextLine(v)?.let { Text(it, color = FS.colors.textMuted, style = caption, modifier = Modifier.testTag("sd-backups-next")) }
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text(
                            BackupsText.scheduleLine(v.schedule),
                            color = FS.colors.textMuted,
                            style = caption,
                            modifier = Modifier.weight(1f).testTag("sd-backups-schedule"),
                        )
                        TextButton(
                            onClick = { editSchedule = true },
                            enabled = vm.isAdmin,
                            modifier = Modifier.testTag("sd-backups-schedule-change"),
                        ) { Text(stringResource(R.string.change)) }
                    }
                }
                if (vm.isAdmin && (vm.needsApproval || (v.keysLeft == 0 && v.keysWanted > 0))) {
                    FSSecondaryButton(
                        label = if (vm.busy) stringResource(R.string.approving) else BackupsText.APPROVE,
                        onClick = { scope.launch { vm.deposit() } },
                        enabled = !vm.busy,
                        block = true,
                        modifier = Modifier.testTag("sd-backups-approve"),
                    )
                } else if (!vm.isAdmin && v.keysLeft == 0) {
                    v.waitingReason?.let { Text(it, color = FS.colors.warning, style = caption, modifier = Modifier.testTag("sd-backups-waiting")) }
                }

                FSPrimaryButton(
                    label = stringResource(R.string.back_up_now),
                    onClick = { scope.launch { vm.backUpNow() } },
                    enabled = vm.isAdmin && v.running == null && !vm.busy,
                    block = true,
                    modifier = Modifier.testTag("sd-backups-run"),
                )
                if (!vm.isAdmin) Text(AdminOrderGate.SERVER, color = FS.colors.textMuted, style = caption, modifier = Modifier.testTag("sd-backups-admin-only"))
                vm.actionError?.let { Text(it, color = FS.colors.danger, style = caption, modifier = Modifier.testTag("sd-backups-error")) }

                // ── The list ──
                v.backups.forEach { b ->
                    HorizontalDivider(color = FS.colors.border)
                    Column(Modifier.testTag("sd-backups-row-${b.archiveId}"), verticalArrangement = Arrangement.spacedBy(FS.space.s1)) {
                        Text(BackupsText.rowLine(b), color = FS.colors.text, style = caption)
                        BackupsText.leftLine(b)?.let { Text(it, color = FS.colors.warning, style = caption) }
                        val progress = vm.downloading[b.archiveId]
                        if (progress != null) LinearProgressIndicator(progress = { progress.toFloat() }, modifier = Modifier.fillMaxWidth())
                        val file = downloaded[b.archiveId]
                        // Wraps: with Restore, a long language's three actions don't fit one line.
                        androidx.compose.foundation.layout.FlowRow(horizontalArrangement = Arrangement.spacedBy(FS.space.s2), modifier = Modifier.fillMaxWidth()) {
                            if (file == null) {
                                TextButton(
                                    onClick = {
                                        scope.launch {
                                            vm.download(b)?.let { f -> downloaded = downloaded + (b.archiveId to f) }
                                        }
                                    },
                                    enabled = progress == null,
                                    modifier = Modifier.testTag("sd-backups-download-${b.archiveId}"),
                                ) { Text(if (progress != null) stringResource(R.string.downloading) else stringResource(R.string.download)) }
                            } else {
                                TextButton(
                                    onClick = {
                                        saveNote = null
                                        saveTarget = file
                                        saver.launch(file.name)
                                    },
                                    enabled = !saving,
                                    modifier = Modifier.testTag("sd-backups-save-${b.archiveId}"),
                                ) { Text(if (saving) stringResource(R.string.saving) else stringResource(R.string.save_3)) }
                            }
                            if (newRestore != null) {
                                TextButton(
                                    onClick = { restoring = newRestore() to RestoreMergeViewModel.Source.Saved(b.archiveId) },
                                    enabled = vm.isAdmin,
                                    modifier = Modifier.testTag("sd-backups-restore-${b.archiveId}"),
                                ) { Text(stringResource(R.string.rm_restore_into_this_server)) }
                            }
                            TextButton(
                                onClick = { confirmDelete = b },
                                enabled = vm.isAdmin,
                                colors = androidx.compose.material3.ButtonDefaults.textButtonColors(contentColor = MaterialTheme.colorScheme.error),
                                modifier = Modifier.testTag("sd-backups-delete-${b.archiveId}"),
                            ) { Text(stringResource(R.string.delete_2)) }
                        }
                        if (file != null) Text(fsString(R.string.downloaded, file.name), color = FS.colors.success, style = caption, modifier = Modifier.testTag("sd-backups-downloaded-${b.archiveId}"))
                    }
                }
                saveNote?.let { Text(it, color = FS.colors.textMuted, style = caption) }
                Text(BackupsText.LIST_NOTE, color = FS.colors.textMuted, style = caption, modifier = Modifier.testTag("sd-backups-note"))

                // ── Restore apps from a backup into this server ──
                if (newRestore != null) {
                    FSSecondaryButton(
                        label = stringResource(R.string.rm_restore_from_file),
                        onClick = {
                            val gymFile = com.flagshipserver.app.core.Variant.gymImportBackupFile
                            if (gymFile != null) restoring = newRestore() to RestoreMergeViewModel.Source.FileSource(com.flagshipserver.app.viewmodels.LocalPickedFile(gymFile))
                            else pickBackup.launch(arrayOf("*/*"))
                        },
                        enabled = vm.isAdmin,
                        block = true,
                        modifier = Modifier.testTag("sd-restore-merge-file"),
                    )
                    if (!vm.isAdmin) Text(stringResource(R.string.rm_admin_only), color = FS.colors.textMuted, style = caption, modifier = Modifier.testTag("sd-restore-admin-only"))
                }
                restoreVm?.let { RestoreUndoPointsList(it) }

                // ── This phone's copy (phone-side backups) ──
                val kind = vm.policy?.policy?.policy ?: "unset"
                if (copies != null && (kind == "phone" || kind == "unset")) {
                    HorizontalDivider(color = FS.colors.border)
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Column(Modifier.weight(1f)) {
                            Text(BackupsText.KEEP_COPY, color = FS.colors.text, style = body)
                            Text(BackupsText.KEEP_COPY_NOTE, color = FS.colors.textMuted, style = caption)
                        }
                        Switch(
                            checked = keepCopy,
                            onCheckedChange = {
                                keepCopy = it
                                copies.setKeepCopy(vm.serverFqdn, it)
                            },
                            modifier = Modifier.testTag("sd-backups-keep-copy"),
                        )
                    }
                    copies.note(vm.serverFqdn)?.let { Text(it, color = FS.colors.warning, style = caption) }
                    copies.copies(vm.serverFqdn).firstOrNull()?.let { c ->
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Text(
                                fsString(R.string.on_this_device_copy, BackupsText.whenText(c.meta.createdAt), BackupsText.size(c.meta)),
                                color = FS.colors.textMuted,
                                style = caption,
                                modifier = Modifier.weight(1f).testTag("sd-backups-phone-copy"),
                            )
                            TextButton(
                                onClick = {
                                    saveNote = null
                                    saveTarget = c.file
                                    saver.launch(c.file.name)
                                },
                                modifier = Modifier.testTag("sd-backups-phone-save"),
                            ) { Text(stringResource(R.string.save_3)) }
                        }
                    }
                }
            }
        }
    }
    }

    restoring?.let { (rvm, source) ->
        RestoreMergeDialog(rvm, source, onClose = {
            restoring = null
            restoreVm?.let { scope.launch { it.loadUndoPoints() } }
        })
    }
    if (editSchedule) {
        vm.view?.let { v -> ScheduleEditor(vm, v.schedule, onDismiss = { editSchedule = false }) }
    }
    if (editPolicy) {
        vm.policy?.let { p -> PolicyEditor(vm, p.policy, phoneFreeBytes, onDismiss = { editPolicy = false }) }
    }
    confirmDelete?.let { b ->
        AlertDialog(
            onDismissRequest = { confirmDelete = null },
            title = { Text(BackupsText.DELETE_CONFIRM) },
            text = { Text(BackupsText.rowLine(b)) },
            confirmButton = {
                TextButton(
                    onClick = {
                        confirmDelete = null
                        scope.launch { vm.delete(b.archiveId) }
                    },
                    modifier = Modifier.testTag("sd-backups-delete-confirm"),
                ) { Text(stringResource(R.string.delete_2), color = FS.colors.danger) }
            },
            dismissButton = { TextButton(onClick = { confirmDelete = null }) { Text(stringResource(R.string.cancel)) } },
        )
    }
}

@Composable
private fun ScheduleEditor(vm: ServerBackupsViewModel, current: com.flagshipserver.app.api.BackupSchedule, onDismiss: () -> Unit) {
    val scope = rememberCoroutineScope()
    val local = remember { BackupsText.toLocal(current) }
    var frequency by remember { mutableStateOf(current.frequency) }
    var weekday by remember { mutableIntStateOf(local.weekday) }
    var minute by remember { mutableIntStateOf(local.minuteOfDay) }
    var keepDaily by remember { mutableIntStateOf(current.keepDaily) }
    var keepWeekly by remember { mutableIntStateOf(current.keepWeekly) }
    var saving by remember { mutableStateOf(false) }
    AlertDialog(
        onDismissRequest = { if (!saving) onDismiss() },
        title = { Text(stringResource(R.string.backup_schedule)) },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(FS.space.s2)) {
                Row(horizontalArrangement = Arrangement.spacedBy(FS.space.s1)) {
                    listOf("daily" to stringResource(R.string.daily), "weekly" to stringResource(R.string.weekly), "off" to stringResource(R.string.off)).forEach { (k, label) ->
                        val on = frequency == k
                        TextButton(onClick = { frequency = k }, modifier = Modifier.testTag("sd-backups-freq-$k")) {
                            Text(label, color = if (on) FS.colors.accentText else FS.colors.textMuted, fontWeight = if (on) FontWeight.SemiBold else FontWeight.Normal)
                        }
                    }
                }
                if (frequency != "off") {
                    if (frequency == "weekly") {
                        Row(horizontalArrangement = Arrangement.spacedBy(FS.space.s1)) {
                            TextButton(onClick = { weekday = (weekday + 6) % 7 }, modifier = Modifier.testTag("sd-backups-weekday-prev")) { Text("‹") }
                            Text(BackupsText.weekdayName(weekday), color = FS.colors.text, modifier = Modifier.align(Alignment.CenterVertically).testTag("sd-backups-weekday"))
                            TextButton(onClick = { weekday = (weekday + 1) % 7 }, modifier = Modifier.testTag("sd-backups-weekday-next")) { Text("›") }
                        }
                    }
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        TextButton(onClick = { minute = (minute + 1440 - 60) % 1440 }, modifier = Modifier.testTag("sd-backups-hour-down")) { Text("−1 h") }
                        TextButton(onClick = { minute = (minute + 1440 - 15) % 1440 }, modifier = Modifier.testTag("sd-backups-minute-down")) { Text("−15") }
                        Text(BackupsText.timeText(minute), color = FS.colors.text, style = MaterialTheme.typography.bodyLarge.copy(fontWeight = FontWeight.SemiBold), modifier = Modifier.testTag("sd-backups-time"))
                        TextButton(onClick = { minute = (minute + 15) % 1440 }, modifier = Modifier.testTag("sd-backups-minute-up")) { Text("+15") }
                        TextButton(onClick = { minute = (minute + 60) % 1440 }, modifier = Modifier.testTag("sd-backups-hour-up")) { Text("+1 h") }
                    }
                    Text(stringResource(R.string.in_this_phones_time_zone), color = FS.colors.textMuted, style = caption)
                }
                Stepper(stringResource(R.string.keep_daily), keepDaily, 0..60, "sd-backups-keep-daily") { keepDaily = it }
                Stepper(stringResource(R.string.keep_weekly), keepWeekly, 0..52, "sd-backups-keep-weekly") { keepWeekly = it }
                vm.actionError?.let { Text(it, color = FS.colors.danger, style = caption, modifier = Modifier.testTag("sd-backups-schedule-error")) }
            }
        },
        confirmButton = {
            TextButton(
                onClick = {
                    scope.launch {
                        saving = true
                        val s = BackupsText.toUtc(frequency, BackupsText.LocalSlot(weekday, minute), keepDaily, keepWeekly)
                        // "Off" keeps the box's time, so turning it back on starts where it was.
                        val sent = if (frequency == "off") current.copy(frequency = "off", keepDaily = keepDaily, keepWeekly = keepWeekly) else s
                        val ok = vm.saveSchedule(sent)
                        saving = false
                        if (ok) onDismiss()
                    }
                },
                enabled = !saving,
                modifier = Modifier.testTag("sd-backups-schedule-save"),
            ) { Text(if (saving) stringResource(R.string.saving) else stringResource(R.string.save)) }
        },
        dismissButton = { TextButton(onClick = onDismiss, enabled = !saving) { Text(stringResource(R.string.cancel)) } },
    )
}

@Composable
private fun Stepper(label: String, value: Int, range: IntRange, tag: String, onValue: (Int) -> Unit) {
    Row(verticalAlignment = Alignment.CenterVertically) {
        Text(label, color = FS.colors.text, style = body, modifier = Modifier.weight(1f))
        TextButton(onClick = { onValue(maxOf(range.first, value - 1)) }, enabled = value > range.first, modifier = Modifier.testTag("$tag-down")) { Text("−") }
        Text("$value", color = FS.colors.text, style = body, modifier = Modifier.testTag(tag))
        TextButton(onClick = { onValue(minOf(range.last, value + 1)) }, enabled = value < range.last, modifier = Modifier.testTag("$tag-up")) { Text("+") }
    }
}

@Composable
private fun PolicyEditor(vm: ServerBackupsViewModel, current: com.flagshipserver.app.api.BackupPolicyState, phoneFreeBytes: Long, onDismiss: () -> Unit) {
    val scope = rememberCoroutineScope()
    var policy by remember { mutableStateOf(current.policy.takeIf { it in setOf("phone", "peer", "cluster", "none") } ?: "phone") }
    var vault by remember { mutableStateOf(current.vault) }
    var reserveGb by remember {
        mutableIntStateOf(
            if (current.policy == "phone" && current.phoneReserveBytes > 0) maxOf(1, (current.phoneReserveBytes / BackupsText.GB).toInt())
            else BackupsText.defaultReserveGb(phoneFreeBytes),
        )
    }
    var saving by remember { mutableStateOf(false) }
    AlertDialog(
        onDismissRequest = { if (!saving) onDismiss() },
        title = { Text(stringResource(R.string.backup_policy_2)) },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(FS.space.s2)) {
                BackupPolicyOptions(
                    policy = policy,
                    onPolicy = { policy = it },
                    reserveGb = reserveGb,
                    onReserveGb = { reserveGb = it },
                    phoneFreeBytes = phoneFreeBytes,
                    tagPrefix = "sd-backups-policy",
                    cluster = ClusterChoice(enabled = vm.isPro || current.policy == "cluster"),
                )
                if (vm.showVault) {
                    Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth().testTag("sd-backups-policy-vault-row")) {
                        Column(Modifier.weight(1f)) {
                            Text(com.flagshipserver.app.core.VaultText.VAULT_OPTION, color = FS.colors.text, style = body)
                            Text(com.flagshipserver.app.core.VaultText.VAULT_OPTION_BODY, color = FS.colors.textMuted, style = caption)
                        }
                        androidx.compose.material3.Checkbox(checked = vault, onCheckedChange = { vault = it }, modifier = Modifier.testTag("sd-backups-policy-vault"))
                    }
                }
                vm.policyError?.let { Text(it, color = FS.colors.danger, style = caption, modifier = Modifier.testTag("sd-backups-policy-error")) }
            }
        },
        confirmButton = {
            TextButton(
                onClick = {
                    scope.launch {
                        saving = true
                        val ok = vm.changePolicy(policy, reserveGb.toLong() * BackupsText.GB, vault)
                        saving = false
                        if (ok) onDismiss()
                    }
                },
                enabled = !saving,
                modifier = Modifier.testTag("sd-backups-policy-save"),
            ) { Text(if (saving) stringResource(R.string.saving) else stringResource(R.string.save)) }
        },
        dismissButton = { TextButton(onClick = onDismiss, enabled = !saving) { Text(stringResource(R.string.cancel)) } },
    )
}
