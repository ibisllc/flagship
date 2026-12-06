// The server page's Backups section (docs/server-backup-and-clone.md, "Backup
// policy" and "Scheduled backups"): the backup policy and its size limit, the
// box's saved backups and their schedule, Back up now into the list, the
// keys an admin device hands the box, and downloading a saved backup.
// MIRRORS the iOS ServerBackupsViewModel.

package com.flagshipserver.app.viewmodels

import com.flagshipserver.app.core.FSStrings
import com.flagshipserver.app.R
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateMapOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import com.flagshipserver.app.api.BackupKeysRequest
import com.flagshipserver.app.api.BackupPolicyView
import com.flagshipserver.app.api.BackupSchedule
import com.flagshipserver.app.api.SavedBackup
import com.flagshipserver.app.api.SavedBackupsView
import com.flagshipserver.app.api.ScreensClient
import com.flagshipserver.app.api.ScreensError
import com.flagshipserver.app.api.boxError
import com.flagshipserver.app.api.userFacing
import com.flagshipserver.app.core.ArchiveDownloader
import com.flagshipserver.app.core.ArchiveKey
import com.flagshipserver.app.core.ArchiveKeys
import com.flagshipserver.app.core.BoxCommandDelivery
import com.flagshipserver.app.core.BoxCommandRefusal
import com.flagshipserver.app.core.BoxCommandRequest
import com.flagshipserver.app.core.BoxCommanding
import com.flagshipserver.app.core.BackupsText
import com.flagshipserver.app.core.HexUtil
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import java.io.File

class ServerBackupsViewModel(
    val serverFqdn: String,
    private val client: ScreensClient,
    /** Sends the backup policy and "Back up now" as signed commands (Q01 P32). */
    private val commander: BoxCommanding,
    /** An admin device of the account (or a demo account): it signs the orders and deposits keys. */
    val isAdmin: Boolean,
    /** Signs canonical bytes with the sensitive-order key (biometric-gated). */
    private val sign: suspend (ByteArray) -> ByteArray,
    /** Fresh archive ids with their account-slot keys (biometric-gated, same session). */
    private val mintKeys: suspend (Int) -> List<ArchiveKey>,
    /** True when signing now would show the biometric prompt. */
    private val signingNeedsPrompt: () -> Boolean = { false },
    /** Where a download's parts land (resumes from here) and the two files end up. */
    private val downloadDir: () -> File,
    private val now: () -> Long = { System.currentTimeMillis() },
    private val pollMs: Long = 2_000,
    /**
     * The account's plan and whether `.com` has Flagship Vault open: `(pro, vaultOpen)`, null when it can't be read
     * (cluster backup then stays offered, and the box has the last word).
     */
    private val planInfo: suspend () -> Pair<Boolean, Boolean>? = { null },
    /**
     * Opens the vault at `.com` for this server's slot and lets the box's [writerPub] write it; the vault id and slot.
     * Null on a device that can't (no account key).
     */
    private val openVault: (suspend (writerPub: String) -> Pair<String, String>)? = null,
) {
    var view by mutableStateOf<SavedBackupsView?>(null)
        private set
    var policy by mutableStateOf<BackupPolicyView?>(null)
        private set
    /** Notes about full apps and the disk brake from the box's server-detail `storage` (docs/app-runtimes.md 5.3). */
    var storageNotes by mutableStateOf<List<String>>(emptyList())
        private set
    /** The saved-backups view couldn't load (an older box answers 404). */
    var loadError by mutableStateOf<String?>(null)
        private set
    /** The box's sentence for a refused action. */
    var actionError by mutableStateOf<String?>(null)
        private set
    var policyError by mutableStateOf<String?>(null)
        private set
    /** Signing needs the biometric: an admin taps "Approve backups for this server". */
    var needsApproval by mutableStateOf(false)
        private set
    var busy by mutableStateOf(false)
        private set
    /** Cluster backup is Pro: false while the account reads Free (the choice shows "Part of Pro" and stays off). */
    var isPro by mutableStateOf(true)
        private set
    /** `.com` has Flagship Vault open (else the vault choice is hidden, unless this server already has it on). */
    var vaultOpen by mutableStateOf(false)
        private set
    /** Download progress (0..1) per archive id while one runs. */
    val downloading = mutableStateMapOf<String, Double>()

    // ── Load ───────────────────────────────────────────────────────

    suspend fun load() {
        coroutineScope {
            val p = async { runCatching { client.backupPolicy() } }
            val s = async { runCatching { client.savedBackups() } }
            val d = async { runCatching { client.serverDetail() } }
            d.await().onSuccess { detail ->
                storageNotes = com.flagshipserver.app.core.AppStorageText.serverNotes(detail.storage) { id ->
                    com.flagshipserver.app.api.AppDisplayName.fromServiceId(id)
                }
            }
            p.await().onSuccess { policy = it }
            runCatching { planInfo() }.getOrNull()?.let { (pro, open) ->
                isPro = pro
                vaultOpen = open
            }
            s.await()
                .onSuccess {
                    view = it
                    loadError = null
                }
                .onFailure { if (it is CancellationException) throw it else loadError = message(it, FSStrings.get(R.string.the_backups_couldnt_be_loaded)) }
        }
        maybeDeposit(auto = true)
        setUpVault()
        follow()
    }

    /** The vault choice shows while `.com` has the vault open or this server already has it on. */
    val showVault: Boolean get() = vaultOpen || policy?.policy?.vault == true

    /** With the vault flag on, an admin device sets the server up to write its slot (once; the box remembers it). */
    suspend fun setUpVault() {
        val open = openVault ?: return
        val p = policy ?: return
        if (!isAdmin || !p.policy.vault || p.vaultState != "not-set-up") return
        try {
            val writer = (client.boxVault()["writerPub"] as? JsonPrimitive)?.content ?: return
            val (vaultId, slot) = open(writer)
            val v = client.setBoxVault(vaultId, slot)
            policy = p.copy(vaultJson = v)
        } catch (e: CancellationException) {
            throw e
        } catch (t: Throwable) {
            policyError = if (t is com.flagshipserver.app.core.vault.VaultError) VaultPlanViewModel.text(t.code) else message(t, FSStrings.get(R.string.vault_error_generic, "setup"))
        }
    }

    /** Hand the box more keys when it asks: silently while the session is
     *  open, else behind the approve button (never a prompt on page open). */
    suspend fun maybeDeposit(auto: Boolean) {
        if (!BackupsText.shouldDeposit(isAdmin, view)) {
            needsApproval = false
            return
        }
        if (auto && signingNeedsPrompt()) {
            needsApproval = true
            return
        }
        deposit()
    }

    /** One approval for the whole batch. */
    suspend fun deposit(): Boolean {
        val v = view ?: return false
        if (!BackupsText.shouldDeposit(isAdmin, v)) return false
        busy = true
        actionError = null
        try {
            val keys = mintKeys(minOf(v.keysWanted, ArchiveKeys.MAX_PER_DEPOSIT))
            val d = ArchiveKeys.deposit(serverFqdn, keys, now())
            val sig = sign(d.canonicalBytes())
            view = client.depositBackupKeys(BackupKeysRequest(d, HexUtil.encode(sig), keys))
            needsApproval = false
            return true
        } catch (e: CancellationException) {
            throw e
        } catch (t: Throwable) {
            actionError = message(t, FSStrings.get(R.string.the_backups_couldnt_be_approved))
            needsApproval = true
            return false
        } finally {
            busy = false
        }
    }

    /** Poll every 2 s while a backup runs. */
    suspend fun follow() {
        while (view?.running != null) {
            delay(pollMs)
            try {
                view = client.savedBackups()
            } catch (e: CancellationException) {
                throw e
            } catch (_: Throwable) {
                return
            }
        }
    }

    // ── Back up now, schedule, delete ──────────────────────────────

    suspend fun backUpNow() {
        if (!isAdmin) return
        actionError = null
        busy = true
        try {
            try {
                sendBackupNow()
            } catch (t: Throwable) {
                if (t is CancellationException || !isNoKeys(t)) throw t
                // The box has no keys yet: hand it some, then try once more.
                if (!deposit()) return
                sendBackupNow()
            }
            view = client.savedBackups()
        } catch (e: CancellationException) {
            throw e
        } catch (t: Throwable) {
            actionError = message(t, FSStrings.get(R.string.the_backup_couldnt_start))
            return
        } finally {
            busy = false
        }
        follow()
    }

    suspend fun saveSchedule(s: BackupSchedule): Boolean {
        if (!isAdmin) return false
        actionError = null
        return try {
            view = client.putBackupSchedule(s)
            true
        } catch (e: CancellationException) {
            throw e
        } catch (t: Throwable) {
            actionError = message(t, FSStrings.get(R.string.the_schedule_couldnt_be_saved))
            false
        }
    }

    suspend fun delete(archiveId: String) {
        if (!isAdmin) return
        actionError = null
        try {
            view = client.deleteSavedBackup(archiveId)
        } catch (e: CancellationException) {
            throw e
        } catch (t: Throwable) {
            actionError = message(t, FSStrings.get(R.string.the_backup_couldnt_be_deleted))
        }
    }

    /** "Back up now" is a `server.backup-now` command (Q01 P32): the box starts the run and answers at once. */
    private suspend fun sendBackupNow() {
        commander.send(BoxCommandRequest(
            op = "server.backup-now", serverDomain = serverFqdn, delivery = BoxCommandDelivery.BOX,
            reason = FSStrings.get(R.string.back_up, serverFqdn),
        ))
    }

    // ── Policy ─────────────────────────────────────────────────────

    /** Sign and send a new policy; the box's sentence on refusal. */
    suspend fun changePolicy(kind: String, phoneReserveBytes: Long, vault: Boolean = policy?.policy?.vault == true): Boolean {
        if (!isAdmin) return false
        policyError = null
        return try {
            // The limit is the phone's reserve on a phone policy and 0 for every other one (the box sets the rest).
            commander.send(BoxCommandRequest(
                op = "server.backup-policy", serverDomain = serverFqdn,
                payload = JsonObject(mapOf(
                    "policy" to JsonPrimitive(kind),
                    "limitBytes" to JsonPrimitive(if (kind == "phone") phoneReserveBytes else 0L),
                    "vault" to JsonPrimitive(vault),
                )),
                delivery = BoxCommandDelivery.BOX, reason = FSStrings.get(R.string.set_the_backup_policy_of, serverFqdn),
            ))
            policy = client.backupPolicy()
            runCatching { client.savedBackups() }.onSuccess { view = it }
            maybeDeposit(auto = true)
            setUpVault()
            true
        } catch (e: CancellationException) {
            throw e
        } catch (t: Throwable) {
            policyError = message(t, FSStrings.get(R.string.the_backup_policy_couldnt_be_changed))
            false
        }
    }

    // ── Download ───────────────────────────────────────────────────

    /** A saved backup's one `.flagship` file, in 4 MiB parts, several at once,
     *  resuming and checked against the box's SHA-256. The server keeps its copy. */
    suspend fun download(b: SavedBackup): File? {
        if (downloading.containsKey(b.archiveId)) return null
        downloading[b.archiveId] = 0.0
        actionError = null
        val dir = File(downloadDir(), b.archiveId).apply { mkdirs() }
        val part = File(dir, "bundle.part")
        val state = File(dir, "bundle.state.json")
        try {
            ArchiveDownloader.download(
                total = b.bundleBytes,
                sha256 = b.bundleSha256,
                file = part,
                stateFile = state,
                fetch = { offset -> client.savedBackupBundleChunk(b.archiveId, offset) },
                progress = { received -> downloading[b.archiveId] = if (b.bundleBytes > 0) received.toDouble() / b.bundleBytes else 1.0 },
            )
            val bundle = File(dir, b.bundleFileName)
            withContext(Dispatchers.IO) {
                bundle.delete()
                check(part.renameTo(bundle)) { FSStrings.get(R.string.the_backup_couldnt_be_saved_on_2) }
            }
            return bundle
        } catch (e: CancellationException) {
            throw e
        } catch (t: Throwable) {
            actionError = message(t, FSStrings.get(R.string.the_download_didnt_finish))
            return null
        } finally {
            downloading.remove(b.archiveId)
        }
    }

    companion object {
        private val json = Json { ignoreUnknownKeys = true }

        fun isNoKeys(t: Throwable): Boolean {
            if (t is BoxCommandRefusal) return t.code == "no-keys"
            if (t !is ScreensError.Http || t.status != 409) return false
            val o = runCatching { json.parseToJsonElement(t.body) as? JsonObject }.getOrNull() ?: return false
            return (o["code"] as? JsonPrimitive)?.content == "no-keys"
        }

        fun message(t: Throwable, fallback: String): String = when (t) {
            is BoxCommandRefusal ->
                if (t.code == "permission-denied" || t.code == "no-credential") com.flagshipserver.app.core.AdminOrderGate.SERVER else t.sentence
            is ArchiveDownloader.DownloadException -> t.message ?: fallback
            is ScreensError.Http -> t.boxError() ?: t.userFacing()
            is ScreensError -> t.userFacing()
            is IllegalStateException -> t.message ?: fallback
            else -> t.userFacing()
        }
    }
}
