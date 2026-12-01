// Restore from backup → "From my other servers" (cluster backup) and "From Flagship Vault"
// (docs/plans-and-backup-offer.md §10.3-§10.4): find the copies, fetch the one picked into a file on this phone, then
// the ordinary import takes it (a vault copy is padded; the import trims it to the size its metadata names).
// MIRRORS the webapp's openRestoreFromCopies and the iOS RestoreCopiesModel.

package com.flagshipserver.app.viewmodels

import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import com.flagshipserver.app.R
import com.flagshipserver.app.api.ScreensClient
import com.flagshipserver.app.core.FSStrings
import com.flagshipserver.app.core.vault.VaultError
import com.flagshipserver.app.core.vault.VaultService
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File

class RestoreCopiesViewModel(
    val kind: Kind,
    /** The account's servers that are up, with a client for each (cluster copies are asked of every one). */
    private val servers: suspend () -> List<Pair<String, ScreensClient?>>,
    private val vault: VaultService?,
    private val umk: suspend () -> ByteArray?,
    /** Fetch a presigned vault URL into [into], reporting bytes so far. */
    private val fetchUrl: suspend (url: String, into: File, progress: (Long) -> Unit) -> Unit,
    private val dir: () -> File,
) {
    enum class Kind { CLUSTER, VAULT }

    data class Copy(
        val id: String,
        /** The server the copy is of (null: a vault slot of a server no longer on this account). */
        val server: String?,
        /** Cluster: the server keeping it. */
        val holder: String?,
        val createdAt: Long,
        val bytes: Long,
        internal val fetch: suspend (File, (Long) -> Unit) -> Unit,
    )

    var copies by mutableStateOf<List<Copy>?>(null)
        private set
    var error by mutableStateOf<String?>(null)
        private set
    /** The copy being fetched, and how far (0..1). */
    var fetching by mutableStateOf<Pair<String, Double>?>(null)
        private set

    suspend fun load() {
        error = null
        try {
            copies = when (kind) {
                Kind.CLUSTER -> clusterCopies()
                Kind.VAULT -> vaultCopies()
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: VaultError) {
            copies = emptyList()
            error = VaultPlanViewModel.text(e.code)
        } catch (_: Throwable) {
            copies = emptyList()
            error = FSStrings.get(R.string.restore_copies_unavailable)
        }
    }

    private suspend fun clusterCopies(): List<Copy> {
        val out = mutableListOf<Copy>()
        for ((fqdn, client) in servers()) {
            client ?: continue
            // A server that doesn't answer keeps its copies for later.
            val held = runCatching { client.clusterHeld().copies }.getOrNull() ?: continue
            for (c in held) {
                out += Copy("${fqdn}/${c.source}/${c.archiveId}", c.source, fqdn, c.createdAt, c.bytes) { into, progress ->
                    withContext(Dispatchers.IO) {
                        into.outputStream().use { out ->
                            var offset = 0L
                            while (offset < c.bytes) {
                                val chunk = client.clusterHeldChunk(c.source, c.archiveId, offset)
                                if (chunk.isEmpty()) break
                                out.write(chunk)
                                offset += chunk.size
                                progress(offset)
                            }
                        }
                    }
                }
            }
        }
        return out.sortedByDescending { it.createdAt }
    }

    private suspend fun vaultCopies(): List<Copy> {
        val v = vault ?: throw VaultError("vault-off")
        val key = umk() ?: throw VaultError("locked")
        val names = servers().map { it.first }
        return v.list(key, names).map { c ->
            Copy("${c.slot}/${c.obj}", c.server, null, c.createdAt, c.bytes) { into, progress ->
                val (url, _) = v.download(umk() ?: throw VaultError("locked"), c.slot, c.obj)
                fetchUrl(url, into, progress)
            }
        }
    }

    /** Fetch [c] into a file and return it (null after a failure, with [error] set). */
    suspend fun fetch(c: Copy): File? {
        if (fetching != null) return null
        error = null
        fetching = c.id to 0.0
        val target = File(dir().apply { mkdirs() }, "copy-${c.id.replace(Regex("[^A-Za-z0-9.-]"), "_")}.flagship")
        return try {
            c.fetch(target) { n -> fetching = c.id to if (c.bytes > 0) n.toDouble() / c.bytes else 0.0 }
            target
        } catch (e: CancellationException) {
            target.delete()
            throw e
        } catch (e: VaultError) {
            target.delete()
            error = VaultPlanViewModel.text(e.code)
            null
        } catch (_: Throwable) {
            target.delete()
            error = FSStrings.get(R.string.restore_copy_fetch_failed)
            null
        } finally {
            fetching = null
        }
    }

    /** "home, kept on home2" / "home" / "A server no longer on this account". */
    fun label(c: Copy): String {
        val name = c.server?.substringBefore('.') ?: return FSStrings.get(R.string.restore_copy_gone_server)
        return c.holder?.let { FSStrings.get(R.string.restore_copy_kept_on, name, it.substringBefore('.')) } ?: name
    }
}
