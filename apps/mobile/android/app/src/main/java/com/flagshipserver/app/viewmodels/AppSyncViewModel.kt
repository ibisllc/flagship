// "Keep running if a server goes down" on an app's page (docs/app-sync-and-failover.md §3, §7).
// Each server that has the app is asked how it sees the app's sync over its own
// session; turning sync on or off signs ONE flagship/app-sync/v1 order and sends
// it to every server it names, and each server's answer is reported on its row.

package com.flagshipserver.app.viewmodels

import com.flagshipserver.app.R
import com.flagshipserver.app.api.AppSyncOrderBody
import com.flagshipserver.app.api.AppSyncOrderRequest
import com.flagshipserver.app.api.AppSyncStatus
import com.flagshipserver.app.api.ScreensClient
import com.flagshipserver.app.api.ScreensError
import com.flagshipserver.app.api.boxError
import com.flagshipserver.app.api.userFacing
import com.flagshipserver.app.core.AppSync
import com.flagshipserver.app.core.FSStrings
import com.flagshipserver.app.core.PodInfo
import com.flagshipserver.app.core.UserErrorText
import com.flagshipserver.app.keystore.Keystore
import com.google.crypto.tink.subtle.Ed25519Sign
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive

class AppSyncViewModel(
    val serviceId: String,
    private val appName: String,
    /** The servers that have the app installed (from "Runs on"). */
    private val installed: () -> List<PodInfo>,
    /** A screens client bound to one server's session, or null without one. */
    private val clientFor: (PodInfo) -> ScreensClient?,
    /** The sensitive-order key (admin root when held, else the owner IRK). */
    private val signer: suspend (String) -> Ed25519Sign = { r -> Keystore.adminSigningKey(r) },
    private val now: () -> Long = { System.currentTimeMillis() },
) {
    /** What one server says about the app's sync. */
    sealed interface Seen {
        data object Loading : Seen
        /** The server answered; null when it doesn't sync the app. */
        data class Answered(val status: AppSyncStatus?) : Seen
        /** No session here, a server from before sync, or no answer. */
        data class Unknown(val reason: String) : Seen
    }

    /** The outcome of sending the order to one server. */
    sealed interface Sent {
        data object Sending : Sent
        data object Ok : Sent
        data class Failed(val reason: String) : Sent
    }

    data class Row(val pod: PodInfo, val seen: Seen, val sent: Sent? = null)

    private val _rows = MutableStateFlow<List<Row>>(emptyList())
    val rows: StateFlow<List<Row>> = _rows.asStateFlow()

    /** The servers picked for the next order, preferred primary first. */
    private val _draft = MutableStateFlow<List<String>>(emptyList())
    val draft: StateFlow<List<String>> = _draft.asStateFlow()

    private val _editing = MutableStateFlow(false)
    val editing: StateFlow<Boolean> = _editing.asStateFlow()

    private val _busy = MutableStateFlow(false)
    val busy: StateFlow<Boolean> = _busy.asStateFlow()

    private val _message = MutableStateFlow<String?>(null)
    val message: StateFlow<String?> = _message.asStateFlow()

    private var lastIssuedAt = 0L

    fun dismissMessage() { _message.value = null }

    /** The newest order any server holds, or null when none syncs the app. */
    val heldOrder: AppSyncStatus?
        get() = _rows.value.mapNotNull { (it.seen as? Seen.Answered)?.status }.maxByOrNull { it.orderIssuedAt }

    val enabled: Boolean get() = heldOrder?.enabled == true

    suspend fun load() {
        val pods = installed()
        _rows.value = pods.map { p -> Row(p, Seen.Loading, _rows.value.firstOrNull { it.pod.podId == p.podId }?.sent) }
        val answers = coroutineScope { pods.map { p -> async { p.podId to ask(p) } }.awaitAll() }.toMap()
        _rows.update { rows -> rows.map { r -> answers[r.pod.podId]?.let { r.copy(seen = it) } ?: r } }
    }

    private suspend fun ask(pod: PodInfo): Seen {
        val client = clientFor(pod) ?: return Seen.Unknown(AppPlacementViewModel.NO_SESSION)
        return try {
            Seen.Answered(client.appSyncStatus(serviceId))
        } catch (e: CancellationException) {
            throw e
        } catch (e: ScreensError.NotImplemented) {
            Seen.Unknown(NEEDS_UPDATE)
        } catch (e: ScreensError.Http) {
            Seen.Unknown(if (e.status == 404) NEEDS_UPDATE else e.boxError() ?: e.userFacing())
        } catch (t: Throwable) {
            Seen.Unknown(AppPlacementViewModel.UNREACHABLE)
        }
    }

    /** Open the server picker, filled with the held order or every server that has the app. */
    fun startEditing() {
        val names = installed().map { it.fqdn.lowercase() }
        val held = heldOrder?.takeIf { it.enabled }?.servers.orEmpty().filter { it in names }
        _draft.value = if (held.size >= AppSync.MIN_SERVERS) held else names.take(AppSync.MAX_SERVERS)
        _editing.value = true
    }

    fun cancelEditing() { _editing.value = false }

    fun toggle(fqdn: String) {
        _draft.update { d -> if (fqdn in d) d - fqdn else if (d.size < AppSync.MAX_SERVERS) d + fqdn else d }
    }

    /** Put [fqdn] first: the server the app should run on while all are up. */
    fun makePreferred(fqdn: String) {
        _draft.update { d -> if (fqdn in d) listOf(fqdn) + (d - fqdn) else d }
    }

    val canSend: Boolean get() = _draft.value.size >= AppSync.MIN_SERVERS

    /** Sign the order with the draft and send it to every server it names. */
    suspend fun turnOn(): Boolean = send(true, _draft.value)

    /** Sign an "off" order naming the held order's servers. */
    suspend fun turnOff(): Boolean {
        val servers = heldOrder?.servers.orEmpty()
        if (servers.size < AppSync.MIN_SERVERS) return false
        return send(false, servers)
    }

    private suspend fun send(enabled: Boolean, servers: List<String>): Boolean {
        if (servers.size < AppSync.MIN_SERVERS) {
            _message.value = NEEDS_TWO
            return false
        }
        _message.value = null
        _busy.value = true
        try {
            val key = try {
                signer(if (enabled) FSStrings.get(R.string.app_sync_sign_on, appName) else FSStrings.get(R.string.app_sync_sign_off, appName))
            } catch (e: CancellationException) {
                throw e
            } catch (t: Throwable) {
                _message.value = FSStrings.get(R.string.couldnt_access_your_account_key, UserErrorText.reason(t))
                return false
            }
            val issuedAt = maxOf(now(), lastIssuedAt + 1)
            lastIssuedAt = issuedAt
            val signed = try {
                AppSync.sign(key, AppSync.Order(serviceId, enabled, servers, issuedAt))
            } catch (e: IllegalArgumentException) {
                _message.value = FSStrings.get(R.string.app_sync_bad_order)
                return false
            }
            val req = AppSyncOrderRequest(
                order = AppSyncOrderBody(serviceId, enabled, servers, issuedAt),
                signature = signed.signatureHex,
            )
            val pods = installed()
            val targets = servers.map { fqdn -> fqdn to pods.firstOrNull { it.fqdn.equals(fqdn, ignoreCase = true) } }
            _rows.update { rows -> rows.map { r -> if (targets.any { it.second?.podId == r.pod.podId }) r.copy(sent = Sent.Sending) else r.copy(sent = null) } }
            val results = coroutineScope {
                targets.map { (fqdn, pod) ->
                    async { Triple(fqdn, pod, deliver(pod, req)) }
                }.awaitAll()
            }
            for ((_, pod, result) in results) {
                val (sent, status) = result
                if (pod != null) {
                    _rows.update { rows ->
                        rows.map { r ->
                            if (r.pod.podId != pod.podId) r
                            else r.copy(sent = sent, seen = if (status != null) Seen.Answered(status) else r.seen)
                        }
                    }
                }
            }
            val missing = results.filter { it.second == null }.map { it.first }
            val failed = results.filter { it.third.first is Sent.Failed }
            if (missing.isNotEmpty()) _message.value = FSStrings.get(R.string.app_sync_server_missing, missing.joinToString(", "))
            else if (failed.isNotEmpty()) _message.value = FSStrings.get(R.string.app_sync_some_failed)
            if (failed.isEmpty() && missing.isEmpty()) _editing.value = false
            return failed.isEmpty() && missing.isEmpty()
        } finally {
            _busy.value = false
        }
    }

    private suspend fun deliver(pod: PodInfo?, req: AppSyncOrderRequest): Pair<Sent, AppSyncStatus?> {
        val client = pod?.let(clientFor) ?: return Sent.Failed(AppPlacementViewModel.NO_SESSION) to null
        return try {
            Sent.Ok to client.appSyncOrder(req)
        } catch (e: CancellationException) {
            throw e
        } catch (t: Throwable) {
            Sent.Failed(refusal(t)) to null
        }
    }

    companion object {
        val NEEDS_UPDATE get() = FSStrings.get(R.string.app_sync_needs_update)
        val NEEDS_TWO get() = FSStrings.get(R.string.app_sync_needs_two)
        val PLAN get() = FSStrings.get(R.string.app_sync_plan)

        private fun code(e: ScreensError.Http): String? {
            val o = runCatching { Json.parseToJsonElement(e.body) as? JsonObject }.getOrNull() ?: return null
            return (o["code"] as? JsonPrimitive)?.takeIf { it.isString }?.content
        }

        /** A server's refusal in the owner's words. */
        fun refusal(t: Throwable): String {
            if (t is ScreensError.NotImplemented) return NEEDS_UPDATE
            if (t !is ScreensError.Http) return t.userFacing()
            return when {
                code(t) == "sync-plan" -> PLAN
                code(t) == "sync-needs-own-database" -> FSStrings.get(R.string.app_sync_needs_own_database)
                t.status == 404 -> NEEDS_UPDATE
                else -> t.boxError() ?: t.userFacing()
            }
        }

        /** The server's part in the sync, in a word or two; null when it doesn't sync the app. */
        fun roleText(s: AppSyncStatus?): String? {
            if (s == null || !s.enabled) return null
            return when (s.role) {
                "primary" -> FSStrings.get(R.string.app_sync_role_serving)
                "standby" -> if (s.cloned) FSStrings.get(R.string.app_sync_role_live_copy) else FSStrings.get(R.string.app_sync_role_copying)
                "cloning" -> FSStrings.get(R.string.app_sync_role_copying)
                "demoting" -> FSStrings.get(R.string.app_sync_role_switching)
                else -> FSStrings.get(R.string.app_sync_role_off)
            }
        }
    }
}
