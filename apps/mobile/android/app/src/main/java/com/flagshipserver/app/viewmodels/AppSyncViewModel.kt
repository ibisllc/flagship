// "Keep this app's data on every server" on an app's page (docs/app-sync-and-failover.md §2, §3, §7).
// One switch per app: turning it on or off signs ONE flagship/app-sync/v1 order,
// which names no server, and sends it to every server that has the app (they also
// pass it to each other). Each server is asked how it applies the switch over its
// own session, and its part (Master / Copy / Copying… / Off) lands on its row.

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

class AppSyncViewModel(
    val serviceId: String,
    private val appName: String,
    /** The servers that have the app installed (from "Runs on"). */
    private val installed: () -> List<PodInfo>,
    /** A screens client bound to one server's session, or null without one. */
    private val clientFor: (PodInfo) -> ScreensClient?,
    /** The sensitive-order key (admin root when held, else the owner IRK). */
    private val signer: suspend (String) -> Ed25519Sign = { r -> Keystore.adminSigningKey(r) },
    /** The order's quantum-safe half, by the same key's ML-DSA twin; null unless a server is strict. */
    private val pqSigner: (canonical: ByteArray, key: Ed25519Sign) -> com.flagshipserver.app.api.PqSignatureWire? = { _, _ -> null },
    private val now: () -> Long = { System.currentTimeMillis() },
) {
    /** What one server says about the app's sync. */
    sealed interface Seen {
        data object Loading : Seen
        /** The server answered; null when the switch is off there (404 "not synced"). */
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

    private val _busy = MutableStateFlow(false)
    val busy: StateFlow<Boolean> = _busy.asStateFlow()

    private val _message = MutableStateFlow<String?>(null)
    val message: StateFlow<String?> = _message.asStateFlow()

    private var lastIssuedAt = 0L

    fun dismissMessage() { _message.value = null }

    /** The answer carrying the newest owner order, else one that syncs the app; null when no server syncs it. */
    val newest: AppSyncStatus?
        get() = _rows.value.mapNotNull { (it.seen as? Seen.Answered)?.status }
            .maxWithOrNull(compareBy<AppSyncStatus>({ it.orderIssuedAt ?: -1L }, { if (it.on || it.blocked != null) 1 else 0 }))

    private val noAnswerYet: Boolean get() = _rows.value.none { it.seen is Seen.Answered }

    /**
     * The switch: on when the newest order or the app's definition asks for it,
     * even while the plan or the database holds it back. Before any server
     * answers, the app's definition ([syncRequested]) decides.
     */
    fun isOn(syncRequested: Boolean): Boolean {
        val s = newest ?: return syncRequested && noAnswerYet
        return s.on || s.blocked != null
    }

    /** The app's definition turned sync on and the owner never set it. */
    fun turnedOnByApp(syncRequested: Boolean): Boolean {
        val s = newest ?: return syncRequested && noAnswerYet
        return s.source == "app"
    }

    /** Why the switch is held back, in the owner's words; null when it isn't. */
    val blocked: String?
        get() = newest?.blocked?.takeIf { it.isNotBlank() }?.let(::blockedText)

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

    /** Sign the switch and send it to every server that has the app. */
    suspend fun setOn(enabled: Boolean): Boolean {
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
                AppSync.sign(key, AppSync.Order(serviceId, enabled, issuedAt))
            } catch (e: IllegalArgumentException) {
                _message.value = FSStrings.get(R.string.app_sync_bad_app)
                return false
            }
            val req = AppSyncOrderRequest(
                order = AppSyncOrderBody(serviceId, enabled, issuedAt),
                signature = signed.signatureHex,
                pqSignature = pqSigner(AppSync.canonicalBytes(AppSync.Order(serviceId, enabled, issuedAt)), key),
            )
            val pods = installed()
            _rows.update { rows -> rows.map { r -> r.copy(sent = if (pods.any { it.podId == r.pod.podId }) Sent.Sending else null) } }
            val results = coroutineScope { pods.map { pod -> async { pod to deliver(pod, req) } }.awaitAll() }
            for ((pod, result) in results) {
                val (sent, status) = result
                _rows.update { rows ->
                    rows.map { r ->
                        if (r.pod.podId != pod.podId) r
                        else r.copy(sent = sent, seen = if (status != null) Seen.Answered(status) else r.seen)
                    }
                }
            }
            val failed = results.any { it.second.first is Sent.Failed }
            if (failed) _message.value = FSStrings.get(R.string.app_sync_some_failed)
            return !failed
        } finally {
            _busy.value = false
        }
    }

    private suspend fun deliver(pod: PodInfo, req: AppSyncOrderRequest): Pair<Sent, AppSyncStatus?> {
        val client = clientFor(pod) ?: return Sent.Failed(AppPlacementViewModel.NO_SESSION) to null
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

        // The box's two held-back sentences (appSync/service.ts), shown in the owner's language.
        private const val BOX_BLOCKED_PLAN = "Live sync for another app isn't part of this account's plan."
        private const val BOX_BLOCKED_PLAN_UNKNOWN = "This server can't check this account's plan right now. Live sync for this app starts once it can."
        private const val BOX_BLOCKED_DATABASE = "This app keeps its data in the server's shared database: give it its own database first."
        // A master waiting for .com's crown (docs/app-sync-and-failover.md §10).
        private const val BOX_WAITING_CROWN = "Waiting for flagshipserver.com to confirm this server as the one that writes this app's data."
        // `.com`'s refusals of a crown that a box passes on (`sync-plan-limit`, `crown-issuer-unavailable`).
        private const val COM_PLAN_LIMIT = "Live sync for another app isn't part of this plan."
        private const val COM_CROWN_UNAVAILABLE = "Live sync can't be granted right now. Try again later."

        fun blockedText(sentence: String): String = when (sentence) {
            BOX_BLOCKED_PLAN -> FSStrings.get(R.string.app_sync_plan_refused)
            BOX_BLOCKED_PLAN_UNKNOWN -> FSStrings.get(R.string.app_sync_plan_unknown)
            BOX_BLOCKED_DATABASE -> FSStrings.get(R.string.app_sync_needs_own_database)
            BOX_WAITING_CROWN -> FSStrings.get(R.string.app_sync_waiting_crown)
            COM_PLAN_LIMIT -> FSStrings.get(R.string.app_sync_plan_refused)
            COM_CROWN_UNAVAILABLE -> FSStrings.get(R.string.app_sync_crown_unavailable)
            else -> sentence
        }

        /** A server's refusal in the owner's words. */
        fun refusal(t: Throwable): String {
            if (t is ScreensError.NotImplemented) return NEEDS_UPDATE
            if (t !is ScreensError.Http) return t.userFacing()
            return if (t.status == 404) NEEDS_UPDATE else t.boxError()?.let(::blockedText) ?: t.userFacing()
        }

        /** The server's part: Master / Copy / Copying… / Off. */
        fun roleText(s: AppSyncStatus?): String {
            if (s == null || !s.on) return FSStrings.get(R.string.app_sync_role_off)
            return when (s.role) {
                "primary" -> FSStrings.get(R.string.app_sync_role_master)
                "standby" -> if (s.cloned) FSStrings.get(R.string.app_sync_role_live_copy) else FSStrings.get(R.string.app_sync_role_copying)
                "cloning", "demoting" -> FSStrings.get(R.string.app_sync_role_copying)
                else -> FSStrings.get(R.string.app_sync_role_off)
            }
        }
    }
}
