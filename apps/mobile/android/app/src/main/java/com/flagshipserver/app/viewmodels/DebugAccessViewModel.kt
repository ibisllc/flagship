// Owner debug access on the server page (docs/recipe-delivery-and-remote-install.md "Debug access"): an admin device
// lets one SSH key in as `debug` for 1 hour, 24 hours or 7 days, renews it, or turns it off. Every change is a
// `debug.grant` / `debug.revoke` command v1 (pq-suites.md §29.5; Q01 P32) the box verifies against the account's state;
// other devices see the state read-only. Mirrors the webapp and iOS server-page control.

package com.flagshipserver.app.viewmodels

import com.flagshipserver.app.core.FSStrings
import com.flagshipserver.app.R
import androidx.lifecycle.ViewModel
import com.flagshipserver.app.api.DebugAccessView
import com.flagshipserver.app.api.boxError
import com.flagshipserver.app.api.userFacing
import com.flagshipserver.app.core.BoxCommandAnswer
import com.flagshipserver.app.core.BoxCommandDelivery
import com.flagshipserver.app.core.BoxCommandGate
import com.flagshipserver.app.core.BoxCommandRefusal
import com.flagshipserver.app.core.BoxCommandRequest
import com.flagshipserver.app.core.BoxCommanding
import com.flagshipserver.app.core.DebugAccess
import com.flagshipserver.app.core.HexUtil
import com.flagshipserver.app.keystore.BiometricAuthority
import com.flagshipserver.app.keystore.BiometricCancelled
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive

class DebugAccessViewModel(
    private val serverDomain: String,
    private val commander: BoxCommanding,
    initial: DebugAccessView?,
    /** Only a device holding `order:debug` may send (owner rule: admin-only). */
    private val canManage: () -> Boolean = { commander.gate("debug.grant", serverDomain) == BoxCommandGate.OK },
    /** A biometric that runs for EVERY grant, even in an unlocked session (one per grant, like an admin invite). */
    private val confirmGrant: suspend (reason: String) -> Unit = { r -> BiometricAuthority.confirmNow(r) },
    private val now: () -> Long = { System.currentTimeMillis() },
) : ViewModel() {

    data class State(
        val view: DebugAccessView?,
        val busy: Boolean = false,
        val error: String? = null,
        val notice: String? = null,
    )

    private val _state = MutableStateFlow(State(view = initial))
    val state: StateFlow<State> = _state.asStateFlow()

    val canChange: Boolean get() = canManage()

    /** The server-detail reload carries the box's latest state. */
    fun reconcile(view: DebugAccessView?) {
        if (!_state.value.busy) _state.value = _state.value.copy(view = view)
    }

    /** Whether the box has debug access on right now (its end hasn't passed). */
    fun isOn(at: Long = now()): Boolean {
        val v = _state.value.view ?: return false
        return v.on && (v.expiresAt ?: 0L) > at
    }

    /** Turn on, or renew (the same grant, newer), for [keyText] and [duration]. */
    suspend fun turnOn(keyText: String, duration: DebugAccess.Duration): Boolean {
        if (!canManage()) return fail(DebugAccess.ADMIN_ONLY)
        val key = DebugAccess.normalizeSshPublicKey(keyText)
            ?: return fail(if (keyText.isBlank()) FSStrings.get(R.string.debug_access_needs_an_ssh_public) else FSStrings.get(R.string.that_isnt_an_ssh_public_key))
        val issuedAt = now()
        val grant = DebugAccess.Grant(serverDomain, key, issuedAt, issuedAt + duration.ms)
        DebugAccess.grantProblem(grant)?.let { return fail(it) }
        val wasOn = isOn()
        _state.value = _state.value.copy(busy = true, error = null, notice = null)
        return try {
            val reason = if (wasOn) FSStrings.get(R.string.renew_debug_access_on, serverDomain) else FSStrings.get(R.string.turn_on_debug_access_on, serverDomain)
            val answer = commander.send(BoxCommandRequest(
                op = "debug.grant", serverDomain = serverDomain,
                payload = JsonObject(mapOf("sshPublicKey" to JsonPrimitive(key), "endsAt" to JsonPrimitive(grant.expiresAt))),
                delivery = BoxCommandDelivery.BOX, reason = reason, confirm = { confirmGrant(reason) },
            ))
            val change = (answer.outcome?.get("change") as? JsonPrimitive)?.takeIf { it.isString }?.content
            _state.value = State(
                view = debugView(answer) ?: DebugAccessView(true, grant.expiresAt, DebugAccess.fingerprint(key), "admin"),
                notice = if (change == "renewed") FSStrings.get(R.string.debug_access_renewed_2) else FSStrings.get(R.string.debug_access_is_on),
            )
            true
        } catch (t: Throwable) {
            fail(t.sentence())
        }
    }

    suspend fun turnOff(): Boolean {
        if (!canManage()) return fail(DebugAccess.ADMIN_ONLY)
        _state.value = _state.value.copy(busy = true, error = null, notice = null)
        return try {
            val answer = commander.send(BoxCommandRequest(
                op = "debug.revoke", serverDomain = serverDomain,
                payload = JsonObject(mapOf("grantId" to JsonPrimitive(randomId16()))),
                delivery = BoxCommandDelivery.BOX, reason = FSStrings.get(R.string.turn_off_debug_access_on, serverDomain),
            ))
            _state.value = State(view = debugView(answer) ?: DebugAccessView(on = false), notice = FSStrings.get(R.string.debug_access_is_off))
            true
        } catch (t: Throwable) {
            fail(t.sentence())
        }
    }

    /** The box's view of debug access after the command (`outcome.debugAccess`). */
    private fun debugView(answer: BoxCommandAnswer): DebugAccessView? =
        (answer.outcome?.get("debugAccess") as? JsonObject)?.let {
            runCatching { Json { ignoreUnknownKeys = true }.decodeFromJsonElement(DebugAccessView.serializer(), it) }.getOrNull()
        }

    private fun randomId16(): String = HexUtil.encode(ByteArray(16).also { java.security.SecureRandom().nextBytes(it) })

    private fun Throwable.sentence(): String =
        when {
            this is BiometricCancelled -> FSStrings.get(R.string.debug_access_not_changed_you_didnt)
            this is IllegalStateException && message == "Open Flagship to confirm this." -> message!!
            this is BoxCommandRefusal -> if (code == "permission-denied" || code == "no-credential") DebugAccess.ADMIN_ONLY else sentence
            else -> boxError() ?: userFacing()
        }

    private fun fail(message: String): Boolean {
        _state.value = _state.value.copy(busy = false, error = message, notice = null)
        return false
    }
}
