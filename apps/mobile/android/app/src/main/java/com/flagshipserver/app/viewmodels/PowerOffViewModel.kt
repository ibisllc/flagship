// Manual "Lock and turn off" / "Lock and restart" — sends a `server.power` command v1 (pq-suites.md §29.5; Q01 P32)
// signed with this phone's credential (`order:lifecycle`, a fresh head receipt) straight to the box. The box verifies it
// on its own copy of the account's state, then locks its boot worker itself and powers off or restarts (a restart it
// cannot lock becomes a shutdown, and it says so in its Activity). See docs/lock-and-poweroff.md. Mirror of iOS
// LockPowerViewModel.
//
// SECURITY: it powers off / locks a box, so the UI gates each tap with an "Are you sure?" confirm AND the biometric
// prompt fires when the credential opens.

package com.flagshipserver.app.viewmodels

import com.flagshipserver.app.core.FSStrings
import com.flagshipserver.app.R
import com.flagshipserver.app.core.UserErrorText
import androidx.lifecycle.ViewModel
import com.flagshipserver.app.core.BootLock
import com.flagshipserver.app.core.BootLockOutcome
import com.flagshipserver.app.core.BootLockStateStore
import com.flagshipserver.app.core.BootSuspensionOrder
import com.flagshipserver.app.core.BoxCommandDelivery
import com.flagshipserver.app.core.BoxCommandRefusal
import com.flagshipserver.app.core.BoxCommandRequest
import com.flagshipserver.app.core.BoxCommanding
import com.flagshipserver.app.core.LockWords
import com.flagshipserver.app.core.PowerMode
import com.flagshipserver.app.keystore.Keystore
import com.google.crypto.tink.subtle.Ed25519Sign
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive

sealed interface PowerOffPhase {
    data object Idle : PowerOffPhase
    data object Signing : PowerOffPhase
    data object Posting : PowerOffPhase
    /** Command taken by the box; UI shows powering-off/restarting → offline. */
    data class Completed(val mode: PowerMode) : PowerOffPhase
    data class Failed(val message: String) : PowerOffPhase
}

class PowerOffViewModel(
    private val serverDomain: String,
    private val commander: BoxCommanding,
    /** Resumes or retries a lock at the boot service. Null on a box that doesn't unlock from the phone. */
    private val bootLock: BootLock? = null,
    /** The ACCOUNT key (never the admin root): the boot worker's owner role is the IRK. */
    private val irkSigner: suspend (reason: String) -> Ed25519Sign = { r -> Keystore.deriveIRK(r) },
    private val irkPubHex: suspend () -> String = { Keystore.irkPubHex() },
    private val lockStore: BootLockStateStore? = null,
) : ViewModel() {
    private val _phase = MutableStateFlow<PowerOffPhase>(PowerOffPhase.Idle)
    val phase: StateFlow<PowerOffPhase> = _phase.asStateFlow()

    /** The durable lock at the boot service, reported apart from the power order. */
    private val _lockOutcome = MutableStateFlow<BootLockOutcome?>(null)
    val lockOutcome: StateFlow<BootLockOutcome?> = _lockOutcome.asStateFlow()

    /** What the screen says about the last action, in words that don't overclaim. */
    private val _summary = MutableStateFlow("")
    val summary: StateFlow<String> = _summary.asStateFlow()

    suspend fun run(mode: PowerMode) {
        _summary.value = ""
        _lockOutcome.value = null
        _phase.value = PowerOffPhase.Signing
        val reason = if (mode == PowerMode.RESTART) FSStrings.get(R.string.lock_and_restart, serverDomain) else FSStrings.get(R.string.lock_and_turn_off, serverDomain)
        _phase.value = PowerOffPhase.Posting
        try {
            commander.send(BoxCommandRequest(
                op = "server.power", serverDomain = serverDomain,
                payload = JsonObject(mapOf("action" to JsonPrimitive(if (mode == PowerMode.RESTART) "restart" else "power-off"))),
                delivery = BoxCommandDelivery.BOX, reason = reason,
            ))
        } catch (e: BoxCommandRefusal) {
            _summary.value = LockWords.describe(null, false, mode)
            _phase.value = PowerOffPhase.Failed(e.sentence)
            return
        } catch (e: kotlinx.coroutines.CancellationException) {
            throw e
        } catch (e: Throwable) {
            _summary.value = LockWords.describe(null, false, mode)
            _phase.value = PowerOffPhase.Failed(UserErrorText.of(e, where = "reach"))
            return
        }
        _summary.value = LockWords.describe(null, true, mode)
        _phase.value = PowerOffPhase.Completed(mode)
    }

    /** Retry a lock the boot service did not confirm earlier. */
    suspend fun retryPendingLock(): BootLockOutcome? {
        val b = bootLock ?: return null
        val (key, pub) = try { irkSigner(FSStrings.get(R.string.lock, serverDomain)) to irkPubHex() } catch (_: Throwable) { return null }
        val r = b.setOwner(serverDomain, BootSuspensionOrder.Action.SUSPEND, key, pub)
        if (r is BootLockOutcome.Confirmed) { lockStore?.setLastKnown(true, serverDomain); lockStore?.clearPending(serverDomain) }
        _lockOutcome.value = r
        return r
    }

    /** Resume: a signed new epoch. Resume alone deposits no lease; auto-unlock re-arms at the next phone approval. */
    suspend fun resume(): BootLockOutcome? {
        val b = bootLock ?: return null
        val (key, pub) = try { irkSigner(FSStrings.get(R.string.resume, serverDomain)) to irkPubHex() } catch (_: Throwable) { return null }
        val r = b.setOwner(serverDomain, BootSuspensionOrder.Action.RESUME, key, pub)
        if (r is BootLockOutcome.Confirmed) { lockStore?.setLastKnown(false, serverDomain); lockStore?.clearPending(serverDomain) }
        return r
    }
}
