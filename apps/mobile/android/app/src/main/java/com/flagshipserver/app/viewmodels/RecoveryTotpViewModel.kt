// "Ask for a code when recovering" on Settings → Cloud recovery (docs/recovery-passkey-gate.md):
// the admin's optional authenticator code on the cloud-recovery download. Turning it on asks `.com`
// for a fresh secret (shown once), takes one code from the authenticator app, then sends the
// admin-signed flagship/recovery-totp/v1 change (plus its hybrid half when this phone holds one);
// turning it off sends the signed "off". `.com` keeps the secret: it gates the download only and
// never unlocks the recovery copy.

package com.flagshipserver.app.viewmodels

import androidx.lifecycle.ViewModel
import com.flagshipserver.app.R
import com.flagshipserver.app.api.FlagshipServerClient
import com.flagshipserver.app.api.PqSignatureWire
import com.flagshipserver.app.api.RecoveryTotpBeginResponse
import com.flagshipserver.app.api.RecoveryTotpChangeRequest
import com.flagshipserver.app.core.FSStrings
import com.flagshipserver.app.core.HexUtil
import com.flagshipserver.app.core.NetworkErrorHumanizer
import com.flagshipserver.app.core.RateLimitedException
import com.flagshipserver.app.core.RecoveryTotpChange
import com.flagshipserver.app.core.RecoveryTotpText
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

sealed interface RecoveryTotpPhase {
    data object Idle : RecoveryTotpPhase
    data object Working : RecoveryTotpPhase
    /** The secret to add to the authenticator app, shown once; the confirm takes one code from it. */
    data class Setup(val begin: RecoveryTotpBeginResponse, val error: String? = null) : RecoveryTotpPhase
    data class Failed(val message: String) : RecoveryTotpPhase
}

class RecoveryTotpViewModel(
    private val server: FlagshipServerClient,
    private val username: () -> String?,
    /** Signs the change's canonical bytes as the admin: (Ed25519 hex, hybrid half or null). */
    private val sign: suspend (username: String, canonical: ByteArray) -> Pair<String, PqSignatureWire?> = { u, c -> adminSign(u, c) },
    private val now: () -> Long = { System.currentTimeMillis() },
) : ViewModel() {
    private val _phase = MutableStateFlow<RecoveryTotpPhase>(RecoveryTotpPhase.Idle)
    val phase: StateFlow<RecoveryTotpPhase> = _phase.asStateFlow()

    private val _enabled = MutableStateFlow(false)
    /** Whether the download asks for a code (the record's `totpRequired`). */
    val enabled: StateFlow<Boolean> = _enabled.asStateFlow()

    fun show(totpRequired: Boolean) {
        _enabled.value = totpRequired
    }

    /** Step 1 of turning it on: a fresh secret from `.com` (nothing stored yet). */
    suspend fun begin() {
        val u = username() ?: return
        _phase.value = RecoveryTotpPhase.Working
        _phase.value = try {
            RecoveryTotpPhase.Setup(server.recoveryTotpBegin(u))
        } catch (e: kotlinx.coroutines.CancellationException) {
            throw e
        } catch (t: Throwable) {
            RecoveryTotpPhase.Failed(errorText(t))
        }
    }

    /** Step 2: the code from the authenticator app; signs and sends the "on". */
    suspend fun confirm(code: String) {
        val setup = _phase.value as? RecoveryTotpPhase.Setup ?: return
        val u = username() ?: return
        val digits = code.filterNot { it.isWhitespace() }
        if (!Regex("^[0-9]{6}$").matches(digits)) {
            _phase.value = setup.copy(error = FSStrings.get(R.string.enter_the_6_digit_code_from))
            return
        }
        _phase.value = RecoveryTotpPhase.Working
        try {
            val change = RecoveryTotpChange.turnOn(u, setup.begin.secret, now())
            val (sig, pq) = sign(u, change.canonicalBytes())
            val resp = server.setRecoveryTotp(u, RecoveryTotpChangeRequest(change, sig, pq, pending = setup.begin.pending, code = digits))
            _enabled.value = resp.totpRequired
            _phase.value = RecoveryTotpPhase.Idle
        } catch (e: kotlinx.coroutines.CancellationException) {
            throw e
        } catch (t: Throwable) {
            val c = RecoveryTotpText.codeOf(t)
            // A wrong code keeps the secret on screen for another try; anything else starts over.
            _phase.value = if (c == "invalid-totp-code") setup.copy(error = errorText(t)) else RecoveryTotpPhase.Failed(errorText(t))
        }
    }

    fun cancelSetup() {
        _phase.value = RecoveryTotpPhase.Idle
    }

    /** Signs and sends the "off". */
    suspend fun turnOff() {
        val u = username() ?: return
        _phase.value = RecoveryTotpPhase.Working
        try {
            val change = RecoveryTotpChange.turnOff(u, now())
            val (sig, pq) = sign(u, change.canonicalBytes())
            val resp = server.setRecoveryTotp(u, RecoveryTotpChangeRequest(change, sig, pq))
            _enabled.value = resp.totpRequired
            _phase.value = RecoveryTotpPhase.Idle
        } catch (e: kotlinx.coroutines.CancellationException) {
            throw e
        } catch (t: Throwable) {
            _phase.value = RecoveryTotpPhase.Failed(errorText(t))
        }
    }

    private fun errorText(t: Throwable): String =
        RateLimitedException.messageOf(t)
            ?: RecoveryTotpText.forCode(RecoveryTotpText.codeOf(t))
            ?: NetworkErrorHumanizer.humanize(t, "recovery-totp")

    companion object {
        /** The admin's key on this phone (admin root, or this device's key when it is an admin by grant). */
        suspend fun adminSign(username: String, canonical: ByteArray): Pair<String, PqSignatureWire?> {
            val keystore = com.flagshipserver.app.keystore.Keystore
            val key = keystore.adminSigningKey(FSStrings.get(R.string.recovery_totp_row_title))
            val pq = com.flagshipserver.app.keystore.QuantumSafetyService.orderPqSignature(username, canonical, key, keystore.adminSigningPubHex())
            return HexUtil.encode(key.sign(canonical)) to pq
        }
    }
}
