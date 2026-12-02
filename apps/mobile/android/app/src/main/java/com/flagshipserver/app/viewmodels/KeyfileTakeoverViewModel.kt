// A key-file takeover an older build started (KeyfileSignIn.ownTakeover): its countdown, reopened from Trusted
// devices. Finish once the wait is over (the re-pair completion, signed by the key it installs), or cancel it (the
// re-pair objection, signed by the same key: `.com` marks the row objected and it can never complete). Closing keeps
// it pending. Mirror of the webapp's runImportGraceCountdown (views/recovery.js) and loginTakeover.js cancelTakeover.

package com.flagshipserver.app.viewmodels

import androidx.lifecycle.ViewModel
import com.flagshipserver.app.R
import com.flagshipserver.app.api.FlagshipServerClient
import com.flagshipserver.app.api.RePairCompleteRequest
import com.flagshipserver.app.api.RePairObjectOutcome
import com.flagshipserver.app.api.RePairObjectRequest
import com.flagshipserver.app.core.FSStrings
import com.flagshipserver.app.core.HexUtil
import com.flagshipserver.app.core.HttpException
import com.flagshipserver.app.core.KeyfileSignIn
import com.flagshipserver.app.core.RateLimitedException
import com.flagshipserver.app.core.RePairCompleteClaim
import com.flagshipserver.app.core.UserErrorText
import com.flagshipserver.app.keystore.IrkLineage
import com.flagshipserver.app.keystore.Keystore
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

sealed interface KeyfileTakeoverPhase {
    data object Waiting : KeyfileTakeoverPhase
    data object Busy : KeyfileTakeoverPhase
    /** Cancelled here, or already gone on `.com`: the account keeps its key. */
    data object Cancelled : KeyfileTakeoverPhase
    /** Finished: the account's key is now the one this request installed. */
    data object Finished : KeyfileTakeoverPhase
    data class Failed(val message: String) : KeyfileTakeoverPhase
}

class KeyfileTakeoverViewModel(
    private val server: FlagshipServerClient,
    private val takeover: KeyfileSignIn.OwnTakeover,
    private val now: () -> Long = { System.currentTimeMillis() },
    /** The new key's signer: this app's derivation of the account key at the request's version. */
    private val newKey: suspend (String) -> IrkLineage.Key = { reason ->
        Keystore.ensureUnlocked(reason)
        val umk = Keystore.currentUmkSeed()
        try {
            IrkLineage.key(umk, IrkLineage.OWN, takeover.version)
        } finally {
            umk.fill(0)
        }
    },
    /** After a finish: this device signs with the installed key from now on. */
    private val adoptInstalled: (Int) -> Unit = { version ->
        Keystore.setCurrentIrkVersion(version)
        Keystore.setPendingIrkRotationVersion(null)
        Keystore.clearWatchDelegate()
    },
) : ViewModel() {
    private val _phase = MutableStateFlow<KeyfileTakeoverPhase>(KeyfileTakeoverPhase.Waiting)
    val phase: StateFlow<KeyfileTakeoverPhase> = _phase.asStateFlow()

    val completesAt: Long get() = takeover.completesAt

    private suspend fun key(reason: String): IrkLineage.Key {
        val k = newKey(reason)
        // Never sign for a key other than the one the row installs.
        check(k.pubHex == takeover.newIrkPubHex) { "the key this request installs isn't derivable here" }
        return k
    }

    /** "Cancel this request": the new key signs `.com`'s re-pair objection. */
    suspend fun cancel() {
        if (_phase.value == KeyfileTakeoverPhase.Busy) return
        _phase.value = KeyfileTakeoverPhase.Busy
        try {
            val k = key(FSStrings.get(R.string.cancel_this_request))
            val issuedAt = now()
            val sig = k.signer().sign(KeyfileSignIn.objectBytes(takeover.username, k.pubHex, issuedAt))
            server.objectRePair(
                takeover.username,
                RePairObjectRequest(RePairObjectRequest.Inner(takeover.username, k.pubHex, issuedAt), HexUtil.encode(sig)),
            )
            // CANCELLED or GONE: either way nothing is pending any more.
            _phase.value = KeyfileTakeoverPhase.Cancelled
        } catch (t: Throwable) {
            _phase.value = KeyfileTakeoverPhase.Failed(
                RateLimitedException.messageOf(t) ?: FSStrings.get(R.string.couldnt_cancel_the_request, UserErrorText.of(t)),
            )
        }
    }

    /** "Finish now", once the wait is over: the completion signed by the key the swap installs. */
    suspend fun finish() {
        if (_phase.value == KeyfileTakeoverPhase.Busy) return
        _phase.value = KeyfileTakeoverPhase.Busy
        try {
            val k = key(FSStrings.get(R.string.finish_bringing_this_device_in))
            val issuedAt = now()
            val sig = k.signer().sign(RePairCompleteClaim.canonicalBytes(takeover.username, k.pubHex, issuedAt))
            server.completeRePair(
                takeover.username,
                RePairCompleteRequest(RePairCompleteRequest.Inner(takeover.username, k.pubHex, issuedAt), HexUtil.encode(sig)),
            )
            adoptInstalled(takeover.version)
            _phase.value = KeyfileTakeoverPhase.Finished
        } catch (t: Throwable) {
            _phase.value = KeyfileTakeoverPhase.Failed(
                if (t is HttpException && t.status == 410)
                    FSStrings.get(R.string.this_expired_before_it_was_completed)
                else
                    FSStrings.get(R.string.couldnt_finish_bringing_this_device_in, UserErrorText.of(t)),
            )
        }
    }

    fun dismissFailure() {
        if (_phase.value is KeyfileTakeoverPhase.Failed) _phase.value = KeyfileTakeoverPhase.Waiting
    }
}
