// "Update this server" — phone-ordered, dual-signed in-place update
// (docs/server-update-mechanism.md). Kotlin mirror of the iOS
// FlagshipUI/ViewModels/UpdateServerViewModel.swift.
//
// Behind the biometric, the admin signs a `flagship/server-update/v1`
// UpdateOrder naming THIS box + the target commit and deposits it on `.com`'s
// update lane (SecretMailboxClient.depositUpdate). This is the AUTHORIZATION
// half of the 2-of-2 gate only: the box re-verifies the order under its pinned
// admin master root AND separately requires the target commit to be
// maintainer-ENDORSED (the daemon's ReleaseGate) before applying — an order
// alone can never push unblessed code, and the box rolls back automatically if
// the new version fails its boot health gate.
//
// `fromCommit` is ALWAYS the box-reported `currentCommit` from server-detail —
// never a guess. Without it (old daemon / not a git checkout) the action is
// disabled.
//
// A successful deposit is remembered per server ([PendingUpdateStore]) until
// the box reports the outcome, so the card and the sheet keep showing "sent"
// instead of offering a duplicate order.

package com.flagshipserver.app.viewmodels

import com.flagshipserver.app.core.FSStrings
import com.flagshipserver.app.R
import com.flagshipserver.app.core.UserErrorText
import com.flagshipserver.app.api.LastUpdate
import com.flagshipserver.app.api.SecretMailboxClient
import com.flagshipserver.app.core.InMemoryPendingUpdateStore
import com.flagshipserver.app.core.PendingUpdate
import com.flagshipserver.app.core.PendingUpdateStore
import com.flagshipserver.app.core.ServerUpdateDeposit
import com.flagshipserver.app.keystore.Keystore
import com.google.crypto.tink.subtle.Ed25519Sign
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

class UpdateServerViewModel(
    private val username: String,
    private val serverFqdn: String,
    /** The box-reported running commit (server-detail `currentCommit`).
     *  null ⇒ the box hasn't reported ⇒ no order can be minted. */
    currentCommit: String?,
    private val mailbox: SecretMailboxClient,
    /** Derives the owner IRK behind one biometric. Injectable for tests. */
    private val signer: suspend (String) -> Ed25519Sign = { reason -> Keystore.deriveIRK(reason) },
    /** The owner IRK pub hex (for the mailbox auth). Injectable for tests. */
    private val irkPubHex: suspend () -> String = { Keystore.irkPubHex() },
    /** Slice D — resolves the ADMIN MASTER ROOT to sign the SENSITIVE update
     *  ORDER, or null when this device holds no admin root (legacy ⇒ the order
     *  stays IRK-signed). NEVER a bare-IRK default when a root exists — the
     *  `.com` gate rejects an IRK-signed order once a root is pinned. */
    private val orderSigner: suspend (String) -> Ed25519Sign? =
        { reason -> if (Keystore.isAdminDevice()) Keystore.adminSigningKey(reason) else null },
    private val now: () -> Long = { System.currentTimeMillis() },
    private val pendingStore: PendingUpdateStore = InMemoryPendingUpdateStore(),
) {
    sealed interface Phase {
        data object Idle : Phase
        data object Signing : Phase
        data object Posting : Phase
        data object Done : Phase
        data class Failed(val message: String) : Phase
    }

    private val _phase = MutableStateFlow<Phase>(Phase.Idle)
    val phase: StateFlow<Phase> = _phase.asStateFlow()

    private val currentCommit: String? = currentCommit?.lowercase()

    private val _pending = MutableStateFlow(pendingStore.get(serverFqdn))
    /** The order this device sent that the box hasn't reported on yet. */
    val pending: StateFlow<PendingUpdate?> = _pending.asStateFlow()

    /** Drop the pending order once the box shows its outcome. Called on every
     *  server-detail load. Returns true when it cleared one. */
    fun reconcile(currentCommit: String?, lastUpdate: LastUpdate?): Boolean {
        val p = _pending.value ?: return false
        if (!p.isSettled(currentCommit, lastUpdate)) return false
        forget()
        return true
    }

    /** "Forget it": stop tracking the order (the box may still apply it). */
    fun forget() {
        _pending.value = null
        pendingStore.clear(serverFqdn)
        if (_phase.value is Phase.Done) _phase.value = Phase.Idle
    }

    /** A fresh look at the sheet doesn't repeat an old failure. */
    fun clearFailure() {
        if (_phase.value is Phase.Failed) _phase.value = Phase.Idle
    }

    /** "Send again": the normal order flow for the pending target. */
    suspend fun sendAgain(): Boolean {
        val p = _pending.value ?: return false
        return update(p.targetCommit, p.targetTag)
    }

    /** True iff the box has reported a usable current commit — without it no
     *  order can be minted (`fromCommit` must be truth, never a guess). */
    val canUpdate: Boolean
        get() = currentCommit?.let(ServerUpdateDeposit::isValidCommit) == true

    /** The short display form of the running commit ("9f2c1ab3"), or null. */
    val runningShort: String?
        get() = currentCommit?.takeIf(ServerUpdateDeposit::isValidCommit)?.take(8)

    /** Client-side validation copy for the target field (mirrors iOS/webapp).
     *  Returns the failure copy, or null when the target is orderable. */
    fun targetProblem(raw: String): String? {
        val t = raw.trim().lowercase()
        if (t.isEmpty()) return null
        if (!ServerUpdateDeposit.isValidCommit(t)) {
            return FSStrings.get(R.string.enter_the_full_40_character_commit)
        }
        if (t == currentCommit) return FSStrings.get(R.string.the_server_is_already_running_this)
        return null
    }

    /** True iff `raw` names a complete, different, well-formed target. */
    fun canOrder(raw: String): Boolean {
        val t = raw.trim().lowercase()
        return canUpdate && ServerUpdateDeposit.isValidCommit(t) && t != currentCommit
    }

    /** Mint + sign + deposit the update order: biometric → sign → deposit.
     *  Returns true on success, and remembers the order as pending.
     *  [targetTag] is the release's tag when it was picked from the list. */
    suspend fun update(targetCommit: String, targetTag: String? = null): Boolean {
        val from = currentCommit
        if (from == null || !ServerUpdateDeposit.isValidCommit(from)) {
            _phase.value = Phase.Failed(FSStrings.get(R.string.this_server_hasnt_reported_its_current))
            return false
        }
        val target = targetCommit.trim().lowercase()
        if (!ServerUpdateDeposit.isValidCommit(target)) {
            _phase.value = Phase.Failed(FSStrings.get(R.string.enter_the_full_40_character_commit))
            return false
        }
        if (target == from) {
            _phase.value = Phase.Failed(FSStrings.get(R.string.the_server_is_already_running_this))
            return false
        }

        _phase.value = Phase.Signing
        return try {
            val issuedAt = now()
            val reason = FSStrings.get(R.string.update, serverFqdn)
            val irk = signer(reason)
            val pub = irkPubHex()
            val orderKey = orderSigner(reason)
            val built = ServerUpdateDeposit.buildDeposit(
                username = username,
                serverDomain = serverFqdn,
                targetCommit = target,
                fromCommit = from,
                irk = irk,
                irkPubHex = pub,
                orderKey = orderKey,
                now = issuedAt,
            )
            // A strict server applies the order only with its signer's hybrid signature too.
            val canonical = com.flagshipserver.app.core.ServerUpdateOrder.canonicalBytes(
                built.order.serverDomain, built.order.targetCommit, built.order.fromCommit, built.order.nonce, built.order.issuedAt,
            )
            val pq = if (!com.flagshipserver.app.keystore.QuantumSafetyService.anyStrict(username)) {
                null
            } else if (orderKey != null) {
                // The admin root, or an admin by grant's own device key (its `device` ML-DSA half).
                com.flagshipserver.app.keystore.QuantumSafetyService.orderPqSignature(username, canonical, orderKey,
                    com.flagshipserver.app.keystore.Keystore.adminSigningPubHex())
            } else {
                com.flagshipserver.app.keystore.QuantumSafetyService.pqSignature(username, "account-irk", canonical, irk, pub)
            }
            val body = built.copy(pqSignature = pq)
            _phase.value = Phase.Posting
            mailbox.depositUpdate(serverFqdn, body)
            val sent = PendingUpdate(
                targetCommit = target,
                targetTag = targetTag?.trim()?.takeIf { it.isNotEmpty() },
                fromCommit = from,
                orderedAt = issuedAt,
            )
            _pending.value = sent
            runCatching { pendingStore.set(serverFqdn, sent) }
            _phase.value = Phase.Done
            true
        } catch (t: Throwable) {
            _phase.value = Phase.Failed(UserErrorText.of(t, FSStrings.get(R.string.that_didnt_work_try_again_in)))
            false
        }
    }
}
