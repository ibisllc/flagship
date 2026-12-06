// "Update this server" — the owner's in-place update (docs/server-update-mechanism.md) as a `server.update` command v1
// (pq-suites.md §29.5; Q01 P32): this phone signs it with its credential (`order:lifecycle`, fresh head), naming the
// release, the release the box runs now and the signed manifest the box itself listed (`endorsementDigest`). It goes
// straight to the box, or into `.com`'s command lane when the box can't be reached. Kotlin mirror of the iOS
// FlagshipUI/ViewModels/UpdateServerViewModel.swift.
//
// The command is the AUTHORIZATION half of the 2-of-2 gate only: the box verifies the signer on its own copy of the
// account's state AND separately requires the target commit to be maintainer-ENDORSED (the daemon's ReleaseGate)
// before applying — an order alone can never push unblessed code, and the box rolls back automatically if the new
// version fails its boot health gate.
//
// `fromCommit` is ALWAYS the box-reported `currentCommit` from server-detail — never a guess. Without it (old daemon /
// not a git checkout) the action is disabled.
//
// A successful send is remembered per server ([PendingUpdateStore]) until the box reports the outcome, so the card and
// the sheet keep showing "sent" instead of offering a duplicate order.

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
import com.flagshipserver.app.api.ScreensClient
import com.flagshipserver.app.api.loadReleaseCatalog
import com.flagshipserver.app.core.BoxCommandGate
import com.flagshipserver.app.core.BoxCommandRefusal
import com.flagshipserver.app.core.BoxCommandRequest
import com.flagshipserver.app.core.BoxCommanding
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

class UpdateServerViewModel(
    private val serverFqdn: String,
    /** The box-reported running commit (server-detail `currentCommit`).
     *  null ⇒ the box hasn't reported ⇒ no order can be minted. */
    currentCommit: String?,
    private val mailbox: SecretMailboxClient,
    private val screens: ScreensClient,
    private val commander: BoxCommanding,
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

    /** The signed manifest digest the box listed for [commit], or null when it didn't list one. */
    private suspend fun digest(commit: String): String? {
        val catalog = runCatching { loadReleaseCatalog(screens, mailbox, currentCommit, refresh = false) }.getOrNull() ?: return null
        return (catalog.releases + listOfNotNull(catalog.latest)).firstOrNull { it.commit.lowercase() == commit }?.endorsementDigest
    }

    /** Sign and send the update command: look up the release's manifest digest, then sign and deliver.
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
        val digest = digest(target)
        if (digest == null) {
            _phase.value = Phase.Failed(FSStrings.get(R.string.update_release_not_listed))
            return false
        }
        val payload = JsonObject(mapOf("release" to JsonPrimitive(target), "from" to JsonPrimitive(from), "endorsementDigest" to JsonPrimitive(digest)))
        when (commander.gate("server.update", serverFqdn, payload)) {
            BoxCommandGate.OK -> Unit
            BoxCommandGate.NEEDS_APPROVAL, BoxCommandGate.NO_CREDENTIAL -> {
                _phase.value = Phase.Failed(BoxCommandRefusal("permission-denied").sentence)
                return false
            }
            BoxCommandGate.NOT_IN_ACCOUNT -> {
                _phase.value = Phase.Failed(BoxCommandRefusal("not-in-account").sentence)
                return false
            }
        }

        _phase.value = Phase.Posting
        val issuedAt = try {
            val answer = commander.send(BoxCommandRequest(
                op = "server.update", serverDomain = serverFqdn, payload = payload,
                reason = FSStrings.get(R.string.update, serverFqdn),
            ))
            answer.issuedAt.takeIf { it > 0 } ?: now()
        } catch (e: BoxCommandRefusal) {
            _phase.value = Phase.Failed(e.sentence)
            return false
        } catch (t: Throwable) {
            _phase.value = Phase.Failed(UserErrorText.of(t, FSStrings.get(R.string.that_didnt_work_try_again_in)))
            return false
        }
        val sent = PendingUpdate(
            targetCommit = target,
            targetTag = targetTag?.trim()?.takeIf { it.isNotEmpty() },
            fromCommit = from,
            orderedAt = issuedAt,
        )
        _pending.value = sent
        runCatching { pendingStore.set(serverFqdn, sent) }
        _phase.value = Phase.Done
        return true
    }
}
