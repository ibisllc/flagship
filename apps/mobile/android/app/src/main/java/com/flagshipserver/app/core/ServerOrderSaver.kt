// Saves the owner's server order (docs/server-order.md). Home's drag and a server page's "Make leader" both come
// through here, so both read and write the same AppState order: the new order shows at once, is signed as a
// `server.order` command v1 with this phone's credential (silently when the session already holds it, else one prompt),
// deposited in `.com`'s command lane and put back if anything fails. Once `.com` has it, every server that is up gets
// the same signed command straight away (each still gets it from `.com` otherwise). Q01 P32.

package com.flagshipserver.app.core

import com.flagshipserver.app.R
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive

class ServerOrderSaver(
    private val app: AppState,
    private val commander: BoxCommanding,
    private val isDemo: () -> Boolean,
    /** Where a saved order is handed to the servers; outlives the screen that saved it. */
    private val deliveryScope: CoroutineScope = CoroutineScope(SupervisorJob() + Dispatchers.Default),
) {
    sealed interface Outcome {
        data object Saved : Outcome

        /** Demo accounts hold no keys: the order changes on this device only. */
        data object Local : Outcome
        data object Unchanged : Outcome

        /** Another device saved a newer order; it is on screen now. */
        data object Superseded : Outcome
        data class Failed(val message: String) : Outcome
    }

    companion object {
        val REASON get() = FSStrings.get(R.string.confirm_the_new_server_order)
    }

    /** Make [podId] the first server in the order. */
    suspend fun makeLeader(podId: String): Outcome {
        val ranked = app.orderedPods.value
        val pod = ranked.firstOrNull { it.podId == podId } ?: return Outcome.Unchanged
        return reorder(listOf(pod.podId) + ranked.filter { it.podId != podId }.map { it.podId })
    }

    /** Save the servers in [podIds] order (pods it leaves out keep their rank after them). */
    suspend fun reorder(podIds: List<String>): Outcome {
        val byId = app.pods.value.associateBy { it.podId }
        val named = podIds.mapNotNull { byId[it] } +
            app.orderedPods.value.filter { it.podId !in podIds }
        val stks = named.filter(ServerOrderProtocol::orderable)
            .map { it.identityPubKeyHex.lowercase() }
            .distinct()
            .take(ServerOrderProtocol.MAX)
        if (stks.isEmpty()) return Outcome.Unchanged
        val current = app.orderedPods.value.filter(ServerOrderProtocol::orderable).map { it.identityPubKeyHex.lowercase() }
        if (stks == current) return Outcome.Unchanged

        val (previous, previousIssuedAt) = app.serverOrderSnapshot()
        val issuedAt = System.currentTimeMillis()
        app.setServerOrder(stks, issuedAt)
        if (isDemo()) {
            // A demo order never leaves the phone: no box will acknowledge it.
            app.recordServerOrderAcks(app.pods.value.associate { it.podId to issuedAt })
            app.makeLeaderCurrent()
            return Outcome.Local
        }
        val ids = commander.serverIds(stks)
        if (ids.isEmpty()) {
            app.setServerOrder(previous, previousIssuedAt)
            return Outcome.Failed(BoxCommandRefusal("not-in-account").sentence)
        }
        return try {
            val answer = commander.send(BoxCommandRequest(
                op = "server.order", serverDomain = null,
                payload = JsonObject(mapOf("order" to JsonArray(ids.map { JsonPrimitive(it) }))),
                delivery = BoxCommandDelivery.LANE, reason = REASON,
            ))
            app.makeLeaderCurrent()
            deliveryScope.launch { deliver(answer.command, answer.issuedAt.takeIf { it > 0 } ?: issuedAt) }
            Outcome.Saved
        } catch (e: BoxCommandRefusal) {
            app.setServerOrder(previous, previousIssuedAt)
            if (e.status == 409 && !e.isStale) Outcome.Superseded else Outcome.Failed(message(e))
        } catch (e: kotlinx.coroutines.CancellationException) {
            app.setServerOrder(previous, previousIssuedAt)
            throw e
        } catch (e: Throwable) {
            app.setServerOrder(previous, previousIssuedAt)
            Outcome.Failed(message(e))
        }
    }

    private fun message(e: Throwable): String = when {
        e is com.flagshipserver.app.keystore.BiometricCancelled -> FSStrings.get(R.string.order_not_changed_you_didnt_confirm)
        e is BoxCommandRefusal && (e.code == "permission-denied" || e.code == "no-credential") -> e.sentence
        e is BoxCommandRefusal -> e.sentence
        else -> FSStrings.get(R.string.couldnt_save_the_new_order_your_2)
    }

    /** Hand the saved command to every server that is up and record the order each takes. A box that can't be reached
     *  is skipped: it still gets the order from `.com`, which keeps only the newest one. */
    suspend fun deliver(command: JsonObject, issuedAt: Long) {
        val targets = app.pods.value.filter {
            it.status == PodInfo.Status.ONLINE && !it.isRevoked && it.fqdn.isNotEmpty()
        }
        val acks = coroutineScope {
            targets.map { pod ->
                async {
                    val ok = runCatching { commander.deliver(command, pod.fqdn) }.isSuccess
                    if (ok) pod.podId to issuedAt else null
                }
            }.awaitAll().filterNotNull().toMap()
        }
        app.recordServerOrderAcks(acks)
    }
}
