// The owner's server order on the phone (docs/server-order.md): Home's drag and a server page's "Make leader" share one
// saver and AppState's order. The order is a `server.order` command v1 (Q01 P32) sent through the commander.

package com.flagshipserver.app.core

import com.flagshipserver.app.keystore.BiometricCancelled
import com.google.crypto.tink.subtle.Ed25519Sign
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class ServerOrderSaverTest {
    private fun stk(n: Int) = HexUtil.encode(Ed25519Sign.KeyPair.newKeyPairFromSeed(ByteArray(32) { n.toByte() }).publicKey)

    private fun pod(id: String, n: Int, status: PodInfo.Status = PodInfo.Status.ONLINE) = PodInfo(
        podId = id, name = id, fqdn = "$id.u.flagship.services", status = status,
        registeredAt = n.toLong(), identityPubKeyHex = stk(n),
    )

    private fun app(vararg pods: PodInfo) = AppState(isPaired = true, currentUser = "u", pods = pods.toList()).also {
        it.setCurrentPod(it.leaderPodId.value!!)
    }

    private fun saver(app: AppState, c: MockBoxCommander, demo: Boolean = false, deliveryScope: CoroutineScope? = null) = ServerOrderSaver(
        app = app,
        commander = c,
        isDemo = { demo },
        deliveryScope = deliveryScope ?: CoroutineScope(kotlinx.coroutines.Dispatchers.Unconfined),
    )

    private fun AppState.homeOrder() = orderedPods.value.map { it.podId }

    private fun MockBoxCommander.Sent.ids(): List<String> = (payload["order"] as JsonArray).map { (it as JsonPrimitive).content }

    @Test fun makeLeaderOnTheServerPage_putsItFirstOnHome() = runTest {
        val app = app(pod("a", 1), pod("b", 2), pod("c", 3))
        val c = MockBoxCommander()
        assertEquals(listOf("a", "b", "c"), app.homeOrder())

        assertEquals(ServerOrderSaver.Outcome.Saved, saver(app, c).makeLeader("c"))
        // Home reads the same AppState order: the server is first and leads.
        assertEquals(listOf("c", "a", "b"), app.homeOrder())
        assertEquals("c", app.leaderPodId.value)
        assertEquals("c", app.currentPodId.value)
        val sent = c.sent.single()
        assertEquals("server.order", sent.op)
        assertEquals(null, sent.serverDomain)
        assertEquals(BoxCommandDelivery.LANE, sent.delivery)
        assertEquals(listOf(stk(3), stk(1), stk(2)), sent.ids())
    }

    @Test fun theNewOrderShowsWhileTheOwnerIsStillConfirming() = runTest {
        val app = app(pod("a", 1), pod("b", 2))
        val gate = CompletableDeferred<Unit>()
        val c = MockBoxCommander().apply { handler = { gate.await(); null } }
        val job = launch(start = CoroutineStart.UNDISPATCHED) { saver(app, c).makeLeader("b") }
        assertEquals(listOf("b", "a"), app.homeOrder())
        gate.complete(Unit)
        job.join()
        assertEquals(listOf("b", "a"), app.homeOrder())
    }

    @Test fun aFailedSave_putsHomeBackToo() = runTest {
        val app = app(pod("a", 1), pod("b", 2), pod("c", 3))
        val c = MockBoxCommander().apply { nextError = BoxCommandRefusal("http-500", 500) }
        val outcome = saver(app, c).makeLeader("c")
        assertTrue(outcome is ServerOrderSaver.Outcome.Failed)
        assertEquals(listOf("a", "b", "c"), app.homeOrder())
        assertEquals("a", app.leaderPodId.value)
        assertEquals("a", app.currentPodId.value)
    }

    @Test fun aCancelledConfirmation_putsTheOrderBack() = runTest {
        val app = app(pod("a", 1), pod("b", 2))
        val c = MockBoxCommander().apply { nextError = BiometricCancelled() }
        val outcome = saver(app, c).reorder(listOf("b", "a"))
        assertEquals("Order not changed: you didn't confirm it.", (outcome as ServerOrderSaver.Outcome.Failed).message)
        assertEquals(listOf("a", "b"), app.homeOrder())
        assertTrue(c.sent.isEmpty())
    }

    @Test fun aDeviceWithoutThePermission_isToldSo_andNothingChanges() = runTest {
        val app = app(pod("a", 1), pod("b", 2))
        val c = MockBoxCommander().apply { allowed = false }
        val outcome = saver(app, c).reorder(listOf("b", "a"))
        assertEquals(BoxCommandRefusal("permission-denied").sentence, (outcome as ServerOrderSaver.Outcome.Failed).message)
        assertEquals(listOf("a", "b"), app.homeOrder())
    }

    @Test fun aNewerOrderFromAnotherDevice_winsOn409() = runTest {
        val app = app(pod("a", 1), pod("b", 2), pod("c", 3))
        val c = MockBoxCommander().apply { nextError = BoxCommandRefusal("order-stale", 409) }
        assertEquals(ServerOrderSaver.Outcome.Superseded, saver(app, c).makeLeader("c"))
        // The newer order arrives on the next `/pods`; until then the order is put back.
        assertEquals(listOf("a", "b", "c"), app.homeOrder())
    }

    @Test fun demoAccounts_reorderOnThisDeviceOnly() = runTest {
        val app = app(pod("a", 1), pod("b", 2))
        val c = MockBoxCommander()
        assertEquals(ServerOrderSaver.Outcome.Local, saver(app, c, demo = true).reorder(listOf("b", "a")))
        assertEquals(listOf("b", "a"), app.homeOrder())
        assertTrue(c.sent.isEmpty())
        // No box will ever acknowledge it, so the leader isn't left gray.
        assertEquals(app.serverOrderIssuedAt.value, app.serverOrderAcks.value["b"])
    }

    @Test fun droppingAServerWhereItWas_changesNothing() = runTest {
        val app = app(pod("a", 1), pod("b", 2))
        val c = MockBoxCommander()
        assertEquals(ServerOrderSaver.Outcome.Unchanged, saver(app, c).reorder(listOf("a", "b")))
        assertTrue(c.sent.isEmpty())
    }

    @Test fun pendingAndRevokedServers_neverEnterTheOrder() = runTest {
        val pending = PodInfo(podId = "p", name = "p", fqdn = "p.u.flagship.services", status = PodInfo.Status.PENDING)
        val revoked = pod("r", 4).copy(revokedAt = 9, status = PodInfo.Status.OFFLINE)
        val app = app(pod("a", 1), pod("b", 2), revoked, pending)
        val c = MockBoxCommander()
        saver(app, c).reorder(listOf("p", "r", "b", "a"))
        assertEquals(listOf(stk(2), stk(1)), c.sent.single().ids())
        assertEquals(listOf("b", "a", "r", "p"), app.homeOrder())
    }

    @Test fun aSavedOrder_goesToEveryServerThatIsUp_andRecordsWhatEachHolds() = runTest {
        val app = app(
            pod("a", 1),
            pod("b", 2),
            pod("c", 3, PodInfo.Status.OFFLINE),
            pod("d", 4).copy(revokedAt = 9),
            pod("e", 5),
        )
        val c = MockBoxCommander()
        app.recordServerOrderAcks(mapOf("b" to 500L))
        val outcome = saver(app, c, deliveryScope = this).reorder(listOf("b", "a"))
        assertEquals(ServerOrderSaver.Outcome.Saved, outcome)
        advanceUntilIdle()
        // Offline and revoked servers aren't asked.
        assertEquals(setOf("a.u.flagship.services", "b.u.flagship.services", "e.u.flagship.services"), c.delivered.toSet())
        val at = c.sent.single().let { app.serverOrderIssuedAt.value }
        assertEquals(mapOf("a" to at, "b" to at, "e" to at), app.serverOrderAcks.value.filterKeys { it in setOf("a", "b", "e") })
    }

    @Test fun aServerThatCannotBeReached_keepsItsEarlierAck() = runTest {
        val app = app(pod("a", 1), pod("b", 2))
        val c = MockBoxCommander().apply { unreachable = setOf("b.u.flagship.services") }
        app.recordServerOrderAcks(mapOf("b" to 500L))
        saver(app, c, deliveryScope = this).reorder(listOf("b", "a"))
        advanceUntilIdle()
        assertEquals(listOf("a.u.flagship.services"), c.delivered)
        assertEquals(500L, app.serverOrderAcks.value["b"])
        assertEquals(app.serverOrderIssuedAt.value, app.serverOrderAcks.value["a"])
    }

    @Test fun aFailedOrLocalSave_isNeverDelivered() = runTest {
        val failing = app(pod("a", 1), pod("b", 2))
        val c1 = MockBoxCommander().apply { nextError = BoxCommandRefusal("http-500", 500) }
        saver(failing, c1, deliveryScope = this).reorder(listOf("b", "a"))
        val demo = app(pod("a", 1), pod("b", 2))
        val c2 = MockBoxCommander()
        saver(demo, c2, demo = true, deliveryScope = this).reorder(listOf("b", "a"))
        advanceUntilIdle()
        assertTrue(c1.delivered.isEmpty())
        assertTrue(c2.delivered.isEmpty())
    }
}
