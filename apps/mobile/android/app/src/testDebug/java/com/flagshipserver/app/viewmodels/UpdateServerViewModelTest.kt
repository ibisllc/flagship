// "Update this server" VM logic (Android, Q01 P32). Drives the VM against the mock box commander and the mock
// screens' release list, asserting the box-reported-commit gate, the target validation, the `server.update` command's
// payload (release, from, the manifest digest the box listed) and the refusals' sentences.

package com.flagshipserver.app.viewmodels

import com.flagshipserver.app.api.LastUpdate
import com.flagshipserver.app.api.MockScreensClient
import com.flagshipserver.app.api.MockSecretMailboxClient
import com.flagshipserver.app.core.BoxCommandRefusal
import com.flagshipserver.app.core.InMemoryPendingUpdateStore
import com.flagshipserver.app.core.MockBoxCommander
import com.flagshipserver.app.core.PendingUpdate
import com.flagshipserver.app.core.PendingUpdateStore
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class UpdateServerViewModelTest {
    private val server = "home.alice.flagship.services"
    // The mock screens' list: the box runs 9f2c1ab3, and lists 4b1e0c9d (the newest) and 1a2b3c4d.
    private val current = "9f2c1ab3de4567890abcdef1234567890abcdef1"
    private val target = "4b1e0c9d8f7a6b5c4d3e2f1a0b9c8d7e6f5a4b3c"
    private val unlisted = "1234567890abcdef1234567890abcdef12345678"

    private fun vm(
        commander: MockBoxCommander,
        currentCommit: String?,
        store: PendingUpdateStore = InMemoryPendingUpdateStore(),
        clock: () -> Long = { 1700L },
        serverFqdn: String = server,
    ) = UpdateServerViewModel(
        serverFqdn = serverFqdn,
        currentCommit = currentCommit,
        mailbox = MockSecretMailboxClient(),
        screens = MockScreensClient(),
        commander = commander.also { it.now = clock },
        now = clock,
        pendingStore = store,
    )

    // ── Gating ────────────────────────────────────────────────────────────────

    @Test
    fun cannotUpdateWithoutBoxReportedCommit() = runTest {
        val c = MockBoxCommander()
        val m = vm(c, currentCommit = null)
        assertFalse(m.canUpdate)
        assertNull(m.runningShort)
        assertFalse(m.update(target))
        assertTrue(m.phase.value is UpdateServerViewModel.Phase.Failed)
        assertTrue("must never sign without a box-reported from", c.sent.isEmpty())
    }

    @Test
    fun rejectsMalformedTargetWithoutSigning() = runTest {
        val c = MockBoxCommander()
        val m = vm(c, currentCommit = current)
        assertFalse(m.update("deadbeef"))
        assertTrue(m.phase.value is UpdateServerViewModel.Phase.Failed)
        assertTrue(c.sent.isEmpty())
    }

    @Test
    fun rejectsTargetEqualToCurrent() = runTest {
        val c = MockBoxCommander()
        val m = vm(c, currentCommit = current)
        assertFalse(m.canOrder(current))
        assertFalse(m.update(current))
        assertTrue(c.sent.isEmpty())
    }

    @Test
    fun aReleaseTheBoxDidNotListIsNotSigned() = runTest {
        val c = MockBoxCommander()
        val m = vm(c, currentCommit = current)
        assertFalse(m.update(unlisted))
        assertTrue(m.phase.value is UpdateServerViewModel.Phase.Failed)
        assertTrue(c.sent.isEmpty())
    }

    // ── Sign → deliver ───────────────────────────────────────────────────────

    @Test
    fun updateSignsAServerUpdateCommandNamingTheListedManifest() = runTest {
        val c = MockBoxCommander()
        val m = vm(c, currentCommit = current)
        assertTrue(m.update(target.uppercase())) // input normalizes
        assertEquals(UpdateServerViewModel.Phase.Done, m.phase.value)
        assertEquals(1, c.sent.size)
        val sent = c.sent[0]
        assertEquals("server.update", sent.op)
        assertEquals(server, sent.serverDomain)
        assertEquals(com.flagshipserver.app.core.BoxCommandDelivery.BOX_THEN_LANE, sent.delivery)
        assertEquals(JsonPrimitive(target), sent.payload["release"])
        assertEquals("from is the BOX-reported truth", JsonPrimitive(current), sent.payload["from"])
        assertEquals(JsonPrimitive("4b".repeat(32)), sent.payload["endorsementDigest"])
    }

    @Test
    fun aDeviceWithoutThePermissionSignsNothing() = runTest {
        val c = MockBoxCommander().apply { allowed = false }
        val m = vm(c, currentCommit = current)
        assertFalse(m.update(target))
        val f = m.phase.value as UpdateServerViewModel.Phase.Failed
        assertEquals(BoxCommandRefusal("permission-denied").sentence, f.message)
        assertTrue(c.sent.isEmpty())
    }

    @Test
    fun aRefusalFromTheBoxSurfacesAsItsSentence() = runTest {
        val c = MockBoxCommander().apply { nextError = BoxCommandRefusal("auth-state-stale", 409) }
        val m = vm(c, currentCommit = current)
        assertFalse(m.update(target))
        val f = m.phase.value as UpdateServerViewModel.Phase.Failed
        assertEquals(BoxCommandRefusal("auth-state-stale").sentence, f.message)
    }

    // ── Display helpers ──────────────────────────────────────────────────────

    @Test
    fun runningShortAndTargetProblemCopy() {
        val m = vm(MockBoxCommander(), currentCommit = current)
        assertEquals("9f2c1ab3", m.runningShort)
        assertNull(m.targetProblem(""))
        assertTrue(m.targetProblem("nothex") != null)
        assertTrue(m.targetProblem(current) != null)
        assertNull(m.targetProblem(target))
        assertTrue(m.canOrder(" $target "))
    }

    // ── Pending order (remembered until the box reports) ─────────────────────

    private val minute = 60_000L
    private val t0 = 1_760_000_000_000L

    @Test
    fun successStoresPendingWithTagAndFromCommit() = runTest {
        val store = InMemoryPendingUpdateStore()
        val m = vm(MockBoxCommander(), currentCommit = current, store = store, clock = { t0 })
        assertNull(m.pending.value)
        assertTrue(m.update(target, "v1.2.0"))
        val p = store.get(server)!!
        assertEquals(PendingUpdate(target, "v1.2.0", current, t0), p)
        assertEquals(p, m.pending.value)
        assertEquals("v1.2.0", p.label)
        // A fresh VM (sheet closed, page reopened) still knows.
        assertEquals(p, vm(MockBoxCommander(), currentCommit = current, store = store).pending.value)
    }

    @Test
    fun failureStoresNothing() = runTest {
        val store = InMemoryPendingUpdateStore()
        val mb = MockBoxCommander().apply { nextError = BoxCommandRefusal("http-500", 500) }
        val m = vm(mb, currentCommit = current, store = store)
        assertFalse(m.update(target))
        assertNull(store.get(server))
        assertNull(m.pending.value)
        assertFalse(vm(mb, currentCommit = current, store = store).update(current))
        assertNull(store.get(server))
    }

    @Test
    fun labelFallsBackToShortCommit() {
        assertEquals("4b1e0c9d", PendingUpdate(target, null, current, t0).label)
        assertEquals("4b1e0c9d", PendingUpdate(target, " ", current, t0).label)
    }

    @Test
    fun clearedWhenBoxRunsTheTarget() = runTest {
        val store = InMemoryPendingUpdateStore()
        vm(MockBoxCommander(), currentCommit = current, store = store, clock = { t0 }).update(target)
        val stillOld = vm(MockBoxCommander(), currentCommit = current, store = store)
        assertFalse(stillOld.reconcile(current, null))
        assertTrue(stillOld.pending.value != null)
        val moved = vm(MockBoxCommander(), currentCommit = target, store = store)
        assertTrue(moved.reconcile(target.uppercase(), null))
        assertNull(moved.pending.value)
        assertNull(store.get(server))
    }

    @Test
    fun clearedByEachMatchingNewerOutcome() = runTest {
        for (outcome in listOf("applied", "rolled-back", "refused")) {
            val store = InMemoryPendingUpdateStore()
            val m = vm(MockBoxCommander(), currentCommit = current, store = store, clock = { t0 })
            m.update(target)
            val last = LastUpdate(outcome = outcome, at = t0 + minute, targetCommit = target, previousCommit = current)
            assertTrue(outcome, m.reconcile(current, last))
            assertNull(outcome, store.get(server))
        }
    }

    @Test
    fun notClearedByAnOlderOrDifferentOutcome() = runTest {
        val store = InMemoryPendingUpdateStore()
        val m = vm(MockBoxCommander(), currentCommit = current, store = store, clock = { t0 })
        m.update(target)
        // The verdict on a previous order for the same commit.
        assertFalse(m.reconcile(current, LastUpdate("refused", at = t0 - 1, targetCommit = target)))
        // A newer verdict for a different commit.
        assertFalse(m.reconcile(current, LastUpdate("applied", at = t0 + minute, targetCommit = "c".repeat(40))))
        // A refusal names no target, so only one recorded before the order is ignored.
        assertFalse(m.reconcile(current, LastUpdate("refused", at = t0 - minute)))
        assertTrue(m.pending.value != null)
        assertTrue(store.get(server) != null)
    }

    @Test
    fun staleAfterThirtyMinutes() {
        val p = PendingUpdate(target, null, current, t0)
        assertFalse(p.isStale(t0 + 29 * minute))
        assertTrue(p.isStale(t0 + 30 * minute))
        assertTrue(p.sentLine(t0 + 5 * minute).startsWith("Update to 4b1e0c9d sent 5m ago."))
    }

    @Test
    fun sendAgainReordersTheSameTarget() = runTest {
        val store = InMemoryPendingUpdateStore()
        var clock = t0
        val mb = MockBoxCommander().apply { now = { clock } }
        val m = vm(mb, currentCommit = current, store = store, clock = { clock })
        m.update(target, "v1.2.0")
        clock = t0 + 31 * minute
        assertTrue(m.sendAgain())
        assertEquals(2, mb.sent.size)
        assertEquals(JsonPrimitive(target), mb.sent[1].payload["release"])
        assertEquals(JsonPrimitive(current), mb.sent[1].payload["from"])
        assertEquals(PendingUpdate(target, "v1.2.0", current, clock), store.get(server))
        assertFalse(store.get(server)!!.isStale(clock))
    }

    @Test
    fun forgetClearsThePendingOrder() = runTest {
        val store = InMemoryPendingUpdateStore()
        val m = vm(MockBoxCommander(), currentCommit = current, store = store)
        m.update(target)
        m.forget()
        assertNull(m.pending.value)
        assertNull(store.get(server))
        assertEquals(UpdateServerViewModel.Phase.Idle, m.phase.value)
        assertFalse(m.sendAgain())
    }

    @Test
    fun pendingIsPerServer() = runTest {
        val store = InMemoryPendingUpdateStore()
        val other = "work.alice.flagship.services"
        vm(MockBoxCommander(), currentCommit = current, store = store).update(target)
        assertNull(store.get(other))
        val otherVm = vm(MockBoxCommander(), currentCommit = current, store = store, serverFqdn = other)
        assertNull(otherVm.pending.value)
        otherVm.update(target)
        otherVm.forget()
        assertTrue(store.get(server) != null)
    }
}
