// "Keep running if a server goes down" (docs/app-sync-and-failover.md §3, §7):
// one signed order goes to every server it names, preferred primary first, and
// each server's answer or refusal lands on its own row.

package com.flagshipserver.app.viewmodels

import com.flagshipserver.app.api.AppSyncOrderRequest
import com.flagshipserver.app.api.AppSyncStatus
import com.flagshipserver.app.api.MockScreensClient
import com.flagshipserver.app.api.ScreensClient
import com.flagshipserver.app.api.ScreensError
import com.flagshipserver.app.core.AppSync
import com.flagshipserver.app.core.HexUtil
import com.flagshipserver.app.core.PodInfo
import com.flagshipserver.app.viewmodels.AppSyncViewModel.Seen
import com.flagshipserver.app.viewmodels.AppSyncViewModel.Sent
import com.google.crypto.tink.subtle.Ed25519Sign
import com.google.crypto.tink.subtle.Ed25519Verify
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class AppSyncViewModelTest {

    private val serviceId = "harry--notes"
    private fun pod(id: String) = PodInfo(podId = id, name = id, fqdn = "$id.harry.flagship.services", status = PodInfo.Status.ONLINE)
    private val home = pod("home")
    private val cabin = pod("cabin")
    private val vps = pod("vps")

    private val seed = ByteArray(32) { 5 }
    private val pub = Ed25519Sign.KeyPair.newKeyPairFromSeed(seed).publicKey

    private class Box(var status: AppSyncStatus?, var refuse: Throwable? = null) :
        ScreensClient by MockScreensClient(simulatedLatencyMs = 0) {
        val orders = mutableListOf<AppSyncOrderRequest>()
        override suspend fun appSyncStatus(serviceId: String): AppSyncStatus? = status
        override suspend fun appSyncOrder(req: AppSyncOrderRequest): AppSyncStatus {
            orders += req
            refuse?.let { throw it }
            return AppSyncStatus(
                serviceId = req.order.serviceId, enabled = req.order.enabled, servers = req.order.servers,
                orderIssuedAt = req.order.issuedAt, role = "cloning",
            ).also { status = it }
        }
    }

    private fun vm(boxes: Map<PodInfo, Box?>, reasons: MutableList<String> = mutableListOf()) = AppSyncViewModel(
        serviceId = serviceId,
        appName = "Notes",
        installed = { boxes.keys.toList() },
        clientFor = { boxes[it] },
        signer = { r -> reasons += r; Ed25519Sign(seed) },
        now = { 1_764_633_600_000 },
    )

    @Test fun turningOnSignsOneOrderAndSendsItToEveryNamedServer() = runTest {
        val a = Box(null)
        val b = Box(null)
        val c = Box(null)
        val reasons = mutableListOf<String>()
        val vm = vm(linkedMapOf(home to a, cabin to b, vps to c), reasons)
        vm.load()
        assertFalse(vm.enabled)
        vm.startEditing()
        vm.toggle(vps.fqdn)
        vm.makePreferred(cabin.fqdn)
        assertEquals(listOf(cabin.fqdn, home.fqdn), vm.draft.value)
        assertTrue(vm.turnOn())
        assertEquals(1, reasons.size)
        assertTrue(c.orders.isEmpty())
        for (box in listOf(a, b)) {
            val req = box.orders.single()
            assertEquals(listOf(cabin.fqdn, home.fqdn), req.order.servers)
            assertTrue(req.order.enabled)
            val canonical = AppSync.canonicalBytes(AppSync.Order(serviceId, true, req.order.servers, req.order.issuedAt))
            assertEquals(
                "flagship/app-sync/v1|harry--notes|on|cabin.harry.flagship.services,home.harry.flagship.services|1764633600000",
                String(canonical, Charsets.UTF_8),
            )
            Ed25519Verify(pub).verify(HexUtil.decode(req.signature)!!, canonical)
        }
        assertEquals(a.orders.single(), b.orders.single())
        assertTrue(vm.rows.value.filter { it.pod != vps }.all { it.sent == Sent.Ok })
        assertTrue(vm.enabled)
        assertFalse(vm.editing.value)
    }

    @Test fun eachServersRefusalIsShownOnItsRow() = runTest {
        val plan = ScreensError.Http(402, """{"error":"Live sync is part of Pro (one app) and Pro Max (every app).","code":"sync-plan"}""")
        val ownDb = ScreensError.Http(409, """{"error":"x","code":"sync-needs-own-database"}""")
        val vm = vm(linkedMapOf(home to Box(null, plan), cabin to Box(null, ownDb)))
        vm.load()
        vm.startEditing()
        assertFalse(vm.turnOn())
        val rows = vm.rows.value
        assertEquals(Sent.Failed(AppSyncViewModel.PLAN), rows.first { it.pod == home }.sent)
        assertTrue((rows.first { it.pod == cabin }.sent as Sent.Failed).reason.isNotEmpty())
        assertTrue(vm.editing.value)
    }

    @Test fun anOlderServerIsUnknownAndAMissingSessionIsReported() = runTest {
        val old = object : ScreensClient by MockScreensClient(simulatedLatencyMs = 0) {}
        val vm = AppSyncViewModel(
            serviceId = serviceId, appName = "Notes",
            installed = { listOf(home, cabin) },
            clientFor = { if (it == home) old else null },
            signer = { Ed25519Sign(seed) },
            now = { 1 },
        )
        vm.load()
        assertTrue(vm.rows.value.all { it.seen is Seen.Unknown })
        vm.startEditing()
        assertFalse(vm.turnOn())
        assertTrue(vm.message.value != null)
    }

    @Test fun turningOffNamesTheHeldOrdersServers() = runTest {
        val held = AppSyncStatus(serviceId, enabled = true, servers = listOf(home.fqdn, cabin.fqdn), orderIssuedAt = 5, role = "primary")
        val a = Box(held)
        val b = Box(held.copy(role = "standby", cloned = true))
        val vm = vm(linkedMapOf(home to a, cabin to b))
        vm.load()
        assertTrue(vm.enabled)
        assertEquals("primary", vm.heldOrder?.role)
        assertTrue(vm.turnOff())
        assertFalse(a.orders.single().order.enabled)
        assertEquals(listOf(home.fqdn, cabin.fqdn), b.orders.single().order.servers)
    }

    @Test fun rolesReadAsWords() {
        assertNull(AppSyncViewModel.roleText(null))
        assertNull(AppSyncViewModel.roleText(AppSyncStatus(serviceId, enabled = false, role = "primary")))
        assertEquals(
            AppSyncViewModel.roleText(AppSyncStatus(serviceId, enabled = true, role = "cloning")),
            AppSyncViewModel.roleText(AppSyncStatus(serviceId, enabled = true, role = "standby", cloned = false)),
        )
    }
}
