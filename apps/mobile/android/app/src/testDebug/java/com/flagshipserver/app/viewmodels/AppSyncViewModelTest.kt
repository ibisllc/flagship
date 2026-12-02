// "Keep this app's data on every server" (docs/app-sync-and-failover.md §2, §3, §7):
// one signed switch, naming no server, goes to every server that has the app,
// and each server's part or refusal lands on its own row.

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
import org.junit.Assert.assertNotEquals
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

    private class Box(var status: AppSyncStatus?, var refuse: Throwable? = null, val answer: ((AppSyncOrderRequest) -> AppSyncStatus)? = null) :
        ScreensClient by MockScreensClient(simulatedLatencyMs = 0) {
        val orders = mutableListOf<AppSyncOrderRequest>()
        override suspend fun appSyncStatus(serviceId: String): AppSyncStatus? = status
        override suspend fun appSyncOrder(req: AppSyncOrderRequest): AppSyncStatus {
            orders += req
            refuse?.let { throw it }
            return (answer?.invoke(req) ?: AppSyncStatus(
                serviceId = req.order.serviceId, on = req.order.enabled, source = "owner",
                orderIssuedAt = req.order.issuedAt, role = if (req.order.enabled) "cloning" else "off",
            )).also { status = it }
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

    @Test fun turningOnSignsOneOrderAndSendsItToEveryServerWithTheApp() = runTest {
        val boxes = listOf(Box(null), Box(null), Box(null))
        val reasons = mutableListOf<String>()
        val vm = vm(linkedMapOf(home to boxes[0], cabin to boxes[1], vps to boxes[2]), reasons)
        vm.load()
        assertFalse(vm.isOn(syncRequested = false))
        assertTrue(vm.setOn(true))
        assertEquals(1, reasons.size)
        for (box in boxes) {
            val req = box.orders.single()
            assertTrue(req.order.enabled)
            val canonical = AppSync.canonicalBytes(AppSync.Order(serviceId, true, req.order.issuedAt))
            assertEquals("flagship/app-sync/v1|harry--notes|on|1764633600000", String(canonical, Charsets.UTF_8))
            Ed25519Verify(pub).verify(HexUtil.decode(req.signature)!!, canonical)
        }
        assertEquals(1, boxes.map { it.orders.single() }.toSet().size)
        assertTrue(vm.rows.value.all { it.sent == Sent.Ok })
        assertTrue(vm.isOn(syncRequested = false))
        assertFalse(vm.turnedOnByApp(syncRequested = false))
    }

    @Test fun aHeldBackSwitchReadsOnWithTheReasonInTheOwnersWords() = runTest {
        val held = { req: AppSyncOrderRequest ->
            AppSyncStatus(serviceId, on = false, source = "owner", orderIssuedAt = req.order.issuedAt,
                blocked = "Live sync is part of Pro (one app) and Pro Max (every app).")
        }
        val vm = vm(linkedMapOf(home to Box(null, answer = held), cabin to Box(null, answer = held)))
        vm.load()
        assertTrue(vm.setOn(true))
        assertTrue(vm.isOn(syncRequested = false))
        assertNotEquals(null, vm.blocked)
        assertNull(vm.message.value)
        assertEquals("This server says something new.", AppSyncViewModel.blockedText("This server says something new."))
    }

    @Test fun eachServersRefusalIsShownOnItsRow() = runTest {
        val stale = ScreensError.Http(403, """{"error":"the order is stale: sign it again"}""")
        val vm = vm(linkedMapOf(home to Box(null, stale), cabin to Box(null)))
        vm.load()
        assertFalse(vm.setOn(true))
        val rows = vm.rows.value
        assertEquals(Sent.Failed("the order is stale: sign it again"), rows.first { it.pod == home }.sent)
        assertEquals(Sent.Ok, rows.first { it.pod == cabin }.sent)
        assertTrue(vm.message.value != null)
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
        assertFalse(vm.setOn(true))
        assertTrue(vm.message.value != null)
    }

    @Test fun theAppsDefinitionTurnsItOnUntilTheOwnerSetsIt() = runTest {
        val fromApp = AppSyncStatus(serviceId, on = true, source = "app", role = "primary")
        val a = Box(fromApp)
        val b = Box(fromApp.copy(role = "standby", cloned = true))
        val vm = vm(linkedMapOf(home to a, cabin to b))
        vm.load()
        assertTrue(vm.isOn(syncRequested = true))
        assertTrue(vm.turnedOnByApp(syncRequested = true))
        assertTrue(vm.setOn(false))
        assertFalse(a.orders.single().order.enabled)
        assertFalse(vm.isOn(syncRequested = true))
        assertFalse(vm.turnedOnByApp(syncRequested = true))
    }

    @Test fun beforeAnyAnswerTheDefinitionDecides() {
        val vm = vm(linkedMapOf(home to Box(null)))
        assertTrue(vm.isOn(syncRequested = true))
        assertTrue(vm.turnedOnByApp(syncRequested = true))
        assertFalse(vm.isOn(syncRequested = false))
    }

    @Test fun rolesReadAsWords() {
        val off = AppSyncViewModel.roleText(null)
        assertEquals(off, AppSyncViewModel.roleText(AppSyncStatus(serviceId, on = false, role = "primary")))
        assertNotEquals(off, AppSyncViewModel.roleText(AppSyncStatus(serviceId, on = true, role = "primary")))
        assertEquals(
            AppSyncViewModel.roleText(AppSyncStatus(serviceId, on = true, role = "cloning")),
            AppSyncViewModel.roleText(AppSyncStatus(serviceId, on = true, role = "standby", cloned = false)),
        )
        assertNotEquals(
            AppSyncViewModel.roleText(AppSyncStatus(serviceId, on = true, role = "standby", cloned = true)),
            AppSyncViewModel.roleText(AppSyncStatus(serviceId, on = true, role = "standby", cloned = false)),
        )
    }
}
