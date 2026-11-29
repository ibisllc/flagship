// The owner's opt-in for strangers (docs/overlay-network.md §10) against the shared vectors, and the
// server page's view model against a fake box.

package com.flagshipserver.app.core.overlay

import com.flagshipserver.app.api.ScreensClient
import com.flagshipserver.app.api.ScreensError
import com.flagshipserver.app.core.HexUtil
import com.flagshipserver.app.viewmodels.OverlayStrangerViewModel
import com.google.crypto.tink.subtle.Ed25519Sign
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.boolean
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.long
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.File

class OverlayStrangerTest {
    private fun punch(): JsonObject {
        val rel = "packages/protocol/test-vectors/overlay/punch.json"
        var dir: File? = File(System.getProperty("user.dir") ?: ".").absoluteFile
        repeat(14) {
            val f = File(dir ?: return@repeat, rel)
            if (f.isFile) return Json.parseToJsonElement(f.readText()).jsonObject
            dir = dir?.parentFile
        }
        fail("could not locate $rel")
        error("unreachable")
    }

    private val seed = ByteArray(32) { 0x55 }

    @Test fun ordersMatchTheVectors() {
        for (e in punch()["strangerOrder"]!!.jsonObject["orders"]!!.jsonArray) {
            val o = e.jsonObject["order"]!!.jsonObject
            val order = OverlayStranger.Order(o["serverDomain"]!!.jsonPrimitive.content, o["enabled"]!!.jsonPrimitive.boolean, o["issuedAt"]!!.jsonPrimitive.long)
            assertEquals(e.jsonObject["canonical"]!!.jsonPrimitive.content, String(OverlayStranger.canonical(order), Charsets.UTF_8))
            assertEquals(e.jsonObject["signatureHex"]!!.jsonPrimitive.content, OverlayStranger.sign(order, Ed25519Sign(seed)))
        }
    }

    private class FakeBox(var view: OverlayStranger.View = OverlayStranger.View(false)) : ScreensClient by com.flagshipserver.app.api.MockScreensClient(simulatedLatencyMs = 0) {
        var sent: OverlayStranger.SignedOrder? = null
        var missing = false
        override suspend fun strangerDirect(): OverlayStranger.View {
            if (missing) throw ScreensError.Http(404, "")
            return view
        }
        override suspend fun setStrangerDirect(signed: OverlayStranger.SignedOrder): OverlayStranger.Change {
            sent = signed
            view = OverlayStranger.View(signed.order.enabled, signed.order.issuedAt)
            return OverlayStranger.Change(true, if (signed.order.enabled) "on" else "off", view)
        }
    }

    @Test fun anAdminDeviceSignsAndSends() = runBlocking {
        val box = FakeBox()
        var reason: String? = null
        val vm = OverlayStrangerViewModel("Home.Alice.flagship.services", box, canManage = true, signer = { r -> reason = r; Ed25519Sign(seed) }, now = { 1_800_000_000_000 })
        vm.load()
        assertFalse(vm.isOn)
        assertTrue(vm.set(true))
        assertTrue(vm.isOn)
        val sent = box.sent!!
        assertEquals(OverlayStranger.Order("home.alice.flagship.services", true, 1_800_000_000_000), sent.order)
        assertEquals(OverlayStranger.sign(sent.order, Ed25519Sign(seed)), sent.signatureHex)
        assertNotNull(reason)
        assertNull(vm.state.value.error)
    }

    @Test fun otherDevicesOnlySee_andOldBoxesHideIt() = runBlocking {
        val box = FakeBox(OverlayStranger.View(true, 1))
        val vm = OverlayStrangerViewModel("home.alice.flagship.services", box, canManage = false, signer = { error("must not sign") })
        vm.load()
        assertTrue(vm.isOn)
        assertFalse(vm.set(false))
        assertNull(box.sent)
        val old = FakeBox().apply { missing = true }
        val hidden = OverlayStrangerViewModel("home.alice.flagship.services", old, canManage = true)
        hidden.load()
        assertFalse(hidden.state.value.supported)
    }

    @Test fun aCancelledBiometricChangesNothing() = runBlocking {
        val box = FakeBox()
        val vm = OverlayStrangerViewModel("home.alice.flagship.services", box, canManage = true, signer = { throw com.flagshipserver.app.keystore.BiometricCancelled() })
        vm.load()
        assertFalse(vm.set(true))
        assertNull(box.sent)
        assertNotNull(vm.state.value.error)
    }
}
