package com.flagshipserver.app.viewmodels

import com.flagshipserver.app.api.DebugAccessView
import com.flagshipserver.app.api.MockScreensClient
import com.flagshipserver.app.core.BoxCommandDelivery
import com.flagshipserver.app.core.BoxCommandRefusal
import com.flagshipserver.app.core.DebugAccess
import com.flagshipserver.app.core.MockBoxCommander
import com.flagshipserver.app.core.attach
import com.flagshipserver.app.keystore.BiometricAuthority
import com.flagshipserver.app.keystore.BiometricCancelled
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.JsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** Debug access as `debug.grant` / `debug.revoke` commands (Q01 P32), against a mock box that applies them. */
class DebugAccessViewModelTest {
    private val server = "home.bright-maple.flagship.services"
    private val key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINBKsjJ0K7SrOhNovUYV5ObQIkq3GgFrr4UgozLJd4c3"
    private val t0 = 1_760_000_000_000L

    private fun world(): Pair<MockBoxCommander, MockScreensClient> {
        val screens = MockScreensClient(simulatedLatencyMs = 0)
        val c = MockBoxCommander().also { it.attach(screens, clock = { t0 }) }
        return c to screens
    }

    private fun vm(c: MockBoxCommander, admin: Boolean = true, confirm: suspend (String) -> Unit = {}) = DebugAccessViewModel(
        serverDomain = server, commander = c, initial = DebugAccessView(on = false),
        canManage = { admin }, confirmGrant = confirm, now = { t0 },
    )

    @Test fun everyGrantAsksForItsOwnBiometricEvenInAnUnlockedSession() = runTest {
        var prompts = 0
        val auth = BiometricAuthority.forTest { _, _ -> prompts++ }
        auth.markFresh()
        val (c, _) = world()
        val m = vm(c, confirm = { auth.confirmNow("Authorize Flagship", it) })
        m.turnOn(key, DebugAccess.Duration.DAY)
        assertEquals(1, prompts)
        m.turnOn(key, DebugAccess.Duration.WEEK)
        assertEquals(2, prompts)
        m.turnOff()
        assertEquals("turning off never asks for a biometric of its own", 2, prompts)
        assertEquals(3, c.sent.size)
    }

    @Test fun noBoundPromptMeansNoGrant() = runTest {
        BiometricAuthority.set(null)
        val (c, _) = world()
        val m = DebugAccessViewModel(server, c, null, canManage = { true }, now = { t0 })
        assertFalse(m.turnOn(key, DebugAccess.Duration.DAY))
        assertEquals("Open Flagship to confirm this.", m.state.value.error)
        assertTrue(c.sent.isEmpty())
    }

    @Test fun turnsOnWithADebugGrantCommandForThePastedKey() = runTest {
        val (c, _) = world()
        val m = vm(c)
        assertTrue(m.turnOn("$key harry@laptop", DebugAccess.Duration.HOUR))
        val sent = c.sent.single()
        assertEquals("debug.grant", sent.op)
        assertEquals(server, sent.serverDomain)
        assertEquals(BoxCommandDelivery.BOX, sent.delivery)
        assertEquals(JsonPrimitive(key), sent.payload["sshPublicKey"])
        assertEquals(JsonPrimitive(t0 + DebugAccess.HOUR_MS), sent.payload["endsAt"])
        assertTrue(m.state.value.view!!.on)
        assertEquals(DebugAccess.fingerprint(key), m.state.value.view!!.keyFingerprint)
        assertTrue(m.isOn(t0 + 1))
        assertEquals("Debug access is on.", m.state.value.notice)
    }

    @Test fun renewsWhenAlreadyOn() = runTest {
        val (c, _) = world()
        val m = vm(c)
        m.turnOn(key, DebugAccess.Duration.DAY)
        assertTrue(m.turnOn(key, DebugAccess.Duration.WEEK))
        assertEquals("Debug access renewed.", m.state.value.notice)
        assertEquals(t0 + DebugAccess.MAX_MS, m.state.value.view!!.expiresAt)
    }

    @Test fun turnsOffWithARevokeCommand() = runTest {
        val (c, _) = world()
        val m = vm(c)
        m.turnOn(key, DebugAccess.Duration.DAY)
        assertTrue(m.turnOff())
        val sent = c.sent.last()
        assertEquals("debug.revoke", sent.op)
        assertTrue(((sent.payload["grantId"] as JsonPrimitive).content).matches(Regex("^[0-9a-f]{32}$")))
        assertFalse(m.state.value.view!!.on)
        assertFalse(m.isOn())
    }

    @Test fun aNonAdminDeviceCantChangeIt() = runTest {
        val (c, _) = world()
        val m = vm(c, admin = false)
        assertFalse(m.canChange)
        assertFalse(m.turnOn(key, DebugAccess.Duration.DAY))
        assertEquals(DebugAccess.ADMIN_ONLY, m.state.value.error)
        assertFalse(m.turnOff())
        assertTrue(c.sent.isEmpty())
    }

    @Test fun refusesAMissingOrBadKeyBeforeSigning() = runTest {
        var asked = false
        val (c, _) = world()
        val m = vm(c, confirm = { asked = true })
        assertFalse(m.turnOn(" ", DebugAccess.Duration.DAY))
        assertEquals("Debug access needs an SSH public key.", m.state.value.error)
        assertFalse(m.turnOn("not a key", DebugAccess.Duration.DAY))
        assertEquals("That isn't an SSH public key this server can use.", m.state.value.error)
        assertFalse(asked)
    }

    @Test fun showsTheBoxsOwnSentence() = runTest {
        val (c, _) = world()
        c.nextError = BoxCommandRefusal("debug-refused", 422, "This server takes debug access only from an admin device of this account.")
        val m = DebugAccessViewModel(server, c, null, canManage = { true }, confirmGrant = {}, now = { t0 })
        assertFalse(m.turnOn(key, DebugAccess.Duration.DAY))
        assertEquals("This server takes debug access only from an admin device of this account.", m.state.value.error)
        assertNull(m.state.value.view)
    }

    @Test fun aCancelledPromptChangesNothing() = runTest {
        val (c, _) = world()
        val m = vm(c, confirm = { throw BiometricCancelled() })
        assertFalse(m.turnOn(key, DebugAccess.Duration.DAY))
        assertEquals("Debug access not changed: you didn't confirm it.", m.state.value.error)
        assertTrue(c.sent.isEmpty())
    }

    @Test fun serverDetailCarriesTheState() = runTest {
        val (c, screens) = world()
        vm(c).turnOn(key, DebugAccess.Duration.DAY)
        val detail = screens.serverDetail()
        assertTrue(detail.debugAccess!!.on)
        assertEquals(t0 + DebugAccess.DEFAULT_MS, detail.debugAccess!!.expiresAt)
    }
}
