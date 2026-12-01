// Mirror of FlagshipMobileTests/RecoveryStatusAndAddProfileTests.swift: Home reads the recovery record once per
// session, and adding a profile from Settings keeps the signed-in one.

package com.flagshipserver.app.core

import com.flagshipserver.app.api.DeviceCapabilityBlock
import com.flagshipserver.app.api.FlagshipServerClient
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.test.runTest
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.lang.reflect.Proxy

class RecoveryStatusAndAddProfileTest {

    private val state = RecoveryRecordState(credentialId = "aabb", wrappedUmkHash = "cc", passkeyRequired = true)

    /** Answers recoveryRecordState from [answer] (a value, null, or a Throwable to throw) and counts the calls. */
    private class FakeServer(var answer: Any?) {
        var calls = 0
        val client: FlagshipServerClient = Proxy.newProxyInstance(
            FlagshipServerClient::class.java.classLoader,
            arrayOf(FlagshipServerClient::class.java),
        ) { _, method, _ ->
            if (method.name != "recoveryRecordState") throw UnsupportedOperationException(method.name)
            calls += 1
            when (val a = answer) {
                is Throwable -> throw a
                else -> a
            }
        } as FlagshipServerClient
    }

    @After fun tearDown() = RecoveryStatusCache.clear()

    @Test fun readsOncePerSession_evenWhenAskedTogether() = runTest {
        val server = FakeServer(state)
        val reads = (1..3).map { async { RecoveryStatusCache.state(if (it == 2) "Alice" else "alice", server.client) } }.awaitAll()
        assertEquals(listOf(state, state, state), reads)
        assertEquals(state, RecoveryStatusCache.state("alice", server.client))
        assertEquals(1, server.calls)
        assertEquals(state, RecoveryStatusCache.known("alice"))
    }

    @Test fun noRecordIsKeptToo() = runTest {
        val server = FakeServer(null)
        assertNull(RecoveryStatusCache.state("bob", server.client))
        assertNull(RecoveryStatusCache.state("bob", server.client))
        assertEquals(1, server.calls)
        assertTrue(RecoveryStatusCache.hasRead("bob"))
        assertNull(RecoveryStatusCache.known("bob"))
    }

    @Test fun aFailedReadIsNotKept_andInvalidateReadsAgain() = runTest {
        val server = FakeServer(IllegalStateException("offline"))
        try {
            RecoveryStatusCache.state("carol", server.client)
            fail("expected the failure")
        } catch (_: IllegalStateException) {}
        assertFalse(RecoveryStatusCache.hasRead("carol"))
        server.answer = state
        assertEquals(state, RecoveryStatusCache.state("carol", server.client))
        RecoveryStatusCache.invalidate("carol")
        assertEquals(state, RecoveryStatusCache.state("carol", server.client))
        assertEquals(3, server.calls)
    }

    @Test fun signOutForgetsIt() = runTest {
        val server = FakeServer(state)
        RecoveryStatusCache.state("dave", server.client)
        val app = AppState()
        app.completeOnboarding("dave", emptyList())
        app.signOut()
        assertFalse(RecoveryStatusCache.hasRead("dave"))
    }

    @Test fun addingAProfile_keepsTheSignedInOne_andMakesTheNewOneActive() {
        val app = AppState()
        app.completeOnboarding("harry", listOf(PodInfo(podId = "a", name = "A", fqdn = "a.harry.flagship.services")))
        val capability = DeviceCapabilityBlock(
            deviceId = "11111111111111111111111111111111", devicePubKey = "22".repeat(32), scopes = emptyList(),
            grantId = "g", expiresAt = 0, signature = "33".repeat(64),
        )
        app.setDeviceCapability(capability)
        // The add flow (Settings → Profiles → Add a profile) signs in to another account while harry is signed in.
        app.completeOnboarding("jay-family", emptyList())
        assertEquals(listOf("harry", "jay-family"), app.profiles.value.map { it.cloudName })
        assertEquals("jay-family", app.activeCloudName.value)
        assertEquals("jay-family", app.currentUser.value)
        assertTrue(app.isPaired.value)
        assertNull(app.deviceCapability.value)
        assertNotEquals(capability.deviceId, app.activeProfile?.deviceId)
        assertTrue(app.pods.value.isEmpty())
        app.setActiveProfile("harry")
        assertEquals("harry", app.currentUser.value)
    }
}
