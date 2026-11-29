package com.flagshipserver.app.calls

import android.content.Context
import android.telecom.TelecomManager
import androidx.test.core.app.ApplicationProvider
import com.flagshipserver.app.AppRuntime
import com.flagshipserver.app.api.MockVoiciClient
import com.flagshipserver.app.api.VoiciAccountKeys
import com.flagshipserver.app.api.VoiciDeviceSigner
import com.flagshipserver.app.core.AccountReadTokens
import com.flagshipserver.app.core.AppState
import com.flagshipserver.app.core.voici.MemoryVoiciVaultStore
import com.flagshipserver.app.core.voici.VoiciCalls
import com.flagshipserver.app.core.voici.VoiciCenter
import com.flagshipserver.app.core.voici.VoiciKeyring
import com.flagshipserver.app.core.voici.VoiciVault
import com.flagshipserver.app.push.PushMessageHandler
import com.flagshipserver.app.push.VoiciCallPush
import kotlinx.serialization.json.JsonObject
import okhttp3.Interceptor
import okhttp3.OkHttpClient
import okhttp3.Request
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import java.io.IOException
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

/**
 * A call push reaching a process with no Activity (the app was killed): the push alone builds the call path, rings
 * through Telecom, and with "Answer calls while Flagship is locked" on joins the room with the call key. Without the
 * key it waits for the unlock, as before.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33])
class ColdCallPushTest {
    private object Locked : VoiciKeyring {
        override fun username(): String? = null
        override fun umk(): ByteArray? = null
        override fun holdsSensitiveKey(account: VoiciAccountKeys) = false
        override fun sensitiveNeedsPrompt() = true
        override suspend fun sensitiveSeed(reason: String): Pair<ByteArray, String> = throw IllegalStateException()
        override fun device(): VoiciDeviceSigner? = null
        override suspend fun confirm(reason: String) {}
        override fun displayName() = ""
    }

    private class ColdParts(private val vault: VoiciCallKeyVault, private val routable: Boolean = true) : AppRuntime.Parts {
        override fun canRouteLockedCall() = routable
        var centers = 0
        var routes = 0
        override fun attach(app: Context) {}
        override fun okHttp() = OkHttpClient()
        override fun newAppState(app: Context) = AppState()
        override fun newVoiciCenter(app: Context, appState: AppState, okHttp: OkHttpClient): VoiciCenter {
            centers++
            return VoiciCenter(MockVoiciClient(), Locked, VoiciVault(MemoryVoiciVaultStore()), { listOf("ca") }, callKeyVault = vault)
        }
        override fun newReadTokens(appState: AppState, okHttp: OkHttpClient) = AccountReadTokens(
            transport = com.flagshipserver.app.core.OkHttpJsonTransport(okHttp),
            store = object : com.flagshipserver.app.core.ReadTokenStore {
                override fun get(username: String): com.flagshipserver.app.core.AccountReadTokenResponse? = null
                override fun put(username: String, token: com.flagshipserver.app.core.AccountReadTokenResponse) {}
                override fun remove(username: String) {}
                override fun clear() {}
            },
            signers = { emptyList() },
            isDemo = { false },
        )
        override fun routeInstalled() = routes > 0
        override fun installRoute(app: Context, appState: AppState, okHttp: OkHttpClient) { routes++ }
    }

    private val ctx: Context get() = ApplicationProvider.getApplicationContext()
    private val callId = "ab".repeat(16)
    private val device = "cd".repeat(16)
    @Volatile private var joined: Request? = null
    private val joinSeen = CountDownLatch(1)
    private val release = CountDownLatch(1)

    @Before fun setUp() {
        AppRuntime.resetForTest()
        VoiciCenter.shared = null
        AccountReadTokens.shared = null
        VoiciCallCenter.mediaFactory = { StubCallMediaEngine() }
        // The room socket: record the join, hold it while the test looks, then fail it (no network in a unit test).
        VoiciCallCenter.httpOverride = OkHttpClient.Builder().addInterceptor(Interceptor { chain ->
            joined = chain.request()
            joinSeen.countDown()
            release.await(10, TimeUnit.SECONDS)
            throw IOException("no network in the test")
        }).build()
    }

    @After fun tearDown() {
        release.countDown()
        waitFor { VoiciCallCenter.ui.value.phase == VoiciCallCenter.Phase.Ended || VoiciCallCenter.ui.value.phase == VoiciCallCenter.Phase.Idle }
        VoiciCallCenter.httpOverride = null
        AppRuntime.resetForTest()
        VoiciCenter.shared = null
        AccountReadTokens.shared = null
    }

    private fun waitFor(ms: Long = 5_000, ok: () -> Boolean): Boolean {
        val until = System.currentTimeMillis() + ms
        while (System.currentTimeMillis() < until) {
            if (ok()) return true
            shadowOf(android.os.Looper.getMainLooper()).idle()
            Thread.sleep(20)
        }
        return ok()
    }

    private fun push() = mutableMapOf(
        "category" to VoiciCallPush.CATEGORY,
        "callId" to callId,
        "room" to "room.example",
        "sealed" to "AAAA",
        "issuedAt" to System.currentTimeMillis().toString(),
    )

    private fun boundKey(vault: MemoryCallKeyVault): VoiciCallKey {
        val signer = vault.generate("alice")
        return VoiciCallKey("alice", device, "page-1", "00".repeat(32), JsonObject(emptyMap()), signer).also(vault::save)
    }

    @Test fun aColdPushWithTheCallKeyRingsAndJoinsWithoutTheMainScreen() {
        val vault = MemoryCallKeyVault()
        val key = boundKey(vault)
        val parts = ColdParts(vault)
        AppRuntime.parts = parts
        assertNull(VoiciCenter.shared)

        PushMessageHandler.handle(ctx, push(), messageId = null)

        // Rings through Telecom (the self-managed connection shows the full-screen incoming-call notification).
        val tm = ctx.getSystemService(Context.TELECOM_SERVICE) as TelecomManager
        assertTrue(waitFor { shadowOf(tm).allIncomingCalls.isNotEmpty() })
        assertEquals(callId, shadowOf(tm).allIncomingCalls.first().extras.getString(VoiciCallCenter.EXTRA_CALL_ID))

        // The push built the call path once, and the call key joined the room: no "Unlock to answer".
        assertTrue(joinSeen.await(5, TimeUnit.SECONDS))
        assertEquals(1, parts.centers)
        assertEquals(1, parts.routes)
        assertNotNull(VoiciCenter.shared)
        val r = joined!!
        assertEquals("/api/voici/calls/$callId/device", r.url.encodedPath)
        assertEquals("room.example", r.url.host)
        assertEquals(key.pubHex, r.header("x-flagship-call-key-pub"))
        assertEquals(device, r.header("x-flagship-call-key-device"))
        val at = r.header("x-flagship-call-key-at")!!.toLong()
        assertTrue(VoiciCalls.verifyCallJoin("alice", callId, device, key.pubHex, at, r.header("x-flagship-call-key-sig")!!, at))
        assertEquals(VoiciCallCenter.Phase.Ringing, VoiciCallCenter.ui.value.phase)

        // The main screen opened later takes the same objects.
        assertEquals(VoiciCenter.shared, AppRuntime.voiciCenter(ctx))
        assertEquals(1, parts.centers)
    }

    @Test fun aColdPushWithoutTheCallKeyAsksToUnlock() {
        val parts = ColdParts(MemoryCallKeyVault())
        AppRuntime.parts = parts

        PushMessageHandler.handle(ctx, push(), messageId = null)

        assertTrue(waitFor { VoiciCallCenter.ui.value.phase == VoiciCallCenter.Phase.NeedsUnlock })
        val tm = ctx.getSystemService(Context.TELECOM_SERVICE) as TelecomManager
        assertTrue(waitFor { shadowOf(tm).allIncomingCalls.isNotEmpty() })
        assertNull("no room join without a key", joined)
        assertNotEquals(0, parts.centers)
        VoiciCallCenter.decline()
    }

    @Test fun aLockedCallWithNoRouteForItsMediaAsksToUnlock() {
        // "Require passphrase at launch": no session here, and nothing kept the route could claim the bare name with.
        val vault = MemoryCallKeyVault()
        boundKey(vault)
        AppRuntime.parts = ColdParts(vault, routable = false)

        PushMessageHandler.handle(ctx, push(), messageId = null)

        assertTrue(waitFor { VoiciCallCenter.ui.value.phase == VoiciCallCenter.Phase.NeedsUnlock })
        assertNull("no silent call: the locked key does not join without a media route", joined)
        VoiciCallCenter.decline()
    }

    @Test fun aMalformedCallKeyEndsTheCallInsteadOfCrashingTheJoin() {
        val vault = MemoryCallKeyVault()
        val signer = vault.generate("alice")
        vault.save(VoiciCallKey("alice", "not-a-device-id", "page-1", "00".repeat(32), JsonObject(emptyMap()), signer))
        AppRuntime.parts = ColdParts(vault)
        val crashes = java.util.concurrent.atomic.AtomicInteger()
        val prior = Thread.getDefaultUncaughtExceptionHandler()
        Thread.setDefaultUncaughtExceptionHandler { _, _ -> crashes.incrementAndGet() }
        try {
            PushMessageHandler.handle(ctx, push(), messageId = null)
            assertEquals(callId, VoiciCallCenter.ui.value.callId)
            assertTrue(waitFor { VoiciCallCenter.ui.value.phase == VoiciCallCenter.Phase.Ended })
            assertEquals("failed", VoiciCallCenter.ui.value.endCode)
            assertNull("the malformed key never reached the room", joined)
            assertEquals(0, crashes.get())
        } finally {
            Thread.setDefaultUncaughtExceptionHandler(prior)
        }
    }
}
