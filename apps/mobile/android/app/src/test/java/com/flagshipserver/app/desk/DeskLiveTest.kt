package com.flagshipserver.app.desk

import com.flagshipserver.app.calls.CallFrameCrypto
import com.flagshipserver.app.calls.CallMediaEngine
import com.flagshipserver.app.calls.CallTurnCredential
import com.flagshipserver.app.core.HexUtil
import com.flagshipserver.app.core.voici.VoiciCalls
import com.flagshipserver.app.phoneroute.CallTurnGate
import com.flagshipserver.app.phoneroute.PhoneRoute
import com.google.crypto.tink.subtle.Ed25519Sign
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonObject
import okhttp3.OkHttpClient
import okhttp3.mockwebserver.Dispatcher
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import okhttp3.mockwebserver.RecordedRequest
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class DeskLiveTest {
    private val vectors: JsonObject = Json.parseToJsonElement(vectorFile().readText()).jsonObject

    private fun vectorFile(): File {
        var dir: File? = File("").absoluteFile
        while (dir != null) {
            val f = File(dir, "packages/protocol/test-vectors/desk-call/vectors.json")
            if (f.isFile) return f
            dir = dir.parentFile
        }
        error("vectors not found")
    }

    private fun JsonObject.s(k: String) = (this[k] as JsonPrimitive).content
    private fun JsonObject.o(k: String) = this[k]!!.jsonObject
    private fun hex(s: String) = HexUtil.decode(s)!!

    @Test fun bytesAndSignatureMatchTheVectors() {
        val o = vectors.o("offer")
        val offer = DeskProtocol.callOffer(o.s("account"), o.s("callId"), o.s("callerXwingPub"), o.s("offerSdp"), o.s("issuedAt").toLong())
        assertArrayEquals(hex(vectors.s("offerBytesHex")), offer)
        val a = vectors.o("answer")
        val answer = DeskProtocol.callAnswer(
            a.s("account"), a.s("desk"), a.s("callId"), offer, a.s("xwingCiphertext"), a.s("answerSdp"),
            a.s("turnUser"), a.s("turnSecret"), a.s("issuedAt").toLong(),
        )
        assertArrayEquals(hex(vectors.s("answerBytesHex")), answer)
        assertEquals(vectors.s("signatureHex"), HexUtil.encode(Ed25519Sign(hex(vectors.s("deskSeedHex"))).sign(answer)))
        val (c2p, p2c) = VoiciCalls.frameKeys(hex(vectors.s("sharedSecretHex")), offer, answer)
        assertEquals(vectors.s("c2pHex"), HexUtil.encode(c2p))
        assertEquals(vectors.s("p2cHex"), HexUtil.encode(p2c))
    }

    @Test fun aDeskPhoneClaimsItsOwnName() {
        val name = PhoneRoute.deskHostname("2".repeat(16), "acme", "flagship.services")
        assertEquals("2222222222222222.desk.acme.flagship.services", name)
        val claim = com.flagshipserver.app.phoneroute.RouteClaim("acme", "a".repeat(64), name, 1, "b".repeat(32), 1)
        assertTrue(String(PhoneRoute.canonical(claim)).contains(name))
        assertEquals("2", PhoneRoute.beginMessage("acme", emptyList(), "2").s("desk"))
    }

    private class NoMedia : CallMediaEngine {
        var stopped = false
        override suspend fun answer(offerSdp: String, video: Boolean, turn: CallTurnCredential): String = error("no engine")
        override fun start(crypto: CallFrameCrypto) {}
        override fun addRemoteIce(candidate: String?) {}
        override var onLocalIce: ((String?) -> Unit)? = null
        override var onConnected: (() -> Unit)? = null
        override var onFailed: (() -> Unit)? = null
        override fun setMuted(muted: Boolean) {}
        override fun setCamera(on: Boolean) = false
        override fun stop() { stopped = true }
    }

    @Test fun clocksInRingsAndNeverArmsTurnForACallItCannotAnswer() = runBlocking {
        val seen = mutableListOf<Pair<String, JsonObject>>()
        var offShift = false
        val server = MockWebServer()
        server.dispatcher = object : Dispatcher() {
            override fun dispatch(request: RecordedRequest): MockResponse {
                val body = Json.parseToJsonElement(request.body.readUtf8()).jsonObject
                seen.add(request.path!! to body)
                if (request.path!!.endsWith("/shift")) return MockResponse().setBody("""{"onShift":true}""")
                if (offShift) return MockResponse().setResponseCode(409).setBody("""{"error":"off-shift"}""")
                return MockResponse().setBody("""{"call":{"callId":"${"1".repeat(32)}","state":"ringing","since":1000,"fromText":false,"offer":{"callerXwingPub":"ab","offerSdp":"v=0","issuedAt":1}}}""")
            }
        }
        server.start()
        val profile = DeskProfile("acme", "3".repeat(32), "2".repeat(16), "4".repeat(32), "Rep", ByteArray(32) { 7 }, ByteArray(32) { 8 })
        val api = DeskApi(OkHttpClient(), server.url("/").toString(), profile) { 5_000 }
        val media = NoMedia()
        var counter = 0L
        val repo = LiveDeskRepository(profile, api, object : DeskCounter { override fun next() = ++counter }, "Acme", "voi.ci/acme", { DeskCall(profile, api, media) }) { 5_000 }
        repo.poll()
        assertTrue(seen.isEmpty())
        repo.setClockedIn(true)
        assertEquals("/api/desk/acme/shift", seen[0].first)
        assertEquals("1", seen[0].second.s("counter"))
        repo.poll()
        assertEquals("1".repeat(32), repo.incoming.value!!.id)
        assertEquals(4, repo.incoming.value!!.waitedSeconds)
        // The offer here is not the audio profile: refused before anything is armed or sent.
        assertFalse(repo.answer())
        assertFalse(CallTurnGate.isArmed)
        assertFalse(seen.any { it.second.containsKey("answer") })
        offShift = true
        repo.poll()
        assertNull(repo.incoming.value)
        assertFalse(repo.onShift)
        assertTrue(repo.myShifts().single().endedBySystem)
        server.shutdown()
    }

    @Test fun onlyNotADeskAsksWhetherThePhoneWasRemoved() = runBlocking {
        var refusal = "off-shift"
        val server = MockWebServer()
        server.dispatcher = object : Dispatcher() {
            override fun dispatch(request: RecordedRequest): MockResponse =
                if (request.path!!.endsWith("/shift")) MockResponse().setBody("""{"onShift":true}""")
                else MockResponse().setResponseCode(403).setBody("""{"error":"$refusal"}""")
        }
        server.start()
        val profile = DeskProfile("acme", "3".repeat(32), "2".repeat(16), "4".repeat(32), "Rep", ByteArray(32) { 7 }, ByteArray(32) { 8 })
        val api = DeskApi(OkHttpClient(), server.url("/").toString(), profile) { 5_000 }
        var counter = 0L
        var refused = 0
        val repo = LiveDeskRepository(
            profile, api, object : DeskCounter { override fun next() = ++counter }, "Acme", "voi.ci/acme",
            { DeskCall(profile, api, NoMedia()) }, onRefusedAsDesk = { refused++ },
        ) { 5_000 }
        repo.setClockedIn(true)
        repo.poll()
        assertEquals(0, refused)
        repo.setClockedIn(true)
        refusal = "not-a-desk"
        repo.poll()
        assertEquals(1, refused)
        assertFalse(repo.onShift)
        server.shutdown()
    }
}
