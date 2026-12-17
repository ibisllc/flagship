// Runs packages/protocol/test-vectors/rescue/vectors.json: the hello bytes and digest, the
// phone's hello check and the discovery id.

package com.flagshipserver.app.core

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.long
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class RescueVectorsTest {
    private fun load(name: String): JsonObject {
        val rel = "packages/protocol/test-vectors/rescue/$name"
        var dir: File? = File(System.getProperty("user.dir")!!).absoluteFile
        var hops = 0
        while (dir != null && hops < 14) {
            val f = File(dir, rel)
            if (f.isFile) return Json.parseToJsonElement(f.readText()).jsonObject
            dir = dir.parentFile
            hops += 1
        }
        error("could not locate $rel")
    }

    private fun JsonObject.s(k: String) = this[k]!!.jsonPrimitive.content
    private fun hex(s: String) = HexUtil.decode(s)!!
    private fun exchange(c: JsonObject) = Rescue.Exchange(c.s("serverDomain"), c.s("clientNonce"), c.s("boxNonce"), c.s("certSha256"), c["issuedAt"]!!.jsonPrimitive.long)

    @Test
    fun theHistoryRequestSignsTheSameBytesAsEveryPort() {
        val h = load("vectors.json")["history"]!!.jsonObject
        val payload = Rescue.historyBytes(h.s("helloDigest"), h["after"]!!.jsonPrimitive.long.toInt())
        assertEquals(h.s("canonical"), String(payload, Charsets.UTF_8))
        val sig = com.flagshipserver.app.core.pq.PqHybrid.hybridSign(hex(h.s("edSeedHex")) + hex(h.s("mldsaSeedHex")), Rescue.TAG_RESCUE_HISTORY, payload, deterministic = true)
        assertEquals(h.s("signature"), HexUtil.encode(sig))
    }

    @Test
    fun helloAndDiscovery() {
        val v = load("vectors.json")
        for (el in v["cases"]!!.jsonArray) {
            val c = el.jsonObject
            val x = exchange(c)
            val hello = x.helloCanonical()
            assertEquals(c.s("helloCanonical"), String(hello, Charsets.UTF_8))
            val stk = hex(c.s("stkPub"))
            assertTrue(Rescue.verifyEd25519(stk, hex(c.s("helloSignature")), hello))
            assertEquals(c.s("helloDigest"), x.helloDigest())
            assertEquals(c.s("discoveryId"), Rescue.discoveryId(stk, x.serverDomain))
            assertEquals(c.s("discoveryId"), Rescue.discoveryId(stk, x.serverDomain.uppercase()))
            val seen = c.s("certSha256")
            val now = x.issuedAt + 1000
            val sig = hex(c.s("helloSignature"))
            assertNull(Rescue.checkHello(x, sig, stk, x.serverDomain, x.clientNonce, seen, now))
            assertEquals("cert-mismatch", Rescue.checkHello(x, sig, stk, x.serverDomain, x.clientNonce, "cd".repeat(32), now))
            assertEquals("bad-signature", Rescue.checkHello(x, sig, hex("7".repeat(64)), x.serverDomain, x.clientNonce, seen, now))
            assertEquals("wrong-server", Rescue.checkHello(x, sig, stk, "x.other.flagship.services", x.clientNonce, seen, now))
            assertEquals("wrong-nonce", Rescue.checkHello(x, sig, stk, x.serverDomain, "9".repeat(32), seen, now))
            assertEquals("not-yet-valid", Rescue.checkHello(x, sig, stk, x.serverDomain, x.clientNonce, seen, now - 10 * 60_000))
        }
        for (el in v["invalid"]!!.jsonArray) assertThrows(IllegalArgumentException::class.java) { exchange(el.jsonObject).helloCanonical() }
    }

    @Test
    fun theHellosPostQuantumHalfIsNeededOnlyWhenStrict() {
        val x = exchange(load("vectors.json")["cases"]!!.jsonArray.first().jsonObject)
        val stk = "11".repeat(32)
        assertNull(Rescue.checkHelloPq(x, null, null, stk, null, strict = false))
        assertEquals("strict-requires-hybrid", Rescue.checkHelloPq(x, null, null, stk, null, strict = true))
        assertEquals("strict-requires-binding", Rescue.checkHelloPq(x, "hybrid-ed25519-mldsa65/v1", "00", stk, null, strict = true))
        assertEquals("bad-signature", Rescue.checkHelloPq(x, "hybrid-ed25519-mldsa65/v1", "00", stk, "22".repeat(1952), strict = true))
    }

    @Test
    fun orderHelpers() {
        assertEquals(32, Rescue.newNonce().length)
        assertTrue(Rescue.Action.SERVER_RESTART.isServerAction)
        assertFalse(Rescue.Action.APP_STOP.isServerAction)
    }
}
