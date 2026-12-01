// Community OHTTP relays (docs/outbound-proxy.md "Community relays") against
// packages/protocol/test-vectors/ohttp/community.json, and the client's order: this device's pick, then the listed relays.

package com.flagshipserver.app.core.ohttp

import com.flagshipserver.app.core.voici.VoiciVectorsTest.Companion.vectorsFile
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.boolean
import kotlinx.serialization.json.int
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.long
import org.junit.Assert.assertEquals
import org.junit.Test

class OhttpCommunityTest {
    private val C by lazy { Json.parseToJsonElement(vectorsFile("packages/protocol/test-vectors/ohttp/community.json").readText()).jsonObject }
    private val V by lazy { Json.parseToJsonElement(vectorsFile("packages/protocol/test-vectors/ohttp/vectors.json").readText()).jsonObject }
    private val apex get() = C["controlApex"]!!.jsonPrimitive.content
    private fun h(s: String) = ByteArray(s.length / 2) { s.substring(it * 2, it * 2 + 2).toInt(16).toByte() }
    private fun relaysOf(a: kotlinx.serialization.json.JsonElement?) = a!!.jsonArray.map {
        val o = it.jsonObject
        CommunityRelay(o["url"]!!.jsonPrimitive.content, o["operatorKey"]!!.jsonPrimitive.content, o["weight"]!!.jsonPrimitive.int)
    }

    @Test fun listBytesAndEveryCheck() {
        val signed = C["list"]!!.jsonObject["signed"]!!.jsonObject
        val bytes = OhttpCommunity.listBytes(signed["issuedAt"]!!.jsonPrimitive.long, signed["expiresAt"]!!.jsonPrimitive.long, relaysOf(signed["relays"]))
        assertEquals(C["list"]!!.jsonObject["bytes"]!!.jsonPrimitive.content, String(bytes, Charsets.UTF_8))
        for (c in C["listChecks"]!!.jsonArray.map { it.jsonObject }) {
            val keys = c["caKeys"]!!.jsonArray.map { it.jsonPrimitive.content }
            val got = OhttpCommunity.verifyList(c["list"], keys, c["now"]!!.jsonPrimitive.long, apex)
            assertEquals(c["name"]!!.jsonPrimitive.content, c["ok"]!!.jsonPrimitive.boolean, got != null)
        }
    }

    @Test fun picks() {
        val p = C["picks"]!!.jsonObject
        val relays = relaysOf(p["relays"])
        for (c in p["cases"]!!.jsonArray.map { it.jsonObject }) {
            assertEquals(c["picked"]!!.jsonArray.map { it.jsonPrimitive.content }, OhttpCommunity.pick(relays, c["seedHex"]!!.jsonPrimitive.content, c["now"]!!.jsonPrimitive.long))
        }
        assertEquals(emptyList<String>(), OhttpCommunity.pick(relays, "zz", 0))
    }

    @Test fun urls() {
        for (c in C["urls"]!!.jsonArray.map { it.jsonObject }) {
            val u = c["url"]!!.jsonPrimitive.content
            assertEquals(u, c["ok"]!!.jsonPrimitive.boolean, OhttpCommunity.relayUrlOk(u, apex))
        }
    }

    @Test fun anyFailureLeavesTheListedRelays() {
        val first = C["picks"]!!.jsonObject["cases"]!!.jsonArray[0].jsonObject
        val now = first["now"]!!.jsonPrimitive.long
        val want = first["picked"]!!.jsonArray.map { it.jsonPrimitive.content }
        val caPub = C["ca"]!!.jsonObject["publicKey"]!!.jsonPrimitive.content
        val keyHex = V["gateway"]!!.jsonObject["keyConfigHex"]!!.jsonPrimitive.content
        val raw = JsonObject(
            mapOf(
                "v" to kotlinx.serialization.json.JsonPrimitive(1),
                "keyConfigHex" to kotlinx.serialization.json.JsonPrimitive(keyHex),
                "relays" to Json.parseToJsonElement("""[{"url":"https://relay.oblivious.network/flagship","operator":"O","interim":false}]"""),
                "community" to C["list"]!!.jsonObject["signed"]!!,
            ),
        )
        val cfg = OhttpPrivacy.parsePublicConfig(raw, apex)
        val seed = "00".repeat(32)
        assertEquals(want, OhttpCommunity.relayUrls(cfg, listOf(caPub), seed, now, apex))
        assertEquals(emptyList<String>(), OhttpCommunity.relayUrls(cfg, emptyList(), seed, now, apex))
        assertEquals(emptyList<String>(), OhttpCommunity.relayUrls(cfg, listOf(caPub), null, now, apex))
        assertEquals(emptyList<String>(), OhttpCommunity.relayUrls(cfg, listOf(caPub), seed, now + 3 * 86_400_000L, apex))
        assertEquals(emptyList<String>(), OhttpCommunity.relayUrls(cfg.copy(community = null), listOf(caPub), seed, now, apex))
        assertEquals(want + "https://relay.oblivious.network/flagship", cfg.copy(communityRelays = want).relayUrls)
    }

    @Test fun theClientTriesThePickBeforeTheListedRelay() = runBlocking {
        val gw = V["gateway"]!!.jsonObject
        val key = Ohttp.gatewayKey(gw["keyId"]!!.jsonPrimitive.int, h(gw["secretHex"]!!.jsonPrimitive.content))
        val cfg = OhttpPublicConfig(gw["keyConfigHex"]!!.jsonPrimitive.content, listOf(OhttpRelayEntry("https://listed.example/r", "L", false)), communityRelays = listOf("https://volunteer.example/"))
        val seen = mutableListOf<String>()
        val http = RawHttp { _, u, _, body ->
            seen += u
            if (u.startsWith("https://volunteer")) throw java.io.IOException("ECONNREFUSED")
            val (_, ctx) = Ohttp.decapsulateRequest(listOf(key), body!!)
            RawHttpResponse(200, mapOf("content-type" to "message/ohttp-res"), Ohttp.encapsulateResponse(ctx, Ohttp.encodeBhttpResponse(BhttpResponse(200, emptyList(), ByteArray(0)))))
        }
        val req = PrivateRequest("https://flagshipserver.com/api/vouchers/redeem", "POST", listOf("content-type" to "application/json"), "{}".toByteArray())
        val r = OhttpClient.sendThroughRelays(http, req, cfg.keyConfig, cfg.relayUrls, { false })
        assertEquals(listOf("https://volunteer.example/", "https://listed.example/r"), seen)
        assertEquals("https://listed.example/r", r.relay)
    }
}
