// packages/protocol/test-vectors/overlay/punch.json read from disk, so a drift from the TS reference fails here
// (docs/overlay-network.md §9).

package com.flagshipserver.app.core.overlay

import com.flagshipserver.app.core.HexUtil
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.boolean
import kotlinx.serialization.json.int
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.long
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.fail
import org.junit.Test
import java.io.File

class OverlayPunchVectorsTest {
    private val v: JsonObject by lazy {
        val rel = "packages/protocol/test-vectors/overlay/punch.json"
        var dir: File? = File(System.getProperty("user.dir") ?: ".").absoluteFile
        var found: File? = null
        repeat(14) { if (found == null && dir != null) { File(dir, rel).takeIf { it.isFile }?.let { found = it }; dir = dir?.parentFile } }
        Json.parseToJsonElement((found ?: run { fail("no vectors"); error("") }).readText()).jsonObject
    }
    private fun JsonElement.o() = jsonObject
    private fun JsonObject.s(k: String) = this[k]!!.jsonPrimitive.content
    private fun hex(h: String) = HexUtil.decode(h)!!
    private fun mapped(e: JsonElement?): OverlayPunch.Mapped? =
        if (e == null || e is JsonNull) null else OverlayPunch.Mapped(e.o().s("address"), e.o()["port"]!!.jsonPrimitive.int)

    @Test fun stun() {
        val s = v["stun"]!!.o()
        val tx = hex(s["request"]!!.o().s("transactionIdHex"))
        assertEquals(s["request"]!!.o().s("packetHex"), HexUtil.encode(OverlayPunch.stunRequest(tx)))
        for (r in s["responses"]!!.jsonArray) assertEquals(mapped(r.o()["mapped"]), OverlayPunch.parseStunResponse(hex(r.o().s("packetHex")), tx))
        for (c in s["responseChecks"]!!.jsonArray) {
            assertEquals(c.o().s("name"), mapped(c.o()["mapped"]), OverlayPunch.parseStunResponse(hex(c.o().s("packetHex")), hex(c.o().s("transactionIdHex"))))
        }
        for (n in 0 until 64) assertNull(OverlayPunch.parseStunResponse(ByteArray(n) { ((it * 37 + n) and 0xff).toByte() }, ByteArray(12)))
    }

    @Test fun mappingCandidatesAndPlans() {
        for (c in v["mapping"]!!.jsonArray) {
            val answers = c.o()["answers"]!!.jsonArray.map { a -> OverlayPunch.EchoAnswer(a.o().s("server"), mapped(a.o()["mapped"])!!) }
            assertEquals(c.o().s("name"), c.o().s("expect"), OverlayPunch.classify(answers).wire)
        }
        for (c in v["candidates"]!!.jsonArray) {
            assertEquals(c.o()["candidate"].toString(), c.o().s("result"), OverlayPunch.candidateProblem(c.o()["candidate"]) ?: "ok")
        }
        fun side(e: JsonElement) = OverlayPunch.Side(
            e.o()["candidates"]!!.jsonArray.map { OverlayPunch.Candidate(it.o().s("kind"), it.o().s("address"), it.o()["port"]!!.jsonPrimitive.int) },
            OverlayPunch.Mapping.of(e.o().s("mapping"))!!,
        )
        for (c in v["plan"]!!.jsonArray) {
            val got = OverlayPunch.plan(side(c.o()["local"]!!), side(c.o()["remote"]!!))
            val want = c.o()["expect"]!!.o()
            val gotJson = when (got) {
                is OverlayPunch.Plan.Try -> JsonObject(mapOf("try" to JsonPrimitive(true), "targets" to kotlinx.serialization.json.JsonArray(got.targets.map { it.json() })))
                is OverlayPunch.Plan.No -> JsonObject(mapOf("try" to JsonPrimitive(false), "reason" to JsonPrimitive(got.reason)))
            }
            assertEquals(c.o().s("name"), want, gotJson)
        }
    }

    @Test fun quicKeyOffersAndCalls() {
        val q = v["quicKey"]!!.o()
        val b = q["binding"]!!.o()
        val key = OverlayPunch.QuicKey(b.s("role"), b.s("nodeKeyHex"), b.s("spkiSha256"), b["issuedAt"]!!.jsonPrimitive.long, b["expiresAt"]!!.jsonPrimitive.long)
        assertEquals(q.s("canonical"), String(OverlayPunch.canonical(key), Charsets.UTF_8))
        for (c in q["checks"]!!.jsonArray) {
            val o = c.o()
            val got = OverlayPunch.checkQuicPeer(o["binding"], o.s("signatureHex"), o.s("dialedAddress"), o.s("role"), o.s("trustedKeyHex"), o.s("presentedSpkiSha256"), o["now"]!!.jsonPrimitive.long)
            assertEquals(o.s("name"), o.s("result"), got ?: "ok")
        }
        for (c in v["offers"]!!.jsonArray) assertEquals(c.o()["raw"].toString(), c.o()["ok"]!!.jsonPrimitive.boolean, OverlayPunch.parseOffer(c.o()["raw"]) != null)
        for (c in v["calls"]!!.o()["policy"]!!.jsonArray) {
            val p = c.o()["policy"]!!.o()
            val policy = PeerPathPicker.Policy(PeerTrust.entries.first { it.wire == p.s("trust") }, p["strangerDirectOptIn"]?.jsonPrimitive?.boolean ?: false)
            assertEquals(c.o()["types"]!!.jsonArray.map { it.jsonPrimitive.content }, OverlayPunch.callIceCandidateTypes(policy))
        }
        for (c in v["calls"]!!.o()["candidates"]!!.jsonArray) {
            val allowed = c.o()["allowed"]!!.jsonArray.map { it.jsonPrimitive.content }
            assertEquals(c.o().s("line") + " " + allowed, c.o().s("result"), OverlayPunch.checkCallCandidate(c.o().s("line"), allowed) ?: "ok")
        }
    }

    @Test fun answersHaveExactlyTheirFields() {
        val q = v["quicKey"]!!.o()
        val ok = Json.parseToJsonElement("""{"v":1,"nonce":"${"ab".repeat(16)}","candidates":[{"kind":"srflx","address":"93.184.216.34","port":4433}],"mapping":"independent","quicKey":{"binding":${q["binding"]},"signatureHex":"${q.s("signatureHex")}"},"windowMs":3000}""")
        val a = OverlayPunch.parseAnswer(ok) as OverlayPunch.Answer.Ok
        assertEquals(q["binding"]!!.o().s("spkiSha256"), a.spkiSha256)
        assertNull(OverlayPunch.parseAnswer(Json.parseToJsonElement(ok.toString().replace("\"windowMs\":3000", "\"windowMs\":3001"))))
        assertEquals(OverlayPunch.Answer.Refused("ab".repeat(16), "stranger-ip-hidden"), OverlayPunch.parseAnswer(Json.parseToJsonElement("""{"v":1,"nonce":"${"ab".repeat(16)}","refused":"stranger-ip-hidden"}""")))
    }
}
