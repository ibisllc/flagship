package com.flagshipserver.app.core.pq

import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.long
import kotlinx.serialization.json.put
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The Kotlin half of packages/protocol/test-vectors/head-receipt/vectors.json (pq-suites.md §26.7, §32.3; Q01 P46):
 * every cert, receipt, decision, freshness, crosscheck and proof case.
 */
class HeadReceiptVectorsTest {
    private val v = PqVectors.load("packages/protocol/test-vectors/head-receipt/vectors.json")
    private val now = v["now"]!!.jsonPrimitive.long
    private val fixtures = v["fixtures"]!!.jsonObject
    private val pin = HeadReceipt.CaPin(fixtures["caPin"]!!.jsonObject["keyIds"]!!.jsonArray.map { it.jsonPrimitive.content })
    private val certs = fixtures["certs"]!!.jsonArray.toList()
    private val keys = HeadReceipt.receiptKeysFrom(certs, pin, now)
    private fun JsonElement.s(k: String) = jsonObject[k]!!.jsonPrimitive.content
    private fun JsonElement.l(k: String) = jsonObject[k]!!.jsonPrimitive.long
    private fun JsonObject.lOrNull(k: String) = (this[k] as? JsonPrimitive)?.takeIf { !it.isString && it !is JsonNull }?.long
    private fun JsonObject.b(k: String) = (this[k] as? JsonPrimitive)?.booleanOrNull

    private inline fun code(block: () -> Unit): String = try {
        block()
        "ok"
    } catch (e: HeadReceipt.Refusal) {
        e.code
    }

    @Test
    fun headReceiptVectors() {
        assertEquals(2, keys.size)
        val kinds = HashSet<String>()
        for (c in v["cases"]!!.jsonArray.map { it.jsonObject }) {
            val kind = c.s("kind")
            kinds += kind
            val name = c.s("name")
            val expect = c.s("expect")
            val input = c["input"]!!.jsonObject
            var out: JsonObject? = null
            var reason: String? = null
            val got: String = when (kind) {
                "cert" -> code {
                    val k = HeadReceipt.verifyReceiptKeyCert(input["cert"], pin, input.lOrNull("now") ?: now)
                    out = buildJsonObject { put("keyId", k.keyId); put("notBefore", k.notBefore); put("notAfter", k.notAfter) }
                }
                "receipt" -> {
                    val ks = HeadReceipt.receiptKeysFrom(input["certs"]?.jsonArray?.toList() ?: certs, pin, now)
                    code {
                        val r = HeadReceipt.verifyHeadReceipt(input["receipt"], ks)
                        out = buildJsonObject {
                            put("accountId", r.accountId); put("version", r.version); put("stateHash", r.stateHash)
                            put("pending", r.pending); put("issuedAt", r.issuedAt)
                        }
                    }
                }
                "decision" -> code { out = HeadReceipt.verifyRecoveryDecision(input["decision"], keys) }
                "freshness" -> {
                    val h = input["head"]!!.jsonObject
                    val clock = input["clock"]!!.jsonObject
                    val held = input["held"]!!.jsonArray.map {
                        val o = it.jsonObject
                        HeadReceipt.HeldReceipt(o["receipt"]!!, o.l("firstVerifiedAt"), o.l("firstVerifiedElapsedMs"), o.b("verifiedThisBoot"))
                    }
                    val f = HeadReceipt.freshness(h.s("accountId"), h.l("version"), h.s("stateHash"), held, clock.lOrNull("trustedNow"), clock.l("elapsedMs"), keys)
                    if (f != "auth-state-stale") out = buildJsonObject { put("freshness", f) }
                    f
                }
                "crosscheck" -> try {
                    val p = HeadReceipt.crossCheck(input["a"], input["b"], keys)
                    if (p == null) {
                        out = buildJsonObject { put("consistent", true) }
                        "ok"
                    } else {
                        reason = p.reason
                        "equivocation"
                    }
                } catch (e: HeadReceipt.Refusal) {
                    e.code
                }
                "proof" -> code {
                    val p = HeadReceipt.verifyEquivocationProof(input["proof"], keys)
                    out = buildJsonObject { put("reason", p.reason); put("id", HeadReceipt.equivocationProofId(p)) }
                }
                else -> throw AssertionError("unknown kind $kind")
            }
            assertEquals(name, expect, got)
            c["output"]?.let { assertEquals(name, it, out) }
            c["reason"]?.let { assertEquals(name, it.jsonPrimitive.content, reason) }
        }
        assertEquals(setOf("cert", "receipt", "decision", "freshness", "crosscheck", "proof"), kinds)
    }

    @Test
    fun crossCheckProofVerifiesAndOrdersCanonically() {
        val c = v["cases"]!!.jsonArray.map { it.jsonObject }.first { it.s("name") == "cc-same-version-other-hash" }["input"]!!.jsonObject
        val p1 = HeadReceipt.crossCheck(c["a"], c["b"], keys)
        val p2 = HeadReceipt.crossCheck(c["b"], c["a"], keys)
        assertNotNull(p1)
        assertEquals(p1, p2)
        assertEquals(p1, HeadReceipt.verifyEquivocationProof(p1!!.json, keys))
    }

    @Test
    fun noReceiptKeyWithoutThePin() {
        assertTrue(HeadReceipt.receiptKeysFrom(certs, HeadReceipt.CaPin(emptyList()), now).isEmpty())
    }

    @Test
    fun duplicateMemberIsBadEncoding() {
        assertEquals("bad-encoding", code { HeadReceipt.parse("""{"v":1,"v":1}""") })
    }
}
