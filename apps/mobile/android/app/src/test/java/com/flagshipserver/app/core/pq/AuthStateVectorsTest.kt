package com.flagshipserver.app.core.pq

import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.boolean
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.long
import kotlinx.serialization.json.put
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The Kotlin half of packages/protocol/test-vectors/auth-state/vectors.json (pq-suites.md §28, §32.3): every hop,
 * freshness, recovery and holder case. The projection cases are the box's (Rust keyd, Go premount) and are skipped.
 */
class AuthStateVectorsTest {
    private val v = PqVectors.load("packages/protocol/test-vectors/auth-state/vectors.json")
    private val now = v["now"]!!.jsonPrimitive.long
    private val hops = v["fixtures"]!!.jsonObject["hops"]!!.jsonObject
    private fun JsonElement.s(k: String) = jsonObject[k]!!.jsonPrimitive.content
    private fun JsonElement.l(k: String) = jsonObject[k]!!.jsonPrimitive.long
    private fun hop(h: JsonElement?): JsonObject = if (h is JsonPrimitive && h.isString) hops[h.content]!!.jsonObject else h!!.jsonObject

    private fun chain(names: JsonElement?): AuthState.State? {
        var st: AuthState.State? = null
        for (n in names!!.jsonArray) st = AuthState.verifyHop(st, hops[n.jsonPrimitive.content]!!, now = now)
        return st
    }

    private inline fun code(block: () -> Unit): String = try {
        block()
        "ok"
    } catch (e: AuthState.Refusal) {
        e.code
    }

    @Test
    fun fixtureStateHashes() {
        for ((n, h) in v["fixtures"]!!.jsonObject["stateHashes"]!!.jsonObject) {
            assertEquals(n, h.jsonPrimitive.content, AuthState.stateHash(hops[n]!!.jsonObject["body"]!!))
        }
    }

    @Test
    fun authStateVectors() {
        var ran = 0
        for (c in v["cases"]!!.jsonArray.map { it.jsonObject }) {
            val kind = c.s("kind")
            if (kind == "projection") continue
            val name = c.s("name")
            val expect = c.s("expect")
            val input = c["input"]!!.jsonObject
            when (kind) {
                "hop" -> {
                    val prev = chain(input["chain"])
                    var out: JsonObject? = null
                    val got = code {
                        val text = input["hopJson"]?.jsonPrimitive?.content
                        val st = if (text != null) AuthState.verifyHopText(prev, text, now = now) else AuthState.verifyHop(prev, hop(input["hop"]), now = now)
                        out = buildJsonObject { put("version", st.body["version"]!!.jsonPrimitive.long); put("stateHash", st.stateHash) }
                    }
                    assertEquals(name, expect, got)
                    out?.let { assertEquals(name, c["output"], it) }
                }
                "freshness" -> {
                    val head = chain(input["head"])!!
                    val cmd = input["command"]?.let { AuthState.FreshnessCommand(it.s("signer"), it.l("issuedAt")) }
                    val cps = input["checkpoints"]!!.jsonArray.toList()
                    val d = AuthState.freshnessDetail(head, cps, now, cmd)
                    assertEquals(name, expect, if (d == "fresh") "ok" else d)
                    assertEquals(name, if (d == "fresh" || d == "needs-fetch") d else "auth-state-stale", AuthState.freshness(head, cps, now, cmd))
                }
                "recovery" -> {
                    val head = chain(input["head"])!!
                    val r = input["record"]
                    val rec = if (r == null || r is JsonNull) null else AuthState.RecoveryRecord(
                        r.s("proposalHash"), r.l("baseVersion"), r.s("baseHash"), hop(r.jsonObject["hop"]), r.l("firstSeenAt"), r.l("cancelBy"),
                        r.l("effectAt"), r.jsonObject["retry"]!!.jsonPrimitive.boolean, r.s("state"), r.jsonObject["cancelledAt"]?.jsonPrimitive?.long,
                    )
                    val at = input.jsonObject["now"]?.jsonPrimitive?.long ?: now
                    val e = input["event"]!!
                    val qualified = { AuthState.canCancelRecoveryIn(head, e.s("signer"), at) }
                    val ev = when (e.s("type")) {
                        "proposal" -> AuthState.RecoveryEvent.Proposal(hop(e.jsonObject["hop"]))
                        "cancel" -> AuthState.RecoveryEvent.Cancel(e.s("proposalHash"), e.l("issuedAt"), qualified())
                        "hop" -> AuthState.RecoveryEvent.Hop(qualified())
                        else -> AuthState.RecoveryEvent.Tick(e.jsonObject["comHead"]?.jsonPrimitive?.boolean == true)
                    }
                    val holder = if (input.jsonObject["holder"]?.jsonPrimitive?.content == "com") AuthState.RecoveryHolder.COM else AuthState.RecoveryHolder.BOX
                    var out: JsonObject? = null
                    val got = code {
                        val (nr, accept) = AuthState.recoveryStep(rec, head, ev, at, holder)
                        out = buildJsonObject {
                            if (nr == null) put("record", JsonNull) else put("record", buildJsonObject {
                                put("proposalHash", nr.proposalHash); put("baseVersion", nr.baseVersion); put("baseHash", nr.baseHash)
                                put("hop", hops.entries.firstOrNull { it.value == nr.hop }?.key ?: "?"); put("firstSeenAt", nr.firstSeenAt)
                                put("cancelBy", nr.cancelBy); put("effectAt", nr.effectAt); put("retry", nr.retry); put("state", nr.state)
                                nr.cancelledAt?.let { put("cancelledAt", it) }
                            })
                            put("accept", accept)
                        }
                    }
                    assertEquals(name, expect, got)
                    out?.let { assertEquals(name, c["output"], it) }
                }
                "holder" -> {
                    val f = input["floor"]?.takeIf { it !is JsonNull }?.let { it.l("version") to it.s("stateHash") }
                    val off = input["offered"]!!.l("version") to input["offered"]!!.s("stateHash")
                    val acc = input["accepted"]?.jsonObject?.entries?.associate { (k, x) -> k.toLong() to x.jsonPrimitive.content } ?: emptyMap()
                    var out: JsonObject? = null
                    val got = code { val r = AuthState.holderCheck(f, off, acc); out = buildJsonObject { put("result", r) } }
                    assertEquals(name, expect, got)
                    out?.let { assertEquals(name, c["output"], it) }
                }
                else -> throw AssertionError("unknown kind $kind")
            }
            ran++
        }
        assertTrue(ran > 50)
    }

    @Test
    fun unsupportedVersionNamesWhatItGot() {
        val g1 = hops["g1"]!!.jsonObject
        val body = JsonObject(g1["body"]!!.jsonObject + ("v" to JsonPrimitive(0)))
        val bad = JsonObject(g1 + ("body" to body))
        try {
            AuthState.verifyHop(null, bad, now = now)
            throw AssertionError("accepted")
        } catch (e: AuthState.Refusal) {
            assertEquals("unsupported-version", e.code)
            assertEquals("0", e.got)
        }
    }
}
