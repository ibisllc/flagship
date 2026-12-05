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
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The Kotlin half of packages/protocol/test-vectors/auth-state/vectors.json (pq-suites.md §28 R2, §32): every hop,
 * proposal, effective, cancel, recovery, touches, freshness and holder case. The projection cases are the box's (Rust
 * keyd, Go premount) and are skipped.
 */
class AuthStateVectorsTest {
    private val v = PqVectors.load("packages/protocol/test-vectors/auth-state/vectors.json")
    private val now = v["now"]!!.jsonPrimitive.long
    private val hops = v["fixtures"]!!.jsonObject["hops"]!!.jsonObject
    private fun JsonElement.s(k: String) = jsonObject[k]!!.jsonPrimitive.content
    private fun JsonElement.l(k: String) = jsonObject[k]!!.jsonPrimitive.long
    private fun JsonObject.lOrNull(k: String) = (this[k] as? JsonPrimitive)?.takeIf { !it.isString && it !is JsonNull }?.long
    private fun JsonObject.b(k: String) = (this[k] as? JsonPrimitive)?.booleanOrNull
    private fun JsonObject.objOrNull(k: String) = this[k] as? JsonObject
    private fun hop(h: JsonElement?): JsonObject = if (h is JsonPrimitive && h.isString) hops[h.content]!!.jsonObject else h!!.jsonObject
    private fun nameOf(h: JsonObject) = hops.entries.firstOrNull { it.value == h }?.key ?: "?"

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

    private fun recordJson(r: AuthState.RecoveryRecord): JsonObject = buildJsonObject {
        put("proposalHash", r.proposalHash); put("person", r.person); put("baseVersion", r.baseVersion); put("baseHash", r.baseHash)
        put("hop", nameOf(r.hop)); put("cancelBy", r.cancelBy); put("firstSeenAt", r.firstSeenAt); put("state", r.state)
        r.firstSeenElapsed?.let { put("firstSeenElapsed", it) }
        r.decision?.let { put("decision", it) }
    }

    private fun proposal(p: JsonElement) = AuthState.Proposal(
        hop(p.jsonObject["hop"]), p.s("proposalHash"), p.s("person"), p.l("baseVersion"), p.s("baseHash"), p.l("cancelBy"),
    )

    @Test
    fun fixtureHashes() {
        // `effect` names the state an effect entry produces; it has no hop of its own.
        for ((n, h) in v["fixtures"]!!.jsonObject["stateHashes"]!!.jsonObject) {
            val fixture = hops[n]?.jsonObject ?: continue
            assertEquals(n, h.jsonPrimitive.content, AuthState.stateHash(fixture["body"]!!))
        }
        for ((n, h) in v["fixtures"]!!.jsonObject["proposalHashes"]!!.jsonObject) {
            assertEquals(n, h.jsonPrimitive.content, AuthState.proposalHash(hops[n]!!.jsonObject))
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
            var out: JsonObject? = null
            val got: String = when (kind) {
                "hop" -> {
                    val prev = chain(input["chain"])
                    code {
                        val text = input["hopJson"]?.jsonPrimitive?.content
                        val st = if (text != null) AuthState.verifyHopText(prev, text, now = now) else AuthState.verifyHop(prev, hop(input["hop"]), now = now)
                        out = buildJsonObject { put("version", st.body["version"]!!.jsonPrimitive.long); put("stateHash", st.stateHash) }
                    }
                }
                "proposal" -> {
                    val base = chain(input["base"])!!
                    code {
                        val p = AuthState.verifyProposal(base, hop(input["hop"]), now)
                        out = buildJsonObject { put("proposalHash", p.proposalHash); put("person", p.person); put("cancelBy", p.cancelBy) }
                    }
                }
                "effective" -> {
                    val entries = input["entries"]!!.jsonArray.map { hop(it) }
                    val verify: ((JsonElement?) -> JsonObject)? = if (input.b("decisions") == false) null else { x -> AuthState.decisionFields(x) }
                    val holder = when (input["holder"]?.jsonPrimitive?.content) {
                        "box" -> AuthState.ChainHolder.BOX
                        "com" -> AuthState.ChainHolder.COM
                        else -> AuthState.ChainHolder.CLIENT
                    }
                    val wait = input.b("waitPassed") == true
                    code {
                        val r = AuthState.effectiveHead(entries, now, holder, verifyDecision = verify, waitPassed = { wait }, receiptVersion = input.lOrNull("receiptVersion"))
                        out = buildJsonObject {
                            put("version", r.head.body["version"]!!.jsonPrimitive.long); put("stateHash", r.head.stateHash)
                            put("at", r.at); put("pending", r.pending)
                            r.stop?.let { put("stop", it) }
                        }
                    }
                }
                "cancel" -> {
                    val base = chain(input["base"])!!
                    val p = AuthState.verifyProposal(base, hops[input.s("proposal")]!!, now)
                    val head = input["head"]?.takeIf { it !is JsonNull }?.let { chain(it) }
                    code {
                        val r = AuthState.verifyRecoveryCancel(base, p, input["cancel"]!!, head, now)
                        out = buildJsonObject { put("canceller", r.canceller); r.retired?.let { put("retiredHash", it.stateHash) } }
                    }
                }
                "recovery" -> {
                    val head = chain(input["head"])!!
                    val r = input["record"]
                    val rec = if (r == null || r is JsonNull) null else r.jsonObject.let { o ->
                        AuthState.RecoveryRecord(
                            o.s("proposalHash"), o.s("person"), o.l("baseVersion"), o.s("baseHash"), hop(o["hop"]), o.l("cancelBy"), o.l("firstSeenAt"),
                            o.lOrNull("firstSeenElapsed"), o.s("state"), o.objOrNull("decision"),
                        )
                    }
                    val at = input.lOrNull("now") ?: now
                    val e = input["event"]!!.jsonObject
                    val ev = when (e.s("type")) {
                        "proposal" -> AuthState.RecoveryEvent.Proposal(proposal(e["proposal"]!!), e.b("grant") == true, e.lOrNull("elapsed"))
                        "cancel" -> AuthState.RecoveryEvent.Cancel(e.s("proposalHash"), e.l("issuedAt"), e.b("grant") == true, e.objOrNull("decision"))
                        "hop" -> AuthState.RecoveryEvent.Hop(e.b("touches") == true)
                        else -> AuthState.RecoveryEvent.Tick(e.lOrNull("elapsed"), e.objOrNull("decision"), e.b("receiptCovers") == true)
                    }
                    val holder = if (input["holder"]?.jsonPrimitive?.content == "com") AuthState.RecoveryHolder.COM else AuthState.RecoveryHolder.BOX
                    try {
                        val res = AuthState.recoveryStep(rec, head, ev, at, holder)
                        out = buildJsonObject {
                            put("record", res.record?.let { recordJson(it) } ?: JsonNull)
                            put("effect", res.effect); put("retire", res.retire)
                        }
                        res.record?.state ?: "ok"
                    } catch (x: AuthState.Refusal) {
                        x.code
                    }
                }
                "touches" -> {
                    val prev = chain(input["chain"])!!
                    val t = AuthState.hopTouchesPerson(prev.body, hops[input.s("hop")]!!.jsonObject["body"]!!.jsonObject, input.s("person"))
                    out = buildJsonObject { put("touches", t) }
                    "ok"
                }
                "freshness" -> {
                    val h = input["head"]!!.jsonObject
                    val receipts = input["receipts"]!!.jsonArray.map {
                        val o = it.jsonObject
                        AuthState.VerifiedHeadReceipt(
                            o.s("accountId"), o.l("version"), o.s("stateHash"), (o["pending"] as? JsonPrimitive)?.content ?: "none",
                            o.l("issuedAt"), o.l("firstVerifiedAt"), o.l("elapsedSinceVerifyMs"), o.b("verifiedThisBoot"),
                        )
                    }
                    val f = AuthState.receiptFreshness(h.s("accountId"), h.l("version"), h.s("stateHash"), receipts)
                    out = buildJsonObject { put("result", f) }
                    f
                }
                "holder" -> {
                    val f = input["floor"]?.takeIf { it !is JsonNull }?.let { it.l("version") to it.s("stateHash") }
                    val off = input["offered"]!!.l("version") to input["offered"]!!.s("stateHash")
                    val acc = input["accepted"]?.jsonObject?.entries?.associate { (k, x) -> k.toLong() to x.jsonPrimitive.content } ?: emptyMap()
                    code { val r = AuthState.holderCheck(f, off, acc); out = buildJsonObject { put("result", r) } }
                }
                else -> throw AssertionError("unknown kind $kind")
            }
            assertEquals(name, expect, got)
            c["output"]?.let { assertEquals(name, it, out) }
            ran++
        }
        assertTrue(ran > 150)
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
