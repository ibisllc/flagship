package com.flagshipserver.app.core.pq

import com.flagshipserver.app.core.pq.PqVectors.h
import com.flagshipserver.app.core.pq.PqVectors.x
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.long
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

// The Kotlin reader of packages/protocol/test-vectors/enrolment-v3/vectors.json (pq-suites.md §34.4-§34.5, §31.5);
// credential seeds come from test-vectors/credential fixtures.
class EnrolmentV3VectorsTest {
    private val v = PqVectors.load("packages/protocol/test-vectors/enrolment-v3/vectors.json")
    private val creds = PqVectors.load("packages/protocol/test-vectors/credential/vectors.json")["fixtures"]!!.jsonObject["credentials"]!!.jsonObject

    private fun JsonObject.s(k: String) = this[k]!!.jsonPrimitive.content
    private fun JsonObject.hOpt(k: String) = this[k]?.let { h(it.jsonPrimitive.content) }

    private fun code(f: () -> Unit): String = try {
        f(); "ok"
    } catch (e: EnrolException) {
        e.code
    }

    /** ML-DSA's rnd = 0^32 variant, so the proof matches the TS bytes (BouncyCastle's Ed25519 is RFC 8032 deterministic). */
    private class DeterministicSigner(val edSeed: ByteArray, val mldsaSeed: ByteArray) : CredentialSigner {
        override val edPub = PqHybrid.ed25519PublicKey(edSeed)
        override val mldsaPub = PqHybrid.mldsa65PublicKey(mldsaSeed)
        override fun edSign(message: ByteArray) = PqHybrid.ed25519Sign(edSeed, message)
        override fun mldsaSign(message: ByteArray, context: ByteArray) = PqHybrid.mldsa65Sign(mldsaSeed, message, context, deterministic = true)
    }

    @Test
    fun everyCase() {
        val now = v["now"]!!.jsonPrimitive.long
        val cases = v["cases"]!!.jsonArray.map { it.jsonObject }
        assertTrue(cases.size > 25)
        for (c in cases) {
            val name = c.s("name")
            val expect = c.s("expect")
            val i = c["input"]!!.jsonObject
            val out = c["output"]?.jsonObject
            when (c.s("kind")) {
                "request" -> {
                    var r: EnrolmentV3.Request? = null
                    assertEquals(name, expect, code { r = EnrolmentV3.parseRequest(i["message"]!!) })
                    r?.let {
                        val got = JsonObject(mapOf("credId" to JsonPrimitive(it.credId), "recordHash" to JsonPrimitive(it.recordHash),
                            "fingerprint" to JsonPrimitive(EnrolmentV3.fingerprint(it.credId))))
                        assertEquals(name, out, got)
                    }
                }
                "proof" -> {
                    val rec = Credential.parseRecord(i["record"])
                    val sec = i["secret"]!!.jsonObject
                    val ch = i["challenge"]!!.jsonObject
                    val fresh = {
                        EnrolmentV3.ChallengeSecret(
                            i.s("accountId"), sec.s("challenge"), creds[i.s("credential")]!!.jsonObject.s("credId"), h(sec.s("ssU")), h(ch.s("ctUnlock")),
                            sec.hOpt("ssB"), if (sec["ssB"] == null) null else h(ch.s("ctBackup")),
                        )
                    }
                    val secret = fresh()
                    val first = EnrolmentV3.verifyProof(rec, secret, i.s("transcript"), i["proof"]!!)
                    val got = if (i["twice"] != null) EnrolmentV3.verifyProof(rec, secret, i.s("transcript"), i["proof"]!!) else first
                    assertEquals(name, expect, got)
                    if (expect == "ok") {
                        val f = creds[i.s("credential")]!!.jsonObject
                        val again = EnrolmentV3.prove(DeterministicSigner(h(f.s("edSeed")), h(f.s("mldsaXi"))), h(f.s("kemUnlockSeed")),
                            if (rec.kemBackupPub == null) null else h(f.s("kemBackupSeed")), rec, i["challenge"]!!, i.s("transcript"))
                        assertEquals(name, i["proof"], again)
                    }
                }
                "matrix" -> assertEquals(name, out!!["secrets"],
                    JsonArray(EnrolmentV3.secretsAllowed(i.s("kind"), i["permissions"]!!.jsonArray.map { it.jsonPrimitive.content }).map(::JsonPrimitive)))
                "result" -> {
                    val f = creds[i.s("credential")]!!.jsonObject
                    var r: EnrolmentV3.Accepted? = null
                    assertEquals(name, expect, code {
                        r = EnrolmentV3.acceptResult(i["message"]!!, f.s("credId"), f.s("recordHash"), i["requested"]!!.jsonArray.map { it.jsonPrimitive.content },
                            i.s("channel"), f.hOpt("kemBackupSeed"), now, verifyReceipt = { stubReceipt(it) })
                    })
                    r?.let {
                        val got = JsonObject(linkedMapOf(
                            "version" to it.state.body["version"]!!, "stateHash" to JsonPrimitive(it.state.stateHash),
                            "permissions" to JsonArray(it.permissions.map(::JsonPrimitive)),
                            "secrets" to JsonObject(it.secrets.mapValues { e -> JsonPrimitive(x(e.value)) }), "stored" to it.stored.json(),
                        ))
                        assertEquals(name, out, got)
                    }
                }
                "stored" -> {
                    val f = creds[i.s("credential")]!!.jsonObject
                    val t = i["trusted"]!!.jsonObject
                    val a = t["approver"]!!.jsonObject
                    var opened: Map<String, ByteArray>? = null
                    assertEquals(name, expect, code {
                        opened = EnrolmentV3.openStored(i["stored"]!!, t.s("accountId"), t.s("credId"), t.s("version").toLong(), t.s("stateHash"),
                            t.s("umkEpoch").toLong(), a.s("credId"), h(a.s("edPub")), h(a.s("mldsaPub")), h(f.s("kemBackupSeed")))
                    })
                    opened?.let { assertEquals(name, out, JsonObject(mapOf("secrets" to JsonObject(it.mapValues { e -> JsonPrimitive(x(e.value)) })))) }
                }
                "grant" -> {
                    val f = creds[i.s("credential")]!!.jsonObject
                    val hops = i["hops"]!!.jsonArray.toList()
                    val states = ArrayList<AuthState.State>()
                    for (hop in hops) states.add(AuthState.verifyHop(states.lastOrNull(), hop, now = now))
                    var got: Pair<Long, Map<String, ByteArray>>? = null
                    assertEquals(name, expect, code {
                        got = EnrolmentV3.acceptGrantDelivery(i["message"]!!, states, hops, states.last(), f.s("credId"), h(f.s("kemBackupSeed")), now)
                    })
                    got?.let {
                        assertEquals(name, out, JsonObject(mapOf("version" to JsonPrimitive(it.first), "secrets" to JsonObject(it.second.mapValues { e -> JsonPrimitive(x(e.value)) }))))
                    }
                }
                else -> error("unknown kind ${c.s("kind")}")
            }
        }
    }

    /** The stand-in for P46 the vectors name: a receipt under the fixture key is verified at `now`. */
    private fun stubReceipt(r: JsonElement?): AuthState.VerifiedHeadReceipt? {
        val o = r as? JsonObject ?: return null
        val fx = v["fixtures"]!!.jsonObject
        if (o["sig"]?.jsonObject?.get("key") != fx["receiptKeyId"] || o["accountId"] != fx["accountId"]) return null
        val now = v["now"]!!.jsonPrimitive.long
        return AuthState.VerifiedHeadReceipt(o.s("accountId"), o.s("version").toLong(), o.s("stateHash"), o.s("pending"), o.s("issuedAt").toLong(), now, 0, true)
    }

    /** D on a phone: a result built here is accepted by the same port; order, single result and a stale head are enforced. */
    @Test
    fun approverRoundTrip() {
        val now = v["now"]!!.jsonPrimitive.long
        val c = cases("result-member-phone")
        val msg = c["input"]!!.jsonObject["message"]!!.jsonObject
        val hops = msg["hops"]!!.jsonArray.map { it.jsonObject }
        fun soft(n: String): SoftwareCredentialSecrets {
            val f = creds[n]!!.jsonObject
            return SoftwareCredentialSecrets(h(f.s("edSeed")), h(f.s("mldsaXi")), h(f.s("kemUnlockSeed")), f.hOpt("kemBackupSeed"))
        }
        val admin = soft("admin-phone")
        val member = soft("member-phone")
        val rec = Credential.parseRecord(creds["member-phone"]!!.jsonObject["record"])
        val fx = v["fixtures"]!!.jsonObject
        val transcript = fx.s("transcript")
        val (chMsg, secret) = EnrolmentV3.challenge(fx.s("accountId"), rec)
        val proof = EnrolmentV3.prove(member, rec, chMsg, transcript)
        val secrets = mapOf("visitor-root" to ByteArray(32) { 7 })
        fun build(freshness: String = "fresh") = EnrolmentV3.result(hops, secret, admin, rec.credIdHex, rec, secrets, msg["receipt"]!!, freshness, transcript)
        assertEquals("enrol-mismatch", code { build() })
        assertEquals("ok", EnrolmentV3.verifyProof(rec, secret, transcript, proof))
        assertEquals("replayed", EnrolmentV3.verifyProof(rec, secret, transcript, proof))
        assertEquals("auth-state-stale", code { build("auth-state-stale") })
        val result = build()
        assertEquals("replayed", code { build() })
        val a = EnrolmentV3.acceptResult(result, rec.credIdHex, rec.recordHashHex, c["input"]!!.jsonObject["requested"]!!.jsonArray.map { it.jsonPrimitive.content },
            transcript, member.kemBackupSeed, now, verifyReceipt = { stubReceipt(it) })
        assertTrue(a.secrets["visitor-root"]!!.all { it == 7.toByte() })
        val srk = h(fx.s("srk"))
        for ((n, want) in fx["subRoots"]!!.jsonObject) assertEquals(n, want.jsonPrimitive.content, x(EnrolmentV3.deriveSubRoot(srk, n)))
    }

    private fun cases(name: String) = v["cases"]!!.jsonArray.map { it.jsonObject }.first { it.s("name") == name }
}
