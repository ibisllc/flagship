package com.flagshipserver.app.core.pq

import com.flagshipserver.app.core.pq.PqVectors.h
import com.flagshipserver.app.core.pq.PqVectors.x
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.long
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

// The Kotlin reader of packages/protocol/test-vectors/enrolment-v3/vectors.json (pq-suites.md §34.4); credential seeds
// come from test-vectors/credential fixtures.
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
                    val secret = EnrolmentV3.ChallengeSecret(
                        i.s("accountId"), sec.s("challenge"), h(sec.s("ssU")), h(ch.s("ctUnlock")),
                        sec.hOpt("ssB"), if (sec["ssB"] == null) null else h(ch.s("ctBackup")),
                    )
                    assertEquals(name, expect, EnrolmentV3.verifyProof(rec, secret, i.s("transcript"), i["proof"]!!))
                    if (expect == "ok") {
                        val f = creds[i.s("credential")]!!.jsonObject
                        val again = EnrolmentV3.prove(DeterministicSigner(h(f.s("edSeed")), h(f.s("mldsaXi"))), h(f.s("kemUnlockSeed")),
                            if (rec.kemBackupPub == null) null else h(f.s("kemBackupSeed")), rec, i["challenge"]!!, i.s("transcript"))
                        assertEquals(name, i["proof"], again)
                    }
                }
                "result" -> {
                    val f = creds[i.s("credential")]!!.jsonObject
                    var r: EnrolmentV3.Accepted? = null
                    assertEquals(name, expect, code {
                        r = EnrolmentV3.acceptResult(i["message"]!!, f.s("credId"), f.s("recordHash"), i["requested"]!!.jsonArray.map { it.jsonPrimitive.content },
                            f.hOpt("kemBackupSeed"), now)
                    })
                    r?.let {
                        val got = linkedMapOf<String, JsonElement>(
                            "version" to it.state.body["version"]!!, "stateHash" to JsonPrimitive(it.state.stateHash),
                            "permissions" to JsonArray(it.permissions.map(::JsonPrimitive)),
                        )
                        it.subRoots?.let { s -> got["subRoots"] = JsonObject(s.mapValues { e -> JsonPrimitive(e.value) }) }
                        it.walletKey?.let { w -> got["walletKey"] = JsonPrimitive(x(w)) }
                        it.umk?.let { u -> got["umk"] = JsonPrimitive(x(u)) }
                        assertEquals(name, out, JsonObject(got))
                    }
                }
                else -> error("unknown kind ${c.s("kind")}")
            }
        }
    }

    @Test
    fun freshEnrolmentRoundTrip() {
        val s = SoftwareCredentialSecrets.generate("phone")
        val rec = s.record("phone", CredentialCustody.SOFTWARE, 1)
        val transcript = x(ByteArray(32).also(QrPipeV3.rng::nextBytes))
        val (msg, secret) = EnrolmentV3.challenge(x(ByteArray(16).also(QrPipeV3.rng::nextBytes)), rec)
        val proof = EnrolmentV3.prove(s, rec, msg, transcript)
        assertEquals("ok", EnrolmentV3.verifyProof(rec, secret, transcript, proof))
        assertEquals("pop-bad-signature", EnrolmentV3.verifyProof(rec, secret, x(ByteArray(32)), proof))
        val hops = cases("result-member-phone")["input"]!!.jsonObject["message"]!!.jsonObject["hops"]!!.jsonArray.map { it.jsonObject }
        assertEquals("enrol-mismatch", code { EnrolmentV3.result(hops, JsonNull, rec.credIdHex, rec.credIdHex, rec) })
    }

    private fun cases(name: String) = v["cases"]!!.jsonArray.map { it.jsonObject }.first { it.s("name") == name }
}
