package com.flagshipserver.app.core.pq

import com.flagshipserver.app.core.pq.PqVectors.h
import com.flagshipserver.app.core.pq.PqVectors.x
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.long
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

// The Kotlin reader of packages/protocol/test-vectors/credential/vectors.json (pq-suites.md §27).
class CredentialVectorsTest {
    private val v = PqVectors.load("packages/protocol/test-vectors/credential/vectors.json")
    private val creds = v["fixtures"]!!.jsonObject["credentials"]!!.jsonObject

    private fun JsonObject.s(k: String) = this[k]!!.jsonPrimitive.content
    private fun JsonObject.hOpt(k: String) = this[k]?.let { h(it.jsonPrimitive.content) }

    private fun code(f: () -> Unit): String = try {
        f(); "ok"
    } catch (e: CredentialException) {
        e.code
    }

    @Test
    fun everyCase() {
        val cases = v["cases"]!!.jsonArray
        assertTrue(cases.size > 40)
        for (ce in cases) {
            val c = ce.jsonObject
            val name = c.s("name")
            val expect = c.s("expect")
            val i = c["input"]!!.jsonObject
            val out = c["output"]?.jsonObject
            when (c.s("kind")) {
                "credential-id" -> {
                    assertEquals(name, out!!.s("credId"), x(Credential.credentialId(h(i.s("edPub")), h(i.s("mldsaPub")))))
                    assertEquals(name, out.s("recordHash"), Credential.parseRecord(i["record"]).recordHashHex)
                }
                "record" -> {
                    var parsed: CredentialRecord? = null
                    assertEquals(name, expect, code { parsed = Credential.parseRecord(i["record"]) })
                    parsed?.let {
                        assertEquals(name, out!!.s("credId"), it.credIdHex)
                        assertEquals(name, out.s("recordHash"), it.recordHashHex)
                    }
                }
                "signature" -> {
                    val known = i["known"]!!.jsonArray.map { Credential.parseRecord(creds[it.jsonPrimitive.content]!!.jsonObject["record"]) }
                    assertEquals(name, expect, code { Credential.verifySignatureAmong(known, i.s("purpose"), h(i.s("payload")), i["sig"]) })
                }
                "pop" -> {
                    val r = Credential.parseRecord(i["record"])
                    val transcript = if (i.s("transcript") == "none") null else h(i.s("transcript"))
                    val ssB = i.hOpt("ssB")
                    assertEquals(name, expect, code {
                        Credential.verifyEnrolmentProof(r, h(i.s("accountId")), h(i.s("challenge")), transcript, h(i.s("ssU")), ssB, i["pop"], i["popCheckpoint"], h(i.s("kemConfirm")))
                    })
                    val f = creds[i.s("credential")]!!.jsonObject
                    assertEquals(name, i.s("ssU"), x(PqHybrid.xwingDecapsulate(h(i.s("ctU")), h(f.s("kemUnlockSeed")))))
                    i.hOpt("ctB")?.let { assertEquals(name, i.s("ssB"), x(PqHybrid.xwingDecapsulate(it, h(f.s("kemBackupSeed"))))) }
                    if (expect == "ok") {
                        assertEquals(name, out!!.s("statement"), Credential.popStatement(h(i.s("accountId")), r.credId, r.recordHash, h(i.s("challenge")), transcript))
                        val resp = Credential.kemConfirmRespond(
                            h(f.s("kemUnlockSeed")), if (i["ctB"] == null) null else h(f.s("kemBackupSeed")), h(i.s("accountId")), r.credId,
                            h(i.s("challenge")), r.recordHash, h(i.s("ctU")), i.hOpt("ctB"),
                        )
                        assertEquals(name, out.s("kemConfirm"), x(resp))
                    }
                }
                else -> error("unknown kind in $name")
            }
        }
    }

    @Test
    fun fixtureRecordsFromSeedsAndDeterministicSignature() {
        val f = creds["admin-phone"]!!.jsonObject
        val rec = f["record"]!!.jsonObject
        val s = SoftwareCredentialSecrets(
            h(f.s("edSeed")), h(f.s("mldsaXi")), h(f.s("kemUnlockSeed")), h(f.s("kemBackupSeed")),
            SoftwareHybridKey(h(f.s("ckptEdSeed")), h(f.s("ckptMldsaXi"))),
        )
        val r = s.record("phone", CredentialCustody.of(rec.s("custody"))!!, CredentialUv.of(rec.s("uv"))!!, rec["createdAt"]!!.jsonPrimitive.long)
        assertEquals(f.s("credId"), r.credIdHex)
        assertEquals(f.s("recordHash"), r.recordHashHex)
        val c = v["cases"]!!.jsonArray.map { it.jsonObject }.first { it.s("name") == "sig-ok" }
        val i = c["input"]!!.jsonObject
        val m = PqHybrid.hybridSigMessage(s.edPub + s.mldsaPub, i.s("purpose"), h(i.s("payload")))
        val ml = PqHybrid.mldsa65Sign(s.mldsaSeed, m, PqHybrid.utf8(PqHybrid.TAG_HYBRID_SIG_ED25519_MLDSA65_V1), deterministic = true)
        assertEquals(i["sig"]!!.jsonObject.s("mldsa"), x(ml))
        assertEquals(i["sig"]!!.jsonObject.s("ed"), x(s.edSign(m)))
    }

    @Test
    fun freshCredentialSignsAndEnrols() {
        val s = SoftwareCredentialSecrets.generate("phone")
        val r = s.record("phone", CredentialCustody.HARDWARE_WRAPPED, CredentialUv.PER_USE, 1)
        val account = ByteArray(16) { 7 }
        val challenge = ByteArray(32) { 9 }
        val ch = Credential.kemConfirmChallenge(r)
        val confirm = Credential.kemConfirmRespond(s.kemUnlockSeed, s.kemBackupSeed, account, r.credId, challenge, r.recordHash, ch.ctU, ch.ctB)
        val st = PqHybrid.utf8(Credential.popStatement(account, r.credId, r.recordHash, challenge, null))
        val pop = Credential.sign(s, Credential.TAG_ENROL_POP, st)
        val popCheckpoint = Credential.signWithCheckpointKey(s.checkpoint!!, Credential.TAG_ENROL_POP, st)
        Credential.verifyEnrolmentProof(r, account, challenge, null, ch.ssU, ch.ssB, pop.json(), popCheckpoint, confirm)
        assertEquals("pop-bad-signature", code { Credential.verifyEnrolmentProof(r, account, challenge, null, ch.ssU, ch.ssB, pop.json(), null, confirm) })
        assertEquals("kem-confirm-failed", code { Credential.verifyEnrolmentProof(r, account, challenge, null, ch.ssU, null, pop.json(), popCheckpoint, confirm) })
    }

    @Test
    fun custodyOrderAndTheWeakerHalf() {
        assertEquals(CredentialCustody.HARDWARE_WRAPPED, CredentialCustodyProbe(CredentialCustody.HARDWARE, CredentialCustody.HARDWARE_WRAPPED).label)
        assertTrue(CredentialCustody.HARDWARE.meets(CredentialCustody.HARDWARE_WRAPPED))
        assertFalse(CredentialCustody.SOFTWARE.meets(CredentialCustody.HARDWARE_WRAPPED))
    }
}
