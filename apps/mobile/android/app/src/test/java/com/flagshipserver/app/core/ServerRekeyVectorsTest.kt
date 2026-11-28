package com.flagshipserver.app.core

import com.flagshipserver.app.core.pq.PqHex
import com.flagshipserver.app.core.pq.PqHybrid
import com.flagshipserver.app.core.pq.PqVectors
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.long
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.MessageDigest

// The Kotlin half of packages/protocol/test-vectors/server-rekey/vectors.json: the SWK commitment and
// each re-key carrier, its canonical bytes, admin-root signature and seal, byte for byte.
class ServerRekeyVectorsTest {
    private val v = PqVectors.load("packages/protocol/test-vectors/server-rekey/vectors.json")
    private fun JsonObject.s(k: String) = this[k]!!.jsonPrimitive.content
    private fun JsonObject.o(k: String) = this[k]!!.jsonObject
    private fun JsonObject.b(k: String) = PqVectors.h(s(k))
    private val keys get() = v.o("keys")

    @Test
    fun swkCommitments() {
        for (c in v["swkCommit"]!!.jsonArray.map { it.jsonObject }) assertEquals(c.s("commitHex"), AccountKeyRotation.swkCommitHex(c.b("swkHex")))
    }

    @Test
    fun carriersByteForByte() {
        val root = keys.b("adminRootSeedHex")
        val sign = { m: ByteArray -> PqHybrid.ed25519Sign(root, m) }
        for (case in v["carriers"]!!.jsonArray.map { it.jsonObject }) {
            val want = case.o("carrier")
            val r = want.o("rekey")
            val seal = case.o("seal")
            val built = if (want.s("kind") == "cgk-rekey") {
                AccountKeyRotation.cgkRekeyCarrier(r.s("serverDomain"), r["toEpoch"]!!.jsonPrimitive.long, seal.b("plainHex"), keys.b("boxPubHex"),
                    r["issuedAt"]!!.jsonPrimitive.long, sign, null, seal.b("ephSeedHex"), seal.b("nonceHex"))
            } else {
                AccountKeyRotation.swkRekeyCarrier(r.s("serverDomain"), r["toEpoch"]!!.jsonPrimitive.long, case.b("oldSwkHex"), seal.b("plainHex"), keys.b("boxPubHex"),
                    r["issuedAt"]!!.jsonPrimitive.long, sign, null, seal.b("ephSeedHex"), seal.b("nonceHex"))
            }
            assertEquals(want, Json.parseToJsonElement(built.toString()))
            val opened = SecretSeal.openWithEd25519Seed(PqHex.decode(r.s("sealedHex"))!!, keys.b("boxSeedHex"))
            assertEquals(seal.s("plainHex"), PqHex.encode(opened))
        }
    }

    @Test
    fun resealConfirmsUnderTheNewKey() {
        val oldIrk = ByteArray(32) { 0x61 }
        val newIrk = ByteArray(32) { 0x62 }
        val diskKey = ByteArray(32) { 0x63 }
        val onFile = SecretSeal.sealForEd25519Recipient(diskKey, PqHybrid.ed25519PublicKey(oldIrk))
        val body = ServerRekeys.resealBody("Home.alice.flagship.services", onFile, oldIrk, newIrk, 2, 99)!!
        val again = PqHex.decode(body.s("sealedKey"))!!
        assertEquals(PqHex.encode(diskKey), PqHex.encode(SecretSeal.openWithEd25519Seed(again, newIrk)))
        val c = body.o("confirm")
        assertEquals(PqHex.encode(MessageDigest.getInstance("SHA-256").digest(again)), c.s("sealedKeyDigestHex"))
        val canonical = AccountKeyRotation.canonicalLuksRekeyConfirm(c.s("serverDomain"), 2, c.s("sealedKeyDigestHex"), 99)
        assertTrue(AccountKeyRotation.verifyRekey({ canonical }, body.s("signatureHex"), PqHex.encode(PqHybrid.ed25519PublicKey(newIrk))))
        // A copy already sealed to the new key is left alone.
        assertNull(ServerRekeys.resealBody("home.alice.flagship.services", again, oldIrk, newIrk, 2, 99))
    }
}
