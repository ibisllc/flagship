package com.flagshipserver.app.core.vault

import com.flagshipserver.app.core.HexUtil
import com.flagshipserver.app.core.voici.VoiciVectorsTest.Companion.vectorsFile
import kotlinx.serialization.json.*
import org.junit.Assert.*
import org.junit.Test

class VaultAuthorityV3Test {
    private fun vectors() = Json.parseToJsonElement(vectorsFile("packages/protocol/test-vectors/vault-authority-v3/vectors.json").readText()).jsonObject
    private fun changed(s: String) = (if (s.first() == '0') "1" else "0") + s.drop(1)
    @Test fun genesisCanonicalSignaturesAndTampering() {
        val v = vectors(); val secret = HexUtil.decode(v["ownerSecretKeyHex"]!!.jsonPrimitive.content)!!
        for (value in v["genesis"]!!.jsonArray) {
            val row = value.jsonObject; val r = row["record"]!!.jsonObject
            fun text(n: String) = r[n]!!.jsonPrimitive.content
            val g = VaultGenesisV3(text("vaultId"), text("ownerPub"), r["ownerGeneration"]!!.jsonPrimitive.long, text("policyDigest"), text("recoveryPub"))
            val sig = row["signature"]!!.jsonPrimitive.content
            assertEquals(row["canonical"]!!.jsonPrimitive.content, VaultAuthorityV3.genesisCanonical(g).toString(Charsets.UTF_8))
            assertEquals(row["digest"]!!.jsonPrimitive.content, VaultAuthorityV3.genesisDigest(g))
            assertTrue(VaultAuthorityV3.verifyGenesis(g, sig))
            assertTrue(VaultAuthorityV3.verifyGenesis(g, VaultAuthorityV3.signGenesis(g, secret)))
            for (bad in listOf(g.copy(vaultId = changed(g.vaultId)), g.copy(ownerPub = changed(g.ownerPub)), g.copy(policyDigest = changed(g.policyDigest)),
                g.copy(ownerGeneration = 1), g.copy(recoveryPub = if (g.recoveryPub.isEmpty()) g.ownerPub else changed(g.recoveryPub)))) assertFalse(VaultAuthorityV3.verifyGenesis(bad, sig))
            assertFalse(VaultAuthorityV3.verifyGenesis(g, sig.take(128)))
            for (offset in listOf(0, 128)) assertFalse(VaultAuthorityV3.verifyGenesis(g, sig.take(offset) + changed(sig.drop(offset))))
            for (n in listOf(-1L, 9_007_199_254_740_992L)) assertThrows(IllegalArgumentException::class.java) { VaultAuthorityV3.genesisCanonical(g.copy(ownerGeneration = n)) }
        }
    }
    @Test fun enrollmentBindsEveryField() {
        val row = vectors()["enrollment"]!!.jsonObject; val r = row["record"]!!.jsonObject.mapValues { it.value.jsonPrimitive.content }
        fun enrollment(r: Map<String, String>) = VaultWriterEnrollmentV3(r.getValue("vaultId"), r.getValue("genesisDigest"), r.getValue("stateDigest"), r.getValue("grantId"), r.getValue("writerPub"), r.getValue("permissionsDigest"), r.getValue("pairingSession"), r.getValue("challenge"))
        val e = enrollment(r); val sig = row["signature"]!!.jsonPrimitive.content
        assertEquals(row["canonical"]!!.jsonPrimitive.content, VaultAuthorityV3.enrollmentCanonical(e).toString(Charsets.UTF_8))
        assertTrue(VaultAuthorityV3.verifyWriterPossession(e, sig))
        for ((field, old) in r) assertFalse(VaultAuthorityV3.verifyWriterPossession(enrollment(r + (field to changed(old))), sig))
        assertFalse(VaultAuthorityV3.verifyWriterPossession(e, sig.take(128)))
        assertThrows(IllegalArgumentException::class.java) { VaultAuthorityV3.enrollmentCanonical(e.copy(challenge = "")) }
    }
}
