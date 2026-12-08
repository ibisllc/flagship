package com.flagshipserver.app.core.vault

import com.flagshipserver.app.core.HexUtil
import com.flagshipserver.app.core.voici.VoiciVectorsTest.Companion.vectorsFile
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.long
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class VaultOwnerV3Test {
    @Test fun matchesSharedKeysAndIndependentComponentSeeds() {
        val cases = Json.parseToJsonElement(vectorsFile("packages/protocol/test-vectors/vault-owner-v3/vectors.json").readText()).jsonObject["cases"]!!.jsonArray
        val ed = mutableSetOf<String>(); val ml = mutableSetOf<String>(); val pubs = mutableSetOf<String>()
        for (value in cases) {
            val row = value.jsonObject
            fun text(name: String) = row[name]!!.jsonPrimitive.content
            val seed = HexUtil.decode(text("umkSeedHex"))!!
            val key = VaultOwnerV3.derive(seed, text("vaultId"), row["generation"]!!.jsonPrimitive.long)
            assertEquals(text("publicKeyHex"), HexUtil.encode(key.publicKey))
            assertEquals(text("secretKeyHex"), HexUtil.encode(key.secretKey))
            assertEquals(text("edSeedHex"), HexUtil.encode(key.secretKey.copyOfRange(0, 32)))
            assertEquals(text("mlDsaSeedHex"), HexUtil.encode(key.secretKey.copyOfRange(32, 64)))
            assertEquals(text("umkSeedHex"), HexUtil.encode(seed))
            ed.add(HexUtil.encode(key.secretKey.copyOfRange(0, 32))); ml.add(HexUtil.encode(key.secretKey.copyOfRange(32, 64))); pubs.add(HexUtil.encode(key.publicKey))
            key.secretKey.fill(0)
        }
        assertEquals(cases.size, ed.size); assertEquals(cases.size, ml.size); assertEquals(cases.size, pubs.size)
    }
    @Test fun rejectsMalformedInputsAndUnsafeWireGenerations() {
        val seed = ByteArray(32) { 1 }; val vault = "a1".repeat(16)
        for (size in listOf(0, 31, 33)) assertThrows(IllegalArgumentException::class.java) { VaultOwnerV3.derive(ByteArray(size), vault, 0) }
        for (bad in listOf("", "AA".repeat(16), "é".repeat(16), vault + "00")) assertThrows(IllegalArgumentException::class.java) { VaultOwnerV3.derive(seed, bad, 0) }
        for (generation in listOf(-1L, 9_007_199_254_740_992L, Long.MAX_VALUE)) assertThrows(IllegalArgumentException::class.java) { VaultOwnerV3.derive(seed, vault, generation) }
    }
}
