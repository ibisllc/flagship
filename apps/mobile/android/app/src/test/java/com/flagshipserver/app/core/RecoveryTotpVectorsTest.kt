// Runs packages/protocol/test-vectors/recovery-totp/vectors.json: the admin's code check on the
// cloud-recovery download (flagship/recovery-totp/v1).

package com.flagshipserver.app.core

import com.google.crypto.tink.subtle.Ed25519Sign
import com.google.crypto.tink.subtle.Ed25519Verify
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class RecoveryTotpVectorsTest {
    private val json = Json { ignoreUnknownKeys = true }

    private fun vectors() = run {
        val rel = "packages/protocol/test-vectors/recovery-totp/vectors.json"
        var dir: File? = File(System.getProperty("user.dir")!!).absoluteFile
        var found: File? = null
        var hops = 0
        while (dir != null && hops < 14 && found == null) {
            val f = File(dir, rel)
            if (f.isFile) found = f
            dir = dir.parentFile
            hops += 1
        }
        json.parseToJsonElement(requireNotNull(found) { "could not locate $rel" }.readText()).jsonObject
    }

    @Test
    fun secretDigestMatchesTheSharedVector() {
        val v = vectors()
        val secret = v["secretBase32"]!!.jsonPrimitive.content
        val want = v["secretDigestHex"]!!.jsonPrimitive.content
        assertEquals(want, RecoveryTotpChange.secretDigestHex(secret))
        // Normalised: lower case, spaces and padding make no difference.
        assertEquals(want, RecoveryTotpChange.secretDigestHex(secret.lowercase().chunked(4).joinToString(" ") + "=="))
    }

    @Test
    fun canonicalBytesAndSignaturesMatchTheSharedVectors() {
        val v = vectors()
        val seed = HexUtil.decode(v["adminSeedHex"]!!.jsonPrimitive.content)!!
        val pub = HexUtil.decode(v["adminPubHex"]!!.jsonPrimitive.content)!!
        assertEquals(HexUtil.encode(pub), HexUtil.encode(Ed25519Sign.KeyPair.newKeyPairFromSeed(seed).publicKey))
        val cases = v["cases"]!!.jsonArray
        assertEquals(2, cases.size)
        for (c in cases) {
            val o = c.jsonObject
            val change = json.decodeFromJsonElement(RecoveryTotpChange.serializer(), o["change"]!!)
            val bytes = change.canonicalBytes()
            assertEquals(o["name"]!!.jsonPrimitive.content, o["canonical"]!!.jsonPrimitive.content, String(bytes, Charsets.UTF_8))
            // Ed25519 is deterministic: the app's signature over these bytes is the vector's.
            assertEquals(o["signatureHex"]!!.jsonPrimitive.content, HexUtil.encode(Ed25519Sign(seed).sign(bytes)))
            Ed25519Verify(pub).verify(HexUtil.decode(o["signatureHex"]!!.jsonPrimitive.content)!!, bytes)
        }
    }

    @Test
    fun invalidChangesCannotBeSigned() {
        val invalid = vectors()["invalid"]!!.jsonArray
        assertTrue(invalid.isNotEmpty())
        for (c in invalid) {
            val o = c.jsonObject
            val change = json.decodeFromJsonElement(RecoveryTotpChange.serializer(), o["change"]!!)
            assertThrows(o["name"]!!.jsonPrimitive.content, IllegalArgumentException::class.java) { change.canonicalBytes() }
        }
    }

    @Test
    fun theBuildersNameTheSecretOrNone() {
        val v = vectors()
        val secret = v["secretBase32"]!!.jsonPrimitive.content
        val on = RecoveryTotpChange.turnOn("Alice", secret, 1_765_000_000_000L, ByteArray(16) { 0x0a })
        assertEquals(v["cases"]!!.jsonArray[0].jsonObject["canonical"]!!.jsonPrimitive.content, String(on.canonicalBytes(), Charsets.UTF_8))
        val off = RecoveryTotpChange.turnOff("alice", 1_765_000_060_000L, ByteArray(16) { 0x0b })
        assertEquals(v["cases"]!!.jsonArray[1].jsonObject["canonical"]!!.jsonPrimitive.content, String(off.canonicalBytes(), Charsets.UTF_8))
        assertEquals("alice", on.username)
    }
}
