// The v2 auto-unlock lease's signer rule and bytes. The boot worker verifies the lease body against the IRK in
// the Authorization header (boot-core handleDepositLease) and answers 403
// "invalid lease signature" for anything else; with the admin root signing, no
// lease was ever stored and every restart asked the phone again. The mock
// mailbox applies the worker's rule, and the shared vector fixes both
// signatures over the real canonical bytes (packages/protocol/test-vectors/
// auto-unlock-lease, also read by the TypeScript side).

package com.flagshipserver.app.core

import com.flagshipserver.app.api.MockSecretMailboxClient
import com.google.crypto.tink.subtle.Ed25519Sign
import com.google.crypto.tink.subtle.Ed25519Verify
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.long
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.File

class AutoUnlockLeaseSignerTest {
    private val user = "alice"
    private val domain = "kitchen.alice.flagship.services"
    private val issuedAt = 1_750_000_000_000L
    private val irkSeed = ByteArray(32) { 7 }
    private val irkKp = Ed25519Sign.KeyPair.newKeyPairFromSeed(irkSeed)
    private val adminKp = Ed25519Sign.KeyPair.newKeyPairFromSeed(ByteArray(32) { 9 })
    private val stkKp = Ed25519Sign.KeyPair.newKeyPairFromSeed(ByteArray(32) { 5 })
    private val stkPubHex = HexUtil.encode(stkKp.publicKey)
    private val luksKey = ByteArray(64) { it.toByte() }

    private fun verifies(pub: ByteArray, sig: ByteArray, msg: ByteArray) =
        runCatching { Ed25519Verify(pub).verify(sig, msg) }.isSuccess

    @Test fun theMockWorkerRefusesARootSignedLeaseLikeTheRealOne() {
        val mock = MockSecretMailboxClient()
        val lease = AutoUnlockLeaseV2.build(domain, stkKp.publicKey, "a".repeat(32), luksKey, issuedAt, issuedAt + 60_000)
        val wire = com.flagshipserver.app.api.BoxSealedLeaseWire(
            lease.serverDomain, HexUtil.encode(lease.stkPub), lease.leaseId, HexUtil.encode(lease.sealedKey),
            lease.issuedAt, lease.expiresAt, lease.maxUses,
        )
        val auth = BootAuth.ownerHeader(
            domain, "PUT", "/api/boot/lease", Ed25519Sign(irkKp.privateKey), HexUtil.encode(irkKp.publicKey),
            issuedAt, ByteArray(16) { 2 },
        )
        val e = runCatching {
            runBlocking { mock.depositBoxSealedLease(wire, HexUtil.encode(lease.sign(Ed25519Sign(adminKp.privateKey))), auth) }
        }.exceptionOrNull() as HttpException
        assertEquals(403, e.status)
        assertTrue(e.body.contains("invalid lease signature"))
        assertFalse(mock.secondBoot(domain))
        runBlocking { mock.depositBoxSealedLease(wire, HexUtil.encode(lease.sign(Ed25519Sign(irkKp.privateKey))), auth) }
        assertTrue(mock.secondBoot(domain))
    }

    // ── the shared vector ────────────────────────────────────────────────────

    private fun vectors(): kotlinx.serialization.json.JsonObject {
        val rel = "packages/protocol/test-vectors/auto-unlock-lease/vectors.json"
        var dir: File? = File(System.getProperty("user.dir")!!).absoluteFile
        var hops = 0
        while (dir != null && hops < 14) {
            val f = File(dir, rel)
            if (f.isFile) return Json.parseToJsonElement(f.readText()).jsonObject
            dir = dir.parentFile; hops++
        }
        fail("could not locate $rel"); error("unreachable")
    }

    @Test fun theSharedVectorPinsTheCanonicalBytesAndBothSignatures() {
        val v = vectors()
        fun s(k: String) = v[k]!!.jsonPrimitive.content
        val l = v["lease"]!!.jsonObject
        fun ls(k: String) = l[k]!!.jsonPrimitive.content
        val lease = AutoUnlockLeaseV2(
            ls("serverDomain"), HexUtil.decode(ls("stkPubHex"))!!, ls("leaseId"), HexUtil.decode(ls("sealedKeyHex"))!!,
            l["issuedAt"]!!.jsonPrimitive.long, l["expiresAt"]!!.jsonPrimitive.long,
        )
        assertEquals(s("canonical"), String(lease.canonicalBytes()))
        val irk = Ed25519Sign.KeyPair.newKeyPairFromSeed(HexUtil.decode(s("irkSeedHex"))!!)
        val admin = Ed25519Sign.KeyPair.newKeyPairFromSeed(HexUtil.decode(s("adminSeedHex"))!!)
        assertEquals(s("irkPubHex"), HexUtil.encode(irk.publicKey))
        assertEquals(s("irkSignatureHex"), HexUtil.encode(lease.sign(Ed25519Sign(irk.privateKey))))
        assertEquals(s("adminSignatureHex"), HexUtil.encode(lease.sign(Ed25519Sign(admin.privateKey))))
        // The worker's check: the admin-root signature does not verify under the IRK.
        assertFalse(verifies(irk.publicKey, HexUtil.decode(s("adminSignatureHex"))!!, lease.canonicalBytes()))
        assertTrue(verifies(irk.publicKey, HexUtil.decode(s("irkSignatureHex"))!!, lease.canonicalBytes()))
        assertArrayEquals(lease.canonicalBytes(), s("canonical").toByteArray())
    }
}
