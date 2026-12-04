package com.flagshipserver.app.core.pq

import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.long
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The Kotlin half of packages/protocol/test-vectors/disk-deposit/vectors.json (the disk key's copy on `.com`,
 * pq-suites.md §24): the account receive key, its binding, the deposit and the move of a pre-0.5 copy, byte for byte
 * (Ed25519 is deterministic here).
 */
class DiskDepositVectorsTest {
    private val v = PqVectors.load("packages/protocol/test-vectors/disk-deposit/vectors.json")
    private fun JsonObject.s(k: String) = this[k]!!.jsonPrimitive.content
    private fun JsonObject.o(k: String) = this[k]!!.jsonObject
    private fun JsonObject.b(k: String) = PqVectors.h(s(k))
    private fun JsonObject.l(k: String) = this[k]!!.jsonPrimitive.long
    private val domain get() = v.s("serverDomain")

    @Test
    fun accountReceiveKeyAndBinding() {
        val kem = v.o("accountKem")
        val wire = v.o("binding").o("wire")
        val seed = DiskDeposit.accountKemSeed(v.b("umkHex"))
        assertEquals(kem.s("seedHex"), PqHex.encode(seed))
        assertEquals(kem.s("pubHex"), PqHex.encode(DiskDeposit.accountKemPublicKey(seed)))
        assertEquals(kem.s("keyIdHex"), DiskDeposit.keyIdHex(kem.b("pubHex")))
        assertEquals(v.o("binding").s("canonical"),
            String(DiskDeposit.canonicalBinding(wire.s("username"), wire.s("irkPubHex"), wire.s("kemPubHex"), wire.l("issuedAt")), Charsets.UTF_8))
        assertEquals(wire, DiskDeposit.bindingJson(v.s("username"), seed, v.b("irkSeedHex"), wire.l("issuedAt")))
    }

    @Test
    fun depositByteForByteAndRefusals() {
        val d = v.o("deposit")
        val sealed = DiskDeposit.seal(v.o("accountKem").b("pubHex"), domain, d.b("diskKeyHex"), d.l("issuedAt"), d.b("eseedHex"))
        assertEquals(d.s("sealedHex"), PqHex.encode(sealed))
        assertTrue(DiskDeposit.isHybrid(sealed))
        assertFalse(DiskDeposit.isHybrid(v.o("migration").b("classicalHex")))
        val seed = DiskDeposit.accountKemSeed(v.b("umkHex"))
        assertEquals(d.s("diskKeyHex"), PqHex.encode(DiskDeposit.open(seed, domain, sealed)))
        assertEquals(d.s("diskKeyHex"), PqHex.encode(DiskDeposit.openWithAny(listOf(ByteArray(32), v.b("umkHex")), domain, sealed)!!))
        for (r in v["openRefusals"]!!.jsonArray.map { it.jsonObject }) {
            val k = r["umkHex"]?.let { DiskDeposit.accountKemSeed(PqVectors.h(it.jsonPrimitive.content)) } ?: seed
            val got = try {
                DiskDeposit.open(k, r["serverDomain"]?.jsonPrimitive?.content ?: domain, sealed); "accepted"
            } catch (e: PqHybridException) {
                e.code
            }
            assertEquals(r.s("name"), r.s("code"), got)
        }
    }

    @Test
    fun migrationOfAClassicalCopy() {
        val m = v.o("migration")
        val st = m.o("statement")
        assertEquals(m.s("canonical"), String(DiskDeposit.canonicalMigration(st.s("serverDomain"), st.s("sealedKeyDigestHex"), st.s("replacesDigestHex"), st.l("issuedAt")), Charsets.UTF_8))
        val body = DiskDeposit.migrationBody(domain, v.o("deposit").b("diskKeyHex"), m.b("classicalHex"), DiskDeposit.accountKemSeed(v.b("umkHex")),
            v.b("irkSeedHex"), st.l("issuedAt"), m.b("resealEseedHex"))
        assertEquals(m.s("resealedHex"), body.s("sealedKey"))
        assertEquals(st, body.o("migration"))
        assertEquals(m.s("signatureHex"), body.s("signatureHex"))
    }
}
