package com.flagshipserver.app.core.pq

import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive

/**
 * The box's X-Wing receive key (pq-suites.md §23), the Kotlin twin of packages/protocol/src/boxKem.ts (same
 * checks, same codes). keyd holds it next to the STK; the STK's hybrid key vouches for it:
 *
 *   flagship/box-kem-binding/v1|<serverDomain>|<stkPubHex>|<kemKeyIdHex>|<issuedAt>
 *
 * The phone seals the SWK, the CGK, their re-keys and a disk re-key's passphrase only to a receive key it
 * verified under the box's box-stk binding, itself checked under the STK this device pinned.
 * Vectors: packages/protocol/test-vectors/box-kem/vectors.json.
 */
object BoxKem {
    const val TAG_BINDING = "flagship/box-kem-binding/v1"
    const val PURPOSE_SWK_DELIVERY = "flagship/swk-delivery/v2"
    const val PURPOSE_CGK_DELIVERY = "flagship/cgk-delivery/v2"
    const val PURPOSE_SWK_REKEY = "flagship/swk-rekey-seal/v1"
    const val PURPOSE_CGK_REKEY = "flagship/cgk-rekey-seal/v1"
    const val PURPOSE_DISK_REKEY = "flagship/disk-rekey-seal/v1"
    private val PURPOSES = setOf(PURPOSE_SWK_DELIVERY, PURPOSE_CGK_DELIVERY, PURPOSE_SWK_REKEY, PURPOSE_CGK_REKEY, PURPOSE_DISK_REKEY)
    private val WITH_EPOCH = setOf(PURPOSE_SWK_REKEY, PURPOSE_CGK_REKEY)
    private val DOMAIN = Regex("^(?=.{1,253}$)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$")
    private val HEX32 = Regex("^[0-9a-f]{64}$")
    private const val MAX_SAFE = 9_007_199_254_740_991L

    class BoxKemException(val code: String) : Exception(code)

    private fun fail(code: String): Nothing = throw BoxKemException(code)

    fun keyIdHex(kemPub: ByteArray): String = PqHex.encode(PqHybrid.pqKeyId(PqHybrid.SUITE_HYBRID_SEAL_V1, kemPub))

    fun canonicalBinding(serverDomain: String, stkPubHex: String, kemPubHex: String, issuedAt: Long): ByteArray {
        if (!DOMAIN.matches(serverDomain) || !HEX32.matches(stkPubHex) || kemPubHex.length != 2432 || issuedAt !in 0..MAX_SAFE) fail("kem-malformed")
        val kem = PqHex.decode(kemPubHex) ?: fail("kem-malformed")
        try {
            PqHybrid.parseHybridSealPublicKey(kem)
        } catch (_: PqHybridException) {
            fail("kem-malformed")
        }
        return listOf(TAG_BINDING, serverDomain, stkPubHex, keyIdHex(kem), issuedAt.toString()).joinToString("|").toByteArray(Charsets.UTF_8)
    }

    private fun str(e: JsonElement?): String? = (e as? JsonPrimitive)?.takeIf { it.isString }?.content
    private fun num(e: JsonElement?): Long? {
        val p = e as? JsonPrimitive ?: return null
        if (p.isString) return null
        val d = p.content.toDoubleOrNull() ?: return null
        if (d.isNaN() || d.isInfinite() || d != Math.floor(d) || d < 0 || d > MAX_SAFE) return null
        return d.toLong()
    }

    /** Verifies the receive key under the STK binding the caller verified; returns the X-Wing public key. */
    fun verifyBinding(wire: JsonElement?, serverDomain: String, stkBinding: PqTrust.VerifiedBinding): ByteArray {
        val o = wire as? JsonObject ?: fail("kem-malformed")
        if (o.keys.sorted().joinToString(",") != "issuedAt,kemPubHex,serverDomain,signature,stkPubHex,v" || num(o["v"]) != 1L) fail("kem-malformed")
        val domainW = str(o["serverDomain"]) ?: fail("kem-malformed")
        val stk = str(o["stkPubHex"]) ?: fail("kem-malformed")
        val kemHex = str(o["kemPubHex"]) ?: fail("kem-malformed")
        val sig = str(o["signature"]) ?: fail("kem-malformed")
        val issued = num(o["issuedAt"]) ?: fail("kem-malformed")
        val canonical = canonicalBinding(domainW, stk, kemHex, issued)
        if (sig.length != PqHybrid.HYBRID_SIG_LEN * 2) fail("kem-malformed")
        val sigBytes = PqHex.decode(sig) ?: fail("kem-malformed")
        val domain = serverDomain.lowercase()
        if (domainW != domain) fail("kem-stk")
        if (stkBinding.role != "box-stk" || stkBinding.subjectId != domain || stkBinding.ed25519PubHex != stk) fail("kem-stk")
        try {
            PqHybrid.hybridVerify(stkBinding.hybridPublicKey, TAG_BINDING, canonical, sigBytes)
        } catch (_: PqHybridException) {
            fail("kem-signature")
        }
        return PqHex.decode(kemHex)!!
    }

    fun context(serverDomain: String, purpose: String, toEpoch: Long?): List<ByteArray> {
        val domain = serverDomain.lowercase()
        if (!DOMAIN.matches(domain) || purpose !in PURPOSES || (purpose in WITH_EPOCH) != (toEpoch != null)) fail("kem-malformed")
        if (toEpoch != null && toEpoch !in 0..MAX_SAFE) fail("kem-malformed")
        val d = domain.toByteArray(Charsets.UTF_8)
        return if (toEpoch == null) listOf(d) else listOf(d, toEpoch.toString().toByteArray(Charsets.UTF_8))
    }

    /** Seals a secret to the box's receive key ([eseed] for vectors only). */
    fun sealToBox(boxKemPub: ByteArray, purpose: String, serverDomain: String, toEpoch: Long? = null, plaintext: ByteArray, issuedAt: Long, eseed: ByteArray? = null): ByteArray {
        val ctx = context(serverDomain, purpose, toEpoch)
        val opts = PqHybrid.HybridSealOptions(purpose = purpose, senderKeyId = ByteArray(32), issuedAt = issuedAt)
        return if (eseed != null) PqHybrid.hybridSealWithRandomness(boxKemPub, opts, ctx, plaintext, eseed)
        else PqHybrid.hybridSeal(boxKemPub, opts, ctx, plaintext)
    }

    /** keyd opens these on a box; here for the vectors. */
    fun openAtBox(kemSeed: ByteArray, purpose: String, serverDomain: String, toEpoch: Long? = null, sealed: ByteArray): ByteArray =
        PqHybrid.hybridOpen(kemSeed, purpose, context(serverDomain, purpose, toEpoch), sealed).plaintext

    /**
     * The box's receive key from `.com`, verified: its box-stk binding under the STK this device pinned, then the
     * receive key under that binding. Throws when either is missing or wrong: nothing is sealed to a box whose
     * receive key this device could not check.
     */
    fun fetchVerified(serverDomain: String, stkPubHex: String, bindingJson: JsonElement?, kemJson: JsonElement?, now: Long = System.currentTimeMillis()): ByteArray {
        val domain = serverDomain.lowercase()
        if (bindingJson == null || kemJson == null) fail("kem-missing")
        val binding = try {
            PqTrust.verifyPqKeyBinding(bindingJson, PqTrust.Expectation(role = "box-stk", subjectId = domain, ed25519PubHex = stkPubHex, now = now))
        } catch (e: Exception) {
            fail("kem-stk")
        }
        return verifyBinding(kemJson, domain, binding)
    }
}
