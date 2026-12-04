package com.flagshipserver.app.core.pq

import com.flagshipserver.app.core.ServerKeys
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import java.security.MessageDigest

/**
 * The disk key's copy on `.com`, quantum-safe (pq-suites.md §24), the Kotlin twin of
 * packages/protocol/src/diskDeposit.ts (same bytes, same codes).
 *
 * The copy is hybrid-sealed (X-Wing) to the account receive key, derived from the account root:
 *   accountKemSeed = HKDF-SHA256(UMK, salt "", info "flagship/account-kem/v1", 32)
 * whose public half the account key (IRK) vouches for on `.com` (flagship/account-kem-binding/v1), so the installer
 * and the box can seal to it. A server installed before 0.5 still has an X25519 copy: the device that opens it seals
 * the same key again and moves it (`/sealed-luks-key/hybrid`), once.
 * Vectors: packages/protocol/test-vectors/disk-deposit/vectors.json.
 */
object DiskDeposit {
    const val INFO_ACCOUNT_KEM = "flagship/account-kem/v1"
    const val TAG_BINDING = "flagship/account-kem-binding/v1"
    const val PURPOSE = "flagship/luks-deposit/v2"
    const val TAG_MIGRATION = "flagship/luks-deposit-hybrid/v1"
    private val MAGIC = "flagship/envelope/v2".toByteArray(Charsets.UTF_8)

    class DiskDepositException(val code: String) : Exception(code)

    fun accountKemSeed(umk: ByteArray): ByteArray {
        if (umk.size != 32) throw DiskDepositException("account-kem-malformed")
        return ServerKeys.hkdf32(umk, INFO_ACCOUNT_KEM)
    }

    fun accountKemPublicKey(kemSeed: ByteArray): ByteArray = PqHybrid.hybridSealKeygen(kemSeed).publicKey

    fun keyIdHex(kemPub: ByteArray): String = PqHex.encode(PqHybrid.pqKeyId(PqHybrid.SUITE_HYBRID_SEAL_V1, kemPub))

    fun canonicalBinding(username: String, irkPubHex: String, kemPubHex: String, issuedAt: Long): ByteArray {
        val kem = PqHex.decode(kemPubHex) ?: throw DiskDepositException("account-kem-malformed")
        if (kem.size != PqHybrid.HYBRID_SEAL_PUBLIC_KEY_LEN || issuedAt < 0) throw DiskDepositException("account-kem-malformed")
        return listOf(TAG_BINDING, username, irkPubHex, keyIdHex(kem), issuedAt.toString()).joinToString("|").toByteArray(Charsets.UTF_8)
    }

    /** The binding wire (`PUT /api/accounts/:u/account-kem`), signed by the account key. */
    fun bindingJson(username: String, kemSeed: ByteArray, irkSeed: ByteArray, issuedAt: Long): JsonObject {
        val u = username.lowercase()
        val irkPubHex = PqHex.encode(PqHybrid.ed25519PublicKey(irkSeed))
        val kemPubHex = PqHex.encode(accountKemPublicKey(kemSeed))
        val sig = PqHybrid.ed25519Sign(irkSeed, canonicalBinding(u, irkPubHex, kemPubHex, issuedAt))
        return buildJsonObject {
            put("v", 1); put("username", u); put("irkPubHex", irkPubHex); put("kemPubHex", kemPubHex)
            put("issuedAt", issuedAt); put("signature", PqHex.encode(sig))
        }
    }

    /** Whether a stored copy is the hybrid form (else the pre-0.5 X25519 copy, read only to migrate it). */
    fun isHybrid(sealed: ByteArray): Boolean =
        sealed.size > MAGIC.size && sealed[0].toInt() == MAGIC.size && sealed.copyOfRange(1, 1 + MAGIC.size).contentEquals(MAGIC)

    private fun context(serverDomain: String) = listOf(serverDomain.lowercase().toByteArray(Charsets.UTF_8))

    fun seal(accountKemPub: ByteArray, serverDomain: String, diskKey: ByteArray, issuedAt: Long, eseed: ByteArray? = null): ByteArray {
        if (diskKey.size !in 16..256) throw DiskDepositException("deposit-malformed")
        val opts = PqHybrid.HybridSealOptions(purpose = PURPOSE, senderKeyId = ByteArray(32), issuedAt = issuedAt)
        return if (eseed != null) PqHybrid.hybridSealWithRandomness(accountKemPub, opts, context(serverDomain), diskKey, eseed)
        else PqHybrid.hybridSeal(accountKemPub, opts, context(serverDomain), diskKey)
    }

    fun open(kemSeed: ByteArray, serverDomain: String, sealed: ByteArray): ByteArray =
        PqHybrid.hybridOpen(kemSeed, PURPOSE, context(serverDomain), sealed).plaintext

    /** The hybrid copy opened with the first of [umks] that opens it, or null. */
    fun openWithAny(umks: List<ByteArray>, serverDomain: String, sealed: ByteArray): ByteArray? =
        umks.firstNotNullOfOrNull { umk -> runCatching { open(accountKemSeed(umk), serverDomain, sealed) }.getOrNull() }

    /**
     * `.com`'s copy of a disk key, either form: the hybrid copy with the account receive key of [umk] (the open
     * account root), a pre-0.5 copy with [irkSeed]. Throws when neither opens it.
     */
    fun openCopy(serverDomain: String, sealed: ByteArray, irkSeed: ByteArray, umk: ByteArray? = com.flagshipserver.app.keystore.Keystore.umkSeedIfOpen()): ByteArray =
        try {
            if (isHybrid(sealed)) open(accountKemSeed(umk ?: throw DiskDepositException("account-locked")), serverDomain, sealed)
            else com.flagshipserver.app.core.SecretSeal.openWithEd25519Seed(sealed, irkSeed)
        } finally {
            umk?.fill(0)
        }

    fun canonicalMigration(serverDomain: String, sealedKeyDigestHex: String, replacesDigestHex: String, issuedAt: Long): ByteArray =
        listOf(TAG_MIGRATION, serverDomain, sealedKeyDigestHex, replacesDigestHex, issuedAt.toString()).joinToString("|").toByteArray(Charsets.UTF_8)

    /** The body of `POST /api/server/:host/sealed-luks-key/hybrid` (the move of a pre-0.5 copy). [eseed] for vectors only. */
    fun migrationBody(serverDomain: String, diskKey: ByteArray, classicalSealed: ByteArray, kemSeed: ByteArray, irkSeed: ByteArray, issuedAt: Long, eseed: ByteArray? = null): JsonObject {
        val d = serverDomain.lowercase()
        val sealed = seal(accountKemPublicKey(kemSeed), d, diskKey, issuedAt, eseed)
        val sha = { b: ByteArray -> PqHex.encode(MessageDigest.getInstance("SHA-256").digest(b)) }
        val digest = sha(sealed)
        val replaces = sha(classicalSealed)
        val sig = PqHybrid.ed25519Sign(irkSeed, canonicalMigration(d, digest, replaces, issuedAt))
        return buildJsonObject {
            put("migration", buildJsonObject { put("serverDomain", d); put("sealedKeyDigestHex", digest); put("replacesDigestHex", replaces); put("issuedAt", issuedAt) })
            put("signatureHex", PqHex.encode(sig))
            put("sealedKey", PqHex.encode(sealed))
        }
    }
}
