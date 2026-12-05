package com.flagshipserver.app.core.pq

import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.longOrNull
import kotlinx.serialization.json.put
import org.bouncycastle.crypto.generators.Argon2BytesGenerator
import org.bouncycastle.crypto.params.Argon2Parameters

class RecoveryRecordV4Exception(val code: String, val got: String? = null) : Exception(code)

/**
 * Cloud recovery record v4, one per admin person (docs/architecture-v2/pq-suites.md §32.1 R2; Q01 P12, P12R): that
 * person's recovery authority and escrow KEM seeds and the state the record was written against, sealed under a key
 * from the person's recovery passkey's PRF output, whose salt the person's passphrase picks. The UMK and SRK are sealed
 * separately to the person's escrow KEM key (`flagship/escrow-umk/v1`, [sealUmk] / [openUmk]). Port of packages/protocol/src/recoveryRecordV4.ts; vectors
 * packages/protocol/test-vectors/recovery-record-v4 (RecoveryRecordV4VectorsTest).
 *
 * One version only (§26.1): a plaintext with another `v` is refused with `unsupported-version`.
 */
object RecoveryRecordV4 {
    const val TAG_ARGON2 = "flagship/recovery-argon2/v4"
    const val TAG_SALT = "flagship/recovery-salt/v4"
    const val TAG_WRAP = "flagship/recovery-wrap/v4"
    const val TAG_RECORD = "flagship/recovery-record/v4"
    const val TAG_ESCROW_UMK = "flagship/escrow-umk/v1"
    private val ZERO32 = "0".repeat(64)
    const val PASSPHRASE_MIN = 8
    private const val NONCE = 12
    private const val BLOB_MAX = 4096
    private val KEYS = setOf("accountId", "escrowKemSeed", "genesisHash", "head", "personId", "raEdSeed", "raMldsaXi", "v")

    /** `head` is the state the record was written against (§32.1 anchor fix: version 0 with zero hashes at signup). */
    data class Plaintext(
        val accountId: String,
        val personId: String,
        val raEdSeed: String,
        val raMldsaXi: String,
        val escrowKemSeed: String,
        val genesisHash: String,
        val headVersion: Long,
        val headStateHash: String,
    )

    private fun hex(s: String?, n: Int) = s != null && s.length == n * 2 && s.all { it in '0'..'9' || it in 'a'..'f' }
    private fun bad(): Nothing = throw RecoveryRecordV4Exception("bad-encoding")

    /** `master = Argon2id(passphrase, "flagship/recovery-argon2/v4|" + accountId + "|" + personId)`, m 46 MiB, t 3, p 1. */
    fun master(passphrase: String, accountId: String, personId: String): ByteArray {
        if (!hex(accountId, 16) || !hex(personId, 16) || passphrase.length < PASSPHRASE_MIN) bad()
        val params = Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
            .withVersion(Argon2Parameters.ARGON2_VERSION_13)
            .withSalt("$TAG_ARGON2|$accountId|$personId".toByteArray(Charsets.UTF_8))
            .withMemoryAsKB(46 * 1024).withIterations(3).withParallelism(1).build()
        return ByteArray(32).also { Argon2BytesGenerator().apply { init(params) }.generateBytes(passphrase.toByteArray(Charsets.UTF_8), it) }
    }

    /** The WebAuthn PRF input `eval.first`. */
    fun prfSalt(master: ByteArray): ByteArray {
        if (master.size != 32) bad()
        return hkdf32(master, ByteArray(32), TAG_SALT.toByteArray(Charsets.UTF_8))
    }

    fun recipientKeyId(passkeyCredentialId: ByteArray): String =
        PqHex.encode(MessageDigest.getInstance("SHA-256").digest(passkeyCredentialId).copyOf(16))

    /** info = accountId(16) ‖ personId(16) ‖ recipientKeyId(16) (§32.1 R2). */
    fun wrapKey(prfOut: ByteArray, accountId: String, personId: String, recipientKeyId: String): ByteArray {
        if (prfOut.size != 32 || !hex(accountId, 16) || !hex(personId, 16) || !hex(recipientKeyId, 16)) bad()
        return hkdf32(prfOut, TAG_WRAP.toByteArray(Charsets.UTF_8), PqHex.decode(accountId)!! + PqHex.decode(personId)!! + PqHex.decode(recipientKeyId)!!)
    }

    private fun hmac(key: ByteArray, msg: ByteArray): ByteArray =
        Mac.getInstance("HmacSHA256").apply { init(SecretKeySpec(key, "HmacSHA256")) }.doFinal(msg)

    private fun hkdf32(ikm: ByteArray, salt: ByteArray, info: ByteArray): ByteArray {
        val prk = hmac(salt, ikm)
        try {
            return hmac(prk, info + byteArrayOf(1))
        } finally {
            prk.fill(0)
        }
    }

    private fun aad(accountId: String, personId: String, recipientKeyId: String) =
        "$TAG_RECORD|$accountId|$personId|$recipientKeyId".toByteArray(Charsets.UTF_8)

    private fun JsonObject.str(k: String) = (this[k] as? JsonPrimitive)?.takeIf { it.isString }?.content
    private fun JsonObject.num(k: String) = (this[k] as? JsonPrimitive)?.takeIf { !it.isString }?.longOrNull

    fun parse(e: JsonElement): Plaintext {
        val o = e as? JsonObject ?: bad()
        if (o.num("v") != 4L) throw RecoveryRecordV4Exception("unsupported-version", (o["v"] as? JsonPrimitive)?.content ?: "undefined")
        if (o.keys != KEYS) bad()
        val head = o["head"] as? JsonObject ?: bad()
        if (head.keys != setOf("stateHash", "version")) bad()
        val p = Plaintext(
            o.str("accountId") ?: bad(), o.str("personId") ?: bad(), o.str("raEdSeed") ?: bad(), o.str("raMldsaXi") ?: bad(),
            o.str("escrowKemSeed") ?: bad(), o.str("genesisHash") ?: bad(), head.num("version") ?: bad(), head.str("stateHash") ?: bad(),
        )
        if (!hex(p.accountId, 16) || !hex(p.personId, 16) || !hex(p.raEdSeed, 32) || !hex(p.raMldsaXi, 32) || !hex(p.escrowKemSeed, 32) ||
            !hex(p.genesisHash, 32) || p.headVersion < 0 || !hex(p.headStateHash, 32)) bad()
        val empty = p.headVersion == 0L
        if (empty != (p.headStateHash == ZERO32) || empty != (p.genesisHash == ZERO32)) bad()
        return p
    }

    fun json(p: Plaintext): JsonObject = buildJsonObject {
        put("v", 4)
        put("accountId", p.accountId)
        put("personId", p.personId)
        put("raEdSeed", p.raEdSeed)
        put("raMldsaXi", p.raMldsaXi)
        put("escrowKemSeed", p.escrowKemSeed)
        put("genesisHash", p.genesisHash)
        put("head", buildJsonObject { put("version", p.headVersion); put("stateHash", p.headStateHash) })
    }

    /** The blob, lowercase hex (nonce ‖ AES-256-GCM ciphertext ‖ tag); `nonce` only for vectors. */
    fun seal(p: Plaintext, prfOut: ByteArray, recipientKeyId: String, nonce: ByteArray? = null): String {
        val plain = parse(json(p))
        val n = nonce ?: ByteArray(NONCE).also { SecureRandom().nextBytes(it) }
        if (n.size != NONCE) bad()
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.ENCRYPT_MODE, SecretKeySpec(wrapKey(prfOut, plain.accountId, plain.personId, recipientKeyId), "AES"), GCMParameterSpec(128, n))
        c.updateAAD(aad(plain.accountId, plain.personId, recipientKeyId))
        return PqHex.encode(n + c.doFinal(AuthState.canonicalJson(json(plain)).toByteArray(Charsets.UTF_8)))
    }

    /** Opens a person's record. A wrong passphrase, another account, person or passkey is `decrypt-failed`. */
    fun open(blobHex: String, prfOut: ByteArray, accountId: String, personId: String, recipientKeyId: String): Plaintext {
        val blob = PqHex.decode(blobHex) ?: bad()
        if (blob.size < NONCE + 18 || blob.size > BLOB_MAX) bad()
        val key = wrapKey(prfOut, accountId, personId, recipientKeyId)
        val plain = try {
            val c = Cipher.getInstance("AES/GCM/NoPadding")
            c.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, blob.copyOf(NONCE)))
            c.updateAAD(aad(accountId, personId, recipientKeyId))
            c.doFinal(blob.copyOfRange(NONCE, blob.size))
        } catch (e: AEADBadTagException) {
            throw RecoveryRecordV4Exception("decrypt-failed")
        }
        val text = try {
            Charsets.UTF_8.newDecoder().decode(java.nio.ByteBuffer.wrap(plain)).toString()
        } catch (e: java.nio.charset.CharacterCodingException) {
            bad()
        }
        val el = try { Json.parseToJsonElement(text) } catch (e: Exception) { bad() }
        val p = parse(el)
        if (AuthState.canonicalJson(json(p)) != text || p.accountId != accountId || p.personId != personId) bad()
        return p
    }

    /** `people[P].recovery.escrowDigest = SHA-256(blob bytes)`, hex. */
    fun escrowDigest(blobHex: String): String {
        val blob = PqHex.decode(blobHex) ?: bad()
        if (blob.size < NONCE + 18 || blob.size > BLOB_MAX) bad()
        return PqHex.encode(MessageDigest.getInstance("SHA-256").digest(blob))
    }

    private fun umkContext(accountId: String, personId: String, umkEpoch: Long): List<ByteArray> {
        if (!hex(accountId, 16) || !hex(personId, 16) || umkEpoch < 1) bad()
        return listOf(PqHex.decode(accountId)!!, PqHex.decode(personId)!!, java.nio.ByteBuffer.allocate(8).putLong(umkEpoch).array())
    }

    /**
     * `flagship/escrow-umk/v1`: UMK ‖ SRK sealed to the person's escrow KEM key, sender id 32 zero bytes, context
     * [accountId, personId, u64be(umkEpoch)] (§32.1 R2). `eseed` only for vectors. Returns lowercase hex.
     */
    fun sealUmk(escrowKemPub: ByteArray, accountId: String, personId: String, umkEpoch: Long, umk: ByteArray, srk: ByteArray, issuedAt: Long, eseed: ByteArray? = null): String {
        if (umk.size != 32 || srk.size != 32) bad()
        val ctx = umkContext(accountId, personId, umkEpoch)
        val opts = PqHybrid.HybridSealOptions(TAG_ESCROW_UMK, ByteArray(32), issuedAt)
        return try {
            PqHex.encode(if (eseed != null) PqHybrid.hybridSealWithRandomness(escrowKemPub, opts, ctx, umk + srk, eseed) else PqHybrid.hybridSeal(escrowKemPub, opts, ctx, umk + srk))
        } catch (e: RecoveryRecordV4Exception) {
            throw e
        } catch (e: Exception) {
            bad()
        }
    }

    /** Opens the UMK seal with the record's escrow KEM seed: (umk, srk). Any failure past the shape is `decrypt-failed`. */
    fun openUmk(escrowKemSeed: ByteArray, accountId: String, personId: String, umkEpoch: Long, sealHex: String): Pair<ByteArray, ByteArray> {
        val sealed = PqHex.decode(sealHex) ?: bad()
        if (sealed.size > 2048) bad()
        val ctx = umkContext(accountId, personId, umkEpoch)
        val plain = try {
            PqHybrid.hybridOpen(escrowKemSeed, TAG_ESCROW_UMK, ctx, sealed).plaintext
        } catch (e: Exception) {
            throw RecoveryRecordV4Exception("decrypt-failed")
        }
        if (plain.size != 64) bad()
        return plain.copyOf(32) to plain.copyOfRange(32, 64)
    }
}
