package com.flagshipserver.app.core.pq

import com.flagshipserver.app.core.ServerKeys
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put

/**
 * The account backup recipient and the disk-key backup (pq-suites.md §31.1-§31.2; Q01 P23), the Kotlin twin of
 * packages/protocol/src/accountBackupRecipient.ts (same bytes, same codes).
 *
 *   seed = HKDF-SHA256(salt = 32 zero bytes, IKM = UMK, info "flagship/disk-backup/x-wing/v1", 32)
 *   (sk, pk) = X-Wing.KeyGen(seed); keyId = keyId(0x0001, pk)
 *
 * Only an admin phone or the recovery surface derives the recipient (§26.3). The backup is
 * `flagship/hybrid-seal/v1` to it, purpose `flagship/disk-backup/v3`, sender key id = serverId, context
 * [accountId(16), serverId(32), u16be(3), recipientKeyId(32)], header issuedAt, plaintext the 64-byte disk passphrase.
 * Vectors: packages/protocol/test-vectors/account-backup-v3/vectors.json.
 */
object AccountBackupRecipient {
    const val INFO = "flagship/disk-backup/x-wing/v1"
    const val PURPOSE_DISK_BACKUP_V3 = "flagship/disk-backup/v3"
    const val FORMAT_VERSION = 3
    const val PASSPHRASE_LEN = 64
    private val WIRE_KEYS = listOf("accountId", "issuedAt", "recipientKeyId", "sealed", "serverId", "umkEpoch", "v")

    /** `bad-encoding`, `unsupported-version`, `bad-public-key`, `wrong-server` or `decrypt-failed`. */
    class DiskBackupException(val code: String) : Exception(code)

    private fun fail(code: String): Nothing = throw DiskBackupException(code)

    data class Recipient(val keyId: String, val xwingPub: String)

    data class DiskBackupWire(
        val accountId: String,
        val serverId: String,
        val recipientKeyId: String,
        val umkEpoch: Long,
        val issuedAt: Long,
        val sealed: String,
    ) {
        fun toJson(): JsonObject = buildJsonObject {
            put("v", FORMAT_VERSION); put("accountId", accountId); put("serverId", serverId)
            put("recipientKeyId", recipientKeyId); put("umkEpoch", umkEpoch); put("issuedAt", issuedAt); put("sealed", sealed)
        }
    }

    private fun isHexOf(s: String?, bytes: Int) = s != null && s.length == bytes * 2 && PqHex.isHex(s)
    private fun isNonEmptyHex(s: String?) = s != null && s.isNotEmpty() && PqHex.isHex(s)
    private fun hex(s: String): ByteArray = PqHex.decode(s) ?: fail("bad-encoding")
    private fun safeUint(n: Long?) = n != null && n in 0..PqHybrid.MAX_SAFE_INTEGER

    /** The recipient's X-Wing seed from the UMK (admin phone or recovery surface only, §26.3). */
    fun deriveSeed(umk: ByteArray): ByteArray {
        if (umk.size != 32) fail("bad-encoding")
        return ServerKeys.hkdf32(umk, INFO)
    }

    /** The state's `accountBackupRecipient` for a UMK. */
    fun recipient(umk: ByteArray): Recipient {
        val seed = deriveSeed(umk)
        return try {
            val pk = PqHybrid.hybridSealKeygen(seed).publicKey
            Recipient(PqHex.encode(PqHybrid.pqKeyId(PqHybrid.SUITE_HYBRID_SEAL_V1, pk)), PqHex.encode(pk))
        } finally {
            seed.fill(0)
        }
    }

    /** A sealer's check of the recipient it was handed: a valid X-Wing key whose id is the stated id. Returns pk. */
    fun checkRecipient(r: Recipient): ByteArray {
        if (!isHexOf(r.keyId, 32) || !isNonEmptyHex(r.xwingPub)) fail("bad-encoding")
        val pk = try {
            PqHybrid.parseHybridSealPublicKey(hex(r.xwingPub))
        } catch (_: PqHybridException) {
            fail("bad-public-key")
        }
        if (PqHex.encode(PqHybrid.pqKeyId(PqHybrid.SUITE_HYBRID_SEAL_V1, pk)) != r.keyId) fail("bad-public-key")
        return pk
    }

    private fun context(accountId: String, serverId: String, recipientKeyId: String): List<ByteArray> =
        listOf(hex(accountId), hex(serverId), byteArrayOf(0, FORMAT_VERSION.toByte()), hex(recipientKeyId))

    private fun checkIds(accountId: String?, serverId: String?) {
        if (!isHexOf(accountId, 16) || !isHexOf(serverId, 32)) fail("bad-encoding")
    }

    /** Seals the disk passphrase for the account. [eseed] for vectors only. */
    fun sealDiskBackup(
        recipient: Recipient,
        accountId: String,
        serverId: String,
        umkEpoch: Long,
        issuedAt: Long,
        passphrase: ByteArray,
        eseed: ByteArray? = null,
    ): DiskBackupWire {
        val pk = checkRecipient(recipient)
        checkIds(accountId, serverId)
        if (!safeUint(umkEpoch) || umkEpoch < 1) fail("bad-encoding")
        if (!safeUint(issuedAt)) fail("bad-encoding")
        if (passphrase.size != PASSPHRASE_LEN) fail("bad-encoding")
        val opts = PqHybrid.HybridSealOptions(purpose = PURPOSE_DISK_BACKUP_V3, senderKeyId = hex(serverId), issuedAt = issuedAt)
        val ctx = context(accountId, serverId, recipient.keyId)
        val sealed = if (eseed != null) PqHybrid.hybridSealWithRandomness(pk, opts, ctx, passphrase, eseed)
        else PqHybrid.hybridSeal(pk, opts, ctx, passphrase)
        return DiskBackupWire(accountId, serverId, recipient.keyId, umkEpoch, issuedAt, PqHex.encode(sealed))
    }

    private fun JsonElement?.str(): String? = (this as? JsonPrimitive)?.takeIf { it.isString }?.content
    private fun JsonElement?.num(): JsonPrimitive? = (this as? JsonPrimitive)?.takeIf { !it.isString && it.content.toDoubleOrNull() != null }

    /**
     * The public shape check: exact keys, `v` 3 (a number other than 3 is `unsupported-version`), and an envelope
     * whose header agrees with the wire (suite, purpose, sender = serverId, recipient, issuedAt, 64-byte plaintext).
     */
    fun parseDiskBackup(wire: JsonElement): DiskBackupWire {
        val o = wire as? JsonObject ?: fail("bad-encoding")
        val v = o["v"].num() ?: fail("bad-encoding")
        if (v.content.toLongOrNull() != FORMAT_VERSION.toLong()) fail("unsupported-version")
        if (o.keys.sorted() != WIRE_KEYS) fail("bad-encoding")
        val accountId = o["accountId"].str()
        val serverId = o["serverId"].str()
        checkIds(accountId, serverId)
        val recipientKeyId = o["recipientKeyId"].str()
        if (!isHexOf(recipientKeyId, 32)) fail("bad-encoding")
        val umkEpoch = o["umkEpoch"].num()?.content?.toLongOrNull() ?: fail("bad-encoding")
        if (!safeUint(umkEpoch) || umkEpoch < 1) fail("bad-encoding")
        val issuedAt = o["issuedAt"].num()?.content?.toLongOrNull() ?: fail("bad-encoding")
        if (!safeUint(issuedAt)) fail("bad-encoding")
        val sealed = o["sealed"].str()
        if (!isNonEmptyHex(sealed)) fail("bad-encoding")
        val w = DiskBackupWire(accountId!!, serverId!!, recipientKeyId!!, umkEpoch, issuedAt, sealed!!)
        val header = try {
            PqHybrid.decodeEnvelope(hex(w.sealed)).header
        } catch (_: Exception) {
            fail("bad-encoding")
        }
        if (header.suite != PqHybrid.SUITE_HYBRID_SEAL_V1 || header.purpose != PURPOSE_DISK_BACKUP_V3) fail("unsupported-version")
        if (!header.senderKeyId.contentEquals(hex(w.serverId))) fail("bad-encoding")
        val rid = header.recipientKeyId
        if (rid == null || PqHex.encode(rid) != w.recipientKeyId) fail("bad-encoding")
        if (header.issuedAt != w.issuedAt) fail("bad-encoding")
        if (header.bodyLen != (PqHybrid.HYBRID_SEAL_ENC_LEN + PASSPHRASE_LEN + PqHybrid.HYBRID_SEAL_TAG_LEN).toLong()) fail("bad-encoding")
        return w
    }

    /**
     * Opens a disk-key backup with the UMK for the account and server the caller expects (from its verified state,
     * never from the wire): another server's copy is `wrong-server`; one made for another account, server or
     * recipient is `decrypt-failed`.
     */
    fun openDiskBackup(umk: ByteArray, wire: JsonElement, expectAccountId: String, expectServerId: String): ByteArray {
        val w = parseDiskBackup(wire)
        checkIds(expectAccountId, expectServerId)
        if (w.serverId != expectServerId) fail("wrong-server")
        val seed = deriveSeed(umk)
        return try {
            val mine = PqHex.encode(PqHybrid.pqKeyId(PqHybrid.SUITE_HYBRID_SEAL_V1, PqHybrid.hybridSealKeygen(seed).publicKey))
            if (mine != w.recipientKeyId) fail("decrypt-failed")
            val plaintext = PqHybrid.hybridOpen(seed, PURPOSE_DISK_BACKUP_V3, context(expectAccountId, expectServerId, mine), hex(w.sealed)).plaintext
            if (plaintext.size != PASSPHRASE_LEN) fail("decrypt-failed")
            plaintext
        } catch (_: PqHybridException) {
            fail("decrypt-failed")
        } finally {
            seed.fill(0)
        }
    }
}
