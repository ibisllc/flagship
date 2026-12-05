package com.flagshipserver.app.core.pq

import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import java.security.MessageDigest

/**
 * The disk-backup manifest (pq-suites.md §31.2 R2; Q01 P23), the Kotlin twin of
 * packages/protocol/src/diskBackupManifest.ts (same bytes, same codes). Phones only verify and open: the box signs.
 *
 *   pCommit  = SHA-256(lp8("flagship/disk-backup-pcommit/v1") ‖ serverId(32) ‖ u64be(keyslotGen) ‖ P(64))
 *   manifest = flagship/disk-backup-manifest/v1|accountId|serverId|recipientKeyId|umkEpoch|keyslotGen|pCommit|sealedDigest|issuedAt
 *
 * The STK, recipient key id and `umkEpoch` come from the effective authorization head the phone verified, never from
 * the relay. Vectors: packages/protocol/test-vectors/disk-backup-manifest/vectors.json.
 */
object DiskBackupManifest {
    const val PURPOSE = "flagship/disk-backup-manifest/v1"
    const val TAG_PCOMMIT = "flagship/disk-backup-pcommit/v1"
    private val WIRE_KEYS = listOf("accountId", "issuedAt", "keyslotGen", "pCommit", "recipientKeyId", "sealedDigest", "serverId", "sig", "umkEpoch", "v")

    data class Manifest(
        val accountId: String,
        val serverId: String,
        val recipientKeyId: String,
        val umkEpoch: Long,
        val keyslotGen: Long,
        val pCommit: String,
        val sealedDigest: String,
        val issuedAt: Long,
        val sig: String,
    )

    private fun fail(code: String): Nothing = throw AccountBackupRecipient.DiskBackupException(code)
    private fun isHexOf(s: String?, bytes: Int) = s != null && s.length == bytes * 2 && PqHex.isHex(s)
    private fun hex(s: String): ByteArray = PqHex.decode(s) ?: fail("bad-encoding")
    private fun sha256(b: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(b)
    private fun JsonElement?.str(): String? = (this as? JsonPrimitive)?.takeIf { it.isString }?.content
    private fun JsonElement?.count(min: Long): Long? =
        (this as? JsonPrimitive)?.takeIf { !it.isString }?.content?.toLongOrNull()?.takeIf { it in min..PqHybrid.MAX_SAFE_INTEGER }

    fun pCommit(serverId: String, keyslotGen: Long, passphrase: ByteArray): String {
        if (!isHexOf(serverId, 32) || keyslotGen !in 1..PqHybrid.MAX_SAFE_INTEGER || passphrase.size != AccountBackupRecipient.PASSPHRASE_LEN) {
            fail("bad-encoding")
        }
        val tag = TAG_PCOMMIT.toByteArray()
        val gen = ByteArray(8) { i -> (keyslotGen ushr ((7 - i) * 8)).toByte() }
        val msg = byteArrayOf(tag.size.toByte()) + tag + hex(serverId) + gen + passphrase
        return try {
            PqHex.encode(sha256(msg))
        } finally {
            msg.fill(0)
        }
    }

    fun statement(m: Manifest): ByteArray =
        listOf(PURPOSE, m.accountId, m.serverId, m.recipientKeyId, m.umkEpoch, m.keyslotGen, m.pCommit, m.sealedDigest, m.issuedAt)
            .joinToString("|").toByteArray()

    /** The public shape check: exact keys, `v` 1 (another number is `unsupported-version`). */
    fun parse(wire: JsonElement): Manifest {
        val o = wire as? JsonObject ?: fail("bad-encoding")
        val v = (o["v"] as? JsonPrimitive)?.takeIf { !it.isString } ?: fail("bad-encoding")
        if (v.content.toLongOrNull() != 1L) fail(if (v.content.toDoubleOrNull() != null) "unsupported-version" else "bad-encoding")
        if (o.keys.sorted() != WIRE_KEYS) fail("bad-encoding")
        val m = Manifest(
            o["accountId"].str() ?: fail("bad-encoding"),
            o["serverId"].str() ?: fail("bad-encoding"),
            o["recipientKeyId"].str() ?: fail("bad-encoding"),
            o["umkEpoch"].count(1) ?: fail("bad-encoding"),
            o["keyslotGen"].count(1) ?: fail("bad-encoding"),
            o["pCommit"].str() ?: fail("bad-encoding"),
            o["sealedDigest"].str() ?: fail("bad-encoding"),
            o["issuedAt"].count(0) ?: fail("bad-encoding"),
            o["sig"].str() ?: fail("bad-encoding"),
        )
        if (!isHexOf(m.accountId, 16) || !isHexOf(m.serverId, 32) || !isHexOf(m.recipientKeyId, 32)) fail("bad-encoding")
        if (!isHexOf(m.pCommit, 32) || !isHexOf(m.sealedDigest, 32) || !isHexOf(m.sig, PqHybrid.HYBRID_SIG_LEN)) fail("bad-encoding")
        return m
    }

    /**
     * Verifies a deposited copy against the effective head (`accountId`, `umkEpoch`, `accountBackupRecipient.keyId`,
     * `servers[].serverId/stkEd/stkMldsa`) before opening it.
     */
    fun verifyCopy(
        head: JsonObject,
        backup: JsonElement,
        manifest: JsonElement,
        expectAccountId: String,
        expectServerId: String,
        minKeyslotGen: Long? = null,
    ): Pair<Manifest, AccountBackupRecipient.DiskBackupWire> {
        if (head["accountId"].str() != expectAccountId) fail("wrong-server")
        val server = (head["servers"] as? JsonArray)?.mapNotNull { it as? JsonObject }?.firstOrNull { it["serverId"].str() == expectServerId }
            ?: fail("wrong-server")
        val stk = PqHex.decode((server["stkEd"].str() ?: "") + (server["stkMldsa"].str() ?: "")) ?: fail("wrong-server")
        val m = parse(manifest)
        val b = AccountBackupRecipient.parseDiskBackup(backup)
        try {
            PqHybrid.hybridVerify(stk, PURPOSE, statement(m), hex(m.sig))
        } catch (_: Exception) {
            fail("bad-signature")
        }
        if (m.accountId != b.accountId || m.serverId != b.serverId || m.recipientKeyId != b.recipientKeyId || m.umkEpoch != b.umkEpoch) {
            fail("bad-encoding")
        }
        if (m.sealedDigest != PqHex.encode(sha256(hex(b.sealed)))) fail("bad-encoding")
        if (m.serverId != expectServerId) fail("wrong-server")
        if (m.accountId != expectAccountId) fail("bad-encoding")
        val recipient = (head["accountBackupRecipient"] as? JsonObject)?.get("keyId").str()
        if (m.recipientKeyId != recipient || m.umkEpoch != head["umkEpoch"].count(1)) fail("bad-encoding")
        if (minKeyslotGen != null && m.keyslotGen < minKeyslotGen) fail("backup-generation")
        return m to b
    }

    /** Verify, open with the UMK and check the commitment (restore and the reopen check). */
    fun openVerified(
        umk: ByteArray,
        head: JsonObject,
        backup: JsonElement,
        manifest: JsonElement,
        expectAccountId: String,
        expectServerId: String,
        minKeyslotGen: Long? = null,
    ): Pair<ByteArray, Manifest> {
        val (m, _) = verifyCopy(head, backup, manifest, expectAccountId, expectServerId, minKeyslotGen)
        val p = AccountBackupRecipient.openDiskBackup(umk, backup, expectAccountId, expectServerId)
        if (pCommit(m.serverId, m.keyslotGen, p) != m.pCommit) {
            p.fill(0)
            fail("decrypt-failed")
        }
        return p to m
    }
}
