package com.flagshipserver.app.core.pq

import com.flagshipserver.app.api.ServerBackupKdf
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.generators.HKDFBytesGenerator
import org.bouncycastle.crypto.params.HKDFParameters
import java.security.MessageDigest
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Server backups v3 (pq-suites.md §31.3, §31.4), the phone's side of packages/protocol/src/serverBackupV3.ts: the box
 * makes the file, this device opens it (account recovery recipient, its own credential's `kemBackup`, or the passcode)
 * and hands the content key to a destination box sealed to that box's receive key.
 * Vectors: packages/protocol/test-vectors/server-backup-v3.
 */
object ServerBackupV3 {
    const val FORMAT_VERSION = 3
    const val MAGIC = "flagship-backup"
    const val DATA_MAGIC = "flagship-backup-data/v3\n"
    const val PURPOSE_WRAP = "flagship/server-backup-wrap/v3"
    private const val SALT_DATA = "flagship/server-backup-data/v3"
    private const val SALT_BODY = "flagship/server-backup-body/v3"
    private const val TAG_SLOT = "flagship/server-backup-slot/v3"
    private const val TAG_BODY = "flagship/server-backup-body/v3"
    private const val MAX_CREDENTIAL_WRAPS = 64
    private const val FILE_MAX = 256 * 1024
    private val HEX = Regex("^(?:[0-9a-f]{2})+$")

    /** `bad-encoding`, `unsupported-version`, `bad-public-key`, `wrong-account`, `wrong-server`, `no-wrap`,
     *  `decrypt-failed`, `locked` or `damaged`. */
    class Failure(val code: String) : Exception(code)

    private fun fail(code: String): Nothing = throw Failure(code)
    private fun isHex(s: String?, bytes: Int) = s != null && s.length == bytes * 2 && HEX.matches(s)
    private fun unhex(s: String): ByteArray = PqHex.decode(s) ?: fail("bad-encoding")

    data class Ids(val accountId: String, val serverId: String, val archiveId: String) {
        fun check() {
            if (!isHex(accountId, 16) || !isHex(serverId, 32) || !isHex(archiveId, 16)) fail("bad-encoding")
        }
    }

    /** `account` / `credential` carry a sealed key; `passcode` carries the Argon2id slot. */
    data class Slot(
        val kind: String,
        val credId: String? = null,
        val recipientKeyId: String? = null,
        val sealedHex: String? = null,
        val kdf: ServerBackupKdf? = null,
        val nonceHex: String? = null,
        val wrappedHex: String? = null,
    )

    data class BackupFile(
        val accountId: String,
        val serverId: String,
        val archiveId: String,
        val slots: List<Slot>,
        val bodyNonceHex: String,
        val bodyHex: String,
    ) {
        val ids: Ids get() = Ids(accountId, serverId, archiveId)
    }

    private fun derive(contentKey: ByteArray, archiveId: String, salt: String): ByteArray {
        if (contentKey.size != 32 || !isHex(archiveId, 16)) fail("bad-encoding")
        val hkdf = HKDFBytesGenerator(SHA256Digest())
        hkdf.init(HKDFParameters(contentKey, salt.toByteArray(), unhex(archiveId)))
        return ByteArray(32).also { hkdf.generateBytes(it, 0, 32) }
    }

    fun dataKey(contentKey: ByteArray, archiveId: String) = derive(contentKey, archiveId, SALT_DATA)
    fun bodyKey(contentKey: ByteArray, archiveId: String) = derive(contentKey, archiveId, SALT_BODY)

    private fun gcm(mode: Int, key: ByteArray, nonce: ByteArray, aad: ByteArray, data: ByteArray): ByteArray? = try {
        Cipher.getInstance("AES/GCM/NoPadding").run {
            init(mode, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
            updateAAD(aad)
            doFinal(data)
        }
    } catch (_: java.security.GeneralSecurityException) {
        null
    }

    // ── wraps ──

    private fun wrapContext(ids: Ids, role: String, recipientId: String): List<ByteArray> {
        if (!isHex(recipientId, 32)) fail("bad-encoding")
        return listOf(unhex(ids.accountId), unhex(ids.serverId), unhex(ids.archiveId), role.toByteArray(), unhex(recipientId))
    }

    /** Seals `CK` to one recipient; [eseed] for vectors only. */
    fun sealWrap(
        ids: Ids, role: String, recipientId: String, recipientPub: ByteArray, contentKey: ByteArray, issuedAt: Long,
        eseed: ByteArray? = null,
    ): Slot {
        ids.check()
        if ((role != "account" && role != "credential") || contentKey.size != 32 || issuedAt < 0) fail("bad-encoding")
        val pk = try {
            PqHybrid.parseHybridSealPublicKey(recipientPub)
        } catch (_: PqHybridException) {
            fail("bad-public-key")
        }
        val opts = PqHybrid.HybridSealOptions(PURPOSE_WRAP, unhex(ids.serverId), issuedAt)
        val context = wrapContext(ids, role, recipientId)
        val sealed = PqHex.encode(
            if (eseed != null) PqHybrid.hybridSealWithRandomness(pk, opts, context, contentKey, eseed)
            else PqHybrid.hybridSeal(pk, opts, context, contentKey),
        )
        val keyId = PqHex.encode(PqHybrid.pqKeyId(PqHybrid.SUITE_HYBRID_SEAL_V1, pk))
        return Slot(role, credId = recipientId.takeIf { role == "credential" }, recipientKeyId = keyId, sealedHex = sealed)
    }

    fun openWrap(ids: Ids, wrap: Slot, recipientSeed: ByteArray): ByteArray {
        ids.check()
        val recipientId = (if (wrap.kind == "account") wrap.recipientKeyId else wrap.credId) ?: fail("bad-encoding")
        val sealed = unhex(wrap.sealedHex ?: fail("bad-encoding"))
        val opened = try {
            PqHybrid.hybridOpen(recipientSeed, PURPOSE_WRAP, wrapContext(ids, wrap.kind, recipientId), sealed)
        } catch (_: PqHybridException) {
            fail("decrypt-failed")
        }
        if (!opened.header.senderKeyId.contentEquals(unhex(ids.serverId)) || opened.plaintext.size != 32) fail("decrypt-failed")
        return opened.plaintext
    }

    private fun checkWrap(o: JsonObject, serverId: String): Slot {
        val kind = o.str("kind")
        val credential = kind == "credential"
        if (kind != "account" && !credential) fail("bad-encoding")
        val keys = if (credential) setOf("credId", "kind", "recipientKeyId", "sealedHex") else setOf("kind", "recipientKeyId", "sealedHex")
        if (o.keys != keys) fail("bad-encoding")
        val credId = if (credential) o.str("credId")?.takeIf { isHex(it, 32) } ?: fail("bad-encoding") else null
        val keyId = o.str("recipientKeyId")?.takeIf { isHex(it, 32) } ?: fail("bad-encoding")
        val sealed = o.str("sealedHex")?.takeIf { HEX.matches(it) && it.length <= 8192 } ?: fail("bad-encoding")
        val header = try {
            PqHybrid.decodeEnvelope(unhex(sealed)).header
        } catch (_: PqHybridException) {
            fail("bad-encoding")
        }
        if (header.suite != PqHybrid.SUITE_HYBRID_SEAL_V1 || header.purpose != PURPOSE_WRAP) fail("unsupported-version")
        if (!header.senderKeyId.contentEquals(unhex(serverId))) fail("wrong-server")
        if (header.recipientKeyId?.let(PqHex::encode) != keyId) fail("bad-encoding")
        if (header.bodyLen != (PqHybrid.HYBRID_SEAL_ENC_LEN + 32 + PqHybrid.HYBRID_SEAL_TAG_LEN).toLong()) fail("bad-encoding")
        return Slot(kind!!, credId = credId, recipientKeyId = keyId, sealedHex = sealed)
    }

    // ── passcode slot ──

    private fun passcodeAad(archiveId: String, kdf: ServerBackupKdf) =
        listOf(TAG_SLOT, "passcode", archiveId, kdf.algo, "m=${kdf.m}", "t=${kdf.t}", "p=${kdf.p}", kdf.saltHex).joinToString("|").toByteArray()

    /** [kek] is the Argon2id of the passcode under [kdf]. The box makes real slots; this is for tests and the gym. */
    fun wrapPasscodeSlot(archiveId: String, contentKey: ByteArray, kek: ByteArray, kdf: ServerBackupKdf, nonce: ByteArray): Slot {
        val wrapped = gcm(Cipher.ENCRYPT_MODE, kek, nonce, passcodeAad(archiveId, kdf), contentKey) ?: fail("bad-encoding")
        return Slot("passcode", kdf = kdf, nonceHex = PqHex.encode(nonce), wrappedHex = PqHex.encode(wrapped))
    }

    // ── the file ──

    private fun JsonObject.str(k: String): String? = (this[k] as? JsonPrimitive)?.takeIf { it.isString }?.content
    private fun JsonObject.num(k: String): Long? = (this[k] as? JsonPrimitive)?.takeIf { !it.isString }?.content?.toLongOrNull()

    private fun parseSlot(o: JsonObject, serverId: String): Slot {
        if (o.str("kind") != "passcode") {
            return try { checkWrap(o, serverId) } catch (_: Failure) { fail("damaged") }
        }
        val nonce = o.str("nonceHex")?.takeIf { isHex(it, 12) } ?: fail("damaged")
        val wrapped = o.str("wrappedHex")?.takeIf { isHex(it, 48) } ?: fail("damaged")
        val k = o["kdf"] as? JsonObject ?: fail("damaged")
        val salt = k.str("saltHex")?.takeIf { isHex(it, 16) } ?: fail("damaged")
        val m = k.num("m")?.takeIf { it in 8..1_048_576 } ?: fail("damaged")
        val t = k.num("t")?.takeIf { it in 1..16 } ?: fail("damaged")
        val p = k.num("p")?.takeIf { it in 1..16 } ?: fail("damaged")
        if (k.str("algo") != "argon2id" || m < 8 * p) fail("damaged")
        return Slot("passcode", kdf = ServerBackupKdf(m = m.toInt(), t = t.toInt(), p = p.toInt(), saltHex = salt), nonceHex = nonce, wrappedHex = wrapped)
    }

    /** Any other version is `unsupported-version`, any damage `damaged`. */
    fun parse(text: String): BackupFile {
        if (text.length > FILE_MAX) fail("bad-encoding")
        val o = try {
            Json.parseToJsonElement(text) as? JsonObject
        } catch (_: Exception) {
            null
        } ?: fail("bad-encoding")
        if (o.str("magic") != MAGIC) fail("bad-encoding")
        if (o.num("v") != FORMAT_VERSION.toLong()) fail("unsupported-version")
        if (o.keys != setOf("accountId", "archiveId", "bodyHex", "bodyNonceHex", "magic", "serverId", "slots", "v")) fail("damaged")
        val accountId = o.str("accountId")?.takeIf { isHex(it, 16) } ?: fail("damaged")
        val serverId = o.str("serverId")?.takeIf { isHex(it, 32) } ?: fail("damaged")
        val archiveId = o.str("archiveId")?.takeIf { isHex(it, 16) } ?: fail("damaged")
        val nonce = o.str("bodyNonceHex")?.takeIf { isHex(it, 12) } ?: fail("damaged")
        val body = o.str("bodyHex")?.takeIf { HEX.matches(it) && it.length >= 34 } ?: fail("damaged")
        val raw = (o["slots"] as? kotlinx.serialization.json.JsonArray)?.takeIf { it.size in 1..(MAX_CREDENTIAL_WRAPS + 2) } ?: fail("damaged")
        val slots = raw.map { parseSlot(it as? JsonObject ?: fail("damaged"), serverId) }
        if (slots.map { if (it.kind == "credential") "credential:${it.credId}" else it.kind }.toSet().size != slots.size) fail("damaged")
        return BackupFile(accountId, serverId, archiveId, slots, nonce, body)
    }

    private fun q(s: String) = JsonPrimitive(s).toString()

    private fun slotJson(s: Slot): String = when (s.kind) {
        "passcode" -> s.kdf!!.let {
            "{\"kind\":\"passcode\",\"kdf\":{\"algo\":${q(it.algo)},\"m\":${it.m},\"t\":${it.t},\"p\":${it.p},\"saltHex\":${q(it.saltHex)}}," +
                "\"nonceHex\":${q(s.nonceHex!!)},\"wrappedHex\":${q(s.wrappedHex!!)}}"
        }
        "credential" -> "{\"kind\":\"credential\",\"credId\":${q(s.credId!!)},\"recipientKeyId\":${q(s.recipientKeyId!!)},\"sealedHex\":${q(s.sealedHex!!)}}"
        else -> "{\"kind\":${q(s.kind)},\"recipientKeyId\":${q(s.recipientKeyId!!)},\"sealedHex\":${q(s.sealedHex!!)}}"
    }

    /** One JSON object, keys in a fixed order, one trailing newline. */
    fun serialize(f: BackupFile): String =
        "{\"magic\":\"$MAGIC\",\"v\":$FORMAT_VERSION,\"accountId\":${q(f.accountId)},\"serverId\":${q(f.serverId)},\"archiveId\":${q(f.archiveId)}," +
            "\"slots\":[${f.slots.joinToString(",") { slotJson(it) }}],\"bodyNonceHex\":${q(f.bodyNonceHex)},\"bodyHex\":${q(f.bodyHex)}}\n"

    private fun bodyAad(ids: Ids) = "$TAG_BODY|${ids.accountId}|${ids.serverId}|${ids.archiveId}".toByteArray()

    /** The box seals real files; this is for tests and the gym. [bodyJson] is already in the fixed key order. */
    fun seal(ids: Ids, contentKey: ByteArray, slots: List<Slot>, bodyJson: ByteArray, nonce: ByteArray): BackupFile {
        ids.check()
        val ct = gcm(Cipher.ENCRYPT_MODE, bodyKey(contentKey, ids.archiveId), nonce, bodyAad(ids), bodyJson) ?: fail("bad-encoding")
        return BackupFile(ids.accountId, ids.serverId, ids.archiveId, slots, PqHex.encode(nonce), PqHex.encode(ct))
    }

    /** The body's bytes; `damaged` when anything was changed. */
    fun openBody(f: BackupFile, contentKey: ByteArray): ByteArray {
        val nonce = unhex(f.bodyNonceHex)
        return gcm(Cipher.DECRYPT_MODE, bodyKey(contentKey, f.archiveId), nonce, bodyAad(f.ids), unhex(f.bodyHex)) ?: fail("damaged")
    }

    // ── opening ──

    fun checkExpect(f: BackupFile, accountId: String, serverId: String? = null) {
        if (f.accountId != accountId) fail("wrong-account")
        if (serverId != null && f.serverId != serverId) fail("wrong-server")
    }

    /** The content key from the account wrap, opened with the account backup recipient's seed. */
    fun contentKeyWithUmk(f: BackupFile, umk: ByteArray): ByteArray {
        val wrap = f.slots.firstOrNull { it.kind == "account" } ?: fail("no-wrap")
        val seed = AccountBackupRecipient.deriveSeed(umk)
        return try { openWrap(f.ids, wrap, seed) } finally { seed.fill(0) }
    }

    /** The content key from this credential's own wrap; `no-wrap` when it was not granted this backup. */
    fun contentKeyWithCredential(f: BackupFile, credId: String, kemBackupSeed: ByteArray): ByteArray {
        val wrap = f.slots.firstOrNull { it.kind == "credential" && it.credId == credId } ?: fail("no-wrap")
        return openWrap(f.ids, wrap, kemBackupSeed)
    }

    fun contentKeyWithPasscode(f: BackupFile, passcodeKek: (ServerBackupKdf) -> ByteArray): ByteArray {
        val slot = f.slots.firstOrNull { it.kind == "passcode" } ?: fail("no-wrap")
        val kdf = slot.kdf ?: fail("no-wrap")
        return gcm(Cipher.DECRYPT_MODE, passcodeKek(kdf), unhex(slot.nonceHex!!), passcodeAad(f.archiveId, kdf), unhex(slot.wrappedHex!!))
            ?.takeIf { it.size == 32 } ?: fail("locked")
    }

    // ── restore ──

    /**
     * `CK` sealed to the destination box's receive key; [senderId] is this credential's id, the one that signs the
     * `server.restore` command naming [restoreEnvelopeDigest].
     */
    fun sealRestoreEnvelope(
        accountId: String, destinationServerId: String, archiveId: String, archiveDigest: String,
        boxKemPub: ByteArray, senderId: String, contentKey: ByteArray, issuedAt: Long, eseed: ByteArray? = null,
    ): String {
        if (!isHex(accountId, 16) || !isHex(destinationServerId, 32) || !isHex(archiveId, 16) || !isHex(archiveDigest, 32)) fail("bad-encoding")
        if (contentKey.size != 32 || !isHex(senderId, 32)) fail("bad-encoding")
        val pk = try {
            PqHybrid.parseHybridSealPublicKey(boxKemPub)
        } catch (_: PqHybridException) {
            fail("bad-public-key")
        }
        val context = listOf(unhex(accountId), unhex(destinationServerId), unhex(archiveId), "restore".toByteArray(), unhex(archiveDigest))
        val opts = PqHybrid.HybridSealOptions(PURPOSE_WRAP, unhex(senderId), issuedAt)
        return PqHex.encode(
            if (eseed != null) PqHybrid.hybridSealWithRandomness(pk, opts, context, contentKey, eseed)
            else PqHybrid.hybridSeal(pk, opts, context, contentKey),
        )
    }

    fun restoreEnvelopeDigest(envelopeHex: String): String =
        PqHex.encode(MessageDigest.getInstance("SHA-256").digest(unhex(envelopeHex)))
}
