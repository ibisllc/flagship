// A server backup as this phone reads it (docs/server-backup-and-clone.md): passcodes, the body and the one
// `.flagship` file of packages/protocol/src/serverBackup.ts, opened with the v3 format (core/pq/ServerBackupV3.kt).
// The box makes backups; this device only opens them.
//
// MIRRORS: apps/mobile/shared/Sources/FlagshipCore/ServerBackupFormat.swift and
// apps/mobile/ios/Sources/Flagship/ServerBackupPasscode.swift (the Argon2id).

package com.flagshipserver.app.core

import com.flagshipserver.app.R
import com.flagshipserver.app.api.ServerBackupKdf
import com.flagshipserver.app.core.pq.ServerBackupV3
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import org.bouncycastle.crypto.generators.Argon2BytesGenerator
import org.bouncycastle.crypto.params.Argon2Parameters
import java.io.IOException
import java.io.InputStream
import java.security.MessageDigest
import java.security.SecureRandom
import java.text.Normalizer
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

object ServerBackupFormat {
    const val DATA_MAGIC = ServerBackupV3.DATA_MAGIC
    const val BACKUP_EXTENSION = "flagship-backup"
    const val DATA_EXTENSION = "flagship-data"
    const val BACKUP_FILE_MAX_BYTES = 256 * 1024
    const val PASSCODE_ALPHABET = "abcdefghijkmnpqrstuvwxyz23456789"
    /** The keyfile's Argon2id cost: memory KiB, passes, lanes. */
    const val DEFAULT_ARGON_M = 65536
    const val DEFAULT_ARGON_T = 3
    const val DEFAULT_ARGON_P = 4

    private val dataMagicBytes = DATA_MAGIC.toByteArray(Charsets.UTF_8)
    private val rng get() = SecureRandom()

    class FormatException(val kind: Kind) : Exception(kind.message) {
        enum class Kind(val message: String) {
            NOT_A_BACKUP(FSStrings.get(R.string.that_isnt_a_flagship_backup_file)),
            NEWER_VERSION(FSStrings.get(R.string.this_backup_is_from_a_newer)),
            OLDER_VERSION(FSStrings.get(R.string.this_backup_is_from_an_older)),
            DAMAGED(FSStrings.get(R.string.this_backup_file_is_damaged)),
            CHANGED(FSStrings.get(R.string.this_backup_file_was_changed_or)),
            WRONG_PASSCODE(FSStrings.get(R.string.that_passcode_doesnt_open_this_backup)),
            NO_PASSCODE(FSStrings.get(R.string.this_backup_has_no_passcode_open)),
        }
    }

    data class ServerSettings(
        val name: String,
        val domain: String,
        /** `auto` | `approve` */
        val bootUnlockMode: String,
        /** `luks` | `none` */
        val diskEncryption: String,
    )

    data class App(val serviceId: String, val name: String, val reason: String? = null)

    data class DataInfo(val fileName: String, val bytes: Long, val sha256: String, val frameBytes: Int)

    data class Body(
        val createdAt: Long,
        val server: ServerSettings,
        val apps: List<App>,
        val left: List<App>,
        val includes: List<String>,
        val excludes: List<String>,
        val data: DataInfo,
    )

    class Opened(
        val file: ServerBackupV3.BackupFile,
        val body: Body,
        val contentKey: ByteArray,
        /** `account` | `credential` | `passcode` */
        val via: String,
    )

    /** What this device can open a backup with: its account keys (current, then retired) and its own credential. */
    class AccountKeys(
        val umks: List<ByteArray>,
        val credId: String? = null,
        val kemBackupSeed: ByteArray? = null,
        /** This account's id, when this device knows it: a backup of another account is refused. */
        val accountId: String? = null,
    )

    // ── Passcodes ──────────────────────────────────────────────────

    fun normalizePasscode(p: String): String = Normalizer.normalize(p, Normalizer.Form.NFC).trim()

    /** Why a passcode the user chose is too weak, or null. */
    fun passcodeProblem(passcode: String): String? {
        val p = normalizePasscode(passcode)
        val len = p.codePointCount(0, p.length)
        if (len >= 20) return null
        if (len < 12) return FSStrings.get(R.string.use_at_least_12_characters_or)
        var kinds = 0
        if (p.any { it in 'a'..'z' }) kinds++
        if (p.any { it in 'A'..'Z' }) kinds++
        if (p.any { it in '0'..'9' }) kinds++
        if (p.any { !(it in 'a'..'z' || it in 'A'..'Z' || it in '0'..'9') }) kinds++
        return if (kinds >= 3) null else FSStrings.get(R.string.mix_at_least_three_of_lowercase)
    }

    /** A suggested passcode: five groups of four, 100 bits. */
    fun generatePasscode(rng: (Int) -> ByteArray = ::randomBytes): String =
        (0 until 5).joinToString("-") { _ ->
            val b = rng(4)
            require(b.size == 4) { "rng must return the requested length" }
            b.joinToString("") { PASSCODE_ALPHABET[it.toInt() and 31].toString() }
        }

    fun randomBytes(n: Int): ByteArray = ByteArray(n).also(rng::nextBytes)

    fun isValidKdf(k: ServerBackupKdf): Boolean =
        k.algo == "argon2id" && k.p in 1..16 && k.t in 1..16 && k.m in 8..1_048_576 && k.m >= 8 * k.p &&
            isHex(k.saltHex, 32)

    /** Argon2id v1.3 of the normalized passcode under the slot's salt and cost.
     *  Slow on purpose (about a second at the default cost): call it off the main thread. */
    fun passcodeKek(passcode: String, kdf: ServerBackupKdf): ByteArray {
        if (!isValidKdf(kdf)) throw FormatException(FormatException.Kind.DAMAGED)
        val salt = HexUtil.decode(kdf.saltHex) ?: throw FormatException(FormatException.Kind.DAMAGED)
        val gen = Argon2BytesGenerator()
        gen.init(
            Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
                .withVersion(Argon2Parameters.ARGON2_VERSION_13)
                .withSalt(salt)
                .withMemoryAsKB(kdf.m)
                .withIterations(kdf.t)
                .withParallelism(kdf.p)
                .build(),
        )
        val out = ByteArray(32)
        gen.generateBytes(normalizePasscode(passcode).toByteArray(Charsets.UTF_8), out)
        return out
    }

    internal fun isHex(s: String, length: Int? = null): Boolean {
        if (length != null && s.length != length) return false
        return s.isNotEmpty() && s.length % 2 == 0 && s.all { it in '0'..'9' || it in 'a'..'f' }
    }

    private fun JsonObject.str(k: String): String? = (this[k] as? JsonPrimitive)?.takeIf { it.isString }?.content

    private fun int(v: JsonElement?): Long? {
        val p = v as? JsonPrimitive ?: return null
        if (p.isString) return null
        p.content.toLongOrNull()?.let { return if (kotlin.math.abs(it) <= 9_007_199_254_740_991L) it else null }
        val d = p.content.toDoubleOrNull() ?: return null
        if (d != Math.floor(d) || kotlin.math.abs(d) > 9_007_199_254_740_991.0) return null
        return d.toLong()
    }

    // ── The backup file ────────────────────────────────────────────

    /** The outer layer of a backup file. Throws a readable [FormatException]. */
    fun parse(data: ByteArray): ServerBackupV3.BackupFile {
        val text = String(data, Charsets.UTF_8)
        return try {
            ServerBackupV3.parse(text)
        } catch (e: ServerBackupV3.Failure) {
            throw FormatException(
                when (e.code) {
                    "unsupported-version" -> {
                        val v = runCatching { int((Json.parseToJsonElement(text) as JsonObject)["v"]) }.getOrNull()
                        if (v != null && v < ServerBackupV3.FORMAT_VERSION) FormatException.Kind.OLDER_VERSION
                        else FormatException.Kind.NEWER_VERSION
                    }
                    "damaged" -> FormatException.Kind.DAMAGED
                    else -> FormatException.Kind.NOT_A_BACKUP
                },
            )
        }
    }

    fun parseBody(data: ByteArray): Body? {
        val o = try {
            Json.parseToJsonElement(String(data, Charsets.UTF_8)) as? JsonObject
        } catch (_: Exception) {
            null
        } ?: return null
        val createdAt = int(o["createdAt"]) ?: return null
        val s = o["server"] as? JsonObject ?: return null
        val name = s.str("name") ?: return null
        val domain = s.str("domain") ?: return null
        val unlock = s.str("bootUnlockMode")?.takeIf { it == "auto" || it == "approve" } ?: return null
        val disk = s.str("diskEncryption")?.takeIf { it == "luks" || it == "none" } ?: return null
        val d = o["data"] as? JsonObject ?: return null
        val fileName = d.str("fileName") ?: return null
        val sha = d.str("sha256")?.takeIf { isHex(it, 64) } ?: return null
        val bytes = int(d["bytes"])?.takeIf { it >= dataMagicBytes.size } ?: return null
        val frame = int(d["frameBytes"])?.takeIf { it in 1024L..16L * 1024 * 1024 } ?: return null
        val rawApps = o["apps"] as? JsonArray ?: return null
        val apps = rawApps.map { a ->
            val ao = a as? JsonObject ?: return null
            App(ao.str("serviceId") ?: return null, ao.str("name") ?: return null)
        }
        val rawLeft = (o["left"] as? JsonArray) ?: JsonArray(emptyList())
        val left = rawLeft.map { a ->
            val ao = a as? JsonObject ?: return null
            App(ao.str("serviceId") ?: return null, ao.str("name") ?: return null, ao.str("reason") ?: return null)
        }
        fun strings(k: String) = (o[k] as? JsonArray)?.mapNotNull { (it as? JsonPrimitive)?.takeIf { p -> p.isString }?.content } ?: emptyList()
        return Body(
            createdAt = createdAt,
            server = ServerSettings(name, domain, unlock, disk),
            apps = apps,
            left = left,
            includes = strings("includes"),
            excludes = strings("excludes"),
            data = DataInfo(fileName, bytes, sha, frame.toInt()),
        )
    }

    private fun opened(file: ServerBackupV3.BackupFile, key: ByteArray, via: String): Opened {
        val plain = try {
            ServerBackupV3.openBody(file, key)
        } catch (_: ServerBackupV3.Failure) {
            throw FormatException(FormatException.Kind.CHANGED)
        }
        return Opened(file, parseBody(plain) ?: throw FormatException(FormatException.Kind.DAMAGED), key, via)
    }

    /**
     * Open with this account's key (and the retired ones), else this device's own credential wrap; null when none
     * opens it (it isn't this account's backup, or this device was not granted it).
     */
    fun openWithAccountKeys(file: ServerBackupV3.BackupFile, keys: AccountKeys): Opened? {
        if (keys.accountId != null && keys.accountId != file.accountId) return null
        for (umk in keys.umks) {
            val key = try { ServerBackupV3.contentKeyWithUmk(file, umk) } catch (_: ServerBackupV3.Failure) { continue }
            return opened(file, key, "account")
        }
        val credId = keys.credId
        val seed = keys.kemBackupSeed
        if (credId != null && seed != null) {
            val key = try { ServerBackupV3.contentKeyWithCredential(file, credId, seed) } catch (_: ServerBackupV3.Failure) { null }
            if (key != null) return opened(file, key, "credential")
        }
        return null
    }

    /** How opening with this account's key went: the passcode step says why it is asked (F9). */
    sealed interface AccountOpen {
        data class Opened(val opened: ServerBackupFormat.Opened) : AccountOpen
        /** The backup has no account or device wrap. */
        data object NoAccountSlot : AccountOpen
        /** This account's key doesn't open it. */
        data object NotThisAccount : AccountOpen
        /** The account key couldn't be read (the prompt failed or was cancelled, e.g. right after the app locked). */
        data object KeyUnavailable : AccountOpen
    }

    private fun hasKeyWraps(file: ServerBackupV3.BackupFile) = file.slots.any { it.kind != "passcode" }

    /**
     * Open with the account's keys, asking [accountKeys] again once if it fails: right after the app lock the first
     * prompt can fail although the backup is this account's (Windows acceptance F9).
     */
    suspend fun openWithAccountSlot(
        file: ServerBackupV3.BackupFile,
        accountKeys: suspend () -> AccountKeys,
        retryDelayMs: Long = 400,
    ): AccountOpen {
        if (!hasKeyWraps(file)) return AccountOpen.NoAccountSlot
        for (attempt in 0 until 2) {
            if (attempt > 0) kotlinx.coroutines.delay(retryDelayMs)
            val keys = try {
                accountKeys()
            } catch (e: kotlinx.coroutines.CancellationException) {
                throw e
            } catch (_: Throwable) {
                continue
            }
            val opened = try {
                openWithAccountKeys(file, keys)
            } catch (_: FormatException) {
                null
            }
            return if (opened != null) AccountOpen.Opened(opened) else AccountOpen.NotThisAccount
        }
        return AccountOpen.KeyUnavailable
    }

    /** Open with the passcode (Argon2id: call it off the main thread). */
    fun openWithPasscode(file: ServerBackupV3.BackupFile, passcode: String): Opened {
        val key = try {
            ServerBackupV3.contentKeyWithPasscode(file) { passcodeKek(passcode, it) }
        } catch (e: ServerBackupV3.Failure) {
            throw FormatException(if (e.code == "no-wrap") FormatException.Kind.NO_PASSCODE else FormatException.Kind.WRONG_PASSCODE)
        }
        return opened(file, key, "passcode")
    }

    // ── Picked files ───────────────────────────────────────────────

    enum class PickedKind { BACKUP, DATA }

    /** Which of the two files [head] (the first bytes of a picked file) is. */
    fun classify(head: ByteArray, size: Long): PickedKind? {
        if (head.size >= dataMagicBytes.size && head.copyOfRange(0, dataMagicBytes.size).contentEquals(dataMagicBytes)) return PickedKind.DATA
        if (head.isNotEmpty() && head[0] == '{'.code.toByte() && size <= BACKUP_FILE_MAX_BYTES) return PickedKind.BACKUP
        return null
    }

    class DataCheckException(val kind: Kind, expected: String = "") : Exception(
        when (kind) {
            Kind.WRONG_SIZE -> FSStrings.get(R.string.that_data_file_isnt_this_backups, expected)
            Kind.NOT_DATA -> FSStrings.get(R.string.that_isnt_a_flagship_backups_data)
            Kind.MISMATCH -> FSStrings.get(R.string.the_data_file_doesnt_match_the)
            Kind.UNREADABLE -> FSStrings.get(R.string.the_data_file_cant_be_read)
        },
    ) {
        enum class Kind { WRONG_SIZE, NOT_DATA, MISMATCH, UNREADABLE }
    }

    /** Up to [n] bytes, fewer only at the end (InputStream.readNBytes needs API 33). */
    fun readUpTo(input: InputStream, n: Int): ByteArray {
        val buf = ByteArray(n)
        var got = 0
        while (got < n) {
            val r = input.read(buf, got, n - got)
            if (r < 0) break
            got += r
        }
        return if (got == n) buf else buf.copyOf(got)
    }

    /** Check the data file against the backup file without holding it: its
     *  size, its first line and its SHA-256, read in slices. */
    suspend fun checkDataFile(
        size: Long,
        open: () -> InputStream,
        info: DataInfo,
        sliceBytes: Int = 8 * 1024 * 1024,
        progress: suspend (Long) -> Unit = {},
    ) {
        if (size != info.bytes) throw DataCheckException(DataCheckException.Kind.WRONG_SIZE, info.fileName)
        val stream = try {
            open()
        } catch (_: Exception) {
            throw DataCheckException(DataCheckException.Kind.UNREADABLE)
        }
        val h = MessageDigest.getInstance("SHA-256")
        stream.use { input ->
            var read = 0L
            while (read < size) {
                currentCoroutineContext().ensureActive()
                val part = try {
                    readUpTo(input, sliceBytes)
                } catch (_: IOException) {
                    throw DataCheckException(DataCheckException.Kind.UNREADABLE)
                }
                if (part.isEmpty()) throw DataCheckException(DataCheckException.Kind.UNREADABLE)
                if (read == 0L && classify(part, size) != PickedKind.DATA) throw DataCheckException(DataCheckException.Kind.NOT_DATA)
                h.update(part)
                read += part.size
                progress(read)
            }
        }
        if (HexUtil.encode(h.digest()) != info.sha256) throw DataCheckException(DataCheckException.Kind.MISMATCH)
    }

    // ── The one file ───────────────────────────────────────────────
    //
    // `<name>.flagship`: 8 bytes `FLGSHBK1`, the metadata part's length L as a
    // u64 big-endian (1..262144), the metadata part (the backup-file JSON),
    // then the data part to the end. Must pass
    // packages/protocol/test-vectors/server-backup-bundle/vectors.json.

    const val BUNDLE_EXTENSION = "flagship"
    const val BUNDLE_MAGIC = "FLGSHBK1"
    const val BUNDLE_HEADER_BYTES = 16

    class BundleException(message: String) : Exception(message)

    /** Where a `.flagship` file's two parts are. */
    data class BundleLayout(val metaOffset: Long, val metaLength: Int, val dataOffset: Long, val dataLength: Long)

    fun bundleHeader(metaLength: Int): ByteArray {
        if (metaLength < 1 || metaLength > BACKUP_FILE_MAX_BYTES) throw BundleException(FSStrings.get(R.string.the_backups_metadata_part_has_a))
        val out = ByteArray(BUNDLE_HEADER_BYTES)
        BUNDLE_MAGIC.toByteArray(Charsets.US_ASCII).copyInto(out)
        java.nio.ByteBuffer.wrap(out, 8, 8).putLong(metaLength.toLong())
        return out
    }

    /** Read a `.flagship` file's header ([fileBytes]: the whole file's size).
     *  Throws a [BundleException] with the sentence the user sees. */
    fun parseBundleHeader(head: ByteArray, fileBytes: Long): BundleLayout {
        if (head.size < BUNDLE_HEADER_BYTES) throw BundleException(FSStrings.get(R.string.this_file_is_too_short_to))
        if (!head.copyOfRange(0, 8).contentEquals(BUNDLE_MAGIC.toByteArray(Charsets.US_ASCII))) {
            throw BundleException(FSStrings.get(R.string.this_file_isnt_a_flagship_backup))
        }
        val len = java.nio.ByteBuffer.wrap(head, 8, 8).long
        // A u64 above Long.MAX_VALUE reads negative here: damaged either way.
        if (len < 1 || len > BACKUP_FILE_MAX_BYTES) throw BundleException(FSStrings.get(R.string.this_backups_header_is_damaged))
        val dataOffset = BUNDLE_HEADER_BYTES + len
        if (fileBytes <= dataOffset) throw BundleException(FSStrings.get(R.string.this_backup_is_cut_short_it))
        return BundleLayout(BUNDLE_HEADER_BYTES.toLong(), len.toInt(), dataOffset, fileBytes - dataOffset)
    }

    /** The `.flagship` name for a part named `<stem>.flagship-backup` / `.flagship-data`. */
    fun bundleFileName(partName: String): String =
        partName.replace(Regex("\\.flagship-(backup|data)$"), "") + ".$BUNDLE_EXTENSION"

    /** The pairing order's JSON with the signed backup policy beside it
     *  (`{request, signature, backupPolicy: {order, signatureHex}}`): the box
     *  takes it when the pairing order verifies (docs/server-backup-and-clone.md, "Backup policy"). */
    fun attachBackupPolicy(pairingJson: String, order: BackupPolicyOrder, signatureHex: String): String {
        if (!pairingJson.endsWith("}")) return pairingJson
        val o = "{\"serverDomain\":${JsonPrimitive(order.serverDomain)},\"policy\":${JsonPrimitive(order.policy)}," +
            "\"phoneReserveBytes\":${order.phoneReserveBytes},\"issuedAt\":${order.issuedAt}}"
        return pairingJson.dropLast(1) + ",\"backupPolicy\":{\"order\":$o,\"signatureHex\":\"$signatureHex\"}}"
    }
}
