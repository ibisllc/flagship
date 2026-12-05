package com.flagshipserver.app.core.pq

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.longOrNull
import java.security.KeyStore
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.KeyGenerator
import javax.crypto.Mac
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.SecretKeySpec

/**
 * Per-device hybrid credentials (docs/architecture-v2/pq-suites.md §26.2, §27). Port of
 * packages/protocol/src/credential.ts: the record and its id, the §27.2 verification order, the §27.4 proof of
 * possession with its KEM confirmation, the runtime custody probe (§27.3), generation and signing. Vectors:
 * packages/protocol/test-vectors/credential/ (CredentialVectorsTest).
 *
 * One version only (§26.1): any other `v` or `kind` is refused with `unsupported-version`, never read.
 */
class CredentialException(val code: String, val got: String? = null) : Exception(code)

/** Weakest first (§27.3). */
enum class CredentialCustody(val wire: String) {
    SOFTWARE("software"),
    HARDWARE_WRAPPED("hardware-wrapped"),
    HARDWARE("hardware");

    fun meets(min: CredentialCustody): Boolean = ordinal >= min.ordinal

    companion object {
        fun of(wire: String): CredentialCustody? = entries.firstOrNull { it.wire == wire }
        fun weaker(a: CredentialCustody, b: CredentialCustody): CredentialCustody = if (a.ordinal <= b.ordinal) a else b
    }
}

/** §27.1 `uv` (owner decision O-12): a live user verification at every signature, or not. */
enum class CredentialUv(val wire: String) {
    PER_USE("per-use"),
    NONE("none");

    companion object {
        fun of(wire: String): CredentialUv? = entries.firstOrNull { it.wire == wire }
    }
}

/** The no-prompt checkpoint key of a `phone` or `key-surface` record (§27.1, §28.7). */
class CredentialCheckpointKey(val edPub: ByteArray, val mldsaPub: ByteArray)

/** A validated credential record. */
class CredentialRecord(
    val kind: String,
    val edPub: ByteArray,
    val mldsaPub: ByteArray,
    val kemUnlockPub: ByteArray,
    val kemBackupPub: ByteArray?,
    val custody: CredentialCustody,
    val uv: CredentialUv,
    val checkpointKey: CredentialCheckpointKey?,
    val createdAt: Long,
) {
    val credId: ByteArray = Credential.credentialId(edPub, mldsaPub)
    val credIdHex: String get() = PqHex.encode(credId)

    /** Canonical JSON (keys sorted; every value is an enum, lowercase hex, an integer or such an object). */
    val canonicalJson: String
        get() = buildString {
            append("{")
            checkpointKey?.let {
                append("\"checkpointKey\":{\"edPub\":\"${PqHex.encode(it.edPub)}\",\"mldsaPub\":\"${PqHex.encode(it.mldsaPub)}\"},")
            }
            append("\"createdAt\":$createdAt,\"custody\":\"${custody.wire}\",\"edPub\":\"${PqHex.encode(edPub)}\",")
            kemBackupPub?.let { append("\"kemBackupPub\":\"${PqHex.encode(it)}\",") }
            append("\"kemUnlockPub\":\"${PqHex.encode(kemUnlockPub)}\",\"kind\":\"$kind\",\"mldsaPub\":\"${PqHex.encode(mldsaPub)}\",")
            append("\"uv\":\"${uv.wire}\",\"v\":1}")
        }

    val recordHash: ByteArray by lazy { Credential.recordHashOf(canonicalJson) }
    val recordHashHex: String get() = PqHex.encode(recordHash)
}

/** The wire signature object (§27.2). */
data class CredentialSig(val cred: String, val ed: String, val mldsa: String) {
    fun json(): JsonObject = JsonObject(mapOf("cred" to JsonPrimitive(cred), "ed" to JsonPrimitive(ed), "mldsa" to JsonPrimitive(mldsa)))
}

/** A credential's signing halves; each may live elsewhere (a Keystore-wrapped seed, software). */
interface CredentialSigner {
    val edPub: ByteArray
    val mldsaPub: ByteArray
    fun edSign(message: ByteArray): ByteArray
    fun mldsaSign(message: ByteArray, context: ByteArray): ByteArray
}

/** A hybrid key held as two seeds: the checkpoint key (§27.1), which signs checkpoints and `popCheckpoint` with no prompt. */
class SoftwareHybridKey(val edSeed: ByteArray, val mldsaSeed: ByteArray) : CredentialSigner {
    override val edPub: ByteArray = PqHybrid.ed25519PublicKey(edSeed)
    override val mldsaPub: ByteArray = PqHybrid.mldsa65PublicKey(mldsaSeed)

    override fun edSign(message: ByteArray): ByteArray = PqHybrid.ed25519Sign(edSeed, message)
    override fun mldsaSign(message: ByteArray, context: ByteArray): ByteArray = PqHybrid.mldsa65Sign(mldsaSeed, message, context)

    fun wipe() {
        edSeed.fill(0); mldsaSeed.fill(0)
    }
}

/** Seeds held in memory: the vectors, and a wrapped seed once opened for one operation. */
class SoftwareCredentialSecrets(
    val edSeed: ByteArray,
    val mldsaSeed: ByteArray,
    val kemUnlockSeed: ByteArray,
    val kemBackupSeed: ByteArray?,
    /** The checkpoint key (§27.1): present for `phone` and `key-surface`, kept with no user-verification gate. */
    val checkpoint: SoftwareHybridKey? = null,
) : CredentialSigner {
    override val edPub: ByteArray = PqHybrid.ed25519PublicKey(edSeed)
    override val mldsaPub: ByteArray = PqHybrid.mldsa65PublicKey(mldsaSeed)

    override fun edSign(message: ByteArray): ByteArray = PqHybrid.ed25519Sign(edSeed, message)
    override fun mldsaSign(message: ByteArray, context: ByteArray): ByteArray = PqHybrid.mldsa65Sign(mldsaSeed, message, context)

    fun record(kind: String, custody: CredentialCustody, uv: CredentialUv, createdAt: Long): CredentialRecord {
        val fields = mutableMapOf<String, JsonElement>(
            "v" to JsonPrimitive(1), "kind" to JsonPrimitive(kind), "edPub" to JsonPrimitive(PqHex.encode(edPub)),
            "mldsaPub" to JsonPrimitive(PqHex.encode(mldsaPub)),
            "kemUnlockPub" to JsonPrimitive(PqHex.encode(PqHybrid.xwingPublicKey(kemUnlockSeed))),
            "custody" to JsonPrimitive(custody.wire), "uv" to JsonPrimitive(uv.wire), "createdAt" to JsonPrimitive(createdAt),
        )
        kemBackupSeed?.let { fields["kemBackupPub"] = JsonPrimitive(PqHex.encode(PqHybrid.xwingPublicKey(it))) }
        if (kind in Credential.CHECKPOINT_KEY_KINDS) {
            val c = checkpoint ?: throw CredentialException("bad-secret-key")
            fields["checkpointKey"] = JsonObject(mapOf("edPub" to JsonPrimitive(PqHex.encode(c.edPub)), "mldsaPub" to JsonPrimitive(PqHex.encode(c.mldsaPub))))
        }
        return Credential.parseRecord(JsonObject(fields))
    }

    fun wipe() {
        edSeed.fill(0); mldsaSeed.fill(0); kemUnlockSeed.fill(0); kemBackupSeed?.fill(0); checkpoint?.wipe()
    }

    companion object {
        private val rng = SecureRandom()
        private fun seed() = ByteArray(32).also(rng::nextBytes)

        /**
         * Fresh, independent seeds from the OS RNG (§27.1: nothing derived from the UMK or any account secret), with a
         * fresh checkpoint key for `phone` and `key-surface`.
         */
        fun generate(kind: String) = SoftwareCredentialSecrets(
            seed(), seed(), seed(), if (kind == "watch") null else seed(),
            if (kind in Credential.CHECKPOINT_KEY_KINDS) SoftwareHybridKey(seed(), seed()) else null,
        )
    }
}

/**
 * What this device can hold, found by trying at generation time (never from the OS version, §27.3). Android has no
 * Keystore ML-DSA or Ed25519 key here, so both halves are seeds wrapped by a Keystore key: `hardware-wrapped` when
 * that key reports TEE or StrongBox, else `software`. The label is the weaker of the two halves. `uv` is `per-use`
 * when that wrapping key can demand a fresh strong biometric or device credential at every use (API 30+,
 * `setUserAuthenticationParameters(0, BIOMETRIC_STRONG or DEVICE_CREDENTIAL)`), else `none`.
 */
data class CredentialCustodyProbe(val mldsa: CredentialCustody, val ed: CredentialCustody, val uv: CredentialUv = CredentialUv.NONE) {
    val label: CredentialCustody get() = CredentialCustody.weaker(mldsa, ed)

    companion object {
        private const val STORE = "AndroidKeyStore"
        private const val PROBE_ALIAS = "flagship.credential-custody-probe"
        private const val UV_PROBE_ALIAS = "flagship.credential-uv-probe"

        fun run(): CredentialCustodyProbe {
            val wrap = if (wrapKeyInHardware()) CredentialCustody.HARDWARE_WRAPPED else CredentialCustody.SOFTWARE
            val uv = if (wrap == CredentialCustody.HARDWARE_WRAPPED && perUseWrapKeyWorks()) CredentialUv.PER_USE else CredentialUv.NONE
            return CredentialCustodyProbe(mldsa = wrap, ed = wrap, uv = uv)
        }

        /** Both signing halves' wrapping key is made with this spec when `uv` is `per-use`; the checkpoint key never is. */
        fun perUseWrapKeySpec(alias: String): KeyGenParameterSpec? {
            if (Build.VERSION.SDK_INT < 30) return null
            return KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setUserAuthenticationRequired(true)
                .setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL)
                .build()
        }

        private fun perUseWrapKeyWorks(): Boolean = runCatching {
            val spec = perUseWrapKeySpec(UV_PROBE_ALIAS) ?: return false
            val ks = KeyStore.getInstance(STORE).apply { load(null) }
            try {
                KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, STORE).apply { init(spec) }.generateKey()
                true
            } finally {
                ks.deleteEntry(UV_PROBE_ALIAS)
            }
        }.getOrDefault(false)

        private fun wrapKeyInHardware(): Boolean = runCatching {
            val ks = KeyStore.getInstance(STORE).apply { load(null) }
            try {
                val spec = KeyGenParameterSpec.Builder(PROBE_ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .build()
                val key: SecretKey = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, STORE).apply { init(spec) }.generateKey()
                val info = SecretKeyFactory.getInstance(key.algorithm, STORE).getKeySpec(key, KeyInfo::class.java) as KeyInfo
                if (Build.VERSION.SDK_INT >= 31) {
                    info.securityLevel == KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT ||
                        info.securityLevel == KeyProperties.SECURITY_LEVEL_STRONGBOX
                } else {
                    @Suppress("DEPRECATION")
                    info.isInsideSecureHardware
                }
            } finally {
                ks.deleteEntry(PROBE_ALIAS)
            }
        }.getOrDefault(false)
    }
}

object Credential {
    const val TAG_CREDENTIAL_ID = "flagship/credential-id/v1"
    const val TAG_CREDENTIAL_RECORD = "flagship/credential-record/v1"
    const val TAG_ENROL_POP = "flagship/enrol-pop/v1"
    const val TAG_ENROL_KEM_CONFIRM = "flagship/enrol-kem-confirm/v1"

    val KINDS = listOf("phone", "watch", "browser", "key-surface", "share")
    /** Kinds whose record carries a checkpoint key (§27.1, owner decision O-13). */
    val CHECKPOINT_KEY_KINDS = listOf("phone", "key-surface")
    private const val ED_PUB = 32
    private const val MLDSA_PUB = 1952
    private const val KEM_PUB = 1216
    private const val ED_SIG = 64
    private const val MLDSA_SIG = 3309
    private const val CRED_ID = 16
    private val BASE_KEYS = listOf("createdAt", "custody", "edPub", "kemUnlockPub", "kind", "mldsaPub", "uv", "v")

    private fun sha256(vararg parts: ByteArray): ByteArray =
        MessageDigest.getInstance("SHA-256").apply { parts.forEach { update(it) } }.digest()

    /** credId = SHA-256("flagship/credential-id/v1" ‖ edPub ‖ mldsaPub)[0..16]. */
    fun credentialId(edPub: ByteArray, mldsaPub: ByteArray): ByteArray =
        sha256(PqHybrid.utf8(TAG_CREDENTIAL_ID), edPub, mldsaPub).copyOfRange(0, CRED_ID)

    internal fun recordHashOf(canonical: String): ByteArray {
        val tag = PqHybrid.utf8(TAG_CREDENTIAL_RECORD)
        return sha256(byteArrayOf(tag.size.toByte()), tag, PqHybrid.utf8(canonical))
    }

    private fun str(e: JsonElement?): String? = (e as? JsonPrimitive)?.takeIf { it.isString }?.content

    private fun intNumber(e: JsonElement?): Long? {
        val p = e as? JsonPrimitive ?: return null
        if (p.isString || p is JsonNull || !Regex("^-?(0|[1-9][0-9]*)$").matches(p.content)) return null
        return p.longOrNull
    }

    private fun hexField(o: JsonObject, k: String, len: Int): ByteArray? =
        str(o[k])?.takeIf { it.length == len * 2 }?.let { PqHex.decode(it) }

    private fun kemKeyOk(pk: ByteArray): Boolean = try {
        PqHybrid.parseHybridSealPublicKey(pk); true
    } catch (_: PqHybridException) {
        false
    }

    /** Parses and validates a record (§27.1): shape, `v`, `kind`, the field set, encodings, the public keys. */
    fun parseRecord(e: JsonElement?): CredentialRecord {
        val o = when (e) {
            is JsonObject -> e
            is JsonPrimitive -> if (e.isString) runCatching { Json.parseToJsonElement(e.content) as? JsonObject }.getOrNull() else null
            else -> null
        } ?: throw CredentialException("bad-encoding")
        val v = o["v"] ?: throw CredentialException("bad-encoding")
        if (intNumber(v) != 1L) throw CredentialException("unsupported-version", got = (v as? JsonPrimitive)?.content ?: v.toString())
        val kind = str(o["kind"]) ?: throw CredentialException("bad-encoding")
        if (kind !in KINDS) throw CredentialException("unsupported-version", got = kind)
        val watch = kind == "watch"
        val hasCkpt = kind in CHECKPOINT_KEY_KINDS
        val want = (if (watch) BASE_KEYS else BASE_KEYS + "kemBackupPub" + (if (hasCkpt) listOf("checkpointKey") else emptyList())).sorted()
        if (o.keys.sorted() != want) throw CredentialException("bad-encoding")
        val ed = hexField(o, "edPub", ED_PUB) ?: throw CredentialException("bad-encoding")
        val ml = hexField(o, "mldsaPub", MLDSA_PUB) ?: throw CredentialException("bad-encoding")
        val ku = hexField(o, "kemUnlockPub", KEM_PUB) ?: throw CredentialException("bad-encoding")
        val kb = if (watch) null else hexField(o, "kemBackupPub", KEM_PUB) ?: throw CredentialException("bad-encoding")
        val custody = str(o["custody"])?.let { CredentialCustody.of(it) } ?: throw CredentialException("bad-encoding")
        val uv = str(o["uv"])?.let { CredentialUv.of(it) } ?: throw CredentialException("bad-encoding")
        val createdAt = intNumber(o["createdAt"])?.takeIf { it in 0..PqHybrid.MAX_SAFE_INTEGER } ?: throw CredentialException("bad-encoding")
        val ck = if (hasCkpt) {
            val c = o["checkpointKey"] as? JsonObject ?: throw CredentialException("bad-encoding")
            if (c.keys.sorted() != listOf("edPub", "mldsaPub")) throw CredentialException("bad-encoding")
            CredentialCheckpointKey(
                hexField(c, "edPub", ED_PUB) ?: throw CredentialException("bad-encoding"),
                hexField(c, "mldsaPub", MLDSA_PUB) ?: throw CredentialException("bad-encoding"),
            )
        } else {
            null
        }
        if (!PqHybrid.strictPoint(ed) || !kemKeyOk(ku) || (kb != null && !kemKeyOk(kb))) throw CredentialException("bad-public-key")
        if (ck != null && (!PqHybrid.strictPoint(ck.edPub) || ck.edPub.contentEquals(ed) || ck.mldsaPub.contentEquals(ml))) {
            throw CredentialException("bad-public-key")
        }
        return CredentialRecord(kind, ed, ml, ku, kb, custody, uv, ck, createdAt)
    }

    // ── verification (§27.2) ───────────────────────────────────────────────

    private fun sigShape(sig: JsonElement?): JsonObject {
        val o = sig as? JsonObject ?: throw CredentialException("signature-missing")
        fun empty(k: String) = o[k] == null || str(o[k]) == ""
        if (empty("ed") || empty("mldsa")) throw CredentialException("signature-missing")
        val cred = str(o["cred"])
        if (o.size != 3 || cred == null || cred.length != CRED_ID * 2 || PqHex.decode(cred) == null || str(o["ed"]) == null || str(o["mldsa"]) == null) {
            throw CredentialException("bad-encoding")
        }
        return o
    }

    /** §27.2 steps 1 and 3-5 against one credential's keys; `sig.cred` must be these keys' id (else `signer-unknown`). */
    fun verifySignature(edPub: ByteArray, mldsaPub: ByteArray, purpose: String, payload: ByteArray, sig: JsonElement?) {
        val o = sigShape(sig)
        if (edPub.size != ED_PUB || mldsaPub.size != MLDSA_PUB || !PqHybrid.strictPoint(edPub)) throw CredentialException("bad-public-key")
        if (str(o["cred"]) != PqHex.encode(credentialId(edPub, mldsaPub))) throw CredentialException("signer-unknown")
        val edSig = PqHex.decode(str(o["ed"])!!) ?: throw CredentialException("bad-encoding")
        val mlSig = PqHex.decode(str(o["mldsa"])!!) ?: throw CredentialException("bad-encoding")
        if (edSig.size != ED_SIG || mlSig.size != MLDSA_SIG) throw CredentialException("bad-signature")
        val m = try {
            PqHybrid.hybridSigMessage(edPub + mldsaPub, purpose, payload)
        } catch (_: PqHybridException) {
            throw CredentialException("bad-encoding")
        }
        val edOk = PqHybrid.ed25519VerifyStrict(edSig, m, edPub)
        val mlOk = PqHybrid.mldsa65Verify(mldsaPub, m, mlSig, PqHybrid.utf8(PqHybrid.TAG_HYBRID_SIG_ED25519_MLDSA65_V1))
        if (edOk && mlOk) return
        throw CredentialException(if (edOk || mlOk) "mixed-credential" else "bad-signature")
    }

    /** §27.2 in full: [known] are the credentials of the state used for the check. */
    fun verifySignatureAmong(known: List<CredentialRecord>, purpose: String, payload: ByteArray, sig: JsonElement?) {
        val o = sigShape(sig)
        val r = known.firstOrNull { it.credIdHex == str(o["cred"]) } ?: throw CredentialException("signer-unknown")
        verifySignature(r.edPub, r.mldsaPub, purpose, payload, sig)
    }

    /** Both halves sign the same M' (§5.2); the result is verified before it is returned. */
    fun sign(signer: CredentialSigner, purpose: String, payload: ByteArray): CredentialSig {
        val m = PqHybrid.hybridSigMessage(signer.edPub + signer.mldsaPub, purpose, payload)
        val sig = CredentialSig(
            cred = PqHex.encode(credentialId(signer.edPub, signer.mldsaPub)),
            ed = PqHex.encode(signer.edSign(m)),
            mldsa = PqHex.encode(signer.mldsaSign(m, PqHybrid.utf8(PqHybrid.TAG_HYBRID_SIG_ED25519_MLDSA65_V1))),
        )
        verifySignature(signer.edPub, signer.mldsaPub, purpose, payload, sig.json())
        return sig
    }

    /** Signs with a credential's checkpoint key (§28.7 checkpoints, the enrolment `popCheckpoint`): `{ ed, mldsa }`. */
    fun signWithCheckpointKey(key: CredentialSigner, purpose: String, payload: ByteArray): JsonObject {
        val s = sign(key, purpose, payload)
        return JsonObject(mapOf("ed" to JsonPrimitive(s.ed), "mldsa" to JsonPrimitive(s.mldsa)))
    }

    /** Verifies a bare `{ ed, mldsa }` under the record's checkpoint key (§27.1, §28.7, the enrolment `popCheckpoint`). */
    fun verifyCheckpointKeySignature(r: CredentialRecord, purpose: String, payload: ByteArray, sig: JsonElement?) {
        val k = r.checkpointKey ?: throw CredentialException("signer-unknown")
        val o = sig as? JsonObject ?: throw CredentialException("signature-missing")
        if (o["ed"] == null || str(o["ed"]) == "" || o["mldsa"] == null || str(o["mldsa"]) == "") throw CredentialException("signature-missing")
        val ed = str(o["ed"]) ?: throw CredentialException("bad-encoding")
        val ml = str(o["mldsa"]) ?: throw CredentialException("bad-encoding")
        val full = JsonObject(mapOf("cred" to JsonPrimitive(PqHex.encode(credentialId(k.edPub, k.mldsaPub))), "ed" to JsonPrimitive(ed), "mldsa" to JsonPrimitive(ml)))
        verifySignature(k.edPub, k.mldsaPub, purpose, payload, full)
    }

    // ── proof of possession (§27.4) ────────────────────────────────────────

    /** `flagship/enrol-pop/v1|<accountId>|<credId>|<recordHash>|<challenge>|<transcript or none>`. */
    fun popStatement(accountId: ByteArray, credId: ByteArray, recordHash: ByteArray, challenge: ByteArray, transcript: ByteArray?): String =
        listOf(TAG_ENROL_POP, PqHex.encode(accountId), PqHex.encode(credId), PqHex.encode(recordHash), PqHex.encode(challenge),
            transcript?.let { PqHex.encode(it) } ?: "none").joinToString("|")

    private fun hmac(key: ByteArray, msg: ByteArray): ByteArray =
        Mac.getInstance("HmacSHA256").apply { init(SecretKeySpec(key, "HmacSHA256")) }.doFinal(msg)

    /** HKDF-SHA256 (RFC 5869) for one 32-byte output. */
    private fun hkdf32(ikm: ByteArray, salt: ByteArray, info: ByteArray): ByteArray {
        val prk = hmac(salt, ikm)
        try {
            return hmac(prk, info + byteArrayOf(1))
        } finally {
            prk.fill(0)
        }
    }

    /** kemConfirm = HMAC-SHA256(confKey, "flagship/enrol-kem-confirm/v1|" ‖ recordHash), confKey by HKDF-SHA256. */
    fun kemConfirm(accountId: ByteArray, credId: ByteArray, challenge: ByteArray, recordHash: ByteArray, ssU: ByteArray, ssB: ByteArray?): ByteArray {
        val ikm = if (ssB != null) ssU + ssB else ssU.copyOf()
        val confKey = hkdf32(ikm, PqHybrid.utf8(TAG_ENROL_KEM_CONFIRM), accountId + credId + challenge)
        try {
            return hmac(confKey, PqHybrid.utf8("$TAG_ENROL_KEM_CONFIRM|") + recordHash)
        } finally {
            confKey.fill(0); ikm.fill(0)
        }
    }

    class KemChallenge(val ctU: ByteArray, val ssU: ByteArray, val ctB: ByteArray?, val ssB: ByteArray?)

    private val rng = SecureRandom()

    /** Approver, step 1: one X-Wing encapsulation per KEM key in the record; [unlockEseed]/[backupEseed] (64 bytes) for vectors only. */
    fun kemConfirmChallenge(r: CredentialRecord, unlockEseed: ByteArray? = null, backupEseed: ByteArray? = null): KemChallenge {
        val (ctU, ssU) = PqHybrid.xwingEncapsulate(r.kemUnlockPub, unlockEseed ?: ByteArray(64).also(rng::nextBytes))
        val b = r.kemBackupPub?.let { PqHybrid.xwingEncapsulate(it, backupEseed ?: ByteArray(64).also(rng::nextBytes)) }
        return KemChallenge(ctU, ssU, b?.first, b?.second)
    }

    /** New device, step 2: decapsulate the approver's challenges and compute kemConfirm. */
    fun kemConfirmRespond(
        kemUnlockSeed: ByteArray, kemBackupSeed: ByteArray?, accountId: ByteArray, credId: ByteArray,
        challenge: ByteArray, recordHash: ByteArray, ctU: ByteArray, ctB: ByteArray?,
    ): ByteArray {
        val ssU = PqHybrid.xwingDecapsulate(ctU, kemUnlockSeed)
        val ssB = ctB?.let { PqHybrid.xwingDecapsulate(it, kemBackupSeed ?: throw CredentialException("decrypt-failed")) }
        try {
            return kemConfirm(accountId, credId, challenge, recordHash, ssU, ssB)
        } finally {
            ssU.fill(0); ssB?.fill(0)
        }
    }

    /**
     * Approver, step 3: the PoP under the record's own keys, then `popCheckpoint` (required exactly when the record has a
     * checkpoint key) by that key over the same statement, then the KEM confirmation in constant time.
     */
    fun verifyEnrolmentProof(
        r: CredentialRecord, accountId: ByteArray, challenge: ByteArray, transcript: ByteArray?,
        ssU: ByteArray, ssB: ByteArray?, pop: JsonElement?, popCheckpoint: JsonElement?, confirm: ByteArray,
    ) {
        if ((r.kemBackupPub == null) != (ssB == null)) throw CredentialException("kem-confirm-failed")
        val st = popStatement(accountId, r.credId, r.recordHash, challenge, transcript)
        try {
            verifySignature(r.edPub, r.mldsaPub, TAG_ENROL_POP, PqHybrid.utf8(st), pop)
        } catch (e: CredentialException) {
            if (e.code == "signature-missing" || e.code == "bad-encoding") throw e
            throw CredentialException("pop-bad-signature")
        }
        if ((r.checkpointKey == null) != (popCheckpoint == null)) throw CredentialException("pop-bad-signature")
        if (r.checkpointKey != null) {
            try {
                verifyCheckpointKeySignature(r, TAG_ENROL_POP, PqHybrid.utf8(st), popCheckpoint)
            } catch (_: CredentialException) {
                throw CredentialException("pop-bad-signature")
            }
        }
        val want = kemConfirm(accountId, r.credId, challenge, r.recordHash, ssU, ssB)
        if (!MessageDigest.isEqual(want, confirm)) throw CredentialException("kem-confirm-failed")
    }
}
