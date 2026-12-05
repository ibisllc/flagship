package com.flagshipserver.app.core.pq

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import java.nio.ByteBuffer
import java.nio.charset.CharacterCodingException
import java.nio.charset.CodingErrorAction
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * QR pipe v3 (docs/architecture-v2/pq-suites.md §34.1-§34.3). Port of packages/protocol/src/qrPipeV3.ts: the displayer
 * shows a commitment to a fresh X-Wing key, the scanner checks the revealed key against it and encapsulates, both
 * derive the direction keys and the 6-digit SAS from the shared secret and the transcript T. One version only (§26.1).
 * Vectors: packages/protocol/test-vectors/qr-pipe-v3/ (QrPipeV3VectorsTest).
 */
class QrPipeException(val code: String, val got: String? = null) : Exception(if (got == null) "qr-pipe-v3: $code" else "qr-pipe-v3: $code ($got)")

object QrPipeV3 {
    const val TAG = "flagship/qr-pipe/v3"
    const val TAG_COMMIT = "flagship/qr-pipe/v3/commit"
    val CHANNELS = listOf("enrol", "voici-sign-in", "call-handoff", "remote", "studio")
    val PATHS = mapOf("enrol" to "join")
    const val SID_LEN = 16

    class Qr(val channel: String, val sid: ByteArray, val commit: ByteArray)

    /** [sas] is six digits with leading zeros; [t] is the transcript hash T. */
    class Keys(val t: ByteArray, val kDS: ByteArray, val kSD: ByteArray, val sas: String)

    private const val B64U = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    private val B64U_RE = Regex("^[A-Za-z0-9_-]*$")
    internal val rng = SecureRandom()

    private fun bad(): Nothing = throw QrPipeException("bad-encoding")

    private fun lp8(s: String): ByteArray {
        val b = PqHybrid.utf8(s)
        require(b.size <= 255)
        return byteArrayOf(b.size.toByte()) + b
    }

    private fun sha256(vararg parts: ByteArray): ByteArray =
        MessageDigest.getInstance("SHA-256").apply { parts.forEach { update(it) } }.digest()

    private fun hmac(key: ByteArray, msg: ByteArray): ByteArray =
        Mac.getInstance("HmacSHA256").apply { init(SecretKeySpec(key, "HmacSHA256")) }.doFinal(msg)

    /** base64url without padding. */
    fun b64u(b: ByteArray): String {
        val out = StringBuilder()
        var i = 0
        while (i < b.size) {
            val b0 = b[i].toInt() and 0xff
            val b1 = if (i + 1 < b.size) b[i + 1].toInt() and 0xff else 0
            val b2 = if (i + 2 < b.size) b[i + 2].toInt() and 0xff else 0
            val n = (b0 shl 16) or (b1 shl 8) or b2
            out.append(B64U[(n shr 18) and 63]).append(B64U[(n shr 12) and 63])
            if (i + 1 < b.size) out.append(B64U[(n shr 6) and 63])
            if (i + 2 < b.size) out.append(B64U[n and 63])
            i += 3
        }
        return out.toString()
    }

    /** Strict base64url without padding: any other alphabet, padding or a non-canonical tail is `bad-encoding`. */
    fun unb64u(e: JsonElement?): ByteArray {
        val p = e as? JsonPrimitive
        if (p == null || !p.isString) bad()
        return unb64u(p.content)
    }

    fun unb64u(s: String): ByteArray {
        if (!B64U_RE.matches(s) || s.length % 4 == 1) bad()
        val out = ByteArray(s.length * 3 / 4)
        var o = 0
        var i = 0
        while (i < s.length) {
            val c = IntArray(4) { k -> if (i + k < s.length) B64U.indexOf(s[i + k]) else 0 }
            val n = (c[0] shl 18) or (c[1] shl 12) or (c[2] shl 6) or c[3]
            out[o++] = (n shr 16).toByte()
            if (i + 2 < s.length) out[o++] = (n shr 8).toByte()
            if (i + 3 < s.length) out[o++] = n.toByte()
            i += 4
        }
        if (b64u(out) != s) bad()
        return out
    }

    internal fun checkChannel(channel: String?): String {
        if (channel == null || channel !in CHANNELS) throw QrPipeException("unsupported-version", channel ?: "undefined")
        return channel
    }

    // ── the QR (§34.1) ─────────────────────────────────────────────────────

    /** `commit = SHA-256(lp8("flagship/qr-pipe/v3/commit") ‖ lp8(channel) ‖ ekPub)`. */
    fun commit(channel: String, ekPub: ByteArray): ByteArray {
        checkChannel(channel)
        return sha256(lp8(TAG_COMMIT), lp8(channel), ekPub)
    }

    /** `https://<apex>/<path>#v=3&c=<channel>&s=<sid>&k=<commit>`. */
    fun url(apex: String, path: String, qr: Qr): String {
        if (qr.sid.size != SID_LEN || qr.commit.size != 32) bad()
        return "https://$apex/$path#v=3&c=${checkChannel(qr.channel)}&s=${b64u(qr.sid)}&k=${b64u(qr.commit)}"
    }

    /** Parses a v3 QR link (or its fragment): `unsupported-version` for another `v` or channel, `bad-encoding` otherwise. */
    fun parse(link: String): Qr {
        val hash = link.indexOf('#')
        val frag = if (hash >= 0) link.substring(hash + 1) else link
        val fields = LinkedHashMap<String, String>()
        for (part in frag.split("&")) {
            val eq = part.indexOf('=')
            if (eq <= 0) bad()
            val k = part.substring(0, eq)
            if (k in fields) bad()
            fields[k] = part.substring(eq + 1)
        }
        val v = fields["v"] ?: bad()
        if (v != "3") throw QrPipeException("unsupported-version", "v=$v")
        if (fields.size != 4 || "c" !in fields || "s" !in fields || "k" !in fields) bad()
        val channel = checkChannel(fields["c"])
        val sid = unb64u(fields["s"]!!)
        val commit = unb64u(fields["k"]!!)
        if (sid.size != SID_LEN || commit.size != 32) bad()
        return Qr(channel, sid, commit)
    }

    // ── key agreement and keys (§34.2-§34.3) ───────────────────────────────

    /** §34.3 from the shared secret and the transcript inputs. */
    fun keys(channel: String, sid: ByteArray, ekPub: ByteArray, ct: ByteArray, ss: ByteArray): Keys {
        val t = sha256(lp8(TAG), lp8(checkChannel(channel)), sid, ekPub, ct)
        val prk = hmac(PqHybrid.utf8(TAG), ss)
        try {
            fun expand(label: String) = hmac(prk, PqHybrid.utf8(label) + t + byteArrayOf(1))
            val s = expand("sas")
            val n = ((s[0].toLong() and 0xff) shl 24) or ((s[1].toLong() and 0xff) shl 16) or ((s[2].toLong() and 0xff) shl 8) or (s[3].toLong() and 0xff)
            s.fill(0)
            return Keys(t, expand("d2s"), expand("s2d"), (n % 1_000_000).toString().padStart(6, '0'))
        } finally {
            prk.fill(0)
        }
    }

    internal fun frame(x: JsonElement?, want: String): JsonObject {
        var e = x
        if (e is JsonPrimitive && e.isString) e = try {
            Json.parseToJsonElement(e.content)
        } catch (_: Exception) {
            bad()
        }
        val o = e as? JsonObject ?: bad()
        val field = when (want) { "reveal" -> "ek"; "encap" -> "ct"; else -> "c" }
        val t = (o["t"] as? JsonPrimitive)?.takeIf { it.isString }?.content
        if (t != want || o.size != 2 || field !in o) bad()
        return o
    }

    /**
     * The scanner's side (§34.2 steps 1-2): checks the revealed key against the QR's commitment (`qr-commit-mismatch`),
     * then the key itself (`bad-public-key`), and encapsulates. [eseed] (64 bytes) is for vectors only.
     */
    fun scannerAccept(qr: Qr, reveal: JsonElement, eseed: ByteArray? = null): Pair<JsonObject, Keys> {
        val ekPub = unb64u(frame(reveal, "reveal")["ek"])
        if (ekPub.size != PqHybrid.HYBRID_SEAL_PUBLIC_KEY_LEN) bad()
        if (!MessageDigest.isEqual(commit(qr.channel, ekPub), qr.commit)) throw QrPipeException("qr-commit-mismatch")
        try {
            PqHybrid.parseHybridSealPublicKey(ekPub)
        } catch (_: PqHybridException) {
            throw QrPipeException("bad-public-key")
        }
        val coins = eseed ?: ByteArray(PqHybrid.HYBRID_SEAL_RANDOMNESS_LEN).also(rng::nextBytes)
        try {
            if (coins.size != PqHybrid.HYBRID_SEAL_RANDOMNESS_LEN) bad()
            val (ct, ss) = try {
                PqHybrid.xwingEncapsulate(ekPub, coins)
            } catch (_: PqHybridException) {
                throw QrPipeException("bad-public-key")
            }
            try {
                return JsonObject(mapOf("t" to JsonPrimitive("encap"), "ct" to JsonPrimitive(b64u(ct)))) to keys(qr.channel, qr.sid, ekPub, ct, ss)
            } finally {
                ss.fill(0)
            }
        } finally {
            if (eseed == null) coins.fill(0)
        }
    }

    internal fun strictUtf8(b: ByteArray): String? = try {
        Charsets.UTF_8.newDecoder()
            .onMalformedInput(CodingErrorAction.REPORT)
            .onUnmappableCharacter(CodingErrorAction.REPORT)
            .decode(ByteBuffer.wrap(b)).toString()
    } catch (_: CharacterCodingException) {
        null
    }
}

/** The displayer's side: a fresh X-Wing key for one session (never stored). [ekSeed]/[sid] are for vectors only. */
class QrDisplayer(val channel: String, ekSeed: ByteArray? = null, sid: ByteArray? = null) {
    private val ekSeed: ByteArray = ekSeed?.copyOf() ?: ByteArray(32).also(QrPipeV3.rng::nextBytes)
    val sid: ByteArray = sid?.copyOf() ?: ByteArray(QrPipeV3.SID_LEN).also(QrPipeV3.rng::nextBytes)
    val ekPub: ByteArray
    val commit: ByteArray
    private var used = false

    init {
        QrPipeV3.checkChannel(channel)
        if (this.sid.size != QrPipeV3.SID_LEN) throw QrPipeException("bad-encoding")
        ekPub = PqHybrid.hybridSealKeygen(this.ekSeed).publicKey
        commit = QrPipeV3.commit(channel, ekPub)
    }

    val qr: QrPipeV3.Qr get() = QrPipeV3.Qr(channel, sid, commit)

    fun url(apex: String, path: String = QrPipeV3.PATHS[channel] ?: channel): String = QrPipeV3.url(apex, path, qr)

    /** §34.2 step 1. */
    fun reveal(): JsonObject = JsonObject(mapOf("t" to JsonPrimitive("reveal"), "ek" to JsonPrimitive(QrPipeV3.b64u(ekPub))))

    /** §34.2 step 3: decapsulates S's ciphertext; the session key is erased from this object afterwards. */
    fun acceptEncap(frame: JsonElement): QrPipeV3.Keys {
        if (used) throw QrPipeException("decrypt-failed")
        val ct = QrPipeV3.unb64u(QrPipeV3.frame(frame, "encap")["ct"])
        if (ct.size != PqHybrid.HYBRID_SEAL_ENC_LEN) throw QrPipeException("bad-encoding")
        val ss = try {
            PqHybrid.xwingDecapsulate(ct, ekSeed)
        } catch (_: Exception) {
            throw QrPipeException("decrypt-failed")
        } finally {
            used = true
            ekSeed.fill(0)
        }
        try {
            return QrPipeV3.keys(channel, sid, ekPub, ct, ss)
        } finally {
            ss.fill(0)
        }
    }
}

/**
 * The encrypted leg (§34.3): D seals with kDS and opens with kSD, S the reverse. Counters start at 0 per direction and
 * advance by one per message; an out-of-order, repeated or altered frame is `decrypt-failed`.
 */
class QrSecureChannel(private val keys: QrPipeV3.Keys, val role: String) {
    private val sendKey = if (role == "displayer") keys.kDS else keys.kSD
    private val recvKey = if (role == "displayer") keys.kSD else keys.kDS
    private var sendCounter = 0L
    private var recvCounter = 0L

    val sas: String get() = keys.sas
    val transcript: ByteArray get() = keys.t

    private fun gcm(mode: Int, key: ByteArray, counter: Long, input: ByteArray): ByteArray {
        val nonce = ByteBuffer.allocate(12).putInt(0).putLong(counter).array()
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(mode, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
        c.updateAAD(keys.t)
        return c.doFinal(input)
    }

    fun seal(obj: JsonObject): JsonObject {
        val c = gcm(Cipher.ENCRYPT_MODE, sendKey, sendCounter, PqHybrid.utf8(AuthState.canonicalJson(obj)))
        sendCounter++
        return JsonObject(mapOf("t" to JsonPrimitive("box"), "c" to JsonPrimitive(QrPipeV3.b64u(c))))
    }

    fun open(frame: JsonElement): JsonObject {
        val c = QrPipeV3.unb64u(QrPipeV3.frame(frame, "box")["c"])
        val pt = try {
            gcm(Cipher.DECRYPT_MODE, recvKey, recvCounter, c)
        } catch (_: Exception) {
            throw QrPipeException("decrypt-failed")
        }
        recvCounter++
        val text = QrPipeV3.strictUtf8(pt) ?: throw QrPipeException("bad-encoding")
        return try {
            Json.parseToJsonElement(text) as? JsonObject
        } catch (_: Exception) {
            null
        } ?: throw QrPipeException("bad-encoding")
    }
}
