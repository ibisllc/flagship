package com.flagshipserver.app.core.pq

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
 *
 * R2 session rules (§34.3, R-6): one committed attempt per session, 10 minutes from the QR (`expired`), any failure,
 * "No" or abort ends the session on both sides (`session-closed`; the peer learns it from a plain abort frame), one
 * channel per key set, in-order 64-bit counters that end the session at 2^64 − 1.
 */
class QrPipeException(val code: String, val got: String? = null) : Exception(if (got == null) "qr-pipe-v3: $code" else "qr-pipe-v3: $code ($got)")

object QrPipeV3 {
    const val TAG = "flagship/qr-pipe/v3"
    const val TAG_COMMIT = "flagship/qr-pipe/v3/commit"
    val CHANNELS = listOf("enrol", "voici-sign-in", "call-handoff", "remote", "studio")
    val PATHS = mapOf("enrol" to "join")
    const val SID_LEN = 16
    /** §34.3 R2: from showing the QR to completion (ms). */
    const val SESSION_MS = 600_000L
    /** §26.8: a frame's text. */
    const val FRAME_MAX = 512 * 1024
    /** §34.3 R2: the plain frame either side sends when it ends the session. */
    val ABORT_FRAME = JsonObject(mapOf("t" to JsonPrimitive("abort")))

    fun nowMs(): Long = System.currentTimeMillis()

    class Qr(val channel: String, val sid: ByteArray, val commit: ByteArray)

    /**
     * One session's keys: [sas] is six digits with leading zeros, [t] the transcript hash T, [deadline] the session's end
     * (the displayer and the scanner set it). A key set opens one channel only (§34.3 R2: a counter never resets under
     * a live key); closing that channel erases the direction keys.
     */
    class Keys(val t: ByteArray, val kDS: ByteArray, val kSD: ByteArray, val sas: String, val deadline: Long? = null) {
        internal var opened = false
        internal fun withDeadline(d: Long) = Keys(t, kDS, kSD, sas, d)
    }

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

    /** True for an `abort` frame (object or text): its sender ended the session. */
    fun isAbort(x: JsonElement?): Boolean {
        var e = x
        if (e is JsonPrimitive && e.isString) {
            if (e.content.length > 64) return false
            e = StrictJson.parse(e.content)
        }
        val o = e as? JsonObject ?: return false
        return o.size == 1 && (o["t"] as? JsonPrimitive)?.takeIf { it.isString }?.content == "abort"
    }

    internal fun frame(x: JsonElement?, want: String): JsonObject {
        if (isAbort(x)) throw QrPipeException("session-closed")
        var e = x
        if (e is JsonPrimitive && e.isString) {
            if (e.content.length > FRAME_MAX) bad()
            e = StrictJson.parse(e.content) ?: bad()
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

/**
 * The displayer's side: a fresh X-Wing key for one session (never stored). [ekSeed]/[sid] are for vectors only; [now]
 * is when the QR is shown (the session ends `SESSION_MS` later).
 */
class QrDisplayer(val channel: String, ekSeed: ByteArray? = null, sid: ByteArray? = null, now: Long = QrPipeV3.nowMs()) {
    val deadline: Long = now + QrPipeV3.SESSION_MS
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

    /** Ends the session here (the key is erased); send the returned frame so the scanner ends it too. */
    fun abort(): JsonObject {
        used = true
        ekSeed.fill(0)
        return QrPipeV3.ABORT_FRAME
    }

    /** §34.2 step 3: decapsulates S's ciphertext once (any outcome erases the key); past the deadline `expired`. */
    fun acceptEncap(frame: JsonElement, now: Long = QrPipeV3.nowMs()): QrPipeV3.Keys {
        if (used) throw QrPipeException("decrypt-failed")
        if (now > deadline) {
            abort()
            throw QrPipeException("expired")
        }
        val ct = try {
            QrPipeV3.unb64u(QrPipeV3.frame(frame, "encap")["ct"]).also { if (it.size != PqHybrid.HYBRID_SEAL_ENC_LEN) throw QrPipeException("bad-encoding") }
        } catch (e: Exception) {
            abort()
            throw e
        }
        val ss = try {
            PqHybrid.xwingDecapsulate(ct, ekSeed)
        } catch (_: Exception) {
            throw QrPipeException("decrypt-failed")
        } finally {
            used = true
            ekSeed.fill(0)
        }
        try {
            return QrPipeV3.keys(channel, sid, ekPub, ct, ss).withDeadline(deadline)
        } finally {
            ss.fill(0)
        }
    }
}

/**
 * The scanner's session (§34.3 R2): one committed attempt per scanned QR; a refusal or a second attempt ends it
 * (`session-closed`). [now] is when the QR was scanned; the keys carry the session's deadline.
 */
class QrScanner(val qr: QrPipeV3.Qr, now: Long = QrPipeV3.nowMs()) {
    val deadline: Long = now + QrPipeV3.SESSION_MS
    private var used = false

    fun accept(reveal: JsonElement, now: Long = QrPipeV3.nowMs(), eseed: ByteArray? = null): Pair<JsonObject, QrPipeV3.Keys> {
        if (used) throw QrPipeException("session-closed")
        used = true
        if (now > deadline) throw QrPipeException("expired")
        val (encap, keys) = QrPipeV3.scannerAccept(qr, reveal, eseed)
        return encap to keys.withDeadline(deadline)
    }

    fun abort(): JsonObject {
        used = true
        return QrPipeV3.ABORT_FRAME
    }
}

/**
 * The encrypted leg (§34.3): D seals with kDS and opens with kSD, S the reverse; in-order counters, and an out-of-order,
 * repeated or altered frame is `decrypt-failed`. R2: one channel per key set (`session-closed`), `expired` past the
 * keys' deadline, and any failure, a received abort, [abort] or [close] ends the session (the keys are erased; every
 * later call is `session-closed`). `afterSas` frames leave only after [confirmSas].
 */
class QrSecureChannel(private val keys: QrPipeV3.Keys, val role: String, private val now: () -> Long = QrPipeV3::nowMs) {
    private val sendKey: ByteArray
    private val recvKey: ByteArray
    private var sendCounter = 0uL
    private var recvCounter = 0uL
    var isClosed = false
        private set
    private var sasConfirmed = false

    init {
        if (keys.opened) throw QrPipeException("session-closed")
        keys.opened = true
        sendKey = if (role == "displayer") keys.kDS else keys.kSD
        recvKey = if (role == "displayer") keys.kSD else keys.kDS
    }

    val sas: String get() = keys.sas
    val transcript: ByteArray get() = keys.t

    companion object {
        /** §34.3: 4 zero bytes ‖ u64be(counter); R2: a counter at 2^64 − 1 ends the session (`session-closed`). */
        fun nonce(counter: ULong): ByteArray {
            if (counter == ULong.MAX_VALUE) throw QrPipeException("session-closed")
            return ByteBuffer.allocate(12).putInt(0).putLong(counter.toLong()).array()
        }
    }

    /** The human confirmed that both screens show the same code. */
    fun confirmSas() {
        if (isClosed) throw QrPipeException("session-closed")
        sasConfirmed = true
    }

    /** Ends the session and erases its keys (also on completion). */
    fun close() {
        isClosed = true
        keys.kDS.fill(0)
        keys.kSD.fill(0)
    }

    /** Ends the session here; send the returned frame so the other side ends it too (a "No", a mismatch). */
    fun abort(): JsonObject {
        close()
        return QrPipeV3.ABORT_FRAME
    }

    private fun live() {
        if (isClosed) throw QrPipeException("session-closed")
        val d = keys.deadline
        if (d != null && now() > d) {
            close()
            throw QrPipeException("expired")
        }
    }

    private fun gcm(mode: Int, key: ByteArray, nonce: ByteArray, input: ByteArray): ByteArray {
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(mode, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
        c.updateAAD(keys.t)
        return c.doFinal(input)
    }

    fun seal(obj: JsonObject, afterSas: Boolean = false): JsonObject {
        live()
        if (afterSas && !sasConfirmed) throw QrPipeException("sas-unconfirmed")
        val n = try {
            nonce(sendCounter)
        } catch (e: QrPipeException) {
            close()
            throw e
        }
        val c = gcm(Cipher.ENCRYPT_MODE, sendKey, n, PqHybrid.utf8(AuthState.canonicalJson(obj)))
        sendCounter++
        return JsonObject(mapOf("t" to JsonPrimitive("box"), "c" to JsonPrimitive(QrPipeV3.b64u(c))))
    }

    fun open(frame: JsonElement): JsonObject {
        live()
        try {
            val c = QrPipeV3.unb64u(QrPipeV3.frame(frame, "box")["c"])
            val n = nonce(recvCounter)
            val pt = try {
                gcm(Cipher.DECRYPT_MODE, recvKey, n, c)
            } catch (_: Exception) {
                throw QrPipeException("decrypt-failed")
            }
            recvCounter++
            val text = QrPipeV3.strictUtf8(pt) ?: throw QrPipeException("bad-encoding")
            return StrictJson.parse(text) as? JsonObject ?: throw QrPipeException("bad-encoding")
        } catch (e: Exception) {
            close()
            throw e
        }
    }
}
