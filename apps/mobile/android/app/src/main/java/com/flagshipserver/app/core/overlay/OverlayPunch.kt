// The overlay's UDP path, milestone 2 (docs/overlay-network.md §9): the phone's half of the shared rules.
// Port of packages/protocol/src/overlayPunch.ts; pinned by packages/protocol/test-vectors/overlay/punch.json.
//
//   - STUN Binding (RFC 8489, Binding only) toward the relays' echo, and the NAT's mapping from two answers;
//   - candidates and the rules that keep loopback, link-local, CGNAT and overlay addresses out of them;
//   - the punch offer and answer, exchanged only over the relayed TLS to the box (`.com` never sees one);
//   - the outer QUIC key check: the box's STK signed the certificate key, and that STK derives the overlay
//     address being dialed, checked before the inner TLS starts;
//   - the ICE candidate types a call may carry.

package com.flagshipserver.app.core.overlay

import com.flagshipserver.app.core.CheckedEd25519Verify
import com.flagshipserver.app.core.DirectAccess
import com.flagshipserver.app.core.HexUtil
import com.flagshipserver.app.core.LanHint
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.longOrNull
import java.net.InetAddress
import java.security.MessageDigest

object OverlayPunch {
    const val ALPN = "flagship-overlay/1"
    const val TAG_QUIC_KEY = "flagship/overlay-quic-key/v1"
    const val WINDOW_MS = 3000L
    const val MAX_CANDIDATES = 8
    const val QUIC_KEY_MAX_TTL_MS = 24 * 60 * 60_000L
    const val PATH = "/api/screens/overlay/punch"
    private const val SKEW_MS = 5 * 60_000L
    private const val COOKIE = 0x2112a442
    private val HEX64 = Regex("^[0-9a-f]{64}$")
    private val HEX32 = Regex("^[0-9a-f]{32}$")
    private val HEX_SIG = Regex("^[0-9a-f]{128}$")

    // ---- STUN Binding

    fun stunRequest(txid: ByteArray): ByteArray {
        require(txid.size == 12) { "a STUN transaction id is 12 bytes" }
        val out = ByteArray(20)
        out[1] = 0x01
        putInt(out, 4, COOKIE)
        txid.copyInto(out, 8)
        return out
    }

    data class Mapped(val address: String, val port: Int)

    /** The mapped address in a Binding success response for [txid]; null for anything else. Never throws. */
    fun parseStunResponse(p: ByteArray, txid: ByteArray): Mapped? = try {
        parse(p, txid)
    } catch (_: Exception) {
        null
    }

    private fun u16(b: ByteArray, at: Int) = ((b[at].toInt() and 0xff) shl 8) or (b[at + 1].toInt() and 0xff)
    private fun putInt(b: ByteArray, at: Int, v: Int) {
        for (i in 0 until 4) b[at + i] = (v ushr (24 - 8 * i)).toByte()
    }

    private fun parse(p: ByteArray, txid: ByteArray): Mapped? {
        if (p.size < 20 || txid.size != 12 || u16(p, 0) != 0x0101) return null
        val cookie = ByteArray(4).also { putInt(it, 0, COOKIE) }
        if (!(0 until 4).all { p[4 + it] == cookie[it] }) return null
        val len = u16(p, 2)
        if (len % 4 != 0 || len + 20 != p.size) return null
        if (!(0 until 12).all { p[8 + it] == txid[it] }) return null
        val mask = cookie + txid
        var at = 20
        var plain: Mapped? = null
        while (at + 4 <= p.size) {
            val type = u16(p, at)
            val alen = u16(p, at + 2)
            val body = at + 4
            if (body + alen > p.size) return null
            if (type == 0x0020 || type == 0x0001) {
                val size = when (p[body + 1].toInt()) { 1 -> 4; 2 -> 16; else -> return null }
                if (alen != 4 + size) return null
                var port = u16(p, body + 2)
                val ip = p.copyOfRange(body + 4, body + 4 + size)
                if (type == 0x0020) {
                    port = port xor (COOKIE ushr 16)
                    for (i in ip.indices) ip[i] = (ip[i].toInt() xor mask[i].toInt()).toByte()
                }
                val text = DirectAccess.canonicalIp(InetAddress.getByAddress(ip).hostAddress ?: return null) ?: return null
                val found = Mapped(unmap(text), port)
                if (port == 0) return null
                if (type == 0x0020) return found
                plain = found
            }
            at = body + ((alen + 3) / 4) * 4
        }
        return plain
    }

    private fun unmap(a: String): String = Regex("^::ffff:(\\d{1,3}(?:\\.\\d{1,3}){3})$", RegexOption.IGNORE_CASE).find(a)?.groupValues?.get(1) ?: a

    // ---- NAT mapping

    enum class Mapping(val wire: String) { INDEPENDENT("independent"), DEPENDENT("dependent"), UNKNOWN("unknown");
        companion object { fun of(w: String?): Mapping? = entries.firstOrNull { it.wire == w } }
    }

    data class EchoAnswer(val server: String, val mapped: Mapped)

    fun classify(answers: List<EchoAnswer>): Mapping {
        val seen = LinkedHashMap<String, Mapped>()
        for (a in answers) seen.putIfAbsent(a.server, a.mapped)
        if (seen.size < 2) return Mapping.UNKNOWN
        val first = seen.values.first()
        return if (seen.values.all { it == first }) Mapping.INDEPENDENT else Mapping.DEPENDENT
    }

    // ---- candidates

    data class Candidate(val kind: String, val address: String, val port: Int) {
        fun json(): JsonObject = JsonObject(mapOf("kind" to JsonPrimitive(kind), "address" to JsonPrimitive(address), "port" to JsonPrimitive(port)))
    }

    /** Null when [c] may be offered or dialed, else why not (the TS reference's codes). */
    fun candidateProblem(c: JsonElement?): String? {
        val o = c as? JsonObject ?: return "malformed"
        if (o.keys != setOf("kind", "address", "port")) return "malformed"
        val kind = (o["kind"] as? JsonPrimitive)?.takeIf { it.isString }?.content
        val address = (o["address"] as? JsonPrimitive)?.takeIf { it.isString }?.content
        val portP = o["port"] as? JsonPrimitive
        if ((kind != "host" && kind != "srflx") || address == null || portP == null || portP.isString) return "malformed"
        val port = portP.content.toDoubleOrNull() ?: return "malformed"
        if (port != Math.floor(port) || port < 1 || port > 65535) return "bad-port"
        return candidateProblem(Candidate(kind, address, port.toInt()))
    }

    fun candidateProblem(c: Candidate): String? {
        if (c.kind != "host" && c.kind != "srflx") return "malformed"
        if (c.port < 1 || c.port > 65535) return "bad-port"
        val canon = DirectAccess.canonicalIp(c.address) ?: return "malformed"
        if (canon != c.address) return "non-canonical"
        if (OverlayAddress.isOverlay(canon)) return "overlay-address"
        if (c.kind == "srflx") return if (DirectAccess.isPublicAddress(canon)) null else "srflx-not-public"
        return if (DirectAccess.isPublicAddress(canon) || LanHint.isLanAddress(canon)) null else "special-address"
    }

    fun offerable(cands: List<Candidate>): List<Candidate> =
        cands.filter { candidateProblem(it) == null }.distinct().take(MAX_CANDIDATES)

    data class Side(val candidates: List<Candidate>, val mapping: Mapping)
    sealed class Plan {
        data class Try(val targets: List<Candidate>) : Plan()
        data class No(val reason: String) : Plan()
    }

    private fun family(a: String) = if (a.contains(':')) 6 else 4

    fun plan(local: Side, remote: Side): Plan {
        val mine = offerable(local.candidates)
        val families = mine.map { family(it.address) }.toSet()
        val usable = offerable(remote.candidates).filter { family(it.address) in families }
        val privateHosts = usable.filter { it.kind == "host" && !DirectAccess.isPublicAddress(it.address) }
        val reflexive = usable.filter { it.kind == "srflx" }
        val publicHosts = usable.filter { it.kind == "host" && DirectAccess.isPublicAddress(it.address) }
        val symmetric = local.mapping == Mapping.DEPENDENT || remote.mapping == Mapping.DEPENDENT
        val targets = privateHosts + (if (symmetric) emptyList() else reflexive) + publicHosts
        if (targets.isNotEmpty()) return Plan.Try(targets)
        if (symmetric && reflexive.isNotEmpty()) return Plan.No("symmetric-nat")
        return Plan.No("no-candidates")
    }

    // ---- the outer QUIC key

    data class QuicKey(val role: String, val nodeKeyHex: String, val spkiSha256: String, val issuedAt: Long, val expiresAt: Long)

    fun canonical(k: QuicKey): ByteArray =
        listOf(TAG_QUIC_KEY, k.role, k.nodeKeyHex, k.spkiSha256, k.issuedAt.toString(), k.expiresAt.toString()).joinToString("|").toByteArray(Charsets.UTF_8)

    private fun exact(o: JsonObject, keys: Set<String>) = o.keys == keys
    private fun str(e: JsonElement?) = (e as? JsonPrimitive)?.takeIf { it.isString }?.content
    private fun long(e: JsonElement?) = (e as? JsonPrimitive)?.takeIf { !it.isString }?.longOrNull

    fun parseQuicKey(e: JsonElement?): QuicKey? {
        val o = e as? JsonObject ?: return null
        if (!exact(o, setOf("role", "nodeKeyHex", "spkiSha256", "issuedAt", "expiresAt"))) return null
        val role = str(o["role"])?.takeIf { OverlayAddress.Role.of(it) != null } ?: return null
        val node = str(o["nodeKeyHex"])?.takeIf { HEX64.matches(it) } ?: return null
        val spki = str(o["spkiSha256"])?.takeIf { HEX64.matches(it) } ?: return null
        return QuicKey(role, node, spki, long(o["issuedAt"]) ?: return null, long(o["expiresAt"]) ?: return null)
    }

    /** What a dialer checks once the outer handshake showed a certificate, before the stream with the inner TLS opens. */
    fun checkQuicPeer(binding: JsonElement?, signatureHex: String?, dialedAddress: String, role: String, trustedKeyHex: String, presentedSpkiSha256: String, now: Long): String? {
        val k = parseQuicKey(binding)
        if (k == null || signatureHex == null || !HEX_SIG.matches(signatureHex)) return "malformed"
        if (k.role != role || k.nodeKeyHex != trustedKeyHex.lowercase()) return "key-mismatch"
        val key = HexUtil.decode(k.nodeKeyHex) ?: return "malformed"
        if (OverlayAddress.check(dialedAddress, OverlayAddress.Role.of(k.role), key) != null) return "key-mismatch"
        val ok = try {
            CheckedEd25519Verify(key).verify(HexUtil.decode(signatureHex)!!, canonical(k))
            true
        } catch (_: Throwable) {
            false
        }
        if (!ok) return "bad-signature"
        if (k.expiresAt <= k.issuedAt || k.expiresAt - k.issuedAt > QUIC_KEY_MAX_TTL_MS) return "expired"
        if (now + SKEW_MS < k.issuedAt || now >= k.expiresAt) return "expired"
        if (presentedSpkiSha256.lowercase() != k.spkiSha256) return "spki-mismatch"
        return null
    }

    /** SHA-256 of a certificate's SubjectPublicKeyInfo (DER): what a binding names. */
    fun spkiSha256(certDer: ByteArray): String? = spkiOf(certDer)?.let { HexUtil.encode(MessageDigest.getInstance("SHA-256").digest(it)) }

    private fun element(d: ByteArray, at: Int): Triple<Int, Int, Int>? {
        if (at + 1 >= d.size) return null
        val tag = d[at].toInt() and 0xff
        val first = d[at + 1].toInt() and 0xff
        if (first < 0x80) return Triple(tag, 2, first)
        val n = first and 0x7f
        if (n == 0 || n > 4 || at + 2 + n > d.size) return null
        var len = 0
        for (i in 0 until n) len = (len shl 8) or (d[at + 2 + i].toInt() and 0xff)
        return Triple(tag, 2 + n, len)
    }

    /** The SubjectPublicKeyInfo of an X.509 certificate (the field after subject in tbsCertificate). */
    fun spkiOf(cert: ByteArray): ByteArray? {
        val (t0, h0, _) = element(cert, 0) ?: return null
        if (t0 != 0x30) return null
        val (t1, h1, _) = element(cert, h0) ?: return null
        if (t1 != 0x30) return null
        var at = h0 + h1
        val (tv, hv, lv) = element(cert, at) ?: return null
        if (tv == 0xa0) at += hv + lv
        repeat(5) {
            val (_, h, l) = element(cert, at) ?: return null
            at += h + l
        }
        val (t, h, l) = element(cert, at) ?: return null
        if (t != 0x30 || at + h + l > cert.size) return null
        return cert.copyOfRange(at, at + h + l)
    }

    // ---- offers and answers

    fun offerJson(nonce: String, candidates: List<Candidate>, mapping: Mapping): JsonObject = JsonObject(
        mapOf("v" to JsonPrimitive(1), "nonce" to JsonPrimitive(nonce), "candidates" to JsonArray(candidates.map { it.json() }), "mapping" to JsonPrimitive(mapping.wire)),
    )

    private fun candidates(e: JsonElement?): List<Candidate>? {
        val a = e as? JsonArray ?: return null
        if (a.size > MAX_CANDIDATES) return null
        return a.map { c ->
            if (candidateProblem(c) != null) return null
            val o = c as JsonObject
            Candidate(str(o["kind"])!!, str(o["address"])!!, (o["port"] as JsonPrimitive).intOrNull ?: return null)
        }
    }

    fun parseOffer(e: JsonElement?): Side? {
        val o = e as? JsonObject ?: return null
        if (!exact(o, setOf("v", "nonce", "candidates", "mapping")) || long(o["v"]) != 1L) return null
        if (str(o["nonce"])?.let { HEX32.matches(it) } != true) return null
        val m = Mapping.of(str(o["mapping"])) ?: return null
        return Side(candidates(o["candidates"]) ?: return null, m)
    }

    sealed class Answer {
        data class Refused(val nonce: String, val reason: String) : Answer()
        data class Ok(val nonce: String, val side: Side, val quicKey: JsonElement, val signatureHex: String, val windowMs: Long) : Answer() {
            val spkiSha256: String get() = parseQuicKey(quicKey)!!.spkiSha256
        }
    }

    private val REFUSALS = setOf("not-available", "stranger-ip-hidden", "no-candidates", "symmetric-nat", "busy")

    fun parseAnswer(e: JsonElement?): Answer? {
        val o = e as? JsonObject ?: return null
        val nonce = str(o["nonce"])?.takeIf { HEX32.matches(it) } ?: return null
        if (long(o["v"]) != 1L) return null
        if (o.containsKey("refused")) {
            if (!exact(o, setOf("v", "nonce", "refused"))) return null
            return str(o["refused"])?.takeIf { it in REFUSALS }?.let { Answer.Refused(nonce, it) }
        }
        if (!exact(o, setOf("v", "nonce", "candidates", "mapping", "quicKey", "windowMs"))) return null
        val m = Mapping.of(str(o["mapping"])) ?: return null
        val window = long(o["windowMs"])?.takeIf { it in 0..WINDOW_MS } ?: return null
        val q = o["quicKey"] as? JsonObject ?: return null
        if (!exact(q, setOf("binding", "signatureHex"))) return null
        parseQuicKey(q["binding"]) ?: return null
        val sig = str(q["signatureHex"])?.takeIf { HEX_SIG.matches(it) } ?: return null
        return Answer.Ok(nonce, Side(candidates(o["candidates"]) ?: return null, m), q["binding"]!!, sig, window)
    }

    // ---- calls (§9.5)

    fun callIceCandidateTypes(policy: PeerPathPicker.Policy): List<String> =
        if (PeerPathPicker.mayShowAddress(policy)) listOf("host", "srflx", "relay") else listOf("relay")

    private fun isLoopback(a: String): Boolean {
        val c = DirectAccess.canonicalIp(a) ?: return false
        return c == "::1" || c.startsWith("127.")
    }

    private val CANDIDATE = Regex("^candidate:\\S+ \\d+ (?:udp|tcp) \\d+ (\\S+) (\\d+) typ (host|srflx|prflx|relay)(?: .*)?$", RegexOption.IGNORE_CASE)
    private val MDNS = Regex("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\\.local$", RegexOption.IGNORE_CASE)

    /** One `candidate:` line against the allowed types (see the TS reference). */
    fun checkCallCandidate(line: String, allowed: List<String>): String? {
        val body = if (line.startsWith("a=")) line.substring(2) else line
        val m = CANDIDATE.find(body) ?: return "candidate-malformed"
        val address = m.groupValues[1]
        val type = m.groupValues[3].lowercase()
        // The callee phone gathers only a loopback candidate behind its own TURN responder: it shows nobody an address.
        if (type == "host" && isLoopback(address)) return null
        if (type == "prflx" || type !in allowed) return "candidate-type"
        if (type == "relay") return null
        if (type == "host" && MDNS.matches(address)) return null
        val canon = DirectAccess.canonicalIp(address)
        if (canon == null || OverlayAddress.isOverlay(canon)) return "candidate-address"
        if (type == "srflx") return if (DirectAccess.isPublicAddress(canon)) null else "candidate-address"
        return if (DirectAccess.isPublicAddress(canon) || LanHint.isLanAddress(canon)) null else "candidate-address"
    }
}
