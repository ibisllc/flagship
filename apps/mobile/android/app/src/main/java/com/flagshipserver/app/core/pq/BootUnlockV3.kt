package com.flagshipserver.app.core.pq

import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.longOrNull
import java.nio.ByteBuffer
import java.security.MessageDigest

/**
 * Unlock v3, the phone side (docs/architecture-v2/pq-suites.md §30.2-§30.7; Q01 P20): check the box's hybrid-signed
 * request, open this credential's own unlock wrap, answer with a reply sealed to the request's one-time reply key and
 * signed by this credential, and seal an unattended-start lease (O-11) to the box's lease key. Kotlin port of the app
 * side of packages/protocol/src/bootUnlockV3.ts and the webapp's `lib/bootUnlockV3.js`: same bytes, same codes, vectors
 * `test-vectors/boot-unlock-v3`. The box side (opening a reply or lease) lives only in the premount; the phone never
 * opens either.
 */
object BootUnlockV3 {
    const val TAG_UNLOCK_REQUEST_V3 = "flagship/secret-request/v2"
    const val TAG_BOOT_REPLY_V3 = "flagship/boot-reply/v3"
    const val TAG_AUTO_UNLOCK_LEASE_V4 = "flagship/auto-unlock-lease/v4"
    const val TAG_DISK_UNLOCK_WRAP = "flagship/disk-unlock-wrap/v1"
    const val REQUEST_LIFETIME_MS = 6 * 3_600_000L
    const val LEASE_MAX_USES = 16
    const val BOOT_SECRET_LEN = 64
    private const val AUTH_SKEW_MS = 300_000L
    private const val KEM_PK_LEN = 1216
    private const val RA_PREFIX = "recovery-authority:"
    private val DOMAIN = Regex("^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$")

    /** A refusal with the §30 code (`bad-encoding`, `expired`, `decrypt-failed`, ...). */
    class Failure(val code: String, detail: String? = null) : Exception(if (detail != null) "$code: $detail" else code)

    private fun fail(code: String, detail: String? = null): Nothing = throw Failure(code, detail)

    private fun utf8(s: String) = s.toByteArray(Charsets.UTF_8)
    private fun hex(b: ByteArray) = PqHex.encode(b)
    private fun unhex(s: String): ByteArray = PqHex.decode(s) ?: fail("bad-encoding")
    private fun isHex(s: Any?, bytes: Int? = null): Boolean = s is String && PqHex.isHex(s) && (bytes == null || s.length == bytes * 2)
    private fun isGen(n: Long?) = n != null && n in 1..9_007_199_254_740_991L
    private fun isTime(n: Long?) = n != null && n in 0..9_007_199_254_740_991L
    private fun u64be(n: Long): ByteArray = ByteBuffer.allocate(8).putLong(n).array()
    private fun sha256Hex(b: ByteArray) = hex(MessageDigest.getInstance("SHA-256").digest(b))

    private fun str(o: JsonObject, k: String): String? = (o[k] as? JsonPrimitive)?.takeIf { it.isString }?.content
    private fun num(o: JsonObject, k: String): Long? = (o[k] as? JsonPrimitive)?.takeIf { !it.isString }?.longOrNull

    private fun exactKeys(o: JsonObject, keys: Set<String>) {
        if (o.keys != keys) fail("bad-encoding", "fields")
    }

    /** The X-Wing key id (suite 0x0001) the statements name. */
    fun kemKeyId(pk: ByteArray): String = hex(PqHybrid.pqKeyId(PqHybrid.SUITE_HYBRID_SEAL_V1, pk))

    /** The hybrid signature key id (suite 0x0002): `bootKeyId` of a boot key, `serverId` of an STK. */
    fun sigKeyId(pk: ByteArray): String = hex(PqHybrid.pqKeyId(PqHybrid.SUITE_HYBRID_SIG_ED25519_MLDSA65_V1, pk))

    // ── the request (§30.4, box → apps) ─────────────────────────────────────────

    class Request(
        val serverDomain: String,
        val bootPubHex: String,
        val bootKeyId: String,
        val nonce: String,
        val replyKemPub: String,
        val issuedAt: Long,
        val expiresAt: Long,
        val projVersion: Long,
        val projHash: String,
        val shareGen: Long,
        val sig: String,
    )

    private val REQUEST_KEYS = setOf("v", "purpose", "serverDomain", "bootPubHex", "bootKeyId", "nonce", "replyKemPub", "issuedAt", "expiresAt", "projVersion", "projHash", "shareGen", "sig")

    private fun checkRequest(r: Request) {
        if (!DOMAIN.matches(r.serverDomain) || !isHex(r.bootPubHex, 32) || !isHex(r.bootKeyId, 32) || !isHex(r.nonce, 32)) fail("bad-encoding")
        if (!isHex(r.replyKemPub, KEM_PK_LEN) || !isHex(r.projHash, 32) || !isGen(r.projVersion) || !isGen(r.shareGen)) fail("bad-encoding")
        if (!isTime(r.issuedAt) || r.expiresAt != r.issuedAt + REQUEST_LIFETIME_MS) fail("bad-encoding", "lifetime")
    }

    /** `flagship/secret-request/v2|<domain>|<bootPubHex>|unlock-key|<nonce>|<replyKemKeyId>|<issuedAt>|<expiresAt>|<projVersion>|<projHash>|<shareGen>`. */
    fun canonicalSecretRequest(r: Request): ByteArray {
        checkRequest(r)
        return utf8(
            listOf(TAG_UNLOCK_REQUEST_V3, r.serverDomain, r.bootPubHex, "unlock-key", r.nonce, kemKeyId(unhex(r.replyKemPub)), r.issuedAt, r.expiresAt, r.projVersion, r.projHash, r.shareGen)
                .joinToString("|"),
        )
    }

    /**
     * The request under the boot hybrid key (boot Ed ‖ boot ML-DSA, from the verified v3 boot-key binding). Same refusals
     * as the TS reference; [now] refuses an expired request (`expired`) and one from the future (`not-yet-valid`).
     */
    fun verifyRequest(wire: JsonElement?, bootHybridPublicKey: ByteArray, now: Long): Request {
        val o = wire as? JsonObject ?: fail("bad-encoding")
        val v = num(o, "v")
        if (v != 3L) fail("unsupported-version", (o["v"] ?: "").toString())
        exactKeys(o, REQUEST_KEYS)
        if (str(o, "purpose") != "unlock-key" || str(o, "sig") == null) fail("bad-encoding")
        val r = Request(
            serverDomain = str(o, "serverDomain") ?: fail("bad-encoding"),
            bootPubHex = str(o, "bootPubHex") ?: fail("bad-encoding"),
            bootKeyId = str(o, "bootKeyId") ?: fail("bad-encoding"),
            nonce = str(o, "nonce") ?: fail("bad-encoding"),
            replyKemPub = str(o, "replyKemPub") ?: fail("bad-encoding"),
            issuedAt = num(o, "issuedAt") ?: fail("bad-encoding"),
            expiresAt = num(o, "expiresAt") ?: fail("bad-encoding"),
            projVersion = num(o, "projVersion") ?: fail("bad-encoding"),
            projHash = str(o, "projHash") ?: fail("bad-encoding"),
            shareGen = num(o, "shareGen") ?: fail("bad-encoding"),
            sig = str(o, "sig") ?: fail("bad-encoding"),
        )
        checkRequest(r)
        try {
            PqHybrid.parseHybridSealPublicKey(unhex(r.replyKemPub))
        } catch (_: Exception) {
            fail("bad-public-key", "reply key")
        }
        if (sigKeyId(bootHybridPublicKey) != r.bootKeyId || hex(bootHybridPublicKey.copyOfRange(0, 32)) != r.bootPubHex) fail("wrong-server", "boot key")
        if (!isHex(r.sig, PqHybrid.HYBRID_SIG_LEN)) fail("bad-signature")
        try {
            PqHybrid.hybridVerify(bootHybridPublicKey, TAG_UNLOCK_REQUEST_V3, canonicalSecretRequest(r), unhex(r.sig))
        } catch (e: Failure) {
            throw e
        } catch (_: Exception) {
            fail("bad-signature")
        }
        if (r.issuedAt > now + AUTH_SKEW_MS) fail("not-yet-valid")
        if (now >= r.expiresAt) fail("expired")
        return r
    }

    // ── the reply (§30.5, apps → box) ──────────────────────────────────────────

    private fun isSigner(s: String, kind: String): Boolean {
        if (s.length == 64 && isHex(s)) return true
        return kind == "restore" && s.startsWith(RA_PREFIX) && isHex(s.removePrefix(RA_PREFIX), 16)
    }

    class ReplyStatement(
        val kind: String,
        val accountId: String,
        val serverId: String,
        val bootKeyId: String,
        val nonce: String,
        val replyKemKeyId: String,
        val signer: String,
        val authVersion: Long,
        val projHash: String,
        val shareGen: Long,
        val sealedDigest: String,
        val issuedAt: Long,
    )

    fun canonicalBootReply(s: ReplyStatement): ByteArray = utf8(
        listOf(TAG_BOOT_REPLY_V3, s.kind, s.accountId, s.serverId, s.bootKeyId, s.nonce, s.replyKemKeyId, s.signer, s.authVersion, s.projHash, s.shareGen, s.sealedDigest, s.issuedAt)
            .joinToString("|"),
    )

    private fun replyContext(kind: String, accountId: String, serverId: String, nonce: String, shareGen: Long): List<ByteArray> =
        listOf(unhex(accountId), unhex(serverId), utf8(kind), unhex(nonce), u64be(shareGen))

    /** Signs one statement with a credential: purpose and payload in, `{cred, ed, mldsa}` out. */
    fun interface Sign {
        fun sign(purpose: String, payload: ByteArray): CredentialSig
    }

    /**
     * Answers a verified [request]: seals [secret] (S for `unlock`, P for `restore`; 64 bytes) to its reply key and signs
     * it (encrypt-then-sign). [signer] is this credential's id (or `recovery-authority:<person>` for a restore). [eseed]
     * is for vectors only. Returns the wire reply.
     */
    fun buildReply(
        kind: String, accountId: String, serverId: String, request: Request, signer: String, secret: ByteArray, issuedAt: Long,
        sign: Sign, eseed: ByteArray? = null,
    ): JsonObject {
        if ((kind != "unlock" && kind != "restore") || !isSigner(signer, kind)) fail("bad-encoding")
        if (!isHex(accountId, 16) || !isHex(serverId, 32) || secret.size != BOOT_SECRET_LEN || !isTime(issuedAt)) fail("bad-encoding")
        val pk = unhex(request.replyKemPub)
        val opts = PqHybrid.HybridSealOptions(purpose = TAG_BOOT_REPLY_V3, senderKeyId = ByteArray(32), issuedAt = issuedAt, sessionNonce = unhex(request.nonce))
        val ctx = replyContext(kind, accountId, serverId, request.nonce, request.shareGen)
        val sealed = if (eseed != null) PqHybrid.hybridSealWithRandomness(pk, opts, ctx, secret, eseed) else PqHybrid.hybridSeal(pk, opts, ctx, secret)
        val statement = canonicalBootReply(
            ReplyStatement(kind, accountId, serverId, request.bootKeyId, request.nonce, kemKeyId(pk), signer, request.projVersion, request.projHash, request.shareGen, sha256Hex(sealed), issuedAt),
        )
        return JsonObject(
            mapOf(
                "v" to JsonPrimitive(3), "kind" to JsonPrimitive(kind), "accountId" to JsonPrimitive(accountId), "serverId" to JsonPrimitive(serverId),
                "signer" to JsonPrimitive(signer), "authVersion" to JsonPrimitive(request.projVersion), "shareGen" to JsonPrimitive(request.shareGen),
                "issuedAt" to JsonPrimitive(issuedAt), "sealed" to JsonPrimitive(hex(sealed)), "sig" to sign.sign(TAG_BOOT_REPLY_V3, statement).json(),
            ),
        )
    }

    // ── the lease (§30.7) ──────────────────────────────────────────────────────

    fun canonicalLease(
        accountId: String, serverId: String, leaseKemKeyId: String, leaseId: String, shareGen: Long, credId: String, authVersion: Long,
        projHash: String, sealedDigest: String, issuedAt: Long, expiresAt: Long, maxUses: Int,
    ): ByteArray = utf8(
        listOf(TAG_AUTO_UNLOCK_LEASE_V4, accountId, serverId, leaseKemKeyId, leaseId, shareGen, credId, authVersion, projHash, sealedDigest, issuedAt, expiresAt, maxUses).joinToString("|"),
    )

    /**
     * Seals the boot share S to the box's lease key for the projection `(authVersion, projHash, shareGen)` and signs it. O-11:
     * only while the server's unlock mode is `lease`; the box refuses a lease otherwise.
     */
    fun sealLease(
        accountId: String, serverId: String, leaseKemPub: ByteArray, leaseId: String, shareGen: Long, credId: String, authVersion: Long,
        projHash: String, share: ByteArray, issuedAt: Long, expiresAt: Long, maxUses: Int, sign: Sign, eseed: ByteArray? = null,
    ): JsonObject {
        if (!isHex(accountId, 16) || !isHex(serverId, 32) || !isHex(leaseId, 16) || !isHex(credId, 32) || !isHex(projHash, 32)) fail("bad-encoding")
        if (!isGen(shareGen) || !isGen(authVersion) || !isTime(issuedAt) || !isTime(expiresAt) || expiresAt <= issuedAt) fail("bad-encoding")
        if (maxUses < 1 || maxUses > LEASE_MAX_USES) fail("bad-encoding")
        if (share.size != BOOT_SECRET_LEN) fail("bad-encoding", "share length")
        val opts = PqHybrid.HybridSealOptions(purpose = TAG_AUTO_UNLOCK_LEASE_V4, senderKeyId = ByteArray(32), issuedAt = issuedAt, expiresAt = expiresAt)
        val ctx = listOf(unhex(accountId), unhex(serverId), unhex(leaseId), u64be(shareGen))
        val sealed = if (eseed != null) PqHybrid.hybridSealWithRandomness(leaseKemPub, opts, ctx, share, eseed) else PqHybrid.hybridSeal(leaseKemPub, opts, ctx, share)
        val statement = canonicalLease(accountId, serverId, kemKeyId(leaseKemPub), leaseId, shareGen, credId, authVersion, projHash, sha256Hex(sealed), issuedAt, expiresAt, maxUses)
        return JsonObject(
            mapOf(
                "v" to JsonPrimitive(4), "accountId" to JsonPrimitive(accountId), "serverId" to JsonPrimitive(serverId), "leaseId" to JsonPrimitive(leaseId),
                "shareGen" to JsonPrimitive(shareGen), "credId" to JsonPrimitive(credId), "authVersion" to JsonPrimitive(authVersion),
                "issuedAt" to JsonPrimitive(issuedAt), "expiresAt" to JsonPrimitive(expiresAt), "maxUses" to JsonPrimitive(maxUses),
                "sealed" to JsonPrimitive(hex(sealed)), "sig" to sign.sign(TAG_AUTO_UNLOCK_LEASE_V4, statement).json(),
            ),
        )
    }

    // ── the credential's own unlock wrap (§30.2) ────────────────────────────────

    private val WRAP_KEYS = setOf("v", "accountId", "serverId", "credId", "shareGen", "shareId", "authVersion", "sealed")

    class Wrap(val accountId: String, val serverId: String, val credId: String, val shareGen: Long, val shareId: String, val authVersion: Long, val sealed: String)

    fun parseUnlockWrap(x: JsonElement?): Wrap {
        val o = x as? JsonObject ?: fail("bad-encoding")
        if (num(o, "v") != 1L) fail("unsupported-version", (o["v"] ?: "").toString())
        exactKeys(o, WRAP_KEYS)
        val w = Wrap(
            str(o, "accountId") ?: fail("bad-encoding"), str(o, "serverId") ?: fail("bad-encoding"), str(o, "credId") ?: fail("bad-encoding"),
            num(o, "shareGen") ?: fail("bad-encoding"), str(o, "shareId") ?: fail("bad-encoding"), num(o, "authVersion") ?: fail("bad-encoding"),
            str(o, "sealed") ?: fail("bad-encoding"),
        )
        if (!isHex(w.accountId, 16) || !isHex(w.serverId, 32) || !isHex(w.credId, 32) || !isHex(w.shareId, 16)) fail("bad-encoding")
        if (!isGen(w.shareGen) || !isGen(w.authVersion)) fail("bad-encoding")
        if (w.sealed.isEmpty() || w.sealed.length % 2 != 0 || !isHex(w.sealed)) fail("bad-encoding", "sealed")
        return w
    }

    class OpenedWrap(val share: ByteArray, val wrap: Wrap)

    /** Opens this credential's wrap with its unlock KEM seed: returns S (64 bytes). Any cryptographic failure is `decrypt-failed`. */
    fun openUnlockWrap(kemUnlockSeed: ByteArray, wire: JsonElement?, accountId: String, serverId: String, credId: String): OpenedWrap {
        val w = parseUnlockWrap(wire)
        if (w.accountId != accountId || w.serverId != serverId || w.credId != credId) fail("wrong-server")
        try {
            val ctx = listOf(unhex(w.accountId), unhex(w.serverId), u64be(w.shareGen), unhex(w.credId), u64be(w.authVersion))
            val opened = PqHybrid.hybridOpen(kemUnlockSeed, TAG_DISK_UNLOCK_WRAP, ctx, unhex(w.sealed))
            if (hex(opened.header.senderKeyId) != w.serverId || opened.plaintext.size != BOOT_SECRET_LEN) fail("decrypt-failed")
            return OpenedWrap(opened.plaintext, w)
        } catch (e: Failure) {
            throw e
        } catch (_: Exception) {
            fail("decrypt-failed")
        }
    }
}
