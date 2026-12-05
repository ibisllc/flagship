package com.flagshipserver.app.core.pq

import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import java.security.MessageDigest

/**
 * Verify-only Kotlin port of packages/protocol/src/headReceipt.ts (pq-suites.md §26.7, §32.3; Q01 P46): the
 * receipt-key certificate, head receipts, recovery decisions, freshness, the cross-check and equivocation proofs.
 * `.com` signs; a client only verifies. Pinned by packages/protocol/test-vectors/head-receipt (HeadReceiptVectorsTest).
 * Refusals are `bad-encoding`, `unsupported-version` and `receipt-bad`; freshness answers "fresh", "needs-fetch" or
 * "auth-state-stale"; a cross-check conflict returns the `equivocation` proof.
 */
object HeadReceipt {
    const val TAG_HEAD_RECEIPT = "flagship/head-receipt/v1"
    const val TAG_RECOVERY_DECISION = "flagship/recovery-decision/v1"
    const val TAG_HEAD_RECEIPT_KEY = "flagship/head-receipt-key/v1"
    const val TAG_EQUIVOCATION_PROOF = "flagship/equivocation-proof/v1"
    /** §26.7.1: a receipt-key certificate covers at most 90 days. */
    const val RECEIPT_KEY_MAX_SPAN_MS = 90L * 86_400_000L
    private const val MLDSA_PUB_BYTES = 1952
    private const val MAX_SAFE = 9_007_199_254_740_991L
    private val PENDING = Regex("^(none|[0-9a-f]{64}:(0|[1-9][0-9]{0,15}))$")

    class Refusal(val code: String) : Exception(code)

    /** The CA keys a holder trusts to certify receipt keys: keyId(0x0002, ed ‖ mldsa) of each. */
    data class CaPin(val keyIds: List<String>)

    /** A receipt key whose certificate verified. */
    class ReceiptKey(val keyId: String, val publicKey: ByteArray, val notBefore: Long, val notAfter: Long)

    /** [pending] is `"none"` or `"<proposalHash hex>:<cancelBy>"`. */
    data class Receipt(val accountId: String, val version: Long, val stateHash: String, val pending: String, val issuedAt: Long)

    // ── helpers ──────────────────────────────────────────────────────────

    private fun no(code: String): Nothing = throw Refusal(code)
    private fun JsonElement?.asObj(): JsonObject? = this as? JsonObject
    private fun JsonElement?.str(): String? = (this as? JsonPrimitive)?.takeIf { it.isString }?.content
    private fun JsonElement?.safeInt(): Long? {
        val p = this as? JsonPrimitive ?: return null
        if (p.isString || p is JsonNull) return null
        val n = p.content.toLongOrNull() ?: return null
        return if (n in -MAX_SAFE..MAX_SAFE) n else null
    }
    private fun JsonElement?.time(): Boolean = (safeInt() ?: -1) >= 0
    private fun JsonElement?.pos(): Boolean = (safeInt() ?: 0) >= 1
    private fun JsonElement?.isOne(): Boolean = safeInt() == 1L
    private fun s(o: JsonElement?, k: String): String = o.asObj()?.get(k).str() ?: ""
    private fun n(o: JsonElement?, k: String): Long = o.asObj()?.get(k).safeInt() ?: -1
    private fun hex(v: JsonElement?, bytes: Int): Boolean {
        val t = v.str() ?: return false
        return PqHex.isHex(t) && t.length == bytes * 2
    }
    private fun unhex(t: String): ByteArray = PqHex.decode(t) ?: ByteArray(0)
    private fun exactKeys(o: JsonObject, req: List<String>): Boolean = o.size == req.size && req.all { it in o }

    private fun sigShape(v: JsonElement?, role: String): Boolean {
        val o = v.asObj() ?: return false
        return exactKeys(o, listOf("role", "key", "ed", "mldsa")) && o["role"].str() == role && hex(o["key"], 32) && hex(o["ed"], 64) &&
            hex(o["mldsa"], 3309)
    }

    private fun hybridPub(edPub: String, mldsaPub: String): ByteArray = unhex(edPub) + unhex(mldsaPub)

    private fun verifies(pk: ByteArray, purpose: String, payload: ByteArray, sig: JsonElement?): Boolean = try {
        PqHybrid.hybridVerify(pk, purpose, payload, unhex(s(sig, "ed")) + unhex(s(sig, "mldsa")))
        true
    } catch (_: Exception) {
        false
    }

    /** The receipt key's id: keyId(0x0002, ed ‖ mldsa), hex. */
    fun receiptKeyId(publicKey: ByteArray): String = PqHex.encode(PqHybrid.pqKeyId(PqHybrid.SUITE_HYBRID_SIG_ED25519_MLDSA65_V1, publicKey))

    /** Wire text read duplicate-member-safe (§26.8): a duplicate member is `bad-encoding`. */
    fun parse(text: String): JsonElement = StrictJson.parse(text) ?: no("bad-encoding")

    // ── canonical statements ─────────────────────────────────────────────

    fun headReceiptBytes(r: Receipt): ByteArray =
        listOf(TAG_HEAD_RECEIPT, r.accountId, r.version.toString(), r.stateHash, r.pending, r.issuedAt.toString()).joinToString("|").toByteArray(Charsets.UTF_8)

    /** [d] is the decision's fields as [AuthState.decisionFields] returns them. */
    fun recoveryDecisionBytes(d: JsonObject): ByteArray = listOf(
        TAG_RECOVERY_DECISION, s(d, "accountId"), s(d, "proposalHash"), s(d, "outcome"), n(d, "baseVersion").toString(), s(d, "baseHash"),
        n(d, "cancelBy").toString(), n(d, "decidedAt").toString(), s(d, "cancelDigest"),
    ).joinToString("|").toByteArray(Charsets.UTF_8)

    private fun receiptKeyCertBytes(c: JsonObject): ByteArray = listOf(
        TAG_HEAD_RECEIPT_KEY, s(c, "keyId"), s(c, "edPub"), s(c, "mldsaPub"), n(c, "notBefore").toString(), n(c, "notAfter").toString(),
    ).joinToString("|").toByteArray(Charsets.UTF_8)

    // ── the certificate ──────────────────────────────────────────────────

    private fun certShape(x: JsonElement?): JsonObject {
        val o = x.asObj() ?: no("bad-encoding")
        if (!o["v"].isOne()) no("unsupported-version")
        if (!exactKeys(o, listOf("v", "keyId", "edPub", "mldsaPub", "notBefore", "notAfter", "ca")) || !hex(o["keyId"], 32) || !hex(o["edPub"], 32) ||
            !hex(o["mldsaPub"], MLDSA_PUB_BYTES) || !o["notBefore"].time() || !o["notAfter"].time()
        ) no("bad-encoding")
        val ca = o["ca"].asObj() ?: no("bad-encoding")
        if (!exactKeys(ca, listOf("edPub", "mldsaPub", "ed", "mldsa")) || !hex(ca["edPub"], 32) || !hex(ca["mldsaPub"], MLDSA_PUB_BYTES) ||
            !hex(ca["ed"], 64) || !hex(ca["mldsa"], 3309)
        ) no("bad-encoding")
        return o
    }

    /**
     * verifyReceiptKeyCert of headReceipt.ts (§26.7.1): signed by a pinned CA key (both halves), `keyId` is the key's
     * own id, the span is at most 90 days, it has started (`now + SKEW`) and receipts it covers can still be young.
     */
    fun verifyReceiptKeyCert(cert: JsonElement?, caPin: CaPin, now: Long): ReceiptKey {
        val c = certShape(cert)
        val ca = c["ca"]
        val caPub = hybridPub(s(ca, "edPub"), s(ca, "mldsaPub"))
        if (receiptKeyId(caPub) !in caPin.keyIds.map { it.lowercase() }.toSet()) no("receipt-bad")
        val pk = hybridPub(s(c, "edPub"), s(c, "mldsaPub"))
        val keyId = s(c, "keyId")
        val nb = n(c, "notBefore")
        val na = n(c, "notAfter")
        if (receiptKeyId(pk) != keyId) no("receipt-bad")
        if (na <= nb || na - nb > RECEIPT_KEY_MAX_SPAN_MS) no("receipt-bad")
        if (nb > now + AuthState.SKEW_MS || now > na + AuthState.RECEIPT_MAX_AGE_MS) no("receipt-bad")
        if (!verifies(caPub, TAG_HEAD_RECEIPT_KEY, receiptKeyCertBytes(c), ca)) no("receipt-bad")
        return ReceiptKey(keyId, pk, nb, na)
    }

    /** Every certificate in [certs] that verifies; the rest do not count. */
    fun receiptKeysFrom(certs: List<JsonElement>, caPin: CaPin, now: Long): List<ReceiptKey> {
        val out = LinkedHashMap<String, ReceiptKey>()
        for (c in certs) {
            val k = try { verifyReceiptKeyCert(c, caPin, now) } catch (_: Refusal) { continue }
            out["${k.keyId}|${k.notBefore}|${k.notAfter}"] = k
        }
        return out.values.toList()
    }

    private fun keyFor(keys: List<ReceiptKey>, keyId: String, at: Long): ReceiptKey? =
        keys.firstOrNull { it.keyId == keyId && it.notBefore <= at && at <= it.notAfter }

    // ── receipts ─────────────────────────────────────────────────────────

    private fun parseHeadReceipt(x: JsonElement?): JsonObject {
        val o = x.asObj() ?: no("bad-encoding")
        if (!o["v"].isOne()) no("unsupported-version")
        val pending = o["pending"].str()
        if (!exactKeys(o, listOf("v", "accountId", "version", "stateHash", "pending", "issuedAt", "sig")) || !hex(o["accountId"], 16) ||
            !o["version"].pos() || !hex(o["stateHash"], 32) || pending == null || !PENDING.matches(pending) || !o["issuedAt"].time() ||
            !sigShape(o["sig"], "head-receipt")
        ) no("bad-encoding")
        return o
    }

    /** verifyHeadReceipt of headReceipt.ts (§26.7.2): the signature under a receipt key certified at its `issuedAt`. */
    fun verifyHeadReceipt(r: JsonElement?, keys: List<ReceiptKey>): Receipt {
        val o = parseHeadReceipt(r)
        val receipt = Receipt(s(o, "accountId"), n(o, "version"), s(o, "stateHash"), s(o, "pending"), n(o, "issuedAt"))
        val key = keyFor(keys, s(o["sig"], "key"), receipt.issuedAt) ?: no("receipt-bad")
        if (!verifies(key.publicKey, TAG_HEAD_RECEIPT, headReceiptBytes(receipt), o["sig"])) no("receipt-bad")
        return receipt
    }

    /** The proposal hash a receipt's `pending` names, or null for `"none"`. */
    fun pendingProposal(pending: String): String? = if (pending == "none") null else pending.substringBefore(':')

    // ── decisions ────────────────────────────────────────────────────────

    /**
     * verifyRecoveryDecision of headReceipt.ts (§32.3): [AuthState.decisionFields] plus the receipt-key signature under
     * a key certified at its `decidedAt`. Returns the fields without `v` and `sig`.
     */
    fun verifyRecoveryDecision(d: JsonElement?, keys: List<ReceiptKey>): JsonObject {
        val f = try { AuthState.decisionFields(d) } catch (r: AuthState.Refusal) { no(r.code) }
        val sig = d.asObj()?.get("sig")
        if (!sigShape(sig, "recovery-decision")) no("receipt-bad")
        val key = keyFor(keys, s(sig, "key"), n(f, "decidedAt")) ?: no("receipt-bad")
        if (!verifies(key.publicKey, TAG_RECOVERY_DECISION, recoveryDecisionBytes(f), sig)) no("receipt-bad")
        return f
    }

    /** [AuthState.effectiveHead]'s `verifyDecision` over a set of certified receipt keys. */
    fun decisionVerifier(keys: List<ReceiptKey>): (JsonElement?) -> JsonObject = { verifyRecoveryDecision(it, keys) }

    // ── freshness (§26.7.3, §26.7.4) ─────────────────────────────────────

    /**
     * A receipt a holder keeps: [firstVerifiedAt] on `trustedNow` and [firstVerifiedElapsedMs] on its elapsed clock at
     * first verification; [verifiedThisBoot] false for one verified before the holder's last restart (it never counts).
     */
    data class HeldReceipt(val receipt: JsonElement, val firstVerifiedAt: Long, val firstVerifiedElapsedMs: Long, val verifiedThisBoot: Boolean? = null)

    /**
     * freshness of headReceipt.ts: verifies each held receipt (`issuedAt ≤ trustedNow + SKEW`) and calls
     * [AuthState.receiptFreshness]. Without a trusted wall clock ([trustedNow] null) the answer is "auth-state-stale".
     */
    fun freshness(
        accountId: String, version: Long, stateHash: String, held: List<HeldReceipt>, trustedNow: Long?, elapsedMs: Long, keys: List<ReceiptKey>,
    ): String {
        if (trustedNow == null || trustedNow !in 0..MAX_SAFE) return "auth-state-stale"
        val verified = held.mapNotNull { h ->
            val r = try { verifyHeadReceipt(h.receipt, keys) } catch (_: Refusal) { return@mapNotNull null }
            if (r.issuedAt > trustedNow + AuthState.SKEW_MS) return@mapNotNull null
            AuthState.VerifiedHeadReceipt(
                r.accountId, r.version, r.stateHash, r.pending, r.issuedAt, h.firstVerifiedAt, elapsedMs - h.firstVerifiedElapsedMs, h.verifiedThisBoot,
            )
        }
        return AuthState.receiptFreshness(accountId, version, stateHash, verified)
    }

    // ── cross-check and equivocation proofs (§26.7.2) ────────────────────

    /** Two statements by the receipt key that cannot both be true, in canonical order; [reason] is one of the four rules. */
    data class EquivocationProof(val accountId: String, val reason: String, val a: JsonElement, val b: JsonElement) {
        val json: JsonObject
            get() = JsonObject(mapOf("v" to JsonPrimitive(1), "accountId" to JsonPrimitive(accountId), "reason" to JsonPrimitive(reason), "a" to a, "b" to b))
    }

    private sealed class Verified {
        class R(val r: Receipt) : Verified()
        class D(val d: JsonObject) : Verified()
        val accountId: String get() = when (this) {
            is R -> r.accountId
            is D -> s(d, "accountId")
        }
    }

    private fun verifyStatement(x: JsonElement?, keys: List<ReceiptKey>): Verified? = try {
        val o = x.asObj()
        if (o != null && "outcome" in o) Verified.D(verifyRecoveryDecision(x, keys)) else Verified.R(verifyHeadReceipt(x, keys))
    } catch (_: Refusal) {
        null
    }

    private fun conflict(x: Verified, y: Verified): String? {
        val skew = AuthState.SKEW_MS
        if (x is Verified.R && y is Verified.R) {
            val (a, b) = if (x.r.issuedAt <= y.r.issuedAt) x.r to y.r else y.r to x.r
            if (a.version == b.version && a.stateHash != b.stateHash) return "same-version"
            if (a.issuedAt < b.issuedAt - skew && a.version > b.version) return "rollback"
            // Every decision moves the head, so at one head a waiting proposal can only stay named: one that vanishes, or
            // turns into another, without a new head was hidden from someone.
            if (a.version == b.version && a.stateHash == b.stateHash && a.pending != b.pending && a.pending != "none" && b.issuedAt > a.issuedAt + skew) {
                return "hidden-pending"
            }
            return null
        }
        if (x is Verified.D && y is Verified.D) {
            return if (s(x.d, "proposalHash") == s(y.d, "proposalHash") && s(x.d, "outcome") != s(y.d, "outcome")) "decisions" else null
        }
        val r = ((x as? Verified.R) ?: (y as Verified.R)).r
        val d = ((x as? Verified.D) ?: (y as Verified.D)).d
        // Receipts name a proposal until its decision: one still naming it well after the decision is a second view.
        val p = pendingProposal(r.pending)
        if (p != null && p == s(d, "proposalHash") && r.issuedAt > n(d, "decidedAt") + skew) return "hidden-pending"
        return null
    }

    /**
     * crossCheck of headReceipt.ts (§26.7.2): both statements must verify (`receipt-bad` otherwise); statements of two
     * accounts never conflict. Returns null when consistent, else the equivocation proof.
     */
    fun crossCheck(a: JsonElement?, b: JsonElement?, keys: List<ReceiptKey>): EquivocationProof? {
        val x = verifyStatement(a, keys) ?: no("receipt-bad")
        val y = verifyStatement(b, keys) ?: no("receipt-bad")
        if (a == null || b == null) no("receipt-bad")
        if (x.accountId != y.accountId) return null
        val reason = conflict(x, y) ?: return null
        val ka = PqHex.encode(AuthState.canonicalJson(a).toByteArray(Charsets.UTF_8))
        val kb = PqHex.encode(AuthState.canonicalJson(b).toByteArray(Charsets.UTF_8))
        return if (ka <= kb) EquivocationProof(x.accountId, reason, a, b) else EquivocationProof(x.accountId, reason, b, a)
    }

    /** verifyEquivocationProof of headReceipt.ts: both statements verify and conflict for the stated reason. */
    fun verifyEquivocationProof(p: JsonElement?, keys: List<ReceiptKey>): EquivocationProof {
        val o = p.asObj() ?: no("bad-encoding")
        if (!o["v"].isOne()) no("unsupported-version")
        if (!exactKeys(o, listOf("v", "accountId", "reason", "a", "b")) || !hex(o["accountId"], 16)) no("bad-encoding")
        val r = try { crossCheck(o["a"], o["b"], keys) } catch (_: Refusal) { null }
        if (r == null || r.accountId != o["accountId"].str() || r.reason != o["reason"].str()) no("receipt-bad")
        return r
    }

    /** The proof's id: SHA-256 over `flagship/equivocation-proof/v1|` ‖ its canonical JSON. */
    fun equivocationProofId(p: EquivocationProof): String = PqHex.encode(
        MessageDigest.getInstance("SHA-256").digest("$TAG_EQUIVOCATION_PROOF|".toByteArray(Charsets.UTF_8) + AuthState.canonicalJson(p.json).toByteArray(Charsets.UTF_8)),
    )
}
