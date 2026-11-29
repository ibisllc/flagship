package com.flagshipserver.app.core.pq

import com.flagshipserver.app.core.NameChangeEnvelope
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.longOrNull
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonObject
import java.security.MessageDigest

/**
 * Carrying a policy chain across an account rename: the port of packages/protocol/src/assurancePolicyCarry.ts (vectors
 * `test-vectors/assurance-policy/carry.json`). The first entry under the new name names the old head and the owner's
 * rename order; it keeps the profile, so a strict server stays strict, and the generation goes on from the old head.
 */
object AssurancePolicyCarry {
    const val TAG = "flagship/assurance-policy-carry/v1"
    private val HEX64 = Regex("^[0-9a-f]{64}$")
    private val KEY_ID = Regex("^[0-9a-f]{16,128}$")
    private val LABEL = Regex("^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
    private val KINDS = listOf("installation", "service", "data", "connector", "device")
    private val OWNER_SIGNERS = listOf("admin-device", "admin-root")

    data class Carry(
        val account: String,
        val scope: AssurancePolicy.Scope,
        val fromAccount: String,
        val fromScopeId: String,
        val fromGeneration: Long,
        val fromHeadDigest: String,
        val renameOrderDigest: String,
        val profile: String,
        val generation: Long,
        val signerKind: String,
        val signerKeyId: String,
        val suite: String,
        val issuedAt: Long,
    )

    /** The owner's rename order (`flagship/name-change/v1`) as a carry entry carries it. */
    data class RenameOrder(val aidPubHex: String, val oldUsername: String, val newUsername: String, val issuedAt: Long, val signatureHex: String) {
        fun canonical(): ByteArray = NameChangeEnvelope.canonicalBytes(aidPubHex, oldUsername, newUsername, issuedAt)
    }

    private fun bad(msg: String): Nothing = throw IllegalArgumentException("assurance-policy-carry: $msg")

    private fun field(v: String, name: String) {
        if (v.isEmpty() || v.any { it == '|' || it.code <= 0x1f || it.code == 0x7f }) bad("\"$name\" is not canonical")
    }

    fun canonical(c: Carry): ByteArray {
        field(c.account, "account"); field(c.scope.id, "scope.id"); field(c.fromAccount, "fromAccount"); field(c.fromScopeId, "fromScopeId")
        if (c.scope.kind !in KINDS) bad("bad scope kind")
        if (c.profile != "strict" && c.profile != "compatibility") bad("bad profile")
        for (g in listOf(c.fromGeneration, c.generation)) if (g < 1 || g > AssurancePolicy.MAX_POLICY_GENERATION) bad("bad generation")
        if (c.issuedAt < 0) bad("bad issuedAt")
        if (!HEX64.matches(c.fromHeadDigest) || !HEX64.matches(c.renameOrderDigest)) bad("digests must be 32-byte hex")
        if (!KEY_ID.matches(c.signerKeyId)) bad("bad signerKeyId")
        if (c.suite != PqTrust.SUITE_ED25519 && c.suite != PqTrust.SUITE_HYBRID) bad("bad suite")
        return listOf(
            TAG, c.account, c.scope.kind, c.scope.id, c.fromAccount, c.fromScopeId, c.fromGeneration.toString(), c.fromHeadDigest,
            c.renameOrderDigest, c.profile, c.generation.toString(), c.signerKind, c.signerKeyId, c.suite, c.issuedAt.toString(),
        ).joinToString("|").toByteArray(Charsets.UTF_8)
    }

    private fun sha(b: ByteArray) = PqHex.encode(MessageDigest.getInstance("SHA-256").digest(b))

    fun digest(c: Carry): String = sha(canonical(c))

    fun renameOrderDigest(o: RenameOrder): String = sha(o.canonical())

    /** A scope id after the account moved [oldName] → [newName] (a device scope keeps its id); null when not one of its. */
    fun renamedScopeId(kind: String, id: String, oldName: String, newName: String): String? {
        val from = oldName.lowercase()
        val to = newName.lowercase()
        if (!LABEL.matches(from) || !LABEL.matches(to) || from == to) return null
        if (kind == "device") return id
        if (kind !in KINDS) return null
        val colon = id.indexOf(':')
        if ((kind == "installation") != (colon < 0)) return null
        val domain = if (colon < 0) id else id.substring(0, colon)
        val rest = if (colon < 0) "" else id.substring(colon)
        val labels = domain.split(".").toMutableList()
        if (labels.size < 3 || labels[1] != from || !labels.all { LABEL.matches(it) }) return null
        labels[1] = to
        return labels.joinToString(".") + rest
    }

    /**
     * The unsigned carry for a scope's head under the old name ([state]'s scope id the old one); the signer signs its
     * canonical bytes. Null when the scope is not the renamed account's or has no chain. Same as the TS `carryForRename`.
     */
    fun forRename(state: AssurancePolicy.PolicyState, order: RenameOrder, signerKind: String, signerKeyId: String, suite: String, issuedAt: Long): Carry? {
        val from = order.oldUsername.lowercase()
        val to = order.newUsername.lowercase()
        val id = renamedScopeId(state.scope.kind, state.scope.id, from, to) ?: return null
        if (state.generation < 1 || state.generation >= AssurancePolicy.MAX_POLICY_GENERATION) return null
        return Carry(
            to, AssurancePolicy.Scope(state.scope.kind, id), from, state.scope.id, state.generation, state.headDigest, renameOrderDigest(order),
            state.profile, state.generation + 1, signerKind, signerKeyId.lowercase(), suite, issuedAt,
        )
    }

    fun carryToJson(c: Carry): JsonObject = buildJsonObject {
        put("account", c.account)
        putJsonObject("scope") { put("kind", c.scope.kind); put("id", c.scope.id) }
        put("fromAccount", c.fromAccount)
        put("fromScopeId", c.fromScopeId)
        put("fromGeneration", c.fromGeneration)
        put("fromHeadDigest", c.fromHeadDigest)
        put("renameOrderDigest", c.renameOrderDigest)
        put("profile", c.profile)
        put("generation", c.generation)
        put("signerKind", c.signerKind)
        put("signerKeyId", c.signerKeyId)
        put("suite", c.suite)
        put("issuedAt", c.issuedAt)
    }

    /** One scope `GET /api/accounts/:u/assurance-policy-carries` lists: its head under the old name and the rename order. */
    data class Pending(val state: AssurancePolicy.PolicyState, val renameOrder: RenameOrder)

    /** The listed scopes this build can read (one it can't stays listed for another device). */
    fun pendingFromJson(body: JsonElement): List<Pending> {
        val arr = (body as? JsonObject)?.get("carries") as? JsonArray ?: return emptyList()
        return arr.mapNotNull { e ->
            runCatching {
                val o = e.jsonObject
                val st = o["state"]!!.jsonObject
                val sc = st["scope"]!!.jsonObject
                val state = AssurancePolicy.PolicyState(
                    AssurancePolicy.Scope(sc.str("kind"), sc.str("id")), st.str("profile"), st.str("rollout"), st.num("generation"),
                    st.str("headDigest"), (st["enforcedEver"] as? JsonPrimitive)?.booleanOrNull ?: bad("\"enforcedEver\" must be a boolean"),
                )
                Pending(state, renameOrderFromJson(o["renameOrder"] as? JsonObject)!!)
            }.getOrNull()
        }
    }

    fun interface CarryCheck {
        fun check(msg: ByteArray, carry: Carry): AssurancePolicy.SignatureVerdict
    }

    /** Same checks, order and codes as the TS `applyPolicyCarry`. [renameOrder] is the order already verified, or null. */
    fun apply(state: AssurancePolicy.PolicyState, carry: Carry, account: String, renameOrder: RenameOrder?, check: CarryCheck): AssurancePolicy.PolicyState {
        fun refuse(code: String, msg: String): Nothing = throw PolicyException(code, msg)
        if (renameOrder == null) refuse("no-rename-order", "a carried policy needs the rename order it names")
        if (carry.account != account.lowercase()) refuse("wrong-account", "the carry is for another account")
        if (renameOrderDigest(renameOrder) != carry.renameOrderDigest) refuse("rename-mismatch", "the carry names another rename")
        if (renameOrder.oldUsername.lowercase() != carry.fromAccount || renameOrder.newUsername.lowercase() != carry.account) {
            refuse("rename-mismatch", "the rename order moves another account")
        }
        if (state.scope.kind != carry.scope.kind || state.scope.id != carry.fromScopeId) refuse("wrong-scope", "the carry is for another scope")
        if (renamedScopeId(carry.scope.kind, carry.fromScopeId, carry.fromAccount, carry.account) != carry.scope.id) {
            refuse("wrong-scope", "the carried scope is not the old one under the new name")
        }
        if (state.generation < 1) refuse("no-change", "there is no chain to carry")
        if (carry.fromGeneration != state.generation || carry.fromHeadDigest != state.headDigest) refuse("broken-chain", "the carry does not start at the policy in force")
        if (carry.generation != state.generation + 1) refuse("stale-generation", "the carry skips a generation")
        if (carry.profile != state.profile) refuse("wrong-prior", "the carry changes the profile")
        if (carry.signerKind !in OWNER_SIGNERS) refuse("not-owner-authority", "only the owner's admin device or admin root can carry protection")
        val v = check.check(canonical(carry), carry)
        if (!v.suiteVerified) refuse("bad-signature", "the signature does not verify")
        if (!v.signerActive) refuse("signer-not-active", "the signer is not an active device of the account")
        if (AssurancePolicy.strictInForce(state) && carry.suite != PqTrust.SUITE_HYBRID) refuse("classical-signer-refused", "a strict scope can only be carried by a signer that meets strict")
        return AssurancePolicy.PolicyState(carry.scope, state.profile, state.rollout, carry.generation, digest(carry), state.enforcedEver)
    }

    // ── served chains with carries ─────────────────────────────────────────────

    sealed class Entry {
        data class Change(val signed: AssurancePolicy.SignedChange) : Entry()
        data class Carried(val carry: Carry, val renameOrder: RenameOrder?, val signature: PqTrust.SignatureEnvelope) : Entry()
    }

    private fun JsonObject.str(k: String): String = (this[k] as? JsonPrimitive)?.takeIf { it.isString }?.content ?: bad("\"$k\" must be a string")
    private fun JsonObject.num(k: String): Long = (this[k] as? JsonPrimitive)?.takeIf { !it.isString }?.longOrNull ?: bad("\"$k\" must be a number")

    fun carryFromJson(o: JsonObject): Carry {
        val scope = o["scope"]!!.jsonObject
        return Carry(
            o.str("account"), AssurancePolicy.Scope(scope.str("kind"), scope.str("id")), o.str("fromAccount"), o.str("fromScopeId"),
            o.num("fromGeneration"), o.str("fromHeadDigest"), o.str("renameOrderDigest"), o.str("profile"), o.num("generation"),
            o.str("signerKind"), o.str("signerKeyId"), o.str("suite"), o.num("issuedAt"),
        ).also { canonical(it) }
    }

    fun renameOrderFromJson(o: JsonObject?): RenameOrder? {
        val r = o?.get("request") as? JsonObject ?: return null
        val sig = (o["signatureHex"] as? JsonPrimitive)?.takeIf { it.isString }?.content ?: return null
        return runCatching { RenameOrder(r.str("aidPubHex"), r.str("oldUsername"), r.str("newUsername"), r.num("issuedAt"), sig) }.getOrNull()
    }

    /** A served chain, change and carry entries in order. */
    fun entriesFromJson(body: JsonElement): List<Entry> {
        val arr = (body as? JsonObject)?.get("chain") as? JsonArray ?: return emptyList()
        return arr.map { e ->
            val o = e.jsonObject
            val sig = o["signature"]!!.jsonObject
            val env = PqTrust.SignatureEnvelope(sig.str("suite"), sig.str("signature"))
            val c = o["carry"] as? JsonObject
            if (c != null) Entry.Carried(carryFromJson(c), renameOrderFromJson(o["renameOrder"] as? JsonObject), env)
            else Entry.Change(AssurancePolicy.SignedChange(AssurancePolicyWire.changeFromJson(o["change"]!!.jsonObject), env))
        }
    }

    private data class Ctx(val account: String, val scopeId: String)

    /**
     * Replays a served chain for [scope] of [account] (its name now), from legacy. The part after the last carry must be
     * signed under [account] and [scope]; each carry's old side names the part before it, which is replayed under the
     * earlier name and scope id. A carry counts only with a rename order [verifyRenameOrder] accepts. Throws the first
     * refusal; a chain that never reaches this account's part throws `wrong-scope`.
     */
    fun replay(
        scope: AssurancePolicy.Scope,
        account: String,
        entries: List<Entry>,
        prepare: (AssurancePolicy.PolicyState, AssurancePolicy.Change) -> AssurancePolicy.PolicyState,
        verifyChange: (AssurancePolicy.SignedChange, AssurancePolicy.PolicyState) -> AssurancePolicy.SignatureVerdict,
        verifyCarry: (Entry.Carried, AssurancePolicy.PolicyState) -> AssurancePolicy.SignatureVerdict,
        verifyRenameOrder: (RenameOrder) -> Boolean,
    ): Pair<AssurancePolicy.PolicyState, List<String>> {
        val ctx = arrayOfNulls<Ctx>(entries.size)
        var cur: Ctx? = Ctx(account.lowercase(), scope.id)
        for (i in entries.indices.reversed()) {
            val c = cur ?: break
            val e = entries[i]
            if (e is Entry.Carried) {
                if (e.carry.account != c.account || e.carry.scope.id != c.scopeId || e.carry.scope.kind != scope.kind) {
                    cur = null
                    continue
                }
                ctx[i] = c
                cur = Ctx(e.carry.fromAccount, e.carry.fromScopeId)
            } else {
                ctx[i] = c
            }
        }
        var s = AssurancePolicy.legacyState(AssurancePolicy.Scope(scope.kind, ctx.firstOrNull()?.scopeId ?: scope.id))
        var loss = emptyList<String>()
        for ((i, e) in entries.withIndex()) {
            val c = ctx[i] ?: throw PolicyException("wrong-scope", "the chain cannot be followed to this account")
            val before = s
            when (e) {
                is Entry.Carried -> {
                    val order = e.renameOrder?.takeIf(verifyRenameOrder)
                    s = apply(before, e.carry, c.account, order) { _, _ -> verifyCarry(e, before) }
                }
                is Entry.Change -> {
                    val ch = e.signed.change
                    if (ch.account != c.account || ch.scope.id != c.scopeId || ch.scope.kind != scope.kind) throw PolicyException("wrong-scope", "the change is for another scope")
                    val ready = if (ch.next == "strict") prepare(before, ch) else before
                    s = AssurancePolicy.applyChange(ready, ch) { _, _ -> verifyChange(e.signed, ready) }
                    loss = ch.acknowledgedLoss
                }
            }
        }
        if (s.scope != scope) throw PolicyException("wrong-scope", "the chain does not reach this account's scope")
        return s to loss
    }
}
