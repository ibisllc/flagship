package com.flagshipserver.app.core

import com.flagshipserver.app.core.pq.AssurancePolicy
import com.flagshipserver.app.core.pq.PqHex
import com.flagshipserver.app.core.pq.PqHybrid
import com.flagshipserver.app.core.pq.PqTrust
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.contentOrNull

/**
 * The signed feature rights (docs/payments-privacy-and-rails.md "Client contract for the rights UI";
 * packages/protocol/src/featureRightsDocument.ts and caKeyPq.ts). `.com` resolves an account's or an org's rights
 * from its revisioned policy and signs them with the CA's hybrid key; the phone verifies the document as a box does,
 * under the CA keys the maintainer chain authorizes on this device and the ca-track holder's statement for the CA's
 * hybrid key, then shows it. Display only: every decision stays with `.com` and the box. Same checks, order and codes
 * as the TS original; vectors test-vectors/feature-rights and test-vectors/ca-key-pq.
 */
object FeatureRights {
    const val TAG = "flagship/feature-rights/v1"
    const val TAG_CA_KEY_PQ = "flagship/ca-key-pq/v1"
    private const val MAX_TTL_MS = 27L * 60 * 60_000
    private const val CLOCK_SKEW_MS = 60_000L
    private const val MAX_SAFE = 9_007_199_254_740_991L

    /** Every capability this build understands (featureRights.ts FEATURE_CAPABILITIES): true for a flag. */
    val KNOWN: Map<String, Boolean> = mapOf(
        "access-lists.per-server" to true, "ai.monthly-tokens" to false, "cluster-backup.servers" to false,
        "co-manager.shares" to false, "custom-domains.count" to false, "egress.monthly-bytes" to false,
        "egress.monthly-bytes-per-seat" to false, "org.directory-connectors" to true, "org.seats" to false,
        "outbound-proxy" to true, "sync.apps" to false, "vault.included-blocks" to false, "voici.name-claims" to false,
        "voici.names" to false,
    )

    /** A right's value: a finite limit, unlimited, or a flag. */
    sealed interface Value {
        data class Limit(val n: Long) : Value
        data object Unlimited : Value
        data class Flag(val on: Boolean) : Value
    }

    class Refusal(val reason: String) : Exception(reason)

    data class PendingLine(val id: String, val from: Value?, val to: Value?)
    data class PendingChange(val revision: Long, val activatesAt: Long, val rights: List<PendingLine>)

    data class Document(
        val subjectKind: String,
        val subjectId: String,
        val incarnation: Long,
        val keyEpoch: Long,
        val plan: String,
        val policyRevision: Long,
        val paidThrough: Long,
        val graceUntil: Long,
        val issuedAt: Long,
        val expiresAt: Long,
        val runningUntil: Long,
        val signature: String,
        val rights: Map<String, Value>,
        val pendingChange: PendingChange?,
    ) {
        val mark get() = Mark(incarnation, keyEpoch, policyRevision, issuedAt)
    }

    data class Verified(val doc: Document, val fresh: Boolean)

    /** What this device trusts for CA artifacts: authorized CA keys now, and the ca-track holder's bindings. */
    data class Trust(val authorizedCaKeys: List<String>, val holderBindings: List<JsonElement>, val pin: CaLeasePq.Pin = CaLeasePq.PIN)

    data class Mark(val incarnation: Long, val keyEpoch: Long, val policyRevision: Long, val issuedAt: Long)

    // ── numbers and strings as the JSON parser hands them ──

    internal fun nat(e: JsonElement?): Long? {
        val p = e as? JsonPrimitive ?: return null
        if (p.isString || p.booleanOrNull != null) return null
        val n = p.content.toLongOrNull() ?: return null
        return if (n in 0..MAX_SAFE) n else null
    }

    private fun str(e: JsonElement?): String? = (e as? JsonPrimitive)?.takeIf { it.isString }?.contentOrNull

    internal fun value(e: JsonElement?): Value? {
        val p = e as? JsonPrimitive ?: return null
        if (!p.isString) p.booleanOrNull?.let { return Value.Flag(it) }
        if (p.isString) return if (p.content == "unlimited") Value.Unlimited else null
        return nat(p)?.let { Value.Limit(it) }
    }

    private fun valueText(e: JsonElement?): String = when (val v = value(e) ?: throw Refusal("rights-malformed")) {
        is Value.Flag -> if (v.on) "true" else "false"
        Value.Unlimited -> "unlimited"
        is Value.Limit -> v.n.toString()
    }

    private val ID = Regex("^[a-z0-9][a-z0-9.-]{0,63}$")
    private val VALUE = Regex("^(unlimited|true|false|0|[1-9][0-9]{0,15})$")
    private val ACCOUNT = Regex("^[a-z0-9][a-z0-9-]{0,62}$")
    private val ORG = Regex("^[0-9a-f]{32}$")
    private val AUDIENCE = Regex("^(s:[a-z0-9.-]{1,253}|d:[0-9a-f]{32}|o:[0-9a-f]{32}|irk|demo)$")
    private val HEX32 = Regex("^[0-9a-f]{64}$")
    private val PLANS = setOf("free", "pro", "pro-max", "business", "business-lapsed")

    private fun canonicalRights(rights: JsonObject): String = rights.keys.sorted().joinToString(";") { id ->
        if (!ID.matches(id)) throw Refusal("rights-malformed")
        val t = valueText(rights[id])
        if (!VALUE.matches(t)) throw Refusal("rights-malformed")
        "$id=$t"
    }

    /** The signed bytes (featureRightsDocument.ts canonicalFeatureRights); throws `rights-malformed`. */
    fun canonical(o: JsonObject): ByteArray {
        fun bad(): Nothing = throw Refusal("rights-malformed")
        val kind = str(o["subjectKind"])?.takeIf { it == "account" || it == "org" } ?: bad()
        val subject = str(o["subjectId"])?.takeIf { (if (kind == "account") ACCOUNT else ORG).matches(it) } ?: bad()
        val audience = str(o["audience"])?.takeIf { AUDIENCE.matches(it) } ?: bad()
        val plan = str(o["plan"])?.takeIf { it in PLANS } ?: bad()
        val digest = str(o["policyDigest"])?.takeIf { HEX32.matches(it) } ?: bad()
        val n = listOf("incarnation", "keyEpoch", "policyRevision", "paidThrough", "graceUntil", "issuedAt", "expiresAt", "runningUntil")
            .associateWith { nat(o[it]) ?: bad() }
        if (n["policyRevision"]!! < 1) bad()
        if (n["expiresAt"]!! <= n["issuedAt"]!! || n["expiresAt"]!! - n["issuedAt"]!! > MAX_TTL_MS) bad()
        if (n["graceUntil"]!! < n["paidThrough"]!!) bad()
        if (n["runningUntil"]!! < n["expiresAt"]!!) bad()
        val rights = o["rights"] as? JsonObject ?: bad()
        return listOf(
            TAG, kind, subject, n["incarnation"].toString(), n["keyEpoch"].toString(), audience, plan, n["policyRevision"].toString(), digest,
            n["paidThrough"].toString(), n["graceUntil"].toString(), n["issuedAt"].toString(), n["expiresAt"].toString(), n["runningUntil"].toString(),
            canonicalRights(rights),
        ).joinToString("|").toByteArray(Charsets.UTF_8)
    }

    private fun caTrackBindings(wires: List<JsonElement>, pin: CaLeasePq.Pin, now: Long): Map<String, PqTrust.VerifiedBinding> {
        val pinned = pin.keyIds.map { it.lowercase() }.toSet()
        val out = mutableMapOf<String, PqTrust.VerifiedBinding>()
        for (raw in wires) {
            val ed = str((raw as? JsonObject)?.get("ed25519PubHex")) ?: continue
            val b = runCatching { PqTrust.verifyPqKeyBinding(raw, PqTrust.Expectation("release-key", CaLeasePq.BINDING_SUBJECT, ed, null, now)) }.getOrNull() ?: continue
            if (b.keyIdHex in pinned) out[b.keyIdHex] = b
        }
        return out
    }

    /** The CA's hybrid key (caKeyPq.ts verifyCaKeyPq). */
    fun verifyCaKeyPq(wire: JsonElement?, trust: Trust, now: Long): PqTrust.VerifiedBinding {
        if (trust.pin.keyIds.isEmpty()) throw Refusal("ca-pq-pin-unconfigured")
        val w = wire as? JsonObject ?: throw Refusal("ca-pq-malformed")
        val sigHex = str(w["signature"])
        if (str(w["kind"]) != "CaKeyPq" || nat(w["version"]) != 1L || sigHex == null || sigHex.isEmpty() || !PqHex.isHex(sigHex)) throw Refusal("ca-pq-malformed")
        val ca = str(w["caEd25519PubHex"])?.takeIf { HEX32.matches(it) } ?: throw Refusal("ca-pq-malformed")
        val caKeyId = str(w["caKeyId"])?.takeIf { HEX32.matches(it) } ?: throw Refusal("ca-pq-malformed")
        val holderKeyId = str(w["holderKeyId"])?.takeIf { HEX32.matches(it) } ?: throw Refusal("ca-pq-malformed")
        val issuedAt = nat(w["issuedAt"]) ?: throw Refusal("ca-pq-malformed")
        val statement = listOf(TAG_CA_KEY_PQ, ca, caKeyId, holderKeyId, issuedAt.toString()).joinToString("|").toByteArray(Charsets.UTF_8)
        if (ca !in trust.authorizedCaKeys.map { it.lowercase() }) throw Refusal("ca-pq-not-authorized")
        val binding = runCatching { PqTrust.verifyPqKeyBinding(w["binding"], PqTrust.Expectation("ca-key", "flagship-ca", ca, null, now)) }.getOrNull()
            ?: throw Refusal("ca-pq-binding")
        if (binding.keyIdHex != caKeyId) throw Refusal("ca-pq-key-mismatch")
        val holder = caTrackBindings(trust.holderBindings, trust.pin, now)[holderKeyId] ?: throw Refusal("ca-pq-holder-unknown")
        runCatching { PqHybrid.hybridVerify(holder.hybridPublicKey, TAG_CA_KEY_PQ, statement, PqHex.decode(sigHex)!!) }.getOrElse { throw Refusal("ca-pq-statement") }
        return binding
    }

    private val STRICT = AssurancePolicy.PolicyState(AssurancePolicy.Scope("installation", "flagship-release"), "strict", "enforced", 1, AssurancePolicy.GENESIS_DIGEST, true)

    /** featureRightsDocument.ts verifyFeatureRights. [audience] null: any holder may read (display). */
    fun verify(raw: JsonElement?, subjectKind: String, subjectId: String, audience: String? = null, now: Long, trust: Trust, allowRunning: Boolean = false): Verified {
        val o = raw as? JsonObject ?: throw Refusal("rights-malformed")
        if (str(o["kind"]) != "FeatureRights" || nat(o["version"]) != 1L || str(o["suite"]) != "hybrid-ed25519-mldsa65/v1") throw Refusal("rights-version")
        val signature = str(o["signature"]) ?: throw Refusal("rights-malformed")
        val rawRights = o["rights"] as? JsonObject ?: throw Refusal("rights-malformed")
        val msg = canonical(o)
        if (str(o["subjectKind"]) != subjectKind || str(o["subjectId"]) != subjectId) throw Refusal("rights-subject")
        if (audience != null && str(o["audience"]) != audience) throw Refusal("rights-audience")
        val issuedAt = nat(o["issuedAt"])!!
        val expiresAt = nat(o["expiresAt"])!!
        val runningUntil = nat(o["runningUntil"])!!
        if (issuedAt > now + CLOCK_SKEW_MS) throw Refusal("rights-not-yet-valid")
        val fresh = now < expiresAt
        if (!fresh && !(allowRunning && now < runningUntil)) throw Refusal("rights-expired")
        val binding = verifyCaKeyPq(o["caPq"], trust, now)
        try {
            PqTrust.verifyCriticalSignature(msg, TAG, PqTrust.SignatureEnvelope("hybrid-ed25519-mldsa65/v1", signature), binding.ed25519PubHex, binding, STRICT)
        } catch (_: Exception) {
            throw Refusal("ca-pq-signature")
        }
        val rights = mutableMapOf<String, Value>()
        for ((id, v) in rawRights) {
            val flag = KNOWN[id] ?: continue
            val x = value(v) ?: continue
            if (flag == (x is Value.Flag)) rights[id] = x
        }
        val doc = Document(subjectKind, subjectId, nat(o["incarnation"])!!, nat(o["keyEpoch"])!!, str(o["plan"])!!, nat(o["policyRevision"])!!,
            nat(o["paidThrough"])!!, nat(o["graceUntil"])!!, issuedAt, expiresAt, runningUntil, signature, rights, pendingChange(o["pendingChange"]))
        return Verified(doc, fresh)
    }

    /** The unsigned notice of a reduction for the document's own plan (known rights only); display only. */
    internal fun pendingChange(raw: JsonElement?): PendingChange? {
        val p = raw as? JsonObject ?: return null
        val rev = nat(p["revision"]) ?: return null
        val at = nat(p["activatesAt"]) ?: return null
        val lines = (p["rights"] as? JsonArray ?: return null).mapNotNull { l ->
            val o = l as? JsonObject ?: return@mapNotNull null
            val id = str(o["id"])?.takeIf { it in KNOWN } ?: return@mapNotNull null
            PendingLine(id, value(o["from"]), value(o["to"]))
        }
        return if (lines.isEmpty()) null else PendingChange(rev, at, lines)
    }

    /** Whether [next] may replace the held document (rightsUpdateRefusal). Null: take it. */
    fun updateRefusal(held: Mark?, next: Mark): String? {
        if (held == null) return null
        if (next.incarnation != held.incarnation) return "rights-other-incarnation"
        if (next.keyEpoch < held.keyEpoch) return "rights-old-key-epoch"
        if (next.policyRevision < held.policyRevision) return "rights-old-revision"
        if (next.issuedAt <= held.issuedAt) return "rights-not-newer"
        return null
    }

    /** A stored document's fields (it verified when stored; offline it is shown until its expiry). */
    internal fun stored(o: JsonObject): Document? {
        val rights = (o["rights"] as? JsonObject ?: return null).mapNotNull { (id, v) -> if (id in KNOWN) value(v)?.let { id to it } else null }.toMap()
        return Document(
            str(o["subjectKind"]) ?: return null, str(o["subjectId"]) ?: return null, nat(o["incarnation"]) ?: return null,
            nat(o["keyEpoch"]) ?: return null, str(o["plan"]) ?: return null, nat(o["policyRevision"]) ?: return null,
            nat(o["paidThrough"]) ?: return null, nat(o["graceUntil"]) ?: return null, nat(o["issuedAt"]) ?: return null,
            nat(o["expiresAt"]) ?: return null, nat(o["runningUntil"]) ?: return null, str(o["signature"]) ?: return null, rights,
            pendingChange(o["pendingChange"]),
        )
    }
}

/** What the screens show for a subject's rights: never Free for a plan this device can't check. */
sealed interface RightsStatus {
    data object Checking : RightsStatus
    data class Known(val doc: FeatureRights.Document, val offline: Boolean) : RightsStatus
    data object Unknown : RightsStatus
    data object Update : RightsStatus

    val document: FeatureRights.Document? get() = (this as? Known)?.doc

    fun inGrace(now: Long): Boolean {
        val d = document ?: return false
        return d.paidThrough > 0 && now >= d.paidThrough && now < d.graceUntil
    }

    fun pendingChange(now: Long): FeatureRights.PendingChange? = document?.pendingChange?.takeIf { it.activatesAt > now }
}

/** Where a holder keeps the newest document's JSON (SharedPreferences in the app, a map in tests). */
interface RightsStore {
    fun get(key: String): String?
    fun set(key: String, value: String?)
    /** Drop every key that starts with [prefix] (sign-out). */
    fun removeAll(prefix: String)
}

class MemoryRightsStore : RightsStore {
    private val m = mutableMapOf<String, String>()
    override fun get(key: String) = m[key]
    override fun set(key: String, value: String?) { if (value == null) m.remove(key) else m[key] = value }
    override fun removeAll(prefix: String) { m.keys.removeAll { it.startsWith(prefix) } }
}

class PrefsRightsStore(private val prefs: android.content.SharedPreferences) : RightsStore {
    override fun get(key: String): String? = prefs.getString(key, null)
    override fun set(key: String, value: String?) { prefs.edit().apply { if (value == null) remove(key) else putString(key, value) }.apply() }
    override fun removeAll(prefix: String) { prefs.edit().apply { prefs.all.keys.filter { it.startsWith(prefix) }.forEach { remove(it) } }.apply() }
}

/** One subject's newest verified document, kept so the screens can show it offline until its signed expiry. */
class FeatureRightsHolder(private val store: RightsStore) {
    data class Loaded(val doc: FeatureRights.Document?, val error: String?) {
        fun status(now: Long): RightsStatus = when {
            doc != null && now < doc.expiresAt -> RightsStatus.Known(doc, offline = error != null)
            error == "update" -> RightsStatus.Update
            else -> RightsStatus.Unknown
        }
    }

    private val memory = mutableMapOf<String, FeatureRights.Document>()
    private fun key(kind: String, id: String) = "flagship.rights.$kind.${id.lowercase()}"

    @Synchronized
    fun held(kind: String, id: String): FeatureRights.Document? {
        memory[key(kind, id)]?.let { return it }
        val o = runCatching { Json.parseToJsonElement(store.get(key(kind, id)) ?: return null) as? JsonObject }.getOrNull() ?: return null
        return FeatureRights.stored(o)?.also { memory[key(kind, id)] = it }
    }

    @Synchronized
    private fun keep(kind: String, id: String, doc: FeatureRights.Document, body: JsonElement) {
        if (FeatureRights.updateRefusal(held(kind, id)?.mark, doc.mark) != null) return
        memory[key(kind, id)] = doc
        store.set(key(kind, id), body.toString())
    }

    /** Fetch, verify and keep the newest. [fetch] gives the HTTP status and body, or null on a network failure. */
    suspend fun load(kind: String, id: String, now: Long, trust: suspend () -> FeatureRights.Trust?, fetch: suspend () -> Pair<Int, JsonElement?>?): Loaded {
        val sid = id.lowercase()
        val got = runCatching { fetch() }.getOrNull()
        val error: String? = when {
            got == null -> "network"
            got.first !in 200..299 -> ((got.second as? JsonObject)?.get("code") as? JsonPrimitive)?.contentOrNull ?: if (got.first == 426) "update" else "network"
            else -> {
                val t = runCatching { trust() }.getOrNull()
                if (t == null) "network" else try {
                    val v = FeatureRights.verify(got.second, kind, sid, now = now, trust = t)
                    keep(kind, sid, v.doc, got.second!!)
                    null
                } catch (r: FeatureRights.Refusal) {
                    if (r.reason == "rights-version") "update" else "refused"
                } catch (_: Exception) {
                    "refused"
                }
            }
        }
        return Loaded(held(kind, sid), error)
    }

    companion object {
        @Volatile private var instance: FeatureRightsHolder? = null

        /** The app's holder, kept in its own preferences. */
        fun shared(context: android.content.Context): FeatureRightsHolder = instance ?: synchronized(this) {
            instance ?: FeatureRightsHolder(PrefsRightsStore(context.applicationContext.getSharedPreferences("flagship.rights", android.content.Context.MODE_PRIVATE)))
                .also { instance = it }
        }

        /** The holder once the app made it (feature screens), else null. */
        fun sharedOrNull(): FeatureRightsHolder? = instance

        /** What the app's rights verify under (TrustChecker.rightsTrust); null in the mock runs. */
        @Volatile var trust: (suspend () -> FeatureRights.Trust?)? = null
    }

    @Synchronized
    fun forgetAll() {
        store.removeAll("flagship.rights.")
        memory.clear()
    }
}
