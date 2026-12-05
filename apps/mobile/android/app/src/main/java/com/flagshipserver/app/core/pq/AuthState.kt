package com.flagshipserver.app.core.pq

import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import java.security.MessageDigest

/**
 * Verify-only Kotlin port of packages/protocol/src/authState.ts: the account's authorization state
 * (`flagship/auth-state/v1`, pq-suites.md §28), checkpoints and the 24-hour rule (§28.7), the recovery-replace
 * machine (§32.3) and the holder's floor rule (§28.5). The /boot projection is the box's and is not here.
 * Pinned by packages/protocol/test-vectors/auth-state (AuthStateVectorsTest). Clean cutover (§26.1): one version;
 * any other is refused with `unsupported-version`.
 */
object AuthState {
    const val TAG_AUTH_STATE = "flagship/auth-state/v1"
    const val TAG_AUTH_CHECKPOINT = "flagship/auth-checkpoint/v1"
    const val TAG_CREDENTIAL_ID = "flagship/credential-id/v1"
    const val TAG_CREDENTIAL_RECORD = "flagship/credential-record/v1"
    const val SKEW_MS = 300_000L
    const val CHECKPOINT_MAX_AGE_MS = 86_400_000L
    const val RECOVERY_DELAY_SEC = 259_200L
    private const val MAX_SAFE = 9_007_199_254_740_991L
    private val ZERO_HASH = "0".repeat(64)
    private val TRANSITIONS = listOf("genesis", "change", "recovery-replace", "umk-rotate")
    private val ROLES = listOf("credential", "recovery-authority", "umk-proof", "umk-proof-new")
    private val KINDS = listOf("phone", "watch", "browser", "key-surface", "share")
    private val CUSTODY = listOf("software", "hardware-wrapped", "hardware")
    private val FIXED_PERMS = setOf("admin", "order:lifecycle", "order:apps", "order:members", "order:debug", "restore-unlock", "wallet")
    private val ADMIN_KINDS = listOf("phone", "key-surface")
    /** §26.8 caps (`bad-encoding` above them). */
    private const val CAP_CREDENTIALS = 128
    private const val CAP_SERVERS = 64
    private const val CAP_PERMISSIONS = 64
    private const val CAP_RECORDS = 16
    private const val CAP_SIGS = 3
    private const val CAP_BODY_BYTES = 262_144
    private val HEX_DIGITS = Regex("^[0-9a-f]*$")
    /** §32.3 (O-12): a retry within 30 days of a cancel waits 7 days and cannot be cancelled. */
    const val RECOVERY_RETRY_DELAY_MS = 604_800_000L
    const val RECOVERY_RETRY_WINDOW_MS = 2_592_000_000L
    private const val COMMAND_WINDOW_R = 600_000L

    /** A §26.5 refusal; [got] names the version received for `unsupported-version`. */
    class Refusal(val code: String, val got: String? = null) : Exception(code)

    /** An accepted state: its body, hash and the records (by recordHash) its credentials name. */
    class State(val body: JsonObject, val stateHash: String, val records: Map<String, JsonObject>)

    // ── helpers ──────────────────────────────────────────────────────────

    private fun no(code: String): Nothing = throw Refusal(code)
    private fun ensure(ok: Boolean, code: String = "bad-encoding") { if (!ok) no(code) }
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
    private fun s(o: JsonElement?, k: String): String = o.asObj()?.get(k).str() ?: ""
    private fun n(o: JsonElement?, k: String): Long = o.asObj()?.get(k).safeInt() ?: -1
    private fun hex(v: JsonElement?, bytes: Int? = null): Boolean {
        val t = v.str() ?: return false
        return PqHex.isHex(t) && (bytes == null || t.length == bytes * 2)
    }
    private fun unhex(t: String): ByteArray = PqHex.decode(t) ?: ByteArray(0)
    private fun sha256(b: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(b)
    private fun sorted(keys: List<String>): Boolean = keys.zipWithNext().all { (a, b) -> a < b }
    private fun exactKeys(o: JsonObject, req: List<String>, opt: List<String> = emptyList()) {
        for (k in req) if (k !in o) no("bad-encoding")
        for (k in o.keys) if (k !in req && k !in opt) no("bad-encoding")
    }
    private fun gotString(v: JsonElement?): String = when {
        v == null -> "undefined"
        v.str() != null -> v.str()!!
        else -> v.toString()
    }

    private fun jsonString(t: String, out: StringBuilder) {
        out.append('"')
        for (c in t) {
            when {
                c == '"' -> out.append("\\\"")
                c == '\\' -> out.append("\\\\")
                c == '\b' -> out.append("\\b")
                c == '\u000c' -> out.append("\\f")
                c == '\n' -> out.append("\\n")
                c == '\r' -> out.append("\\r")
                c == '\t' -> out.append("\\t")
                c.code < 0x20 -> out.append("\\u").append(String.format("%04x", c.code))
                else -> out.append(c)
            }
        }
        out.append('"')
    }

    /** `canonicalJson` of webEnvelope.ts (§26.2): keys sorted by UTF-16 code unit, no whitespace, safe integers only. */
    fun canonicalJson(e: JsonElement): String = StringBuilder().also { write(e, it) }.toString()

    private fun write(e: JsonElement, out: StringBuilder) {
        when (e) {
            is JsonNull -> out.append("null")
            is JsonObject -> {
                out.append('{')
                e.keys.sorted().forEachIndexed { i, k ->
                    if (i > 0) out.append(',')
                    jsonString(k, out); out.append(':'); write(e[k]!!, out)
                }
                out.append('}')
            }
            is JsonArray -> {
                out.append('[')
                e.forEachIndexed { i, x -> if (i > 0) out.append(','); write(x, out) }
                out.append(']')
            }
            is JsonPrimitive -> when {
                e.isString -> jsonString(e.content, out)
                e.content == "true" || e.content == "false" -> out.append(e.content)
                else -> out.append((e.safeInt() ?: no("bad-encoding")).toString())
            }
        }
    }
    private fun canonBytes(e: JsonElement): ByteArray = canonicalJson(e).toByteArray(Charsets.UTF_8)
    private fun lpTagHash(tag: String, b: ByteArray): String {
        val t = tag.toByteArray(Charsets.UTF_8)
        return PqHex.encode(sha256(byteArrayOf(t.size.toByte()) + t + b))
    }

    fun credentialId(edPub: ByteArray, mldsaPub: ByteArray): String =
        PqHex.encode(sha256(TAG_CREDENTIAL_ID.toByteArray(Charsets.UTF_8) + edPub + mldsaPub))
    fun recordHash(record: JsonElement): String = lpTagHash(TAG_CREDENTIAL_RECORD, canonBytes(record))
    fun stateHash(body: JsonElement): String = lpTagHash(TAG_AUTH_STATE, canonBytes(body))
    private fun recordId(r: JsonElement): String = credentialId(unhex(s(r, "edPub")), unhex(s(r, "mldsaPub")))

    /** §27.2 steps 1, 3-5: "ok", "signature-missing", "bad-encoding", "bad-signature" or "mixed-credential". */
    fun verifyCredentialSignature(edPub: String, mldsaPub: String, purpose: String, payload: ByteArray, sig: JsonElement?): String {
        val ed = s(sig, "ed")
        val ml = s(sig, "mldsa")
        if (ed.isEmpty() || ml.isEmpty()) return "signature-missing"
        if (!HEX_DIGITS.matches(ed) || !HEX_DIGITS.matches(ml)) return "bad-encoding"
        if (!(PqHex.isHex(ed) && ed.length == 128 && PqHex.isHex(ml) && ml.length == 6618)) return "bad-signature"
        val edp = unhex(edPub)
        val mlp = unhex(mldsaPub)
        val m = try { PqHybrid.hybridSigMessage(edp + mlp, purpose, payload) } catch (_: PqHybridException) { return "bad-signature" }
        val edOk = PqHybrid.ed25519VerifyStrict(unhex(ed), m, edp)
        val mlOk = mlp.size == 1952 && PqHybrid.mldsa65Verify(mlp, m, unhex(ml), PqHybrid.TAG_HYBRID_SIG_ED25519_MLDSA65_V1.toByteArray(Charsets.UTF_8))
        return when {
            edOk && mlOk -> "ok"
            edOk || mlOk -> "mixed-credential"
            else -> "bad-signature"
        }
    }

    /** §28.4 grammar: (name, server). */
    fun parsePermission(p: String): Pair<String, String?>? {
        if (p in FIXED_PERMS) return p to null
        val i = p.indexOf(':')
        if (i < 0) return null
        val name = p.substring(0, i)
        val server = p.substring(i + 1)
        val hex64 = server.length == 64 && PqHex.isHex(server)
        if (name in listOf("unlock", "backup-open", "restore-to") && (hex64 || server == "*")) return name to server
        if (name == "lease" && hex64) return name to server
        return null
    }
    /**
     * §28.4 "Sensitive": an op name takes the §29.5 table's Sens. column ([CommandV1.isSensitive]); a permission is
     * sensitive when it is `admin`, `order:lifecycle`, `order:debug` or any `restore-to`.
     */
    fun isSensitive(p: String): Boolean {
        if (p in CommandV1.OPS) return CommandV1.isSensitive(p, JsonObject(emptyMap()))
        return parsePermission(p)?.first in setOf("admin", "order:lifecycle", "order:debug", "restore-to")
    }
    private fun perms(c: JsonElement): List<String> = (c.asObj()?.get("permissions") as? JsonArray)?.mapNotNull { it.str() } ?: emptyList()
    private fun active(c: JsonElement, now: Long): Boolean = c.asObj()?.get("expiresAt").safeInt()?.let { now <= it } ?: true
    fun credentialIn(body: JsonObject, id: String, now: Long): JsonObject? =
        (body["credentials"] as? JsonArray)?.mapNotNull { it.asObj() }?.firstOrNull { s(it, "id") == id && active(it, now) }

    // ── parsing (§28.1, §28.2) ───────────────────────────────────────────

    private fun obj(v: JsonElement?): JsonObject = v.asObj() ?: no("bad-encoding")

    private fun parseSignerKey(v: JsonElement?) {
        val o = obj(v)
        exactKeys(o, listOf("id", "edPub", "mldsaPub"))
        ensure(hex(o["id"], 32) && hex(o["edPub"], 32) && hex(o["mldsaPub"], 1952))
        ensure(credentialId(unhex(s(o, "edPub")), unhex(s(o, "mldsaPub"))) == s(o, "id"))
    }
    private val dnsLabel = Regex("^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
    private fun isDnsName(d: String): Boolean {
        val labels = d.split(".")
        return d.isNotEmpty() && d.length <= 253 && labels.size >= 2 && labels.all { dnsLabel.matches(it) }
    }
    private fun parseBody(b: JsonElement?, gym: Boolean) {
        val o = obj(b)
        if (o["v"].safeInt() != 1L || o["v"].str() != null) throw Refusal("unsupported-version", gotString(o["v"]))
        if (s(o, "transition") !in TRANSITIONS) throw Refusal("unsupported-version", gotString(o["transition"]))
        exactKeys(o, listOf("v", "accountId", "version", "prevHash", "transition", "issuedAt", "umkEpoch", "umkProofKey", "accountBackupRecipient",
            "recoveryAuthority", "recoveryDelaySec", "servers", "credentials"), listOf("policy"))
        ensure(hex(o["accountId"], 16) && o["version"].pos() && hex(o["prevHash"], 32) && o["issuedAt"].time() && o["umkEpoch"].pos())
        parseSignerKey(o["umkProofKey"])
        parseSignerKey(o["recoveryAuthority"])
        val r = obj(o["accountBackupRecipient"])
        exactKeys(r, listOf("keyId", "xwingPub"))
        ensure(hex(r["keyId"], 32) && hex(r["xwingPub"], 1216))
        ensure(PqHex.encode(PqHybrid.pqKeyId(0x0001, unhex(s(r, "xwingPub")))) == s(r, "keyId"))
        ensure(if (gym) o["recoveryDelaySec"].pos() else o["recoveryDelaySec"].safeInt() == RECOVERY_DELAY_SEC)
        val servers = o["servers"] as? JsonArray ?: no("bad-encoding")
        ensure(servers.size <= CAP_SERVERS)
        val domains = HashSet<String>()
        for (e in servers) {
            val m = obj(e)
            exactKeys(m, listOf("serverId", "domain", "stkEd", "stkMldsa", "bootKeyId", "boxKemId", "custody", "unlockMode"))
            ensure(hex(m["serverId"], 32) && hex(m["stkEd"], 32) && hex(m["stkMldsa"], 1952) && hex(m["bootKeyId"], 32) && hex(m["boxKemId"], 32) &&
                isDnsName(s(m, "domain")) && s(m, "custody") in listOf("tpm", "software") && s(m, "unlockMode") in listOf("approve", "lease"))
            ensure(PqHex.encode(PqHybrid.pqKeyId(0x0002, unhex(s(m, "stkEd")) + unhex(s(m, "stkMldsa")))) == s(m, "serverId"))
            ensure(domains.add(s(m, "domain")))
        }
        ensure(sorted(servers.map { s(it, "serverId") }))
        val creds = o["credentials"] as? JsonArray ?: no("bad-encoding")
        ensure(creds.size <= CAP_CREDENTIALS)
        for (e in creds) {
            val m = obj(e)
            if (s(m, "kind") !in KINDS) throw Refusal("unsupported-version", gotString(m["kind"]))
            val share = s(m, "kind") == "share"
            exactKeys(m, listOf("id", "kind", "recordHash", "custody", "permissions") + (if (share) listOf("servers") else emptyList()), listOf("label", "expiresAt"))
            if (share) {
                val sv = m["servers"] as? JsonArray ?: no("bad-encoding")
                val ids = sv.mapNotNull { it.str() }
                ensure(sv.isNotEmpty() && ids.size == sv.size && sv.all { hex(it, 32) } && sorted(ids))
            }
            ensure(hex(m["id"], 32) && hex(m["recordHash"], 32) && s(m, "custody") in CUSTODY)
            val ps = m["permissions"] as? JsonArray ?: no("bad-encoding")
            val names = ps.mapNotNull { it.str() }
            ensure(ps.isNotEmpty() && ps.size <= CAP_PERMISSIONS && names.size == ps.size && names.all { parsePermission(it) != null } && sorted(names))
            m["label"]?.let { ensure(hex(it) && (it.str()?.length ?: 0) >= 56) }
            m["expiresAt"]?.let { ensure(it.time()) }
        }
        ensure(sorted(creds.map { s(it, "id") }))
        ensure(canonBytes(o).size <= CAP_BODY_BYTES)
        o["policy"]?.let { p ->
            val pm = obj(p)
            exactKeys(pm, listOf("minCustody"))
            for ((k, v) in obj(pm["minCustody"])) ensure(parsePermission(k) != null && v.str() in CUSTODY)
        }
    }
    private fun parseSig(v: JsonElement) {
        val o = obj(v)
        val role = s(o, "role")
        ensure(role in ROLES)
        if (role == "credential") {
            exactKeys(o, listOf("role", "cred"), listOf("ed", "mldsa"))
            ensure(hex(o["cred"], 32))
        } else exactKeys(o, listOf("role"), listOf("ed", "mldsa"))
        for (k in listOf("ed", "mldsa")) o[k]?.let { ensure(HEX_DIGITS.matches(it.str() ?: "x")) }
    }
    private fun parseRecord(r: JsonElement) {
        val o = obj(r)
        if (o["v"].safeInt() != 1L || o["v"].str() != null) throw Refusal("unsupported-version", gotString(o["v"]))
        if (s(o, "kind") !in KINDS) throw Refusal("unsupported-version", gotString(o["kind"]))
        exactKeys(o, listOf("v", "kind", "edPub", "mldsaPub", "kemUnlockPub", "custody", "createdAt"), listOf("kemBackupPub"))
        ensure(hex(o["edPub"], 32) && hex(o["mldsaPub"], 1952) && hex(o["kemUnlockPub"], 1216))
        val backupOk = o["kemBackupPub"]?.let { hex(it, 1216) } ?: (s(o, "kind") == "watch")
        ensure(backupOk && s(o, "custody") in CUSTODY && o["createdAt"].time())
    }
    private val rp3 = Regex("^rp3\\.[0-9]{1,16}\\.[0-9a-f]{64}$")
    private fun parseHop(h: JsonElement, gym: Boolean) {
        val o = obj(h)
        parseBody(o["body"], gym)
        exactKeys(o, listOf("body", "sigs", "records"), listOf("rp3"))
        o["rp3"]?.let { ensure(s(o["body"], "transition") == "recovery-replace" && rp3.matches(it.str() ?: "")) }
        val sigs = o["sigs"] as? JsonArray ?: no("bad-encoding")
        val records = o["records"] as? JsonArray ?: no("bad-encoding")
        ensure(sigs.size <= CAP_SIGS && records.size <= CAP_RECORDS)
        sigs.forEach(::parseSig)
        ensure(sorted(sigs.map { s(it, "role") + "\u0000" + s(it, "cred") }))
        records.forEach(::parseRecord)
        ensure(sorted(records.map(::recordId)))
    }
    private fun sigKeyOk(ed: String, ml: String): Boolean =
        ml.length == 3904 && try { PqHybrid.parseHybridSigPublicKey(unhex(ed) + unhex(ml)); true } catch (_: PqHybridException) { false }

    // ── verifying a hop (§28.3) ──────────────────────────────────────────

    private fun requiredRoles(t: String): List<String> = when (t) {
        "genesis" -> listOf("credential", "recovery-authority")
        "change" -> listOf("credential")
        "recovery-replace" -> listOf("recovery-authority", "umk-proof")
        else -> listOf("credential", "umk-proof", "umk-proof-new")
    }

    /** [verifyHop] of a hop's wire text, read duplicate-member-safe (§26.8): a duplicate member is `bad-encoding`. */
    fun verifyHopText(prev: State?, text: String, records: Map<String, JsonObject>? = null, now: Long, gym: Boolean = false): State =
        verifyHop(prev, StrictJson.parse(text) ?: no("bad-encoding"), records, now, gym)

    /** Verifies [hop] after [prev] (null for a genesis) in the order of §28.3; throws the first failing check's [Refusal]. */
    fun verifyHop(prev: State?, hop: JsonElement, records: Map<String, JsonObject>? = null, now: Long, gym: Boolean = false): State {
        parseHop(hop, gym)
        val store = records ?: prev?.records ?: emptyMap()
        val body = obj(obj(hop)["body"])
        val fresh = (obj(hop)["records"] as JsonArray).associate { recordId(it) to obj(it) }
        // §26.8 deterministic delivery: exactly the records the body names that no entry of S_prev names.
        val carried = (prev?.body?.get("credentials") as? JsonArray)?.map { s(it, "recordHash") }?.toSet() ?: emptySet()
        val used = HashSet<String>()
        val merged = LinkedHashMap<String, JsonObject>()
        val creds = (body["credentials"] as JsonArray).map { obj(it) }
        for (c in creds) {
            val rh = s(c, "recordHash")
            val rec = if (rh in carried) {
                store[rh]?.also { ensure(recordId(it) == s(c, "id")) } ?: no("bad-encoding")
            } else run {
                val r = fresh[s(c, "id")] ?: no("bad-encoding")
                ensure(recordHash(r) == rh)
                used.add(s(c, "id"))
                r
            }
            ensure(s(rec, "kind") == s(c, "kind") && s(rec, "custody") == s(c, "custody"))
            merged[rh] = rec
        }
        ensure(used.size == fresh.size)
        for (k in listOf("umkProofKey", "recoveryAuthority")) if (!sigKeyOk(s(body[k], "edPub"), s(body[k], "mldsaPub"))) no("bad-public-key")
        for (sv in body["servers"] as JsonArray) if (!sigKeyOk(s(sv, "stkEd"), s(sv, "stkMldsa"))) no("bad-public-key")
        try {
            PqHybrid.parseHybridSealPublicKey(unhex(s(body["accountBackupRecipient"], "xwingPub")))
            for (id in used) {
                val r = fresh[id]!!
                if (!sigKeyOk(s(r, "edPub"), s(r, "mldsaPub"))) no("bad-public-key")
                PqHybrid.parseHybridSealPublicKey(unhex(s(r, "kemUnlockPub")))
                if (r["kemBackupPub"] != null) {
                    PqHybrid.parseHybridSealPublicKey(unhex(s(r, "kemBackupPub")))
                    if (s(r, "kemBackupPub") == s(r, "kemUnlockPub")) no("bad-public-key")
                }
            }
        } catch (_: PqHybridException) {
            no("bad-public-key")
        }

        val transition = s(body, "transition")
        if (prev == null) {
            if (transition != "genesis" || n(body, "version") != 1L || s(body, "prevHash") != ZERO_HASH) no("auth-state-chain")
        } else if (transition == "genesis" || s(body, "accountId") != s(prev.body, "accountId") || n(body, "version") != n(prev.body, "version") + 1 ||
            s(body, "prevHash") != prev.stateHash || n(body, "issuedAt") <= n(prev.body, "issuedAt")
        ) {
            no("auth-state-chain")
        }
        if (n(body, "issuedAt") > now + SKEW_MS) no("not-yet-valid")

        val sigs = (obj(hop)["sigs"] as JsonArray).map { obj(it) }
        if (requiredRoles(transition).sorted() != sigs.map { s(it, "role") }.sorted()) no("auth-state-signers")
        val payload = canonBytes(body)
        val genesis = transition == "genesis"
        val keyState = if (genesis) body else prev!!.body
        val keyRecords: Map<String, JsonObject> = if (genesis) merged else prev!!.records
        for (sg in sigs) {
            if (s(sg, "ed").isEmpty() || s(sg, "mldsa").isEmpty()) no("signature-missing")
            var entry: JsonObject? = null
            val keys: JsonElement? = when (s(sg, "role")) {
                "credential" -> {
                    // §28.11 historical validation: unexpired at the hop's own issuedAt.
                    entry = credentialIn(keyState, s(sg, "cred"), n(body, "issuedAt"))
                    entry?.let { keyRecords[s(it, "recordHash")] } ?: no("signer-unknown")
                }
                "recovery-authority" -> keyState["recoveryAuthority"]
                "umk-proof" -> prev?.body?.get("umkProofKey")
                else -> body["umkProofKey"]
            }
            val r = verifyCredentialSignature(s(keys, "edPub"), s(keys, "mldsaPub"), TAG_AUTH_STATE, payload, sg)
            if (r != "ok") no(r)
            if (entry != null && "admin" !in perms(entry)) no("auth-state-signers")
        }
        checkScope(prev?.body, body)
        if (creds.none { active(it, n(body, "issuedAt")) && "admin" in perms(it) }) no("no-admin-left")
        body["policy"].asObj()?.get("minCustody").asObj()?.let { min ->
            for (c in creds) {
                val have = CUSTODY.indexOf(s(c, "custody"))
                for (p in perms(c)) {
                    val need = min[p].str() ?: continue
                    if (have < CUSTODY.indexOf(need)) no("custody-below-policy")
                }
            }
        }
        return State(body, stateHash(body), merged)
    }

    private fun checkScope(prev: JsonObject?, b: JsonObject) {
        val ids = (b["servers"] as JsonArray).map { s(it, "serverId") }.toSet()
        for (c in b["credentials"] as JsonArray) {
            val kind = s(c, "kind")
            val shareServers = (c.asObj()?.get("servers") as? JsonArray)?.mapNotNull { it.str() } ?: emptyList()
            for (p in perms(c)) {
                val (name, server) = parsePermission(p) ?: no("bad-encoding")
                if (server != null && server != "*" && server !in ids) no("auth-state-scope")
                val bad = when (kind) {
                    "browser" -> name in listOf("admin", "restore-unlock")
                    "watch" -> name != "unlock"
                    "share" -> !(name == "unlock" && server != "*" && server in shareServers) && name !in listOf("order:apps", "order:members", "order:lifecycle")
                    else -> false
                }
                if (bad) no("auth-state-scope")
                if (name == "admin" && kind !in ADMIN_KINDS) no("auth-state-scope")
                if (name == "wallet" && (kind == "watch" || kind == "share")) no("auth-state-scope")
            }
            if (shareServers.any { it !in ids }) no("auth-state-scope")
        }
        if (prev == null) {
            if (n(b, "umkEpoch") != 1L) no("auth-state-scope")
            return
        }
        fun keep(vararg f: String) = f.all { canonicalJson(prev[it] ?: JsonNull) == canonicalJson(b[it] ?: JsonNull) }
        fun id(v: JsonObject, k: String, f: String) = s(v[k], f)
        val ok = when (s(b, "transition")) {
            "change" -> keep("umkEpoch", "umkProofKey", "accountBackupRecipient", "recoveryDelaySec")
            "recovery-replace" -> keep("umkEpoch", "umkProofKey", "accountBackupRecipient", "servers", "policy", "recoveryDelaySec") &&
                id(b, "recoveryAuthority", "id") != id(prev, "recoveryAuthority", "id")
            else -> keep("servers", "policy", "recoveryDelaySec") && n(b, "umkEpoch") == n(prev, "umkEpoch") + 1 &&
                id(b, "umkProofKey", "id") != id(prev, "umkProofKey", "id") &&
                id(b, "accountBackupRecipient", "keyId") != id(prev, "accountBackupRecipient", "keyId") &&
                id(b, "recoveryAuthority", "id") != id(prev, "recoveryAuthority", "id")
        }
        if (!ok) no("auth-state-scope")
    }

    // ── checkpoints (§28.7): interim until P02R/P46 (R2 deletes them), signed by an admin credential's own pair ──

    fun checkpointBytes(accountId: String, version: Long, stateHash: String, issuedAt: Long): ByteArray =
        listOf(TAG_AUTH_CHECKPOINT, accountId, version.toString(), stateHash, issuedAt.toString()).joinToString("|").toByteArray(Charsets.UTF_8)

    /** "ok", "needs-fetch" or a refusal code, in the order of verifyCheckpoint in authState.ts. */
    fun verifyCheckpoint(head: State, c: JsonElement, now: Long): String {
        val o = c.asObj() ?: return "bad-encoding"
        if (o["v"].safeInt() != 1L || o["v"].str() != null) return "unsupported-version"
        try {
            exactKeys(o, listOf("v", "accountId", "version", "stateHash", "issuedAt", "sig"))
            ensure(hex(o["accountId"], 16) && o["version"].pos() && hex(o["stateHash"], 32) && o["issuedAt"].time())
            val sg = obj(o["sig"])
            ensure(sg["role"].str() == "credential")
            exactKeys(sg, listOf("role", "cred"), listOf("ed", "mldsa"))
            ensure(hex(sg["cred"], 32))
            for (k in listOf("ed", "mldsa")) sg[k]?.let { ensure(HEX_DIGITS.matches(it.str() ?: "x")) }
        } catch (r: Refusal) {
            return r.code
        }
        val issued = n(o, "issuedAt")
        val version = n(o, "version")
        val headVersion = n(head.body, "version")
        if (s(o, "accountId") != s(head.body, "accountId")) return "bad-encoding"
        if (issued > now + SKEW_MS) return "not-yet-valid"
        if (now - issued > CHECKPOINT_MAX_AGE_MS || version < headVersion) return "auth-state-stale"
        if (version > headVersion) return "needs-fetch"
        if (s(o, "stateHash") != head.stateHash) return "auth-state-fork"
        val sig = o["sig"]
        if (s(sig, "ed").isEmpty() || s(sig, "mldsa").isEmpty()) return "signature-missing"
        val entry = credentialIn(head.body, s(sig, "cred"), now) ?: return "signer-unknown"
        val rec = head.records[s(entry, "recordHash")] ?: return "signer-unknown"
        val r = verifyCredentialSignature(s(rec, "edPub"), s(rec, "mldsaPub"), TAG_AUTH_CHECKPOINT,
            checkpointBytes(s(o, "accountId"), version, s(o, "stateHash"), issued), sig)
        if (r != "ok") return r
        return if ("admin" in perms(entry)) "ok" else "permission-denied"
    }

    /** An already verified command's signer and issuedAt (the command gate, P03, verified the rest). */
    data class FreshnessCommand(val signer: String, val issuedAt: Long)

    /** freshnessDetail: "fresh", "needs-fetch", or the first checkpoint's refusal ("auth-state-stale" when none). */
    fun freshnessDetail(head: State, checkpoints: List<JsonElement>, now: Long, command: FreshnessCommand? = null): String {
        val results = checkpoints.map { verifyCheckpoint(head, it, now) }
        if ("needs-fetch" in results) return "needs-fetch"
        if ("ok" in results) return "fresh"
        if (command != null) {
            val e = credentialIn(head.body, command.signer, now)
            if (e != null && "admin" in perms(e) && command.issuedAt <= now + SKEW_MS && now - command.issuedAt <= CHECKPOINT_MAX_AGE_MS) return "fresh"
        }
        return results.firstOrNull() ?: "auth-state-stale"
    }
    fun freshness(head: State, checkpoints: List<JsonElement>, now: Long, command: FreshnessCommand? = null): String {
        val d = freshnessDetail(head, checkpoints, now, command)
        return if (d == "fresh" || d == "needs-fetch") d else "auth-state-stale"
    }

    // ── holder floor (§28.5) ─────────────────────────────────────────────

    /** "advance" / "same", or throws auth-state-fork / auth-state-rollback. */
    fun holderCheck(floor: Pair<Long, String>?, offered: Pair<Long, String>, accepted: Map<Long, String> = emptyMap()): String {
        if (floor == null || offered.first > floor.first) return "advance"
        if (offered.first == floor.first) return if (offered.second == floor.second) "same" else no("auth-state-fork")
        val known = accepted[offered.first]
        if (known != null && known != offered.second) no("auth-state-fork")
        no("auth-state-rollback")
    }

    // ── recovery (§32.3) ─────────────────────────────────────────────────

    data class RecoveryRecord(
        val proposalHash: String,
        val baseVersion: Long,
        val baseHash: String,
        val hop: JsonObject,
        val firstSeenAt: Long,
        /** `hop.body.issuedAt + delay`: a cancel must be signed before it (the same at every holder). */
        val cancelBy: Long,
        val effectAt: Long,
        /** A retry within 30 days of a cancel: 7-day delay, cannot be cancelled, freezes the state (O-12). */
        val retry: Boolean,
        val state: String,
        /** The accepted cancel command's `issuedAt`. */
        val cancelledAt: Long? = null,
    )

    /** Whose rule applies: `.com` decides cancels; a box also waits its own full delay and for `.com`'s head. */
    enum class RecoveryHolder { COM, BOX }

    sealed class RecoveryEvent {
        /** A recovery-replace hop the caller verified against the head. */
        data class Proposal(val hop: JsonObject) : RecoveryEvent()
        /** A recovery.cancel command `.com`'s gate verified; [qualified] = [canCancelRecoveryIn]. */
        data class Cancel(val proposalHash: String, val issuedAt: Long, val qualified: Boolean) : RecoveryEvent()
        /** A change / umk-rotate hop from the head; [qualified] = its signer passes [canCancelRecoveryIn]. */
        data class Hop(val qualified: Boolean) : RecoveryEvent()
        /** Time passed. Box: [comHead] = `.com` serves the proposal as its head. */
        data class Tick(val comHead: Boolean = false) : RecoveryEvent()
    }

    /** Interim until P02R (R2 deletes `uv`; cancels become factor-proved): `admin` and custody hardware-wrapped or hardware. */
    @Suppress("UNUSED_PARAMETER")
    fun canCancelRecovery(entry: JsonElement, record: JsonElement?): Boolean =
        "admin" in perms(entry) && s(entry, "custody") in listOf("hardware-wrapped", "hardware")

    fun canCancelRecoveryIn(head: State, credId: String, now: Long): Boolean {
        val e = credentialIn(head.body, credId, now) ?: return false
        return canCancelRecovery(e, head.records[s(e, "recordHash")])
    }

    /** §32.3 as a pure function: the new record and whether the proposal takes effect now. */
    fun recoveryStep(
        record: RecoveryRecord?, head: State, event: RecoveryEvent, now: Long, holder: RecoveryHolder = RecoveryHolder.BOX,
    ): Pair<RecoveryRecord?, Boolean> {
        val pending = record?.takeIf { it.state == "pending" }
        return when (event) {
            is RecoveryEvent.Proposal -> {
                val body = obj(event.hop["body"])
                if (s(body, "transition") != "recovery-replace") no("bad-encoding")
                val ph = stateHash(body)
                if (pending != null) return if (pending.proposalHash == ph) pending to false else no("recovery-pending")
                if (n(body, "version") != n(head.body, "version") + 1 || s(body, "prevHash") != head.stateHash) no("auth-state-chain")
                val issued = n(body, "issuedAt")
                if (holder == RecoveryHolder.COM) {
                    if (issued > now + SKEW_MS) no("not-yet-valid")
                    if (now - issued > SKEW_MS) no("expired")
                }
                val cancelledAt = record?.takeIf { it.state == "cancelled" }?.cancelledAt
                val retry = cancelledAt != null && issued - cancelledAt < RECOVERY_RETRY_WINDOW_MS
                val delay = if (retry) RECOVERY_RETRY_DELAY_MS else n(head.body, "recoveryDelaySec") * 1000
                val cancelBy = issued + delay
                val comEffect = cancelBy + COMMAND_WINDOW_R + SKEW_MS
                val effectAt = if (holder == RecoveryHolder.COM) comEffect else maxOf(now + delay, comEffect)
                RecoveryRecord(ph, n(head.body, "version"), head.stateHash, event.hop, now, cancelBy, effectAt, retry, "pending") to false
            }
            is RecoveryEvent.Cancel -> {
                if (!event.qualified) no("permission-denied")
                if (record == null || record.proposalHash != event.proposalHash) no("recovery-not-pending")
                if (record.state == "effective") no("recovery-effective")
                if (record.state != "pending") no("recovery-not-pending")
                if (event.issuedAt >= record.cancelBy) no("recovery-effective")
                if (record.retry) no("recovery-not-cancellable")
                record.copy(state = "cancelled", cancelledAt = event.issuedAt) to false
            }
            is RecoveryEvent.Hop -> {
                if (pending == null) return record to false
                if (pending.retry || !event.qualified) no("recovery-pending")
                pending.copy(state = "void") to false
            }
            is RecoveryEvent.Tick ->
                if (pending != null && now >= pending.effectAt && (holder == RecoveryHolder.COM || event.comHead)) {
                    pending.copy(state = "effective") to true
                } else {
                    record to false
                }
        }
    }
}
