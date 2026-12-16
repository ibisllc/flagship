package com.flagshipserver.app.core.pq

import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import java.security.MessageDigest

/**
 * Verify-only Kotlin port of packages/protocol/src/authState.ts (spec R2): the account's authorization state
 * (`flagship/auth-state/v1`, pq-suites.md §28: people, per-person recovery factors), the recovery-replace delta, its
 * effect entry and the effective head (§28.10), the cancel (§32.6), the recovery machine (§32.3), the receipt freshness
 * hook (§26.7.3) and the holder's floor rule (§28.5). The /boot projection is the box's and is not here.
 * Pinned by packages/protocol/test-vectors/auth-state (AuthStateVectorsTest). Clean cutover (§26.1): one version;
 * any other is refused with `unsupported-version`.
 */
object AuthState {
    const val TAG_AUTH_STATE = "flagship/auth-state/v1"
    const val TAG_RECOVERY_PROPOSAL = "flagship/recovery-proposal/v1"
    const val TAG_RECOVERY_CANCEL = "flagship/recovery-cancel/v1"
    const val TAG_SERVER_JOIN = "flagship/server-join/v1"
    /** §28.12: a join slot lives no longer than the longest recipe (24 h). */
    const val JOIN_SLOT_MAX_MS = 86_400_000L
    const val TAG_CREDENTIAL_ID = "flagship/credential-id/v1"
    const val TAG_CREDENTIAL_RECORD = "flagship/credential-record/v1"
    const val SKEW_MS = 300_000L
    const val RECEIPT_MAX_AGE_MS = 86_400_000L
    const val RECOVERY_DELAY_SEC = 259_200L
    const val MAX_SAFE = 9_007_199_254_740_991L
    private val ZERO_HASH = "0".repeat(64)
    private val TRANSITIONS = listOf("genesis", "change", "recovery-replace", "umk-rotate", "recovery-retire", "server-join")
    private val ROLES = listOf("credential", "recovery-authority", "recovery-authority-new", "umk-proof", "umk-proof-new", "join-slot", "server")
    private val LEVELS = listOf("admin", "member")
    private val KINDS = listOf("phone", "watch", "browser", "key-surface", "share")
    private val CUSTODY = listOf("software", "hardware-wrapped", "hardware")
    private val FIXED_PERMS = setOf(
        "admin", "order:lifecycle", "order:apps", "order:members", "order:debug", "restore-unlock", "wallet",
        "use:apps", "use:directory", "use:household", "use:calls", "use:vault",
    )
    private val ADMIN_KINDS = listOf("phone", "key-surface")
    /** §26.8 caps (`bad-encoding` above them). */
    private const val CAP_CREDENTIALS = 128
    private const val CAP_PEOPLE = 64
    private const val CAP_SERVERS = 64
    private const val CAP_PERMISSIONS = 64
    private const val CAP_RECORDS = 16
    private const val CAP_SIGS = 3
    private const val CAP_SLOTS = 16
    private const val CAP_BODY_BYTES = 262_144
    private val HEX_DIGITS = Regex("^[0-9a-f]*$")
    /** `rp3` is `.com`'s own factor grant (§32.2); verifiers only bound its shape. */
    private val RP3 = Regex("^rp3\\.[0-9a-z.]{1,256}$")

    /** A §26.5 refusal; [got] names the version received for `unsupported-version`; [at] the entry index of a chain walk. */
    class Refusal(val code: String, val got: String? = null, val at: Int? = null) : Exception(code)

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
    private fun arr(o: JsonElement?, k: String): List<JsonObject> = (o.asObj()?.get(k) as? JsonArray)?.mapNotNull { it.asObj() } ?: emptyList()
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
    private fun same(a: JsonElement?, b: JsonElement?): Boolean = canonicalJson(a ?: JsonNull) == canonicalJson(b ?: JsonNull)
    private fun with(o: JsonObject, changes: Map<String, JsonElement>): JsonObject = JsonObject(o + changes)
    private fun without(o: JsonObject, key: String): JsonObject = JsonObject(o - key)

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
    /** §32.2: the recovery-replace hop without its `rp3`. */
    fun proposalHash(hop: JsonObject): String = lpTagHash(
        TAG_RECOVERY_PROPOSAL,
        canonBytes(JsonObject(mapOf("body" to (hop["body"] ?: JsonNull), "records" to (hop["records"] ?: JsonNull), "sigs" to (hop["sigs"] ?: JsonNull)))),
    )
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
    private fun verifySig(keys: JsonElement?, purpose: String, payload: ByteArray, sg: JsonElement): String =
        verifyCredentialSignature(s(keys, "edPub"), s(keys, "mldsaPub"), purpose, payload, sg)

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
     * §28.4 "Sensitive" (R2): an op name takes the §29.5 table's column F and com rows ([CommandV1.isSensitive]); a permission is
     * sensitive when it is `admin`, `order:lifecycle`, `order:debug` or any `restore-to`.
     */
    fun isSensitive(p: String): Boolean {
        if (p in CommandV1.OPS) return CommandV1.isSensitive(p, JsonObject(emptyMap()))
        return parsePermission(p)?.first in setOf("admin", "order:lifecycle", "order:debug", "restore-to")
    }
    private fun perms(c: JsonElement): List<String> = (c.asObj()?.get("permissions") as? JsonArray)?.mapNotNull { it.str() } ?: emptyList()
    private fun active(c: JsonElement, now: Long): Boolean = c.asObj()?.get("expiresAt").safeInt()?.let { now <= it } ?: true
    /** The entry for [id] if it is unexpired at [now] (§28.1 R2): the hop's `issuedAt` for historical validation. */
    fun credentialIn(body: JsonObject, id: String, now: Long): JsonObject? =
        arr(body, "credentials").firstOrNull { s(it, "id") == id }?.takeIf { active(it, now) }
    fun personIn(body: JsonObject, id: String): JsonObject? = arr(body, "people").firstOrNull { s(it, "id") == id }

    // ── parsing (§28.1, §28.2) ───────────────────────────────────────────

    private fun obj(v: JsonElement?): JsonObject = v.asObj() ?: no("bad-encoding")
    private fun labelOk(l: JsonElement): Boolean = hex(l) && (l.str()?.length ?: 0) >= 56
    /** Wire text is read duplicate-member-safe (§26.8): a duplicate member is `bad-encoding`. */
    private fun textOrObj(v: JsonElement): JsonElement = v.str()?.let { StrictJson.parse(it) ?: no("bad-encoding") } ?: v

    private fun parseSignerKey(v: JsonElement?, extra: List<String> = emptyList()) {
        val o = obj(v)
        exactKeys(o, listOf("id", "edPub", "mldsaPub") + extra)
        ensure(hex(o["id"], 32) && hex(o["edPub"], 32) && hex(o["mldsaPub"], 1952))
        ensure(credentialId(unhex(s(o, "edPub")), unhex(s(o, "mldsaPub"))) == s(o, "id"))
    }
    private fun parseRecoverySet(v: JsonElement?) {
        parseSignerKey(v, listOf("escrowKemPub", "escrowKemKeyId", "escrowDigest"))
        val o = obj(v)
        ensure(hex(o["escrowKemPub"], 1216) && hex(o["escrowKemKeyId"], 32) && hex(o["escrowDigest"], 32))
        ensure(PqHex.encode(PqHybrid.pqKeyId(0x0001, unhex(s(o, "escrowKemPub")))) == s(o, "escrowKemKeyId"))
    }
    private fun parsePeople(v: JsonElement?) {
        val people = v as? JsonArray ?: no("bad-encoding")
        ensure(people.size <= CAP_PEOPLE)
        for (p in people) {
            val o = obj(p)
            exactKeys(o, listOf("id", "level"), listOf("label", "recovery"))
            ensure(hex(o["id"], 16) && o["level"].str() in LEVELS)
            o["label"]?.let { ensure(labelOk(it)) }
            o["recovery"]?.let { parseRecoverySet(it) }
        }
        ensure(sorted(people.map { s(it, "id") }))
    }
    private val dnsLabel = Regex("^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
    private fun isDnsName(d: String): Boolean {
        val labels = d.split(".")
        return d.isNotEmpty() && d.length <= 253 && labels.size >= 2 && labels.all { dnsLabel.matches(it) }
    }
    private fun parseEntries(v: JsonElement?, cap: Int): List<JsonObject> {
        val creds = v as? JsonArray ?: no("bad-encoding")
        ensure(creds.size <= cap)
        for (e in creds) {
            val m = obj(e)
            if (s(m, "kind") !in KINDS) throw Refusal("unsupported-version", gotString(m["kind"]))
            val share = s(m, "kind") == "share"
            exactKeys(m, listOf("id", "kind", "recordHash", "custody", "permissions") + (if (share) listOf("servers") else listOf("person")), listOf("label", "expiresAt"))
            if (share) {
                val sv = m["servers"] as? JsonArray ?: no("bad-encoding")
                val ids = sv.mapNotNull { it.str() }
                ensure(sv.isNotEmpty() && ids.size == sv.size && sv.all { hex(it, 32) } && sorted(ids))
            } else {
                ensure(hex(m["person"], 16))
            }
            ensure(hex(m["id"], 32) && hex(m["recordHash"], 32) && s(m, "custody") in CUSTODY)
            val ps = m["permissions"] as? JsonArray ?: no("bad-encoding")
            val names = ps.mapNotNull { it.str() }
            ensure(ps.isNotEmpty() && ps.size <= CAP_PERMISSIONS && names.size == ps.size && names.all { parsePermission(it) != null } && sorted(names))
            m["label"]?.let { ensure(labelOk(it)) }
            m["expiresAt"]?.let { ensure(it.time()) }
        }
        ensure(sorted(creds.map { s(it, "id") }))
        return creds.map { obj(it) }
    }
    /** §28.12 reserved join slots, sorted by domain. */
    private fun parseSlots(v: JsonElement?) {
        val slots = v as? JsonArray ?: no("bad-encoding")
        ensure(slots.isNotEmpty() && slots.size <= CAP_SLOTS)
        for (e in slots) {
            val m = obj(e)
            exactKeys(m, listOf("domain", "enrolKey", "expiresAt", "unlockMode", "by"), listOf("replaces"))
            ensure(isDnsName(s(m, "domain")) && m["expiresAt"].time() && s(m, "unlockMode") in listOf("approve", "lease") &&
                hex(m["by"], 32) && (m["replaces"]?.let { hex(it, 32) } ?: true))
            parseSignerKey(m["enrolKey"])
        }
        ensure(sorted(slots.map { s(it, "domain") }))
    }

    private fun parseBody(b: JsonElement?, gym: Boolean) {
        val o = obj(b)
        if (o["v"].safeInt() != 1L || o["v"].str() != null) throw Refusal("unsupported-version", gotString(o["v"]))
        if (s(o, "transition") !in TRANSITIONS) throw Refusal("unsupported-version", gotString(o["transition"]))
        exactKeys(o, listOf("v", "accountId", "version", "prevHash", "transition", "issuedAt", "umkEpoch", "umkProofKey", "accountBackupRecipient",
            "people", "recoveryDelaySec", "servers", "credentials"), listOf("policy", "slots"))
        ensure(hex(o["accountId"], 16) && o["version"].pos() && hex(o["prevHash"], 32) && o["issuedAt"].time() && o["umkEpoch"].pos())
        parseSignerKey(o["umkProofKey"])
        val r = obj(o["accountBackupRecipient"])
        exactKeys(r, listOf("keyId", "xwingPub"))
        ensure(hex(r["keyId"], 32) && hex(r["xwingPub"], 1216))
        ensure(PqHex.encode(PqHybrid.pqKeyId(0x0001, unhex(s(r, "xwingPub")))) == s(r, "keyId"))
        ensure(if (gym) o["recoveryDelaySec"].pos() else o["recoveryDelaySec"].safeInt() == RECOVERY_DELAY_SEC)
        parsePeople(o["people"])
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
        parseEntries(o["credentials"], CAP_CREDENTIALS)
        o["slots"]?.let { parseSlots(it) }
        ensure(canonBytes(o).size <= CAP_BODY_BYTES)
        o["policy"]?.let { p ->
            val pm = obj(p)
            exactKeys(pm, listOf("minCustody"))
            for ((k, v) in obj(pm["minCustody"])) ensure(parsePermission(k) != null && v.str() in CUSTODY)
        }
    }
    private fun parseDelta(b: JsonElement?) {
        val o = obj(b)
        if (o["v"].safeInt() != 1L || o["v"].str() != null) throw Refusal("unsupported-version", gotString(o["v"]))
        if (s(o, "transition") != "recovery-replace") throw Refusal("unsupported-version", gotString(o["transition"]))
        exactKeys(o, listOf("v", "accountId", "transition", "issuedAt", "baseVersion", "baseHash", "person", "add", "remove"), listOf("recovery"))
        ensure(hex(o["accountId"], 16) && o["issuedAt"].time() && o["baseVersion"].pos() && hex(o["baseHash"], 32) && hex(o["person"], 16))
        val add = parseEntries(o["add"], CAP_RECORDS)
        for (a in add) if (s(a, "kind") == "share" || s(a, "person") != s(o, "person")) no("bad-encoding")
        val rm = o["remove"] as? JsonArray ?: no("bad-encoding")
        ensure(rm.size <= CAP_CREDENTIALS && rm.all { hex(it, 32) } && sorted(rm.mapNotNull { it.str() }))
        o["recovery"]?.let { parseRecoverySet(it) }
        ensure(!(add.isEmpty() && rm.isEmpty() && o["recovery"] == null))
        ensure(canonBytes(o).size <= CAP_BODY_BYTES)
    }
    private fun parseSig(v: JsonElement) {
        val o = obj(v)
        val role = s(o, "role")
        ensure(role in ROLES)
        when (role) {
            "credential" -> {
                exactKeys(o, listOf("role", "cred"), listOf("ed", "mldsa"))
                ensure(hex(o["cred"], 32))
            }
            "recovery-authority", "recovery-authority-new" -> {
                exactKeys(o, listOf("role", "person"), listOf("ed", "mldsa"))
                ensure(hex(o["person"], 16))
            }
            else -> exactKeys(o, listOf("role"), listOf("ed", "mldsa"))
        }
        for (k in listOf("ed", "mldsa")) o[k]?.let { ensure(HEX_DIGITS.matches(it.str() ?: "x")) }
    }
    /** Signatures sort by role\0(cred|person). */
    private fun sigKey(sg: JsonElement): String {
        val o = sg.asObj()
        return s(o, "role") + "\u0000" + (o?.get("cred").str() ?: o?.get("person").str() ?: "")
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
    private fun parseSigsAndRecords(o: JsonObject) {
        val sigs = o["sigs"] as? JsonArray ?: no("bad-encoding")
        val records = o["records"] as? JsonArray ?: no("bad-encoding")
        ensure(sigs.size <= CAP_SIGS && records.size <= CAP_RECORDS)
        sigs.forEach(::parseSig)
        ensure(sorted(sigs.map(::sigKey)))
        records.forEach(::parseRecord)
        ensure(sorted(records.map(::recordId)))
    }
    /** A full-state hop (§28.2); a `recovery-replace` delta is never a chain hop (`auth-state-chain`). */
    private fun parseHopValue(h: JsonElement, gym: Boolean): JsonObject {
        val o = obj(textOrObj(h))
        val b = o["body"].asObj()
        if (b != null && b["v"].safeInt() == 1L && b["v"].str() == null && b["transition"].str() == "recovery-replace") no("auth-state-chain")
        parseBody(o["body"], gym)
        exactKeys(o, listOf("body", "sigs", "records"), listOf("rp3"))
        o["rp3"]?.let { ensure(s(o["body"], "transition") == "recovery-retire" && RP3.matches(it.str() ?: "")) }
        parseSigsAndRecords(o)
        return o
    }
    private fun parseProposalValue(h: JsonElement): JsonObject {
        val o = obj(textOrObj(h))
        parseDelta(o["body"])
        exactKeys(o, listOf("body", "sigs", "records"), listOf("rp3"))
        o["rp3"]?.let { ensure(RP3.matches(it.str() ?: "")) }
        parseSigsAndRecords(o)
        return o
    }
    private fun sigKeyOk(ed: String, ml: String): Boolean =
        ml.length == 3904 && try { PqHybrid.parseHybridSigPublicKey(unhex(ed) + unhex(ml)); true } catch (_: PqHybridException) { false }
    private fun requireHalves(sg: JsonElement) { if (s(sg, "ed").isEmpty() || s(sg, "mldsa").isEmpty()) no("signature-missing") }
    private fun recordKeysOk(r: JsonObject) {
        if (!sigKeyOk(s(r, "edPub"), s(r, "mldsaPub"))) no("bad-public-key")
        try {
            PqHybrid.parseHybridSealPublicKey(unhex(s(r, "kemUnlockPub")))
            if (r["kemBackupPub"] != null) PqHybrid.parseHybridSealPublicKey(unhex(s(r, "kemBackupPub")))
        } catch (_: PqHybridException) {
            no("bad-public-key")
        }
        if (r["kemBackupPub"] != null && s(r, "kemBackupPub") == s(r, "kemUnlockPub")) no("bad-public-key")
    }
    private fun recoverySetKeysOk(set: JsonElement) {
        if (!sigKeyOk(s(set, "edPub"), s(set, "mldsaPub"))) no("bad-public-key")
        try { PqHybrid.parseHybridSealPublicKey(unhex(s(set, "escrowKemPub"))) } catch (_: PqHybridException) { no("bad-public-key") }
    }
    /** §26.8 deterministic delivery: exactly the records the entries name that no entry of [prevCreds] names. */
    private fun resolveRecords(
        entries: List<JsonObject>, prevCreds: List<JsonObject>, carried: List<JsonObject>, store: Map<String, JsonObject>,
    ): Pair<Map<String, JsonObject>, Map<String, JsonObject>> {
        val fresh = carried.associateBy { recordId(it) }
        val known = prevCreds.map { s(it, "recordHash") }.toSet()
        val used = HashSet<String>()
        val merged = LinkedHashMap<String, JsonObject>()
        for (c in entries) {
            val rh = s(c, "recordHash")
            val rec = if (rh in known) {
                store[rh]?.also { ensure(recordId(it) == s(c, "id")) } ?: no("bad-encoding")
            } else {
                val r = fresh[s(c, "id")] ?: no("bad-encoding")
                ensure(recordHash(r) == rh)
                used.add(s(c, "id"))
                r
            }
            ensure(s(rec, "kind") == s(c, "kind") && s(rec, "custody") == s(c, "custody"))
            merged[rh] = rec
        }
        ensure(used.size == fresh.size)
        return merged to fresh
    }

    // ── verifying a hop (§28.3) ──────────────────────────────────────────

    /** [verifyHop] of a hop's wire text, read duplicate-member-safe (§26.8): a duplicate member is `bad-encoding`. */
    fun verifyHopText(prev: State?, text: String, records: Map<String, JsonObject>? = null, now: Long, gym: Boolean = false): State =
        verifyHop(prev, JsonPrimitive(text), records, now, gym)

    /** Verifies [hopJson] after [prev] (null for a genesis) in the order of §28.3; throws the first failing check's [Refusal]. */
    fun verifyHop(prev: State?, hopJson: JsonElement, records: Map<String, JsonObject>? = null, now: Long, gym: Boolean = false): State {
        val hop = parseHopValue(hopJson, gym)
        val store = records ?: prev?.records ?: emptyMap()
        val body = obj(hop["body"])
        val (merged, fresh) = resolveRecords(arr(body, "credentials"), arr(prev?.body, "credentials"), arr(hop, "records"), store)
        if (!sigKeyOk(s(body["umkProofKey"], "edPub"), s(body["umkProofKey"], "mldsaPub")) ||
            !arr(body, "servers").all { sigKeyOk(s(it, "stkEd"), s(it, "stkMldsa")) } ||
            !arr(body, "slots").all { sigKeyOk(s(it["enrolKey"], "edPub"), s(it["enrolKey"], "mldsaPub")) }
        ) {
            no("bad-public-key")
        }
        for (p in arr(body, "people")) p["recovery"]?.let { recoverySetKeysOk(it) }
        try { PqHybrid.parseHybridSealPublicKey(unhex(s(body["accountBackupRecipient"], "xwingPub"))) } catch (_: PqHybridException) { no("bad-public-key") }
        for (r in fresh.values) recordKeysOk(r)

        val transition = s(body, "transition")
        if (prev == null) {
            if (transition != "genesis" || n(body, "version") != 1L || s(body, "prevHash") != ZERO_HASH) no("auth-state-chain")
        } else if (transition == "genesis" || s(body, "accountId") != s(prev.body, "accountId") || n(body, "version") != n(prev.body, "version") + 1 ||
            s(body, "prevHash") != prev.stateHash || n(body, "issuedAt") <= n(prev.body, "issuedAt")
        ) {
            no("auth-state-chain")
        }
        if (n(body, "issuedAt") > now + SKEW_MS) no("not-yet-valid")
        val sigs = arr(hop, "sigs")
        if (prev != null && transition == "server-join") {
            checkServerJoin(prev, body, sigs)
            checkKindsAndPeople(body)
            checkInvariants(body)
            return State(body, stateHash(body), merged)
        }
        checkSigners(prev, body, sigs, merged)
        checkScope(prev?.body, body, sigs)
        checkInvariants(body)
        return State(body, stateHash(body), merged)
    }

    /** The recovery set of the person [credId] belongs to, in [body] (for a change: [credId]'s person from [prevBody]). */
    private fun recoverySetOfSigner(body: JsonObject, credId: String, at: Long, prevBody: JsonObject? = null): JsonElement? {
        val person = credentialIn(prevBody ?: body, credId, at)?.get("person").str() ?: return null
        return personIn(body, person)?.get("recovery")
    }

    /** The exact signature set of each full-state transition (§28.3 R2), checked and verified. */
    /**
     * §28.3 self-removal: [next] is [prev] with exactly [credId] removed and nothing else changed (beyond version,
     * prevHash, transition and issuedAt).
     */
    fun isSelfRemoval(prev: JsonObject, next: JsonObject, credId: String): Boolean {
        val creds = arr(prev, "credentials")
        if (creds.none { s(it, "id") == credId }) return false
        fun strip(x: JsonObject) = with(
            x, mapOf("version" to JsonPrimitive(0), "prevHash" to JsonPrimitive(""), "transition" to JsonPrimitive(""), "issuedAt" to JsonPrimitive(0)),
        )
        return same(strip(with(prev, mapOf("credentials" to JsonArray(creds.filter { s(it, "id") != credId })))), strip(next))
    }

    private fun checkSigners(prev: State?, body: JsonObject, sigs: List<JsonObject>, merged: Map<String, JsonObject>) {
        val payload = canonBytes(body)
        val transition = s(body, "transition")
        val genesis = transition == "genesis"
        val keyState = if (genesis) body else prev?.body ?: JsonObject(emptyMap())
        val keyRecords: Map<String, JsonObject> = if (genesis) merged else prev?.records ?: emptyMap()
        val have = sigs.map { s(it, "role") }.sorted()
        fun only(vararg want: String) = want.sorted() == have
        val credSig = sigs.firstOrNull { s(it, "role") == "credential" }
        val issuedAt = n(body, "issuedAt")
        when (transition) {
            // The founder's person may start without recovery factors [P48]: then only its credential signs.
            "genesis" -> {
                val set = credSig?.let { recoverySetOfSigner(body, s(it, "cred"), issuedAt) }
                val ok = if (set != null) only("credential", "recovery-authority") else only("credential")
                if (!ok) no("auth-state-signers")
            }
            "change" -> {
                val prevSet = credSig?.let { recoverySetOfSigner(prev?.body ?: JsonObject(emptyMap()), s(it, "cred"), issuedAt) }
                val newSet = credSig?.let { recoverySetOfSigner(body, s(it, "cred"), issuedAt, prev?.body) }
                val setting = newSet != null && !same(prevSet, newSet)
                val ok = if (setting) only("credential", "recovery-authority-new") else only("credential")
                if (!ok) no("auth-state-signers")
            }
            "umk-rotate" -> if (!only("credential", "umk-proof", "umk-proof-new")) no("auth-state-signers")
            "recovery-retire" -> if (!only("recovery-authority", "umk-proof")) no("auth-state-signers")
            else -> no("auth-state-chain")
        }
        var signerEntry: JsonObject? = null
        for (sg in sigs) {
            requireHalves(sg)
            val keys: JsonElement? = when (s(sg, "role")) {
                "credential" -> {
                    // §28.11 historical validation: unexpired at the hop's own issuedAt.
                    signerEntry = credentialIn(keyState, s(sg, "cred"), issuedAt)
                    signerEntry?.let { keyRecords[s(it, "recordHash")] } ?: no("signer-unknown")
                }
                "recovery-authority" -> {
                    val p = personIn(keyState, s(sg, "person"))
                    if (p == null || s(p, "level") != "admin") no("auth-state-signers")
                    p["recovery"] ?: no(if (transition == "recovery-retire") "recovery-retired" else "auth-state-signers")
                }
                "recovery-authority-new" -> personIn(body, s(sg, "person"))?.get("recovery") ?: no("auth-state-signers")
                "umk-proof" -> prev?.body?.get("umkProofKey")
                else -> body["umkProofKey"]
            }
            val r = verifySig(keys, TAG_AUTH_STATE, payload, sg)
            if (r != "ok") no(r)
        }
        // §28.3 self-removal: a credential without `admin` may sign only the change that removes itself.
        signerEntry?.let {
            if ("admin" !in perms(it) && !(transition == "change" && isSelfRemoval(prev?.body ?: JsonObject(emptyMap()), body, s(it, "id")))) {
                no("auth-state-signers")
            }
        }
        // The person rules: genesis and a factor-setting change bind the authority to the credential signer's person.
        val raSig = sigs.firstOrNull { s(it, "role") == "recovery-authority" || s(it, "role") == "recovery-authority-new" }
        if (raSig != null && (genesis || transition == "change")) {
            val e = signerEntry
            if (e == null || raSig == null || raSig["person"].str() != e["person"].str()) no("auth-state-signers")
        }
    }

    /** The bytes a `server-join` signer signs (§28.12): [role] is `slot` or `server`. */
    fun serverJoinMessage(role: String, accountId: String, joinStateHash: String): ByteArray =
        "$TAG_SERVER_JOIN|$role|$accountId|$joinStateHash".toByteArray(Charsets.UTF_8)

    /** §28.12: the state a `server-join` makes from [prev], computed the same by every verifier. */
    fun applyServerJoin(prev: JsonObject, entry: JsonObject, issuedAt: Long): JsonObject {
        val domain = s(entry, "domain")
        val slot = arr(prev, "slots").firstOrNull { s(it, "domain") == domain } ?: no("slot-unavailable")
        val gone = slot["replaces"].str()
        val servers = (arr(prev, "servers").filter { s(it, "domain") != domain && s(it, "serverId") != gone } + entry).sortedBy { s(it, "serverId") }
        val lease = if (s(entry, "unlockMode") == "lease") "lease:${s(entry, "serverId")}" else null
        val credentials = arr(prev, "credentials").mapNotNull { c ->
            var permissions = perms(c).filter { gone == null || parsePermission(it)?.second != gone }
            if (lease != null && s(c, "id") == s(slot, "by") && lease !in permissions) permissions = (permissions + lease).sorted()
            val shared = (c["servers"] as? JsonArray)?.filter { gone == null || it.str() != gone }
            if (permissions.isEmpty() || shared?.isEmpty() == true) return@mapNotNull null
            val next = with(c, mapOf("permissions" to JsonArray(permissions.map { JsonPrimitive(it) })))
            if (shared != null) with(next, mapOf("servers" to JsonArray(shared))) else next
        }
        val slots = arr(prev, "slots").filter { s(it, "domain") != domain }
        val body = with(prev, mapOf(
            "version" to JsonPrimitive(n(prev, "version") + 1), "prevHash" to JsonPrimitive(stateHash(prev)),
            "transition" to JsonPrimitive("server-join"), "issuedAt" to JsonPrimitive(issuedAt),
            "servers" to JsonArray(servers), "credentials" to JsonArray(credentials),
        ))
        return if (slots.isEmpty()) without(body, "slots") else with(body, mapOf("slots" to JsonArray(slots)))
    }

    /** §28.12: exactly one slot filled, unexpired, its reserver still `admin`; signed by the slot key and the new STK. */
    private fun checkServerJoin(prev: State, body: JsonObject, sigs: List<JsonObject>) {
        val left = arr(body, "slots").map { s(it, "domain") }.toSet()
        val filled = arr(prev.body, "slots").filter { s(it, "domain") !in left }
        if (filled.size != 1) no("slot-unavailable")
        val slot = filled[0]
        val issued = n(body, "issuedAt")
        if (issued > n(slot, "expiresAt")) no("expired")
        if (credentialIn(prev.body, s(slot, "by"), issued)?.let { "admin" in perms(it) } != true) no("permission-denied")
        val domain = s(slot, "domain")
        val entry = arr(body, "servers").firstOrNull { s(it, "domain") == domain } ?: no("auth-state-scope")
        val held = arr(prev.body, "servers").firstOrNull { s(it, "domain") == domain }
        val roles = sigs.map { s(it, "role") }
        if (roles.size != 2 || "join-slot" !in roles || "server" !in roles) no("auth-state-signers")
        val hash = stateHash(body)
        val stk = JsonObject(mapOf("edPub" to JsonPrimitive(s(entry, "stkEd")), "mldsaPub" to JsonPrimitive(s(entry, "stkMldsa"))))
        for (sg in sigs) {
            requireHalves(sg)
            val server = s(sg, "role") == "server"
            val r = verifySig(if (server) stk else slot["enrolKey"], TAG_SERVER_JOIN,
                serverJoinMessage(if (server) "server" else "slot", s(body, "accountId"), hash), sg)
            if (r != "ok") no(r)
        }
        if (held?.get("serverId").str() != slot["replaces"].str() || s(entry, "unlockMode") != s(slot, "unlockMode") ||
            arr(prev.body, "servers").any { s(it, "serverId") == s(entry, "serverId") && s(it, "domain") != domain }
        ) {
            no("auth-state-scope")
        }
        if (!same(applyServerJoin(prev.body, entry, issued), body)) no("auth-state-scope")
    }

    /** §28.12: the slots a `change` adds or alters. */
    private fun checkNewSlots(prev: JsonObject, next: JsonObject, signer: String) {
        val issued = n(next, "issuedAt")
        for (slot in arr(next, "slots")) {
            val domain = s(slot, "domain")
            val before = arr(prev, "slots").firstOrNull { s(it, "domain") == domain }
            if (before != null && same(before, slot)) continue
            val held = arr(next, "servers").firstOrNull { s(it, "domain") == domain }
            if (s(slot, "by") != signer || held?.get("serverId").str() != slot["replaces"].str() || n(slot, "expiresAt") <= issued ||
                n(slot, "expiresAt") > issued + JOIN_SLOT_MAX_MS + SKEW_MS
            ) {
                no("auth-state-scope")
            }
        }
    }

    /**
     * §28.13: what a `change` may do to the server list. A server enters it only by a `server-join`, so a `change` adds
     * none and alters no key of one; it may drop a server and switch its `unlockMode`: to `approve` (no credential keeps
     * `lease:<serverId>`), or to `lease` (only the signer's own credential gains it).
     */
    private fun checkServersChange(prev: JsonObject, next: JsonObject, signer: String) {
        val held = arr(prev, "servers").associateBy { s(it, "serverId") }
        fun leaseHolders(b: JsonObject, id: String) =
            arr(b, "credentials").filter { "lease:$id" in perms(it) }.map { s(it, "id") }.toSet()
        for (server in arr(next, "servers")) {
            val id = s(server, "serverId")
            val old = held[id]
            if (old == null || !same(without(old, "unlockMode"), without(server, "unlockMode"))) no("auth-state-scope")
            if (s(old, "unlockMode") == s(server, "unlockMode")) continue
            if (s(server, "unlockMode") == "approve") {
                if (leaseHolders(next, id).isNotEmpty()) no("auth-state-scope")
            } else if (leaseHolders(next, id).any { it != signer && it !in leaseHolders(prev, id) }) {
                no("auth-state-scope")
            }
        }
    }

    /** §28.4 kind limits, the people rules of §28.1 and `servers` references; shared by every full state. */
    private fun checkKindsAndPeople(b: JsonObject) {
        val ids = arr(b, "servers").map { s(it, "serverId") }.toSet()
        val people = arr(b, "people").associateBy { s(it, "id") }
        for (p in arr(b, "people")) if (p["recovery"] != null && s(p, "level") != "admin") no("auth-state-scope")
        for (c in arr(b, "credentials")) {
            val kind = s(c, "kind")
            if (kind != "share" && people[s(c, "person")] == null) no("auth-state-scope")
            val shareServers = (c["servers"] as? JsonArray)?.mapNotNull { it.str() } ?: emptyList()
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
                if (name == "admin" && (kind !in ADMIN_KINDS || s(people[s(c, "person")], "level") != "admin")) no("auth-state-scope")
                if ((name == "wallet" || name.startsWith("use:")) && (kind == "watch" || kind == "share")) no("auth-state-scope")
            }
            if (shareServers.any { it !in ids }) no("auth-state-scope")
        }
    }

    private fun checkInvariants(body: JsonObject) {
        val creds = arr(body, "credentials")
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
    }

    private fun checkScope(prev: JsonObject?, b: JsonObject, sigs: List<JsonObject>) {
        checkKindsAndPeople(b)
        val credCred = s(sigs.firstOrNull { s(it, "role") == "credential" }, "cred")
        if (prev == null) {
            if (n(b, "umkEpoch") != 1L || b["slots"] != null) no("auth-state-scope")
            // Only the founder's own person may carry a factor set at genesis.
            val founderPerson = arr(b, "credentials").firstOrNull { s(it, "id") == credCred }?.get("person").str()
            for (q in arr(b, "people")) if (q["recovery"] != null && q["id"].str() != founderPerson) no("auth-state-scope")
            return
        }
        fun keep(vararg f: String) { for (k in f) if (!same(prev[k], b[k])) no("auth-state-scope") }
        when (s(b, "transition")) {
            "change" -> {
                keep("umkEpoch", "umkProofKey", "accountBackupRecipient", "recoveryDelaySec")
                // Only the signer's own person's factors may change.
                val signerPerson = credentialIn(prev, credCred, n(b, "issuedAt"))?.get("person").str()
                val prevPeople = arr(prev, "people").associateBy { s(it, "id") }
                for (q in arr(b, "people")) {
                    if (q["id"].str() == signerPerson) continue
                    if (!same(prevPeople[s(q, "id")]?.get("recovery"), q["recovery"])) no("auth-state-scope")
                }
                checkNewSlots(prev, b, credCred)
                checkServersChange(prev, b, credCred)
            }
            "umk-rotate" -> {
                keep("servers", "slots", "policy", "recoveryDelaySec", "people")
                if (n(b, "umkEpoch") != n(prev, "umkEpoch") + 1 || s(b["umkProofKey"], "id") == s(prev["umkProofKey"], "id") ||
                    s(b["accountBackupRecipient"], "keyId") == s(prev["accountBackupRecipient"], "keyId")
                ) {
                    no("auth-state-scope")
                }
            }
            "recovery-retire" -> {
                // Exactly one person's recovery set removed, nothing else changed.
                val removed = arr(prev, "people").filter { it["recovery"] != null && personIn(b, s(it, "id"))?.get("recovery") == null }
                if (removed.size != 1) no("auth-state-scope")
                val rid = s(removed[0], "id")
                val people = arr(prev, "people").map { if (s(it, "id") == rid) without(it, "recovery") else it }
                fun strip(x: JsonObject) = with(
                    x, mapOf("version" to JsonPrimitive(0), "prevHash" to JsonPrimitive(""), "transition" to JsonPrimitive(""), "issuedAt" to JsonPrimitive(0)),
                )
                if (!same(strip(with(prev, mapOf("people" to JsonArray(people)))), strip(b))) no("auth-state-scope")
            }
            else -> no("auth-state-chain")
        }
    }

    /** Verifies a chain of full-state hops from its genesis; the result is the head. A refusal carries [Refusal.at]. */
    fun verifyChain(hops: List<JsonElement>, now: Long, gym: Boolean = false): State {
        var state: State? = null
        for ((i, h) in hops.withIndex()) {
            state = try { verifyHop(state, h, now = now, gym = gym) } catch (r: Refusal) { throw Refusal(r.code, r.got, i) }
        }
        return state ?: throw Refusal("bad-encoding", at = 0)
    }

    /** True when the hop from [prev] to [body] touches person [personId]: its entry, factor set or credentials (§32.3). */
    fun hopTouchesPerson(prev: JsonObject, body: JsonObject, personId: String): Boolean {
        if (!same(personIn(prev, personId), personIn(body, personId))) return true
        fun of(b: JsonObject) = JsonArray(arr(b, "credentials").filter { it["person"].str() == personId })
        return !same(of(prev), of(body))
    }

    // ── the recovery-replace delta (§28.3 R2, §32.2) ─────────────────────

    /** A recovery-replace delta verified against its base state: signature-valid, never usable before its effect. */
    data class Proposal(
        val hop: JsonObject,
        val proposalHash: String,
        val person: String,
        val baseVersion: Long,
        val baseHash: String,
        /** `delta.issuedAt + recoveryDelaySec·1000` (§32.3). */
        val cancelBy: Long,
    )

    private fun verifyDeltaSigs(base: JsonObject, hop: JsonObject) {
        val sigs = arr(hop, "sigs")
        val r = sigs.map { s(it, "role") }
        if (r.size != 2 || "recovery-authority" !in r || "umk-proof" !in r) no("auth-state-signers")
        val payload = canonBytes(hop["body"] ?: JsonNull)
        for (sg in sigs) {
            requireHalves(sg)
            val keys = if (s(sg, "role") == "recovery-authority") {
                if (s(sg, "person") != s(hop["body"], "person")) no("auth-state-signers")
                personIn(base, s(sg, "person"))?.get("recovery")
            } else {
                base["umkProofKey"]
            }
            val v = verifySig(keys, TAG_AUTH_STATE, payload, sg)
            if (v != "ok") no(v)
        }
    }
    private fun personView(b: JsonObject, id: String): JsonObject = JsonObject(
        mapOf("person" to (personIn(b, id) ?: JsonNull), "creds" to JsonArray(arr(b, "credentials").filter { it["person"].str() == id })),
    )
    private fun applyDelta(head: State, base: State, hop: JsonObject, issuedAt: Long): State {
        val d = obj(hop["body"])
        val pid = s(d, "person")
        // §32.3: nothing touching P was accepted while the delta waited.
        if (!same(personView(head.body, pid), personView(base.body, pid))) no("auth-state-scope")
        if (issuedAt <= n(head.body, "issuedAt")) no("auth-state-chain")
        val ofP = arr(base.body, "credentials").filter { it["person"].str() == pid }.map { s(it, "id") }.toSet()
        val remove = (d["remove"] as? JsonArray)?.mapNotNull { it.str() } ?: emptyList()
        for (id in remove) if (id !in ofP) no("auth-state-scope")
        val removed = remove.toSet()
        val kept = arr(head.body, "credentials").filter { s(it, "id") !in removed }
        val add = arr(d, "add")
        for (a in add) if (kept.any { s(it, "id") == s(a, "id") }) no("auth-state-scope")
        val credentials = (kept + add).sortedBy { s(it, "id") }
        if (credentials.size > CAP_CREDENTIALS) no("bad-encoding")
        val rec = d["recovery"]
        val people = arr(head.body, "people").map { if (s(it, "id") == pid && rec != null) with(it, mapOf("recovery" to rec)) else it }
        val body = with(
            head.body,
            mapOf(
                "version" to JsonPrimitive(n(head.body, "version") + 1), "prevHash" to JsonPrimitive(head.stateHash),
                "transition" to JsonPrimitive("recovery-replace"), "issuedAt" to JsonPrimitive(issuedAt),
                "people" to JsonArray(people), "credentials" to JsonArray(credentials),
            ),
        )
        val records = HashMap(head.records)
        for (r in arr(hop, "records")) records[recordHash(r)] = r
        val merged = LinkedHashMap<String, JsonObject>()
        for (c in credentials) merged[s(c, "recordHash")] = records[s(c, "recordHash")] ?: no("bad-encoding")
        checkKindsAndPeople(body)
        checkInvariants(body)
        return State(body, stateHash(body), merged)
    }

    /** verifyProposal of authState.ts: a recovery-replace delta against its base state; signature-valid only. */
    fun verifyProposal(base: State, hopJson: JsonElement, now: Long, @Suppress("UNUSED_PARAMETER") gym: Boolean = false): Proposal {
        val hop = parseProposalValue(hopJson)
        val d = obj(hop["body"])
        val (_, fresh) = resolveRecords(arr(d, "add"), arr(base.body, "credentials"), arr(hop, "records"), base.records)
        for (r in fresh.values) recordKeysOk(r)
        d["recovery"]?.let { recoverySetKeysOk(it) }
        if (s(d, "accountId") != s(base.body, "accountId") || n(d, "baseVersion") != n(base.body, "version") ||
            s(d, "baseHash") != base.stateHash || n(d, "issuedAt") <= n(base.body, "issuedAt")
        ) {
            no("auth-state-chain")
        }
        if (n(d, "issuedAt") > now + SKEW_MS) no("not-yet-valid")
        val p = personIn(base.body, s(d, "person"))
        if (p == null || s(p, "level") != "admin") no("auth-state-scope")
        if (p["recovery"] == null) no("recovery-retired")
        verifyDeltaSigs(base.body, hop)
        applyDelta(base, base, hop, n(d, "issuedAt"))
        return Proposal(hop, proposalHash(hop), s(d, "person"), n(d, "baseVersion"), s(d, "baseHash"), n(d, "issuedAt") + n(base.body, "recoveryDelaySec") * 1000)
    }

    /** applyRecoveryDelta of authState.ts: S' = apply(head, delta) at effect, `S'.issuedAt = cancelBy`. */
    fun applyRecoveryDelta(head: State, base: State, hopJson: JsonElement): State {
        val hop = parseProposalValue(hopJson)
        val d = obj(hop["body"])
        if (s(d, "accountId") != s(base.body, "accountId") || n(d, "baseVersion") != n(base.body, "version") || s(d, "baseHash") != base.stateHash) {
            no("auth-state-chain")
        }
        val p = personIn(base.body, s(d, "person"))
        if (p == null || s(p, "level") != "admin") no("auth-state-scope")
        if (p["recovery"] == null) no("recovery-retired")
        verifyDeltaSigs(base.body, hop)
        return applyDelta(head, base, hop, n(d, "issuedAt") + n(base.body, "recoveryDelaySec") * 1000)
    }

    /**
     * decisionFields of authState.ts: a recovery decision's fields, encoding only (P46 adds the receipt-key signature).
     * Throws `bad-encoding` / `unsupported-version`; returns the fields without `v` and `sig`.
     */
    fun decisionFields(x: JsonElement?): JsonObject {
        val o = x.asObj() ?: no("bad-encoding")
        if (o["v"].safeInt() != 1L || o["v"].str() != null) no("unsupported-version")
        exactKeys(o, listOf("v", "accountId", "proposalHash", "outcome", "baseVersion", "baseHash", "cancelBy", "decidedAt", "cancelDigest"), listOf("sig"))
        val outcome = o["outcome"].str()
        ensure(
            hex(o["accountId"], 16) && hex(o["proposalHash"], 32) && (outcome == "cancelled" || outcome == "effective") &&
                o["baseVersion"].pos() && hex(o["baseHash"], 32) && o["cancelBy"].time() && o["decidedAt"].time() &&
                (if (outcome == "effective") o["cancelDigest"].str() == "none" else hex(o["cancelDigest"], 32)),
        )
        return JsonObject(o - "v" - "sig")
    }
    private fun decisionMatches(d: JsonObject, proposalHash: String, baseVersion: Long, baseHash: String, cancelBy: Long, accountId: String): Boolean =
        s(d, "accountId") == accountId && s(d, "proposalHash") == proposalHash && d["baseVersion"].safeInt() == baseVersion &&
            s(d, "baseHash") == baseHash && d["cancelBy"].safeInt() == cancelBy

    // ── the effective head (§28.10) ──────────────────────────────────────

    enum class ChainHolder { CLIENT, COM, BOX }

    /** [head] is the only usable authority; [at] the entry that produced it; [pending] entries not taken; [stop] why. */
    class EffectiveHead(val head: State, val at: Int, val pending: Int, val stop: String?)

    /** An entry of a chain response is a full-state hop or an effect entry (§28.3 R2). */
    fun isEffectEntry(x: JsonElement): Boolean = x is JsonObject && "effect" in x && "delta" in x

    /**
     * effectiveHead of authState.ts. [verifyDecision] returns a decision's verified fields or throws a [Refusal]; without
     * it an effect entry is never effective. A refusal carries [Refusal.at].
     */
    fun effectiveHead(
        entries: List<JsonElement>, now: Long, holder: ChainHolder, gym: Boolean = false,
        verifyDecision: ((JsonElement?) -> JsonObject)? = null, waitPassed: ((String) -> Boolean)? = null,
        receiptVersion: Long? = null, onState: ((State) -> Unit)? = null,
    ): EffectiveHead {
        var state: State? = null
        var at = -1
        val states = HashMap<Long, State>()
        for ((i, e) in entries.withIndex()) {
            val next: State = try {
                if (isEffectEntry(e)) {
                    val head = state ?: no("auth-state-chain")
                    when (val r = verifyEffect(head, states, e as JsonObject, holder, verifyDecision, waitPassed)) {
                        is EffectOutcome.Stop -> return EffectiveHead(head, at, entries.size - i, r.why)
                        is EffectOutcome.Taken -> {
                            if (receiptVersion != null && n(r.state.body, "version") > receiptVersion) return EffectiveHead(head, at, entries.size - i, "receipt")
                            r.state
                        }
                    }
                } else {
                    val s = verifyHop(state, e, now = now, gym = gym)
                    if (receiptVersion != null && n(s.body, "version") > receiptVersion) return EffectiveHead(state ?: s, at, entries.size - i, "receipt")
                    s
                }
            } catch (r: Refusal) {
                throw Refusal(r.code, r.got, i)
            }
            state = next
            states[n(next.body, "version")] = next
            onState?.invoke(next)
            at = i
        }
        return EffectiveHead(state ?: throw Refusal("bad-encoding", at = 0), at, 0, null)
    }

    private sealed class EffectOutcome {
        class Taken(val state: State) : EffectOutcome()
        class Stop(val why: String) : EffectOutcome()
    }

    private fun verifyEffect(
        head: State, states: Map<Long, State>, e: JsonObject, holder: ChainHolder,
        verifyDecision: ((JsonElement?) -> JsonObject)?, waitPassed: ((String) -> Boolean)?,
    ): EffectOutcome {
        exactKeys(e, listOf("effect", "delta", "decision"))
        ensure(hex(e["effect"], 32))
        val hop = parseProposalValue(e["delta"]!!)
        if (hop["rp3"] != null) no("bad-encoding")
        val d = obj(hop["body"])
        val base = states[n(d, "baseVersion")]
        if (base == null || base.stateHash != s(d, "baseHash")) no("auth-state-chain")
        val ph = proposalHash(hop)
        val cancelBy = n(d, "issuedAt") + n(base.body, "recoveryDelaySec") * 1000
        val verify = verifyDecision ?: return EffectOutcome.Stop("decision-missing")
        val dec = verify(e["decision"])
        if (!decisionMatches(dec, ph, n(d, "baseVersion"), s(d, "baseHash"), cancelBy, s(head.body, "accountId"))) no("auth-state-chain")
        if (s(dec, "outcome") != "effective") no("equivocation")
        if (holder == ChainHolder.BOX && waitPassed?.invoke(ph) != true) return EffectOutcome.Stop("wait")
        val st = applyRecoveryDelta(head, base, hop)
        if (st.stateHash != s(e, "effect")) no("auth-state-chain")
        return EffectOutcome.Taken(st)
    }

    /** requireEffective of authState.ts. */
    fun requireEffective(effective: Pair<Long, String>, used: Pair<Long, String>): String = when {
        used.first > effective.first -> "authority-pending"
        used.first < effective.first -> "auth-state-stale"
        used.second == effective.second -> "ok"
        else -> "auth-state-fork"
    }

    // ── freshness: the receipt hook (§26.7.3) ────────────────────────────

    /** A head receipt P46 verified, with this holder's first-verify time (`trustedNow`) and elapsed clock. */
    data class VerifiedHeadReceipt(
        val accountId: String,
        val version: Long,
        val stateHash: String,
        val pending: String,
        val issuedAt: Long,
        val firstVerifiedAt: Long,
        val elapsedSinceVerifyMs: Long,
        /** §26.7.4: `false` for a receipt verified before the holder's last restart. */
        val verifiedThisBoot: Boolean? = null,
    )
    /** §26.7.3 rule 1: elapsed time since first verification + max(0, firstVerifiedAt − issuedAt). */
    fun receiptAgeMs(r: VerifiedHeadReceipt): Long = r.elapsedSinceVerifyMs + maxOf(0L, r.firstVerifiedAt - r.issuedAt)
    /** receiptFreshness of authState.ts: "fresh", "needs-fetch" or "auth-state-stale". */
    fun receiptFreshness(accountId: String, version: Long, stateHash: String, receipts: List<VerifiedHeadReceipt>): String {
        val valid = receipts.filter {
            it.accountId == accountId && it.verifiedThisBoot != false && it.issuedAt <= it.firstVerifiedAt + SKEW_MS &&
                it.elapsedSinceVerifyMs >= 0 && receiptAgeMs(it) <= RECEIPT_MAX_AGE_MS
        }
        if (valid.any { it.version > version }) return "needs-fetch"
        if (valid.any { it.version == version && it.stateHash == stateHash }) return "fresh"
        return "auth-state-stale"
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

    // ── the cancel (§32.6) ───────────────────────────────────────────────

    /** `flagship/recovery-cancel/v1|<accountId>|<proposalHash>|<cancellerPersonId>|<baseHash>|<issuedAt>`. */
    fun recoveryCancelBytes(accountId: String, proposalHash: String, canceller: String, baseHash: String, issuedAt: Long): ByteArray =
        listOf(TAG_RECOVERY_CANCEL, accountId, proposalHash, canceller, baseHash, issuedAt.toString()).joinToString("|").toByteArray(Charsets.UTF_8)

    /** A verified cancel; [retired] is the state after its retire hop when the head it follows was given. */
    class VerifiedCancel(val cancel: JsonObject, val canceller: String, val retired: State?)

    /** verifyRecoveryCancel of authState.ts. [head] is the state the retire hop follows, when known. */
    fun verifyRecoveryCancel(base: State, proposal: Proposal, cancelJson: JsonElement, head: State? = null, now: Long = MAX_SAFE, gym: Boolean = false): VerifiedCancel {
        val c = obj(textOrObj(cancelJson))
        if (c["v"].safeInt() != 1L || c["v"].str() != null) throw Refusal("unsupported-version", gotString(c["v"]))
        exactKeys(c, listOf("v", "accountId", "proposalHash", "canceller", "baseHash", "issuedAt", "sigs", "retireHop"), listOf("rp3"))
        val sigsArr = c["sigs"] as? JsonArray
        ensure(hex(c["accountId"], 16) && hex(c["proposalHash"], 32) && hex(c["canceller"], 16) && hex(c["baseHash"], 32) && c["issuedAt"].time() &&
            sigsArr != null && sigsArr.size == 2)
        c["rp3"]?.let { ensure(RP3.matches(it.str() ?: "")) }
        sigsArr!!.forEach(::parseSig)
        ensure(sorted(sigsArr.map(::sigKey)))
        val sigs = sigsArr.map { obj(it) }
        val canceller = s(c, "canceller")
        if (s(c, "accountId") != s(base.body, "accountId") || s(c, "baseHash") != base.stateHash || s(c, "baseHash") != proposal.baseHash) no("auth-state-chain")
        if (s(c, "proposalHash") != proposal.proposalHash) no("recovery-not-pending")
        val q = personIn(base.body, canceller)
        val qr = q?.get("recovery")
        if (q == null || s(q, "level") != "admin" || qr == null) no("auth-state-signers")
        if (sigs.map { s(it, "role") }.sorted() != listOf("recovery-authority", "umk-proof")) no("auth-state-signers")
        val bytes = recoveryCancelBytes(s(c, "accountId"), s(c, "proposalHash"), canceller, s(c, "baseHash"), n(c, "issuedAt"))
        for (sg in sigs) {
            requireHalves(sg)
            val ra = s(sg, "role") == "recovery-authority"
            if (ra && s(sg, "person") != canceller) no("auth-state-signers")
            val r = verifySig(if (ra) qr else base.body["umkProofKey"], TAG_RECOVERY_CANCEL, bytes, sg)
            if (r != "ok") no(r)
        }
        val retire = parseHopValue(c["retireHop"]!!, gym)
        if (s(retire["body"], "transition") != "recovery-retire") no("bad-encoding")
        val rs = arr(retire, "sigs").firstOrNull { s(it, "role") == "recovery-authority" }
        if (rs == null || s(rs, "person") != canceller) no("auth-state-signers")
        var retired: State? = null
        if (head != null) {
            val r = verifyHop(head, c["retireHop"]!!, now = now, gym = gym)
            retired = r
            if (personIn(head.body, proposal.person)?.get("recovery") == null || personIn(r.body, proposal.person)?.get("recovery") != null) no("auth-state-scope")
        }
        return VerifiedCancel(c, canceller, retired)
    }

    // ── recovery (§32.3 R2) ──────────────────────────────────────────────

    data class RecoveryRecord(
        val proposalHash: String,
        val person: String,
        val baseVersion: Long,
        val baseHash: String,
        val hop: JsonObject,
        /** `delta.issuedAt + recoveryDelaySec·1000`: one deadline from signed data at every holder. */
        val cancelBy: Long,
        /** When this holder first saw the proposal, on `trustedNow`. */
        val firstSeenAt: Long,
        /** Box: the elapsed clock (§26.7.4) at first sight; power-off time never counts. */
        val firstSeenElapsed: Long? = null,
        /** "pending", "cancelled" or "effective". */
        val state: String,
        /** The verified decision's fields. */
        val decision: JsonObject? = null,
    )

    /** Whose rule applies: `.com` judges cancels by receipt time; a box follows `.com`'s decisions and keeps its own wait. */
    enum class RecoveryHolder { COM, BOX }

    sealed class RecoveryEvent {
        /** A proposal verified with [verifyProposal]. `.com`: [grant] = P's factor grant checked; box: its elapsed clock. */
        data class Proposal(val proposal: AuthState.Proposal, val grant: Boolean = false, val elapsed: Long? = null) : RecoveryEvent()
        /** A cancel verified with [verifyRecoveryCancel]. `.com`: [grant] = Q's factor grant; box: the verified decision. */
        data class Cancel(val proposalHash: String, val issuedAt: Long, val grant: Boolean = false, val decision: JsonObject? = null) : RecoveryEvent()
        /** Any other hop from the head; [touches] = [hopTouchesPerson] for the record's person. */
        data class Hop(val touches: Boolean) : RecoveryEvent()
        /** Time passed. Box: its elapsed clock, the verified decision and whether receipts cover the effect. */
        data class Tick(val elapsed: Long? = null, val decision: JsonObject? = null, val receiptCovers: Boolean = false) : RecoveryEvent()
    }

    /** The new record; [effect]: the delta takes effect now; [retire]: the cancel committed (adopt the retire hop). */
    data class RecoveryStepResult(val record: RecoveryRecord?, val effect: Boolean = false, val retire: Boolean = false)

    /** §32.3 as a pure function. */
    fun recoveryStep(
        record: RecoveryRecord?, head: State, event: RecoveryEvent, now: Long, holder: RecoveryHolder = RecoveryHolder.BOX,
    ): RecoveryStepResult {
        val pending = record?.takeIf { it.state == "pending" }
        val delay = n(head.body, "recoveryDelaySec") * 1000
        fun conflict(d: JsonObject?): Boolean {
            val r = record ?: return false
            val rd = r.decision ?: return false
            return d != null && s(d, "proposalHash") == r.proposalHash && !same(d, rd)
        }
        return when (event) {
            is RecoveryEvent.Proposal -> {
                val p = event.proposal
                if (pending != null) return if (pending.proposalHash == p.proposalHash) RecoveryStepResult(pending) else no("recovery-pending")
                val person = personIn(head.body, p.person)
                if (person == null || s(person, "level") != "admin") no("auth-state-scope")
                if (person["recovery"] == null) no("recovery-retired")
                if (holder == RecoveryHolder.COM) {
                    if (p.baseVersion != n(head.body, "version") || p.baseHash != head.stateHash) no("auth-state-chain")
                    val t = n(p.hop["body"], "issuedAt")
                    if (t > now + SKEW_MS) no("not-yet-valid")
                    if (now - t > SKEW_MS) no("expired")
                    if (!event.grant) no("factors-required")
                } else if (p.baseVersion > n(head.body, "version")) {
                    no("auth-state-chain")
                }
                RecoveryStepResult(
                    RecoveryRecord(
                        p.proposalHash, p.person, p.baseVersion, p.baseHash, p.hop, p.cancelBy, now,
                        if (holder == RecoveryHolder.BOX) event.elapsed else null, "pending",
                    ),
                )
            }
            is RecoveryEvent.Cancel -> {
                if (conflict(event.decision)) no("equivocation")
                if (record == null || record.proposalHash != event.proposalHash || record.state == "cancelled") no("recovery-not-pending")
                if (record.state == "effective") no("recovery-effective")
                if (holder == RecoveryHolder.COM) {
                    if (now > record.cancelBy) no("recovery-late")
                    if (event.issuedAt >= record.cancelBy) no("recovery-effective")
                    if (!event.grant) no("factors-required")
                    return RecoveryStepResult(record.copy(state = "cancelled"), retire = true)
                }
                if (event.issuedAt >= record.cancelBy) no("recovery-effective")
                val d = event.decision
                if (d == null || s(d, "proposalHash") != record.proposalHash || s(d, "outcome") != "cancelled") return RecoveryStepResult(record)
                RecoveryStepResult(record.copy(state = "cancelled", decision = d), retire = true)
            }
            is RecoveryEvent.Hop -> {
                if (pending != null && event.touches) no("recovery-pending")
                RecoveryStepResult(record)
            }
            is RecoveryEvent.Tick -> {
                if (conflict(event.decision)) no("equivocation")
                if (pending == null) return RecoveryStepResult(record)
                if (holder == RecoveryHolder.COM) {
                    return if (now > pending.cancelBy) RecoveryStepResult(pending.copy(state = "effective"), effect = true) else RecoveryStepResult(record)
                }
                val d = event.decision
                if (d == null || s(d, "proposalHash") != pending.proposalHash || s(d, "outcome") != "effective") return RecoveryStepResult(record)
                val fe = pending.firstSeenElapsed
                val el = event.elapsed
                val waited = now - pending.firstSeenAt >= delay && fe != null && el != null && el - fe >= delay
                if (!waited || !event.receiptCovers) RecoveryStepResult(pending.copy(decision = d))
                else RecoveryStepResult(pending.copy(state = "effective", decision = d), effect = true)
            }
        }
    }
}
