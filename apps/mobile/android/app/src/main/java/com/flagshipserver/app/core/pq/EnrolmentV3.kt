package com.flagshipserver.app.core.pq

import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import java.nio.ByteBuffer
import java.security.MessageDigest
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * Enrolment v3 (docs/architecture-v2/pq-suites.md §34.4-§34.5 R2, §31.5) over a QR pipe v3 channel ([QrPipeV3], channel
 * `enrol`). Port of packages/protocol/src/enrolmentV3.ts: the request, the single-use §27.4 challenge and proof
 * (transcript = the channel's T), the result D builds (a fresh receipt, one `flagship/enrol-secret/v1` seal per secret
 * the secret-by-permission matrix allows, D's signed delivery statement) and the new device's acceptance of it, plus
 * the stored form that keeps a copy bound to its authenticated result. Vectors:
 * packages/protocol/test-vectors/enrolment-v3/ (EnrolmentV3VectorsTest).
 */
class EnrolException(val code: String) : Exception("enrolment-v3: $code")

object EnrolmentV3 {
    const val TAG_ENROL_SECRET = "flagship/enrol-secret/v1"
    const val TAG_ENROL_DELIVERY = "flagship/enrol-delivery/v1"
    const val MAX_HOPS = 256
    /** §34.4 step 5 secret names, sorted. */
    val SECRET_NAMES = listOf("directory-key", "household-key", "srk", "thread-seed-root", "umk", "vault-root", "visitor-root", "wallet")
    /** §26.3.1: the purpose sub-roots, each `HKDF-Expand(HKDF-Extract(32 zero bytes, SRK), info, 32)`. */
    val SUB_ROOT_INFO = mapOf(
        "directory-key" to "flagship/directory-key/v1", "household-key" to "flagship/household-key/v2",
        "thread-seed-root" to "flagship/thread-seed-root/v1", "vault-root" to "flagship/vault-root/v1", "visitor-root" to "flagship/visitor-root/v1",
    )
    private val USE_PERMISSION = mapOf(
        "directory-key" to "use:directory", "household-key" to "use:household", "thread-seed-root" to "use:calls",
        "vault-root" to "use:vault", "visitor-root" to "use:apps", "wallet" to "wallet",
    )
    private val USE_KINDS = setOf("phone", "browser", "key-surface")

    class Request(val message: JsonObject, val record: CredentialRecord, val requested: List<String>, val label: String) {
        val credId: String get() = record.credIdHex
        val recordHash: String get() = record.recordHashHex
    }

    /**
     * What D keeps between the challenge and the result (never sent). Single use (§27.4 step 4): the first proof checked
     * against it consumes it (the KEM secrets are erased); [verified] gates [result], which runs once.
     */
    class ChallengeSecret(
        val accountId: String, val challenge: String, val credId: String,
        val ssU: ByteArray, val ctU: ByteArray, val ssB: ByteArray?, val ctB: ByteArray?,
    ) {
        var used = false
            internal set
        var verified = false
            internal set
        var resultIssued = false
            internal set
    }

    /** §31.5: the result's seals with D's delivery signature and the state they were delivered against. */
    class StoredSecrets(
        val accountId: String, val credId: String, val version: Long, val stateHash: String, val channel: String,
        val approver: String, val secrets: List<Pair<String, String>>, val delivery: JsonObject,
    ) {
        fun json(): JsonObject = JsonObject(linkedMapOf(
            "v" to JsonPrimitive(1), "accountId" to JsonPrimitive(accountId), "credId" to JsonPrimitive(credId),
            "version" to JsonPrimitive(version), "stateHash" to JsonPrimitive(stateHash), "channel" to JsonPrimitive(channel),
            "approver" to JsonPrimitive(approver),
            "secrets" to JsonArray(secrets.map { JsonObject(linkedMapOf("name" to JsonPrimitive(it.first), "seal" to JsonPrimitive(it.second))) }),
            "delivery" to delivery,
        ))
    }

    class Accepted(
        /** The effective head (§28.10); it holds this credential. */
        val state: AuthState.State,
        val permissions: List<String>,
        val secrets: Map<String, ByteArray>,
        val stored: StoredSecrets,
    )

    private fun bad(): Nothing = throw EnrolException("bad-encoding")
    private fun JsonElement?.str(): String? = (this as? JsonPrimitive)?.takeIf { it.isString }?.content
    private fun isHex(s: String?, bytes: Int? = null): Boolean =
        s != null && PqHex.isHex(s) && (bytes == null || s.length == bytes * 2)
    private fun unhex(s: String): ByteArray = PqHex.decode(s) ?: ByteArray(0)
    private fun s(k: String) = JsonPrimitive(k)

    private fun exactKeys(o: JsonObject, required: List<String>, optional: List<String> = emptyList()) {
        for (k in required) if (k !in o) bad()
        for (k in o.keys) if (k !in required && k !in optional) bad()
    }

    private fun refusedType(t: JsonElement?): Nothing = throw EnrolException(if (t.str() != null) "unsupported-version" else "bad-encoding")

    /** §34.4 step 4: the first 8 bytes of credId as four groups of four lowercase hex digits. */
    fun fingerprint(credId: String): String {
        if (!isHex(credId, 32)) bad()
        return (0 until 16 step 4).joinToString(" ") { credId.substring(it, it + 4) }
    }

    // ── step 1: the request ────────────────────────────────────────────────

    /** Validates an `enrol-request` (record by §27.1, permissions by the §28.4 grammar, sorted and unique; label 1-64 B). */
    fun parseRequest(x: JsonElement): Request {
        val o = x as? JsonObject ?: bad()
        if (o["t"].str() != "enrol-request") refusedType(o["t"])
        exactKeys(o, listOf("t", "record", "requested", "label"))
        val rec = o["record"] as? JsonObject ?: bad()
        val record = try {
            Credential.parseRecord(rec)
        } catch (e: CredentialException) {
            throw EnrolException(e.code)
        }
        val arr = o["requested"] as? JsonArray ?: bad()
        val req = arr.mapNotNull { it.str() }
        if (arr.isEmpty() || req.size != arr.size || !req.all { AuthState.parsePermission(it) != null } || !req.zipWithNext().all { (a, b) -> a < b }) bad()
        val label = o["label"].str() ?: bad()
        if (label.isEmpty() || PqHybrid.utf8(label).size > 64) bad()
        return Request(o, record, req, label)
    }

    // ── steps 2-3: challenge and proof ─────────────────────────────────────

    /** D, step 2, for the request it received. [challenge]/the eseeds are for vectors only. */
    fun challenge(
        accountId: String, record: CredentialRecord, challenge: String? = null,
        unlockEseed: ByteArray? = null, backupEseed: ByteArray? = null,
    ): Pair<JsonObject, ChallengeSecret> {
        if (!isHex(accountId, 16)) bad()
        if ((unlockEseed != null && unlockEseed.size != 64) || (backupEseed != null && backupEseed.size != 64)) bad()
        val ch = challenge ?: PqHex.encode(ByteArray(32).also(QrPipeV3.rng::nextBytes))
        val k = try {
            Credential.kemConfirmChallenge(record, unlockEseed, backupEseed)
        } catch (_: PqHybridException) {
            throw EnrolException("bad-public-key")
        }
        val m = linkedMapOf<String, JsonElement>("t" to s("enrol-challenge"), "accountId" to s(accountId), "challenge" to s(ch), "ctUnlock" to s(PqHex.encode(k.ctU)))
        k.ctB?.let { m["ctBackup"] = s(PqHex.encode(it)) }
        return JsonObject(m) to ChallengeSecret(accountId, ch, record.credIdHex, k.ssU, k.ctU, k.ssB, k.ctB)
    }

    /** S, step 3. [signer] signs the PoP; [transcript] = the channel's T (hex). */
    fun prove(
        signer: CredentialSigner, kemUnlockSeed: ByteArray, kemBackupSeed: ByteArray?,
        record: CredentialRecord, challengeMsg: JsonElement, transcript: String,
    ): JsonObject {
        val m = challengeMsg as? JsonObject ?: bad()
        if (m["t"].str() != "enrol-challenge") bad()
        val hasB = record.kemBackupPub != null
        exactKeys(m, listOf("t", "accountId", "challenge", "ctUnlock") + (if (hasB) listOf("ctBackup") else emptyList()))
        val accountId = m["accountId"].str()
        val challenge = m["challenge"].str()
        val ctU = m["ctUnlock"].str()
        val ctB = m["ctBackup"].str()
        if (!isHex(accountId, 16) || !isHex(challenge, 32) || !isHex(ctU, 1120) || (hasB && !isHex(ctB, 1120)) || !isHex(transcript, 32)) bad()
        val statement = Credential.popStatement(unhex(accountId!!), record.credId, record.recordHash, unhex(challenge!!), unhex(transcript))
        val confirm = try {
            Credential.kemConfirmRespond(kemUnlockSeed, kemBackupSeed, unhex(accountId), record.credId, unhex(challenge), record.recordHash,
                unhex(ctU!!), if (hasB) unhex(ctB!!) else null)
        } catch (_: Exception) {
            throw EnrolException("decrypt-failed")
        }
        val pop = Credential.sign(signer, Credential.TAG_ENROL_POP, PqHybrid.utf8(statement))
        return JsonObject(linkedMapOf("t" to s("enrol-proof"), "pop" to pop.json(), "kemConfirm" to s(PqHex.encode(confirm))))
    }

    /** S, step 3, with software-held seeds. */
    fun prove(secrets: SoftwareCredentialSecrets, record: CredentialRecord, challengeMsg: JsonElement, transcript: String): JsonObject =
        prove(secrets, secrets.kemUnlockSeed, secrets.kemBackupSeed, record, challengeMsg, transcript)

    /** D, after step 3: §27.4's checks against its single-use challenge ("ok" or the refusal; a second proof: "replayed"). */
    fun verifyProof(record: CredentialRecord, secret: ChallengeSecret, transcript: String, proofMsg: JsonElement): String {
        if (secret.used) return "replayed"
        secret.used = true
        try {
            val o = proofMsg as? JsonObject ?: return "bad-encoding"
            if (o["t"].str() != "enrol-proof") return if (o["t"].str() != null) "unsupported-version" else "bad-encoding"
            try {
                exactKeys(o, listOf("t", "pop", "kemConfirm"))
            } catch (e: EnrolException) {
                return e.code
            }
            if (!isHex(secret.accountId, 16) || !isHex(secret.challenge, 32) || !isHex(transcript, 32)) return "bad-encoding"
            if (record.credIdHex != secret.credId) return "enrol-mismatch"
            val kc = o["kemConfirm"].str()?.takeIf { isHex(it, 32) }?.let(::unhex) ?: ByteArray(0)
            return try {
                Credential.verifyEnrolmentProof(record, unhex(secret.accountId), unhex(secret.challenge), unhex(transcript),
                    secret.ssU, secret.ctU, secret.ssB, secret.ctB, o["pop"], kc)
                secret.verified = true
                "ok"
            } catch (e: CredentialException) {
                e.code
            }
        } finally {
            secret.ssU.fill(0)
            secret.ssB?.fill(0)
        }
    }

    // ── §26.3.1 and §34.5 ──────────────────────────────────────────────────

    private fun hmac(key: ByteArray, msg: ByteArray): ByteArray =
        Mac.getInstance("HmacSHA256").apply { init(SecretKeySpec(key, "HmacSHA256")) }.doFinal(msg)

    /** One purpose sub-root from the SRK. */
    fun deriveSubRoot(srk: ByteArray, name: String): ByteArray {
        val info = SUB_ROOT_INFO[name]
        if (srk.size != 32 || info == null) bad()
        val prk = hmac(ByteArray(32), srk)
        try {
            return hmac(prk, PqHybrid.utf8(info) + byteArrayOf(1))
        } finally {
            prk.fill(0)
        }
    }

    /** Every purpose sub-root from the SRK, by name. */
    fun deriveSubRoots(srk: ByteArray): Map<String, ByteArray> = SUB_ROOT_INFO.keys.associateWith { deriveSubRoot(srk, it) }

    /**
     * §34.5: the secrets an entry of [kind] with [permissions] receives, sorted (UMK and SRK only for an admin phone; a
     * sub-root per `use:*` and the wallet key per `wallet` on a phone, browser or key surface; nothing else).
     */
    fun secretsAllowed(kind: String, permissions: List<String>): List<String> {
        val out = ArrayList<String>()
        if (kind == "phone" && "admin" in permissions) out += listOf("umk", "srk")
        if (kind in USE_KINDS) for ((name, perm) in USE_PERMISSION) if (perm in permissions) out += name
        return out.sorted()
    }

    // ── step 5: the result ─────────────────────────────────────────────────

    private fun sealContext(accountId: String, credId: String, umkEpoch: Long, name: String): List<ByteArray> =
        listOf(unhex(accountId), unhex(credId), ByteBuffer.allocate(8).putLong(umkEpoch).array(), PqHybrid.utf8(name))

    private fun perms(entry: JsonObject): List<String> = (entry["permissions"] as? JsonArray)?.mapNotNull { it.str() } ?: emptyList()
    private fun long(e: JsonElement?): Long = (e as? JsonPrimitive)?.takeIf { !it.isString }?.content?.toLongOrNull() ?: 0L
    private fun sha256(b: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(b)
    private fun isChannel(c: String): Boolean = c == "none" || isHex(c)

    /** SHA-256(for each secret in order: lp8(name) ‖ SHA-256(seal)), hex. */
    fun secretsDigest(secrets: List<Pair<String, String>>): String {
        val all = java.io.ByteArrayOutputStream()
        for ((name, seal) in secrets) {
            val n = PqHybrid.utf8(name)
            all.write(n.size)
            all.write(n)
            all.write(sha256(unhex(seal)))
        }
        return PqHex.encode(sha256(all.toByteArray()))
    }

    /** `flagship/enrol-delivery/v1|<accountId>|<credId>|<version>|<stateHash>|<channel>|<secretsDigest>` (§34.4 step 5). */
    fun deliveryStatement(accountId: String, credId: String, version: Long, stateHash: String, channel: String, secretsDigest: String): String =
        listOf(TAG_ENROL_DELIVERY, accountId, credId, version.toString(), stateHash, channel, secretsDigest).joinToString("|")

    /**
     * D, step 5. [hops] from genesis to the new head D just published (its last hop adds the credential; the newest
     * [MAX_HOPS] are sent); [challenge] the secret whose proof verified (`enrol-mismatch` before, `replayed` after a
     * result); [freshness] D's receipt rule for that head ("fresh" needed, §26.7.5); [secrets] by name; [channel] the
     * transcript T (hex). [issuedAt] and [eseeds] are for vectors only.
     */
    fun result(
        hops: List<JsonObject>, challenge: ChallengeSecret, approver: CredentialSigner, credId: String, record: CredentialRecord,
        secrets: Map<String, ByteArray>, receipt: JsonElement, freshness: String, channel: String, issuedAt: Long? = null,
        eseeds: Map<String, ByteArray>? = null,
    ): JsonObject {
        if (!challenge.verified || challenge.credId != credId) throw EnrolException("enrol-mismatch")
        if (challenge.resultIssued) throw EnrolException("replayed")
        if (freshness != "fresh") throw EnrolException("auth-state-stale")
        if (!isChannel(channel)) bad()
        val approverId = PqHex.encode(Credential.credentialId(approver.edPub, approver.mldsaPub))
        val head = hops.lastOrNull()?.get("body") as? JsonObject ?: throw EnrolException("enrol-mismatch")
        val first = hops.first()["body"] ?: throw EnrolException("enrol-mismatch")
        val entry = (head["credentials"] as? JsonArray)?.firstOrNull { (it as? JsonObject)?.get("id").str() == credId } as? JsonObject
            ?: throw EnrolException("enrol-mismatch")
        val allowed = secretsAllowed(entry["kind"].str() ?: "", perms(entry))
        val kb = record.kemBackupPub
        if (kb == null && allowed.isNotEmpty()) throw EnrolException("enrol-mismatch")
        val accountId = head["accountId"].str() ?: ""
        val epoch = long(head["umkEpoch"])
        val at = issuedAt ?: System.currentTimeMillis()
        val sealed = allowed.map { name ->
            val pt = secrets[name]?.takeIf { it.size == 32 } ?: throw EnrolException("enrol-mismatch")
            val opts = PqHybrid.HybridSealOptions(purpose = TAG_ENROL_SECRET, senderKeyId = unhex(approverId), issuedAt = at)
            val ctx = sealContext(accountId, credId, epoch, name)
            val e = eseeds?.get(name)
            name to PqHex.encode(if (e != null) PqHybrid.hybridSealWithRandomness(kb!!, opts, ctx, pt, e) else PqHybrid.hybridSeal(kb!!, opts, ctx, pt))
        }
        val statement = deliveryStatement(accountId, credId, long(head["version"]), AuthState.stateHash(head), channel, secretsDigest(sealed))
        val sig = Credential.sign(approver, TAG_ENROL_DELIVERY, PqHybrid.utf8(statement))
        challenge.resultIssued = true
        return JsonObject(linkedMapOf(
            "t" to s("enrol-result"), "genesisHash" to s(AuthState.stateHash(first)), "hops" to JsonArray(hops.takeLast(MAX_HOPS)),
            "receipt" to receipt,
            "secrets" to JsonArray(sealed.map { JsonObject(linkedMapOf("name" to s(it.first), "seal" to s(it.second))) }),
            "delivery" to sig.json(),
        ))
    }

    /** S: the versions to fetch when the result does not start at genesis (null when it does). */
    fun missingPrefix(message: JsonElement): Pair<Long, Long>? {
        val first = ((message as? JsonObject)?.get("hops") as? JsonArray)?.firstOrNull() ?: bad()
        if (AuthState.isEffectEntry(first)) bad()
        val v = ((first as? JsonObject)?.get("body") as? JsonObject)?.get("version")?.let { long(it) } ?: bad()
        if (v < 1) bad()
        return if (v == 1L) null else 1L to v - 1
    }

    private fun secretsShape(x: JsonElement?): List<Pair<String, String>> {
        val arr = x as? JsonArray ?: bad()
        val out = arr.map { e ->
            val o = e as? JsonObject ?: bad()
            exactKeys(o, listOf("name", "seal"))
            val n = o["name"].str()?.takeIf { it in SECRET_NAMES } ?: bad()
            val sv = o["seal"].str()?.takeIf { isHex(it) } ?: bad()
            n to sv
        }
        if (!out.zipWithNext().all { (a, b) -> a.first < b.first }) bad()
        return out
    }

    private class Approver(val credId: String, val edPub: ByteArray, val mldsaPub: ByteArray)

    private fun openDelivered(
        accountId: String, credId: String, version: Long, stateHash: String, umkEpoch: Long, channel: String,
        secrets: List<Pair<String, String>>, delivery: JsonElement?, approver: Approver, kemBackupSeed: ByteArray?,
        grant: Boolean = false,
    ): Map<String, ByteArray> {
        val statement = if (grant) grantStatement(accountId, credId, version, stateHash, secretsDigest(secrets))
        else deliveryStatement(accountId, credId, version, stateHash, channel, secretsDigest(secrets))
        if ((delivery as? JsonObject)?.get("cred").str() != approver.credId) throw EnrolException("enrol-mismatch")
        try {
            Credential.verifySignature(approver.edPub, approver.mldsaPub, if (grant) TAG_GRANT_DELIVERY else TAG_ENROL_DELIVERY, PqHybrid.utf8(statement), delivery)
        } catch (_: Exception) {
            throw EnrolException("enrol-mismatch")
        }
        if (secrets.isNotEmpty() && kemBackupSeed == null) throw EnrolException("enrol-mismatch")
        val out = LinkedHashMap<String, ByteArray>()
        try {
            for ((name, seal) in secrets) {
                val r = try {
                    PqHybrid.hybridOpen(kemBackupSeed!!, TAG_ENROL_SECRET, sealContext(accountId, credId, umkEpoch, name), unhex(seal))
                } catch (_: Exception) {
                    throw EnrolException("decrypt-failed")
                }
                if (PqHex.encode(r.header.senderKeyId) != approver.credId) throw EnrolException("enrol-mismatch")
                if (r.plaintext.size != 32) bad()
                out[name] = r.plaintext
            }
        } catch (e: EnrolException) {
            out.values.forEach { it.fill(0) }
            throw e
        }
        return out
    }

    /**
     * S, after step 5 (as enrolmentV3.ts `acceptEnrolResult`): the chain (with [prefix] when the result does not start at
     * genesis), the effective head, the receipt through [verifyReceipt] (P46) making that head fresh, the credential
     * entry, the §34.5 names, D's delivery signature over these seals and [channel], then the seals.
     */
    fun acceptResult(
        message: JsonElement, credId: String, recordHash: String, requested: List<String>, channel: String, kemBackupSeed: ByteArray?, now: Long,
        verifyReceipt: (JsonElement?) -> AuthState.VerifiedHeadReceipt?, verifyDecision: ((JsonElement?) -> JsonObject)? = null,
        prefix: List<JsonElement>? = null,
    ): Accepted {
        val m = message as? JsonObject ?: bad()
        if (m["t"].str() != "enrol-result") refusedType(m["t"])
        exactKeys(m, listOf("t", "genesisHash", "hops", "receipt", "secrets", "delivery"))
        val genesis = m["genesisHash"].str()
        val hops = m["hops"] as? JsonArray
        if (!isHex(genesis, 32) || hops == null || hops.isEmpty() || hops.size > MAX_HOPS || !isChannel(channel)) bad()
        val secrets = secretsShape(m["secrets"])
        val missing = missingPrefix(m)
        if (missing != null && hops.size < MAX_HOPS) bad()
        if (missing != null && prefix.isNullOrEmpty()) throw EnrolException("auth-state-unknown")
        val entries: List<JsonElement> = if (missing != null) prefix!! + hops else hops
        val states = ArrayList<AuthState.State>()
        val eff = try {
            AuthState.effectiveHead(entries, now, AuthState.ChainHolder.CLIENT, verifyDecision = verifyDecision, onState = { states += it })
        } catch (r: AuthState.Refusal) {
            throw EnrolException(r.code)
        }
        val firstBody = (entries[0] as? JsonObject)?.get("body")
        if (firstBody == null || AuthState.stateHash(firstBody) != genesis) throw EnrolException("auth-state-chain")
        val state = eff.head
        val version = long(state.body["version"])
        val vr = verifyReceipt(m["receipt"]) ?: throw EnrolException("receipt-bad")
        when (AuthState.receiptFreshness(state.body["accountId"].str() ?: "", version, state.stateHash, listOf(vr))) {
            "fresh" -> {}
            "needs-fetch" -> throw EnrolException("auth-state-unknown")
            else -> throw EnrolException("auth-state-stale")
        }
        val entry = AuthState.credentialIn(state.body, credId, now)
        if (entry == null || entry["recordHash"].str() != recordHash) throw EnrolException("enrol-mismatch")
        val permissions = perms(entry)
        if (!permissions.all { it in requested }) throw EnrolException("enrol-mismatch")
        if (secrets.map { it.first } != secretsAllowed(entry["kind"].str() ?: "", permissions)) throw EnrolException("enrol-mismatch")
        val last = entries[eff.at]
        if (AuthState.isEffectEntry(last) || states.size < 2) throw EnrolException("enrol-mismatch")
        val signer = ((last as JsonObject)["sigs"] as? JsonArray)
            ?.firstOrNull { (it as? JsonObject)?.get("role").str() == "credential" }?.let { (it as JsonObject)["cred"].str() }
            ?: throw EnrolException("enrol-mismatch")
        val prev = states[states.size - 2]
        val rh = (prev.body["credentials"] as? JsonArray)?.firstOrNull { (it as? JsonObject)?.get("id").str() == signer }
            ?.let { (it as JsonObject)["recordHash"].str() } ?: throw EnrolException("enrol-mismatch")
        val rec = prev.records[rh] ?: throw EnrolException("enrol-mismatch")
        val approver = Approver(signer, unhex(rec["edPub"].str() ?: ""), unhex(rec["mldsaPub"].str() ?: ""))
        val accountId = state.body["accountId"].str() ?: ""
        val epoch = long(state.body["umkEpoch"])
        val delivery = m["delivery"] as? JsonObject ?: throw EnrolException("enrol-mismatch")
        val opened = openDelivered(accountId, credId, version, state.stateHash, epoch, channel, secrets, delivery, approver, kemBackupSeed)
        return Accepted(state, permissions, opened, StoredSecrets(accountId, credId, version, state.stateHash, channel, signer, secrets, delivery))
    }

    /**
     * §31.5: opens stored enrolment secrets after re-verifying their binding against what the reader trusts from its own
     * verified chain (the state at `version`: hash and epoch; the keys of the credential that signed the adding hop).
     */
    fun openStored(
        stored: JsonElement, accountId: String, credId: String, version: Long, stateHash: String, umkEpoch: Long,
        approverCredId: String, approverEdPub: ByteArray, approverMldsaPub: ByteArray, kemBackupSeed: ByteArray,
    ): Map<String, ByteArray> {
        val o = stored as? JsonObject ?: bad()
        if (long(o["v"]) != 1L) throw EnrolException("unsupported-version")
        exactKeys(o, listOf("v", "accountId", "credId", "version", "stateHash", "channel", "approver", "secrets", "delivery"))
        val secrets = secretsShape(o["secrets"])
        val ch = o["channel"].str()
        if (o["accountId"].str() != accountId || o["credId"].str() != credId || long(o["version"]) != version || o["stateHash"].str() != stateHash ||
            o["approver"].str() != approverCredId || ch == null || !isChannel(ch)
        ) {
            throw EnrolException("enrol-mismatch")
        }
        return openDelivered(accountId, credId, version, stateHash, umkEpoch, ch, secrets, o["delivery"], Approver(approverCredId, approverEdPub, approverMldsaPub), kemBackupSeed)
    }

    // ── a later delivery: widening and rotation (P28 follow-up, §33.2 step 6) ──

    const val TAG_GRANT_DELIVERY = "flagship/grant-delivery/v1"

    /** `flagship/grant-delivery/v1|<accountId>|<credId>|<version>|<stateHash>|<secretsDigest>`. */
    fun grantStatement(accountId: String, credId: String, version: Long, stateHash: String, secretsDigest: String): String =
        listOf(TAG_GRANT_DELIVERY, accountId, credId, version.toString(), stateHash, secretsDigest).joinToString("|")

    /**
     * The approver, after publishing the hop that produced [state] (as enrolmentV3.ts `grantDelivery`): seals [names]
     * (each allowed to [credId] in that state by §34.5) to the credential's backup KEM key and signs the statement.
     */
    fun grantDelivery(
        state: AuthState.State, approver: CredentialSigner, credId: String, record: CredentialRecord, names: List<String>,
        secrets: Map<String, ByteArray>, issuedAt: Long? = null, eseeds: Map<String, ByteArray>? = null,
    ): JsonObject {
        val head = state.body
        val entry = (head["credentials"] as? JsonArray)?.firstOrNull { (it as? JsonObject)?.get("id").str() == credId } as? JsonObject
        val kb = record.kemBackupPub
        if (entry == null || entry["recordHash"].str() != record.recordHashHex || kb == null) throw EnrolException("enrol-mismatch")
        val wanted = names.toSortedSet().toList()
        val allowed = secretsAllowed(entry["kind"].str() ?: "", perms(entry))
        if (wanted.isEmpty() || wanted.any { it !in allowed }) throw EnrolException("enrol-mismatch")
        val approverId = PqHex.encode(Credential.credentialId(approver.edPub, approver.mldsaPub))
        val accountId = head["accountId"].str() ?: ""
        val epoch = long(head["umkEpoch"])
        val at = issuedAt ?: System.currentTimeMillis()
        val sealed = wanted.map { name ->
            val pt = secrets[name]?.takeIf { it.size == 32 } ?: throw EnrolException("enrol-mismatch")
            val opts = PqHybrid.HybridSealOptions(purpose = TAG_ENROL_SECRET, senderKeyId = unhex(approverId), issuedAt = at)
            val ctx = sealContext(accountId, credId, epoch, name)
            val e = eseeds?.get(name)
            name to PqHex.encode(if (e != null) PqHybrid.hybridSealWithRandomness(kb, opts, ctx, pt, e) else PqHybrid.hybridSeal(kb, opts, ctx, pt))
        }
        val version = long(head["version"])
        val sig = Credential.sign(approver, TAG_GRANT_DELIVERY, PqHybrid.utf8(grantStatement(accountId, credId, version, state.stateHash, secretsDigest(sealed))))
        return JsonObject(linkedMapOf(
            "v" to JsonPrimitive(1), "t" to s("grant-delivery"), "accountId" to s(accountId), "credId" to s(credId), "version" to JsonPrimitive(version),
            "stateHash" to s(state.stateHash), "approver" to s(approverId),
            "secrets" to JsonArray(sealed.map { JsonObject(linkedMapOf("name" to s(it.first), "seal" to s(it.second))) }),
            "delivery" to sig.json(),
        ))
    }

    /**
     * The credential, fetching a delivery (as enrolmentV3.ts `acceptGrantDelivery`): `states[i]` is the verified state of
     * `entries[i]` from genesis, [head] the effective head. Returns the named version and the opened secrets.
     */
    fun acceptGrantDelivery(
        message: JsonElement, states: List<AuthState.State>, entries: List<JsonElement>, head: AuthState.State, credId: String,
        kemBackupSeed: ByteArray, now: Long,
    ): Pair<Long, Map<String, ByteArray>> {
        val m = message as? JsonObject ?: bad()
        if (m["t"].str() != "grant-delivery" || long(m["v"]) != 1L) refusedType(m["t"])
        exactKeys(m, listOf("v", "t", "accountId", "credId", "version", "stateHash", "approver", "secrets", "delivery"))
        val acct = m["accountId"].str()?.takeIf { isHex(it, 16) } ?: bad()
        val cid = m["credId"].str()?.takeIf { isHex(it, 32) } ?: bad()
        val sh = m["stateHash"].str()?.takeIf { isHex(it, 32) } ?: bad()
        val appr = m["approver"].str()?.takeIf { isHex(it, 32) } ?: bad()
        val vEl = m["version"] as? JsonPrimitive ?: bad()
        if (vEl.isString) bad()
        val v = vEl.content.toLongOrNull() ?: bad()
        val secrets = secretsShape(m["secrets"])
        if (secrets.isEmpty() || states.size != entries.size) bad()
        if (cid != credId || acct != head.body["accountId"].str() || v < 2 || v > states.size) throw EnrolException("enrol-mismatch")
        val at = states[(v - 1).toInt()]
        val before = states[(v - 2).toInt()]
        if (at.stateHash != sh || long(at.body["version"]) != v) throw EnrolException("enrol-mismatch")
        val hop = entries[(v - 1).toInt()]
        if (AuthState.isEffectEntry(hop)) throw EnrolException("enrol-mismatch")
        val signer = ((hop as? JsonObject)?.get("sigs") as? JsonArray)?.mapNotNull { it as? JsonObject }
            ?.firstOrNull { it["role"].str() == "credential" }?.get("cred").str()
        val ae = (before.body["credentials"] as? JsonArray)?.mapNotNull { it as? JsonObject }?.firstOrNull { it["id"].str() == signer }
        if (signer == null || signer != appr || ae == null || "admin" !in perms(ae)) throw EnrolException("enrol-mismatch")
        val rec = before.records[ae["recordHash"].str() ?: ""] ?: throw EnrolException("enrol-mismatch")
        val entry = (at.body["credentials"] as? JsonArray)?.mapNotNull { it as? JsonObject }?.firstOrNull { it["id"].str() == credId }
            ?: throw EnrolException("enrol-mismatch")
        val allowed = secretsAllowed(entry["kind"].str() ?: "", perms(entry))
        if (secrets.any { it.first !in allowed }) throw EnrolException("enrol-mismatch")
        val live = AuthState.credentialIn(head.body, credId, now)
        if (live == null || live["recordHash"].str() != entry["recordHash"].str()) throw EnrolException("enrol-mismatch")
        val approver = Approver(signer, unhex(rec["edPub"].str() ?: ""), unhex(rec["mldsaPub"].str() ?: ""))
        val opened = openDelivered(acct, credId, v, at.stateHash, long(at.body["umkEpoch"]), "none", secrets, m["delivery"], approver, kemBackupSeed, grant = true)
        return v to opened
    }
}
