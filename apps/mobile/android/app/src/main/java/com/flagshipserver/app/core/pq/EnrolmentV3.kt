package com.flagshipserver.app.core.pq

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import java.nio.ByteBuffer

/**
 * Enrolment v3 (docs/architecture-v2/pq-suites.md §34.4) over a QR pipe v3 channel ([QrPipeV3], channel `enrol`). Port
 * of packages/protocol/src/enrolmentV3.ts: the request, the §27.4 challenge and proof (transcript = the channel's T),
 * the result D builds and the new device's acceptance of it, with the secrets the confirmed permissions allow sealed to
 * the credential's `kemBackup` key. Vectors: packages/protocol/test-vectors/enrolment-v3/ (EnrolmentV3VectorsTest).
 */
class EnrolException(val code: String) : Exception("enrolment-v3: $code")

object EnrolmentV3 {
    const val TAG_ENROL_SUBROOTS = "flagship/enrol-subroots/v1"
    const val TAG_ENROL_UMK = "flagship/enrol-umk/v1"
    const val TAG_ENROL_WALLET = "flagship/enrol-wallet/v1"
    val SUB_ROOT_NAMES = listOf("directoryKey", "householdKey", "threadSeedRoot", "vaultRoot", "visitorRoot")

    class Request(val message: JsonObject, val record: CredentialRecord, val requested: List<String>, val label: String) {
        val credId: String get() = record.credIdHex
        val recordHash: String get() = record.recordHashHex
    }

    /** What D keeps between the challenge and the proof (never sent). */
    class ChallengeSecret(val accountId: String, val challenge: String, val ssU: ByteArray, val ssB: ByteArray?)

    data class SecretsAllowed(val subRoots: Boolean, val wallet: Boolean, val umk: Boolean)

    class Accepted(
        val state: AuthState.State,
        val permissions: List<String>,
        val subRoots: Map<String, String>?,
        val walletKey: ByteArray?,
        val umk: ByteArray?,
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
        if (!isHex(credId, 16)) bad()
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

    /** D, step 2. [challenge]/the eseeds are for vectors only. */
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
        return JsonObject(m) to ChallengeSecret(accountId, ch, k.ssU, k.ssB)
    }

    /**
     * S, step 3. [signer] signs the PoP, [checkpoint] (for `phone` and `key-surface`) the `popCheckpoint`;
     * [transcript] = the channel's T (hex).
     */
    fun prove(
        signer: CredentialSigner, checkpoint: CredentialSigner?, kemUnlockSeed: ByteArray, kemBackupSeed: ByteArray?,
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
        val proof = linkedMapOf<String, JsonElement>("t" to s("enrol-proof"), "pop" to pop.json(), "kemConfirm" to s(PqHex.encode(confirm)))
        if (record.kind in Credential.CHECKPOINT_KEY_KINDS) {
            val ck = checkpoint ?: throw EnrolException("signature-missing")
            proof["popCheckpoint"] = Credential.signWithCheckpointKey(ck, Credential.TAG_ENROL_POP, PqHybrid.utf8(statement))
        }
        return JsonObject(proof)
    }

    /** S, step 3, with software-held seeds. */
    fun prove(secrets: SoftwareCredentialSecrets, record: CredentialRecord, challengeMsg: JsonElement, transcript: String): JsonObject =
        prove(secrets, secrets.checkpoint, secrets.kemUnlockSeed, secrets.kemBackupSeed, record, challengeMsg, transcript)

    /** D, after step 3: §27.4's checks against the challenge it sent ("ok" or the refusal code). */
    fun verifyProof(record: CredentialRecord, secret: ChallengeSecret, transcript: String, proofMsg: JsonElement): String {
        val o = proofMsg as? JsonObject ?: return "bad-encoding"
        if (o["t"].str() != "enrol-proof") return if (o["t"].str() != null) "unsupported-version" else "bad-encoding"
        try {
            exactKeys(o, listOf("t", "pop", "kemConfirm"), listOf("popCheckpoint"))
        } catch (e: EnrolException) {
            return e.code
        }
        if (!isHex(secret.accountId, 16) || !isHex(secret.challenge, 32) || !isHex(transcript, 32)) return "bad-encoding"
        val kc = o["kemConfirm"].str()?.takeIf { isHex(it, 32) }?.let(::unhex) ?: ByteArray(0)
        return try {
            Credential.verifyEnrolmentProof(record, unhex(secret.accountId), unhex(secret.challenge), unhex(transcript), secret.ssU, secret.ssB,
                o["pop"], o["popCheckpoint"], kc)
            "ok"
        } catch (e: CredentialException) {
            e.code
        }
    }

    // ── step 5: the result ─────────────────────────────────────────────────

    /** Which secrets an entry of [kind] with [permissions] receives (§34.4 step 5). */
    fun secretsAllowed(kind: String, permissions: List<String>) = SecretsAllowed(
        subRoots = kind != "watch" && kind != "share",
        wallet = "wallet" in permissions,
        umk = kind == "phone" && "admin" in permissions,
    )

    private fun sealContext(accountId: String, credId: String, umkEpoch: Long): List<ByteArray> =
        listOf(unhex(accountId), unhex(credId), ByteBuffer.allocate(8).putLong(umkEpoch).array())

    private fun senderOf(approverCredId: String): ByteArray = unhex(approverCredId).copyOf(32)

    private fun perms(entry: JsonObject): List<String> = (entry["permissions"] as? JsonArray)?.mapNotNull { it.str() } ?: emptyList()
    private fun long(e: JsonElement?): Long = (e as? JsonPrimitive)?.takeIf { !it.isString }?.content?.toLongOrNull() ?: 0L

    /**
     * D, step 5. [hops] ends with the hop D just signed adding the credential; [approverCredId] is D's own credential.
     * A secret the entry allows but the caller did not pass throws. [issuedAt] and the eseeds are for vectors only.
     */
    fun result(
        hops: List<JsonObject>, checkpoint: JsonElement, approverCredId: String, credId: String, record: CredentialRecord,
        subRoots: Map<String, String>? = null, walletKey: ByteArray? = null, umk: ByteArray? = null, issuedAt: Long? = null,
        subRootsEseed: ByteArray? = null, walletEseed: ByteArray? = null, umkEseed: ByteArray? = null,
    ): JsonObject {
        val head = hops.lastOrNull()?.get("body") as? JsonObject ?: throw EnrolException("enrol-mismatch")
        val first = hops.first()["body"] ?: throw EnrolException("enrol-mismatch")
        val entry = (head["credentials"] as? JsonArray)?.firstOrNull { (it as? JsonObject)?.get("id").str() == credId } as? JsonObject
            ?: throw EnrolException("enrol-mismatch")
        val allow = secretsAllowed(entry["kind"].str() ?: "", perms(entry))
        val kb = record.kemBackupPub
        if (kb == null && (allow.subRoots || allow.wallet || allow.umk)) throw EnrolException("enrol-mismatch")
        val ctx = sealContext(head["accountId"].str() ?: "", credId, long(head["umkEpoch"]))
        val at = issuedAt ?: System.currentTimeMillis()
        fun seal(purpose: String, pt: ByteArray, eseed: ByteArray?): JsonPrimitive {
            val opts = PqHybrid.HybridSealOptions(purpose = purpose, senderKeyId = senderOf(approverCredId), issuedAt = at)
            val sealed = if (eseed != null) PqHybrid.hybridSealWithRandomness(kb!!, opts, ctx, pt, eseed) else PqHybrid.hybridSeal(kb!!, opts, ctx, pt)
            return s(PqHex.encode(sealed))
        }
        val out = linkedMapOf<String, JsonElement>(
            "t" to s("enrol-result"), "genesisHash" to s(AuthState.stateHash(first)), "hops" to JsonArray(hops), "checkpoint" to checkpoint,
        )
        if (allow.subRoots) {
            val sr = subRoots ?: throw EnrolException("enrol-mismatch")
            val obj = JsonObject(SUB_ROOT_NAMES.associateWith { n -> s(sr[n] ?: throw EnrolException("enrol-mismatch")) })
            out["subRoots"] = seal(TAG_ENROL_SUBROOTS, PqHybrid.utf8(AuthState.canonicalJson(obj)), subRootsEseed)
        }
        if (allow.wallet) out["wallet"] = seal(TAG_ENROL_WALLET, walletKey ?: throw EnrolException("enrol-mismatch"), walletEseed)
        if (allow.umk) out["umk"] = seal(TAG_ENROL_UMK, umk ?: throw EnrolException("enrol-mismatch"), umkEseed)
        return JsonObject(out)
    }

    /**
     * S, after step 5: verifies the chain from `genesisHash` (§28.3 codes), the checkpoint of the head (§28.7), that the
     * head holds this credential with its record and at most the requested permissions, that exactly the allowed secrets
     * are present and were sealed by the hop's signer (`enrol-mismatch`), then opens them (`decrypt-failed`).
     */
    fun acceptResult(message: JsonElement, credId: String, recordHash: String, requested: List<String>, kemBackupSeed: ByteArray?, now: Long): Accepted {
        val m = message as? JsonObject ?: bad()
        if (m["t"].str() != "enrol-result") refusedType(m["t"])
        exactKeys(m, listOf("t", "genesisHash", "hops", "checkpoint"), listOf("subRoots", "wallet", "umk"))
        val genesis = m["genesisHash"].str()
        val hops = m["hops"] as? JsonArray
        if (!isHex(genesis, 32) || hops == null || hops.isEmpty()) bad()
        for (k in listOf("subRoots", "wallet", "umk")) if (k in m && !isHex(m[k].str())) bad()
        var st: AuthState.State? = null
        try {
            for (h in hops) st = AuthState.verifyHop(st, h, now = now)
        } catch (r: AuthState.Refusal) {
            throw EnrolException(r.code)
        }
        val state = st ?: bad()
        val firstBody = (hops[0] as? JsonObject)?.get("body")
        if (firstBody == null || AuthState.stateHash(firstBody) != genesis) throw EnrolException("auth-state-chain")
        val cp = AuthState.verifyCheckpoint(state, m["checkpoint"]!!, now)
        if (cp != "ok") throw EnrolException(if (cp == "needs-fetch") "auth-state-unknown" else cp)
        val entry = AuthState.credentialIn(state.body, credId, now)
        if (entry == null || entry["recordHash"].str() != recordHash) throw EnrolException("enrol-mismatch")
        val permissions = perms(entry)
        if (!permissions.all { it in requested }) throw EnrolException("enrol-mismatch")
        val allow = secretsAllowed(entry["kind"].str() ?: "", permissions)
        if (("subRoots" in m) != allow.subRoots || ("wallet" in m) != allow.wallet || ("umk" in m) != allow.umk) throw EnrolException("enrol-mismatch")
        val signer = ((hops.last() as? JsonObject)?.get("sigs") as? JsonArray)
            ?.firstOrNull { (it as? JsonObject)?.get("role").str() == "credential" }?.let { (it as JsonObject)["cred"].str() }
        val ctx = sealContext(state.body["accountId"].str() ?: "", credId, long(state.body["umkEpoch"]))
        fun open(purpose: String, sealed: String): ByteArray {
            if (kemBackupSeed == null || signer == null) throw EnrolException("enrol-mismatch")
            val r = try {
                PqHybrid.hybridOpen(kemBackupSeed, purpose, ctx, unhex(sealed))
            } catch (_: Exception) {
                throw EnrolException("decrypt-failed")
            }
            if (!r.header.senderKeyId.contentEquals(senderOf(signer))) throw EnrolException("enrol-mismatch")
            return r.plaintext
        }
        var subRoots: Map<String, String>? = null
        m["subRoots"].str()?.let { sealed ->
            val text = QrPipeV3.strictUtf8(open(TAG_ENROL_SUBROOTS, sealed)) ?: bad()
            val o = try {
                Json.parseToJsonElement(text) as? JsonObject
            } catch (_: Exception) {
                null
            } ?: bad()
            exactKeys(o, SUB_ROOT_NAMES)
            subRoots = SUB_ROOT_NAMES.associateWith { n -> o[n].str()?.takeIf { isHex(it, 32) } ?: bad() }
        }
        val walletKey = m["wallet"].str()?.let { open(TAG_ENROL_WALLET, it).also { k -> if (k.size != 32) bad() } }
        val umk = m["umk"].str()?.let { open(TAG_ENROL_UMK, it).also { k -> if (k.size != 32) bad() } }
        return Accepted(state, permissions, subRoots, walletKey, umk)
    }
}
