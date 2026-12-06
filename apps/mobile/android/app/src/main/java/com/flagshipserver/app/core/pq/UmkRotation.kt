package com.flagshipserver.app.core.pq

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import java.nio.ByteBuffer
import java.security.MessageDigest
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * UMK rotation (pq-suites.md §33.2-§33.4 R2, re-review finding 7; Q01 P27): an admin phone opens the delivery of a
 * rotation another holder started (derive and compare against the committed state), and reads the box journal's rules
 * for the progress and exposure it shows. Port of packages/protocol/src/umkRotation.ts; vectors
 * packages/protocol/test-vectors/umk-migration.
 */
object UmkRotation {
    const val TAG_DELIVERY = "flagship/umk-delivery/v1"
    const val TAG_ARCHIVE_REWRAP = "flagship/archive-rewrap/v1"

    class Failure(val code: String) : Exception("umk-rotation: $code")

    class Opened(val migrationId: String, val toEpoch: Long, val newUmk: ByteArray, val oldUmk: ByteArray, val newSrk: ByteArray, val oldSrk: ByteArray?) {
        fun wipe() = listOfNotNull(newUmk, oldUmk, newSrk, oldSrk).forEach { it.fill(0) }
    }

    private fun JsonElement?.str(): String? = (this as? JsonPrimitive)?.takeIf { it.isString }?.content
    private fun JsonElement?.num(): Long? = (this as? JsonPrimitive)?.takeIf { !it.isString }?.content?.toLongOrNull()
    private fun hexOk(s: String?, bytes: Int? = null) = s != null && PqHex.isHex(s) && (bytes == null || s.length == 2 * bytes)
    private fun unhex(s: String) = PqHex.decode(s) ?: ByteArray(0)
    private fun sha256(b: ByteArray) = MessageDigest.getInstance("SHA-256").digest(b)
    private fun u64be(n: Long) = ByteBuffer.allocate(8).putLong(n).array()

    internal fun derive(umk: ByteArray, info: String): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(ByteArray(32), "HmacSHA256"))
        val prk = mac.doFinal(umk)
        mac.init(SecretKeySpec(prk, "HmacSHA256"))
        return mac.doFinal(info.toByteArray() + byteArrayOf(1)).also { prk.fill(0) }
    }

    /** Derive and compare (finding 7): the UMK proof key and account backup recipient [umk] derives are what [body] names. */
    fun candidateMatches(umk: ByteArray, body: JsonObject): Boolean = runCatching {
        if (umk.size != 32) return false
        val ed = PqHybrid.ed25519PublicKey(derive(umk, "flagship/umk-proof/ed25519/v1"))
        val ml = PqHybrid.mldsa65PublicKey(derive(umk, "flagship/umk-proof/mldsa65/v1"))
        val xw = PqHybrid.xwingPublicKey(derive(umk, "flagship/disk-backup/x-wing/v1"))
        val k = body["umkProofKey"] as? JsonObject ?: return false
        val r = body["accountBackupRecipient"] as? JsonObject ?: return false
        k["id"].str() == PqHex.encode(Credential.credentialId(ed, ml)) && k["edPub"].str() == PqHex.encode(ed) && k["mldsaPub"].str() == PqHex.encode(ml) &&
            r["xwingPub"].str() == PqHex.encode(xw) && r["keyId"].str() == PqHex.encode(PqHybrid.pqKeyId(0x0001, xw))
    }.getOrDefault(false)

    /** Every other admin phone or key surface of [body], sorted: the holders a rotation delivers to. */
    fun holders(body: JsonObject, except: String?): List<String> {
        val at = body["issuedAt"].num() ?: 0L
        return (body["credentials"] as? JsonArray).orEmpty().mapNotNull { it as? JsonObject }.filter { c ->
            val perms = (c["permissions"] as? JsonArray).orEmpty().mapNotNull { it.str() }
            c["id"].str() != except && "admin" in perms && c["kind"].str() in setOf("phone", "key-surface") && (c["expiresAt"].num()?.let { it >= at } ?: true)
        }.mapNotNull { it["id"].str() }.sorted()
    }

    /** `flagship/umk-delivery/v1|accountId|credId|fromEpoch|toEpoch|migrationId|SHA-256(seal)`. */
    fun deliveryStatement(accountId: String, credId: String, fromEpoch: Long, toEpoch: Long, migrationId: String, seal: String): String =
        listOf(TAG_DELIVERY, accountId, credId, fromEpoch.toString(), toEpoch.toString(), migrationId, PqHex.encode(sha256(unhex(seal)))).joinToString("|")

    /**
     * An admin phone opens its delivery: `states[i]` is the verified state of `entries[i]` from genesis, [head] the
     * effective head (as umkRotation.ts `openUmkDelivery`). The caller wipes the keys ([Opened.wipe]).
     */
    fun openDelivery(delivery: JsonElement, states: List<AuthState.State>, entries: List<JsonElement>, head: AuthState.State, credId: String, kemBackupSeed: ByteArray, now: Long): Opened {
        val d = delivery as? JsonObject ?: throw Failure("bad-encoding")
        if (d["t"].str() != "umk-delivery" || d["v"].num() != 1L) throw Failure(if (d["t"].str() != null) "unsupported-version" else "bad-encoding")
        if (d.keys != setOf("v", "t", "accountId", "credId", "migrationId", "fromEpoch", "toEpoch", "initiator", "seal", "sig")) throw Failure("bad-encoding")
        val acct = d["accountId"].str()?.takeIf { hexOk(it, 16) } ?: throw Failure("bad-encoding")
        val cid = d["credId"].str()?.takeIf { hexOk(it, 32) } ?: throw Failure("bad-encoding")
        val mid = d["migrationId"].str()?.takeIf { hexOk(it, 16) } ?: throw Failure("bad-encoding")
        val ini = d["initiator"].str()?.takeIf { hexOk(it, 32) } ?: throw Failure("bad-encoding")
        val seal = d["seal"].str()?.takeIf { hexOk(it) } ?: throw Failure("bad-encoding")
        val from = d["fromEpoch"].num() ?: throw Failure("bad-encoding")
        val to = d["toEpoch"].num() ?: throw Failure("bad-encoding")
        if (from < 1 || to != from + 1 || d["sig"] !is JsonObject) throw Failure("bad-encoding")
        if (cid != credId || acct != head.body["accountId"].str()) throw Failure("delivery-mismatch")
        if (states.size != entries.size) throw Failure("bad-encoding")
        val i = states.indexOfFirst { it.body["transition"].str() == "umk-rotate" && it.body["umkEpoch"].num() == to }
        if (i < 1) throw Failure("auth-state-unknown")
        val hop = entries[i]
        if (AuthState.isEffectEntry(hop)) throw Failure("delivery-mismatch")
        val before = states[i - 1]
        val after = states[i]
        val signer = ((hop as? JsonObject)?.get("sigs") as? JsonArray).orEmpty().mapNotNull { it as? JsonObject }.firstOrNull { it["role"].str() == "credential" }?.get("cred").str()
        val se = (before.body["credentials"] as? JsonArray).orEmpty().mapNotNull { it as? JsonObject }.firstOrNull { it["id"].str() == signer }
        val sePerms = (se?.get("permissions") as? JsonArray).orEmpty().mapNotNull { it.str() }
        val rec = se?.get("recordHash").str()?.let { before.records[it] }
        if (signer == null || signer != ini || se == null || "admin" !in sePerms || rec == null) throw Failure("delivery-mismatch")
        val me = AuthState.credentialIn(head.body, credId, now)
        val mePerms = (me?.get("permissions") as? JsonArray).orEmpty().mapNotNull { it.str() }
        if (me == null || "admin" !in mePerms || me["kind"].str() !in setOf("phone", "key-surface")) throw Failure("not-a-holder")
        if ((d["sig"] as JsonObject)["cred"].str() != signer) throw Failure("delivery-mismatch")
        try {
            Credential.verifySignature(unhex(rec["edPub"].str() ?: ""), unhex(rec["mldsaPub"].str() ?: ""), TAG_DELIVERY,
                deliveryStatement(acct, cid, from, to, mid, seal).toByteArray(), d["sig"])
        } catch (_: Exception) {
            throw Failure("delivery-mismatch")
        }
        val opened = try {
            PqHybrid.hybridOpen(kemBackupSeed, TAG_DELIVERY, listOf(unhex(acct), unhex(cid), u64be(to), unhex(mid)), unhex(seal))
        } catch (_: Exception) {
            throw Failure("decrypt-failed")
        }
        if (PqHex.encode(opened.header.senderKeyId) != ini) throw Failure("delivery-mismatch")
        val plain = opened.plaintext
        val o = try {
            Json.parseToJsonElement(String(plain)) as? JsonObject
        } catch (_: Exception) {
            null
        } finally {
            plain.fill(0)
        } ?: throw Failure("bad-encoding")
        if (!setOf("migrationId", "newUmk", "oldUmk", "newSrk", "oldSrk").containsAll(o.keys) || o["migrationId"].str() != mid) throw Failure("bad-encoding")
        val nu = o["newUmk"].str()?.takeIf { hexOk(it, 32) } ?: throw Failure("bad-encoding")
        val ou = o["oldUmk"].str()?.takeIf { hexOk(it, 32) } ?: throw Failure("bad-encoding")
        val ns = o["newSrk"].str()?.takeIf { hexOk(it, 32) } ?: throw Failure("bad-encoding")
        val os = o["oldSrk"]?.let { e -> e.str()?.takeIf { hexOk(it, 32) } ?: throw Failure("bad-encoding") }
        val out = Opened(mid, to, unhex(nu), unhex(ou), unhex(ns), os?.let { unhex(it) })
        if (!candidateMatches(out.newUmk, after.body) || !candidateMatches(out.oldUmk, before.body)) {
            out.wipe()
            throw Failure("umk-mismatch")
        }
        return out
    }

    // ── the box journal's rules (§33.3) ──

    fun migrationPath(compromise: Boolean, reencrypt: String): List<String> = buildList {
        add("state-advanced")
        if (compromise) addAll(listOf("slot-staged", "slot-verified"))
        addAll(listOf("backup-sealed", "backup-verified", "wraps-committed"))
        if (compromise) add("old-slot-retired")
        if (compromise && reencrypt == "requested") add("reencrypt-running")
        add("done")
    }

    fun nextStep(step: String, compromise: Boolean, reencrypt: String): String {
        val path = migrationPath(compromise, reencrypt)
        val i = path.indexOf(step)
        return if (i < 0) path[0] else path[minOf(i + 1, path.size - 1)]
    }

    /** "exposed" | "rekeying" | "clear" (§33.4, O-3). */
    fun diskExposure(step: String, compromise: Boolean, reencrypt: String): String =
        if (compromise) (if (step == "done" && reencrypt == "requested") "clear" else "exposed") else if (step == "done") "clear" else "rekeying"

    fun advance(record: JsonObject, to: String, at: Long, keyslotGen: Long? = null): JsonObject {
        val step = record["step"].str() ?: throw Failure("bad-encoding")
        val comp = (record["compromise"] as? JsonPrimitive)?.content == "true"
        val re = record["reencrypt"].str() ?: throw Failure("bad-encoding")
        if (step == "done" || to != nextStep(step, comp, re)) throw Failure("migration-step")
        return JsonObject(record + mapOf("step" to JsonPrimitive(to), "updatedAt" to JsonPrimitive(at)) + (keyslotGen?.let { mapOf("keyslotGen" to JsonPrimitive(it)) } ?: emptyMap()))
    }

    fun oldMaterialDestroyable(records: List<JsonObject>): Boolean = records.all { r ->
        r["step"].str() in setOf("done", "old-slot-retired", "reencrypt-running") &&
            ((r["archives"] as? JsonObject)?.values?.all { it.str() == "rewrapped" } ?: true)
    }

    /** `flagship/archive-rewrap/v1|accountId|serverId|migrationId|archiveId|newRecipientKeyId|wrapDigest`. */
    fun archiveRewrapStatement(accountId: String, serverId: String, migrationId: String, archiveId: String, newRecipientKeyId: String, wrapDigest: String): String {
        for ((v, n) in listOf(accountId to 16, serverId to 32, migrationId to 16, archiveId to 16, newRecipientKeyId to 32, wrapDigest to 32)) {
            if (!hexOk(v, n)) throw Failure("bad-encoding")
        }
        return listOf(TAG_ARCHIVE_REWRAP, accountId, serverId, migrationId, archiveId, newRecipientKeyId, wrapDigest).joinToString("|")
    }
}
