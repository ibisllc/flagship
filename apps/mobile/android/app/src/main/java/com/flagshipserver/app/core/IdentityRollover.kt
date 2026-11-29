// Identity rollovers after an account-key change (docs/account-key-rotation.md "Other owners' servers"). Mirrors
// packages/protocol/src/identityRollover.ts byte for byte (test-vectors/identity-rollover), the webapp's
// lib/identityRollover.js and iOS IdentityRollover.swift.
//
// This account's identity on servers other people run comes from the account key: a member key on each server
// shared with it, and an id for each app it joined. A removed device still computes the old ones, so after a change
// each device moves every relationship it knows of to the key the new account key gives, signed by the old key, the
// new key and a rollover key derived for that relationship alone, which `.com` attests for a device current after
// the change. Nothing ties two moves together. "Shared with me" is sealed under the account key, so it moves first.

package com.flagshipserver.app.core

import com.google.crypto.tink.subtle.Ed25519Sign
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put

object IdentityRollover {
    const val TAG_SHARE_MEMBER_ROLLOVER = "flagship/server-share-member-rollover/v1"
    const val TAG_APP_AID_ROLLOVER = "flagship/app-aid-rollover/v1"
    const val TAG_ROLLOVER_KEY_ATTESTATION_REQUEST = "flagship/rollover-key-attestation-request/v1"
    private const val INFO_ROLLOVER_KEY = "flagship/identity-rollover-key/v1"

    private val HEX32 = Regex("^[0-9a-f]{32}$")
    private val HEX64 = Regex("^[0-9a-f]{64}$")
    private const val DNS_LABEL = "[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    private val DOMAIN = Regex("^(?=.{3,253}$)$DNS_LABEL(?:\\.$DNS_LABEL)+$")
    private val APP_REF = Regex("^[a-z0-9](?:[a-z0-9-]{0,126}[a-z0-9])?$")
    private val USERNAME_BAD = Regex("[|\\u0000-\\u001f\\u007f]")

    data class ShareMove(
        val serverDomain: String, val shareId: String, val oldMemberPubHex: String, val newMemberPubHex: String,
        val rolloverKeyPubHex: String, val issuedAt: Long,
    )

    data class AppMove(
        val accountZone: String, val appRef: String, val oldAidPubHex: String, val newAidPubHex: String,
        val rolloverKeyPubHex: String, val issuedAt: Long,
    )

    private fun keys(old: String, new: String, rk: String) {
        for (k in listOf(old, new, rk)) require(HEX64.matches(k)) { "a key must be 64 lowercase hex" }
        require(old != new) { "the new key is the old key" }
        require(rk != old && rk != new) { "the rollover key is one of the keys it moves" }
    }

    fun canonical(m: ShareMove): ByteArray {
        require(DOMAIN.matches(m.serverDomain)) { "bad serverDomain" }
        require(HEX32.matches(m.shareId)) { "shareId must be 32 lowercase hex" }
        keys(m.oldMemberPubHex, m.newMemberPubHex, m.rolloverKeyPubHex)
        require(m.issuedAt >= 0) { "bad issuedAt" }
        return listOf(TAG_SHARE_MEMBER_ROLLOVER, m.serverDomain, m.shareId, m.oldMemberPubHex, m.newMemberPubHex, m.rolloverKeyPubHex, m.issuedAt.toString())
            .joinToString("|").toByteArray(Charsets.UTF_8)
    }

    fun canonical(m: AppMove): ByteArray {
        require(DOMAIN.matches(m.accountZone)) { "bad accountZone" }
        require(APP_REF.matches(m.appRef)) { "bad appRef" }
        keys(m.oldAidPubHex, m.newAidPubHex, m.rolloverKeyPubHex)
        require(m.issuedAt >= 0) { "bad issuedAt" }
        return listOf(TAG_APP_AID_ROLLOVER, m.accountZone, m.appRef, m.oldAidPubHex, m.newAidPubHex, m.rolloverKeyPubHex, m.issuedAt.toString())
            .joinToString("|").toByteArray(Charsets.UTF_8)
    }

    fun canonicalAttestationRequest(username: String, deviceId: String, keyPubHex: String, issuedAt: Long): ByteArray {
        require(username.isNotEmpty() && !USERNAME_BAD.containsMatchIn(username)) { "bad username" }
        require(HEX32.matches(deviceId)) { "deviceId must be 32 lowercase hex" }
        require(HEX64.matches(keyPubHex)) { "keyPubHex must be 64 lowercase hex" }
        require(issuedAt >= 0) { "bad issuedAt" }
        return listOf(TAG_ROLLOVER_KEY_ATTESTATION_REQUEST, username, deviceId, keyPubHex, issuedAt.toString())
            .joinToString("|").toByteArray(Charsets.UTF_8)
    }

    private fun hk(umk: ByteArray, info: String): ByteArray {
        require(umk.size == 32) { "UMK seed must be 32 bytes" }
        // An all-zero 32-byte HMAC key is the empty salt (HMAC zero-pads short keys).
        return QrRelay.hkdfSha256(umk, ByteArray(32), info.toByteArray(Charsets.UTF_8), 32)
    }

    /** The rollover key's seed for one share, under the new account key. */
    fun shareRolloverSeed(newUmk: ByteArray, serverDomain: String, shareId: String): ByteArray {
        require(DOMAIN.matches(serverDomain) && HEX32.matches(shareId)) { "bad share" }
        return hk(newUmk, "$INFO_ROLLOVER_KEY|share|$serverDomain|$shareId")
    }

    /** The rollover key's seed for one app on one hosting account. */
    fun appRolloverSeed(newUmk: ByteArray, accountZone: String, appRef: String): ByteArray {
        require(DOMAIN.matches(accountZone) && APP_REF.matches(appRef)) { "bad app" }
        return hk(newUmk, "$INFO_ROLLOVER_KEY|app|$accountZone|$appRef")
    }

    fun pubHex(seed: ByteArray): String = HexUtil.encode(Ed25519Sign.KeyPair.newKeyPairFromSeed(seed).publicKey)

    /** The carrier a server takes: the statement, three signatures, and `.com`'s attestation as it came. */
    private fun signed(fields: JsonObject, bytes: ByteArray, old: ByteArray, new: ByteArray, rk: ByteArray, attestation: JsonObject): JsonObject =
        buildJsonObject {
            put("rollover", fields)
            put("oldSignature", HexUtil.encode(Ed25519Sign(old).sign(bytes)))
            put("newSignature", HexUtil.encode(Ed25519Sign(new).sign(bytes)))
            put("rolloverSignature", HexUtil.encode(Ed25519Sign(rk).sign(bytes)))
            put("attestation", attestation)
        }

    fun sign(m: ShareMove, oldSeed: ByteArray, newSeed: ByteArray, rolloverSeed: ByteArray, attestation: JsonObject): JsonObject {
        val fields = buildJsonObject {
            put("serverDomain", m.serverDomain); put("shareId", m.shareId); put("oldMemberPubHex", m.oldMemberPubHex)
            put("newMemberPubHex", m.newMemberPubHex); put("rolloverKeyPubHex", m.rolloverKeyPubHex); put("issuedAt", m.issuedAt)
        }
        return signed(fields, canonical(m), oldSeed, newSeed, rolloverSeed, attestation)
    }

    /**
     * The moves of a co-manager's member key that lead from [fromKey] to [toKey], each signed by its old, new and
     * rollover key; null when they don't link the two. The owner's phone seals the start-up copy again to [toKey]
     * with them (the shared server took each move only with `.com`'s word on its rollover key).
     */
    fun shareMovesLinking(serverDomain: String, shareId: String, rollovers: List<JsonObject>, fromKey: String, toKey: String): List<JsonObject>? {
        if (rollovers.isEmpty() || rollovers.size > 16) return null
        val chain = ArrayList<JsonObject>()
        var at = fromKey
        for (m in rollovers) {
            val f = m["rollover"] as? JsonObject ?: continue
            fun str(k: String) = (f[k] as? kotlinx.serialization.json.JsonPrimitive)?.content.orEmpty()
            if (str("shareId") != shareId || !str("serverDomain").equals(serverDomain, ignoreCase = true) || str("oldMemberPubHex") != at) continue
            val ok = runCatching {
                val move = ShareMove(str("serverDomain"), shareId, at, str("newMemberPubHex"), str("rolloverKeyPubHex"),
                    (f["issuedAt"] as kotlinx.serialization.json.JsonPrimitive).content.toLong())
                val bytes = canonical(move)
                for ((sigKey, pub) in listOf("oldSignature" to move.oldMemberPubHex, "newSignature" to move.newMemberPubHex, "rolloverSignature" to move.rolloverKeyPubHex)) {
                    val sig = HexUtil.decode((m[sigKey] as kotlinx.serialization.json.JsonPrimitive).content)!!
                    CheckedEd25519Verify(HexUtil.decode(pub)!!).verify(sig, bytes)
                }
                true
            }.getOrDefault(false)
            if (!ok) return null
            chain += m
            at = str("newMemberPubHex")
            if (at == toKey) return chain
        }
        return null
    }

    fun sign(m: AppMove, oldSeed: ByteArray, newSeed: ByteArray, rolloverSeed: ByteArray, attestation: JsonObject): JsonObject {
        val fields = buildJsonObject {
            put("accountZone", m.accountZone); put("appRef", m.appRef); put("oldAidPubHex", m.oldAidPubHex)
            put("newAidPubHex", m.newAidPubHex); put("rolloverKeyPubHex", m.rolloverKeyPubHex); put("issuedAt", m.issuedAt)
        }
        return signed(fields, canonical(m), oldSeed, newSeed, rolloverSeed, attestation)
    }

    // ── The run ──────────────────────────────────────────────────────────────────────────────────────────────────

    /** What the run needs from the phone and the network (the app wires the real ones; tests a fake). */
    interface Io {
        suspend fun inbox(umk: ByteArray): List<SharedEntry>
        suspend fun saveInbox(umk: ByteArray, entry: SharedEntry)
        suspend fun deleteInbox(umk: ByteArray, entryId: String)
        /** `.com`'s attestation of [keyPubHex] for this device, or null. */
        suspend fun attest(keyPubHex: String): JsonObject?
        /** POST [body] to `https://<host><path>`: the status (0 when unreachable) and the refusal code. */
        suspend fun post(host: String, path: String, body: JsonObject): Pair<Int, String?>
        /** The apps this phone joined: box name and app id. */
        fun joinedApps(): List<Pair<String, String>>
        fun dataApex(): String
        fun now(): Long
    }

    /** Which moves are done for one change (kept on the phone). */
    interface DoneStore {
        fun done(toEpoch: Long): Set<String>
        fun save(toEpoch: Long, done: Set<String>, total: Int)
    }

    data class Progress(val moved: Int, val total: Int)

    private fun tookIt(r: Pair<Int, String?>) = r.first == 200 || (r.first == 409 && r.second == "already-moved") || r.first == 410
    private fun notThisKey(r: Pair<Int, String?>) =
        (r.first == 403 && r.second == "not-this-share") || (r.first == 404 && (r.second == "not-a-member" || r.second == "not-shared"))

    private sealed interface Work { val id: String }
    private data class ShareWork(val host: String, val shareId: String) : Work { override val id = "share:$shareId" }
    private data class AppWork(val host: String, val zone: String, val appRef: String) : Work { override val id = "app:$zone|$appRef" }

    /**
     * Move every relationship this phone knows of. [retired] are the account keys the current one replaced, newest
     * first. Safe to run again: the keys are derived, so a resend is the same move.
     */
    suspend fun run(newUmk: ByteArray, retired: List<ByteArray>, toEpoch: Long, io: Io, store: DoneStore): Progress {
        if (retired.isEmpty()) return Progress(0, 0)
        val work = mutableListOf<Work>()
        val have = runCatching { io.inbox(newUmk) }.getOrDefault(emptyList()).associateBy { it.shareId }.toMutableMap()
        for (old in retired) {
            for (e in runCatching { io.inbox(old) }.getOrDefault(emptyList())) {
                if (e.shareId !in have) {
                    if (runCatching { io.saveInbox(newUmk, e) }.isFailure) continue
                    have[e.shareId] = e
                }
                e.entryId?.let { id -> runCatching { io.deleteInbox(old, id) } }
            }
        }
        for (e in have.values) {
            val host = e.serverDomain.lowercase()
            if (HEX32.matches(e.shareId) && DOMAIN.matches(host)) work += ShareWork(host, e.shareId)
        }
        for ((host, ref) in io.joinedApps()) {
            val zone = ServerKeys.appAccountZone(host, io.dataApex()) ?: continue
            if (APP_REF.matches(ref)) work += AppWork(host.lowercase(), zone, ref)
        }
        val unique = work.distinctBy { it.id }
        val done = store.done(toEpoch).toMutableSet()
        for (w in unique) {
            if (w.id in done) continue
            val newSeed = when (w) {
                is ShareWork -> ServerShare.deriveShareMemberKeySeed(newUmk, w.shareId)
                is AppWork -> ServerKeys.deriveAppAccountIdSeed(newUmk, w.zone, w.appRef)
            }
            val rkSeed = when (w) {
                is ShareWork -> shareRolloverSeed(newUmk, w.host, w.shareId)
                is AppWork -> appRolloverSeed(newUmk, w.zone, w.appRef)
            }
            try {
                val attestation = runCatching { io.attest(pubHex(rkSeed)) }.getOrNull() ?: continue
                for ((i, old) in retired.withIndex()) {
                    val oldSeed = when (w) {
                        is ShareWork -> ServerShare.deriveShareMemberKeySeed(old, w.shareId)
                        is AppWork -> ServerKeys.deriveAppAccountIdSeed(old, w.zone, w.appRef)
                    }
                    val res = try {
                        when (w) {
                            is ShareWork -> io.post(
                                w.host, "/api/shares/rollover",
                                buildJsonObject {
                                    put("rollover", sign(ShareMove(w.host, w.shareId, pubHex(oldSeed), pubHex(newSeed), pubHex(rkSeed), io.now()), oldSeed, newSeed, rkSeed, attestation))
                                },
                            )
                            is AppWork -> io.post(
                                w.host, "/api/service-access/aid-rollover",
                                buildJsonObject {
                                    put("rollover", sign(AppMove(w.zone, w.appRef, pubHex(oldSeed), pubHex(newSeed), pubHex(rkSeed), io.now()), oldSeed, newSeed, rkSeed, attestation))
                                },
                            )
                        }
                    } finally {
                        oldSeed.fill(0)
                    }
                    if (tookIt(res)) { done += w.id; break }
                    if (!notThisKey(res)) break
                    // No retired key is the one it knows: nothing of this account's is there to move.
                    if (i == retired.size - 1) done += w.id
                }
            } finally {
                newSeed.fill(0); rkSeed.fill(0)
            }
        }
        store.save(toEpoch, done, unique.size)
        return Progress(done.size, unique.size)
    }
}
