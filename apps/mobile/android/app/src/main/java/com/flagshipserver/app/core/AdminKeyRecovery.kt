// Recovering the admin key after the device that held it is lost (docs/account-key-rotation.md "Lost the device that
// held the admin key"). Mirrors packages/protocol/src/adminRootRecovery.ts (test-vectors/admin-root-recovery) and the
// webapp's lib/adminKeyRecovery.js.
//
// The cloud-recovery passkey step yields the wrap key of the escrowed admin root; the phone asks `.com` with a fresh
// request key, keeps both sealed until the wait is over, then takes the escrowed copy, opens it and hands the root to
// the account-key change that removes the lost device. An admin device sees the request and may reject it.

package com.flagshipserver.app.core

import com.google.crypto.tink.subtle.Ed25519Sign
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import java.security.MessageDigest
import java.security.SecureRandom

object AdminKeyRecovery {
    const val TAG_REQUEST = "flagship/admin-root-recovery/v1"
    const val TAG_VETO = "flagship/admin-root-recovery-veto/v1"
    const val TAG_CANCEL = "flagship/admin-root-recovery-cancel/v1"
    const val TAG_RELEASE = "flagship/admin-root-recovery-release/v1"

    private val HEX64 = Regex("^[0-9a-f]{64}$")
    private val USERNAME_BAD = Regex("[|\\u0000-\\u001f\\u007f]")

    private fun user(u: String): String {
        require(u.isNotEmpty() && u.length <= 64 && u == u.lowercase() && !USERNAME_BAD.containsMatchIn(u)) { "bad username" }
        return u
    }

    private fun key(v: String, name: String): String {
        require(HEX64.matches(v)) { "a key must be 64 lowercase hex" }
        return v
    }

    private fun time(v: Long, name: String): String {
        require(v >= 0) { "bad $name" }
        return v.toString()
    }

    private fun bytes(vararg parts: String) = parts.joinToString("|").toByteArray(Charsets.UTF_8)

    fun canonicalRequest(username: String, requestPubHex: String, adminRootPubHex: String, issuedAt: Long) =
        bytes(TAG_REQUEST, user(username), key(requestPubHex, "requestPubHex"), key(adminRootPubHex, "adminRootPubHex"), time(issuedAt, "issuedAt"))

    fun canonicalVeto(username: String, requestPubHex: String, initiatedAt: Long, completesAt: Long, vetoerPubHex: String, issuedAt: Long) =
        bytes(TAG_VETO, user(username), key(requestPubHex, "requestPubHex"), time(initiatedAt, "initiatedAt"), time(completesAt, "completesAt"),
            key(vetoerPubHex, "vetoerPubHex"), time(issuedAt, "issuedAt"))

    fun canonicalCancel(username: String, requestPubHex: String, issuedAt: Long) =
        bytes(TAG_CANCEL, user(username), key(requestPubHex, "requestPubHex"), time(issuedAt, "issuedAt"))

    fun canonicalRelease(username: String, requestPubHex: String, initiatedAt: Long, issuedAt: Long) =
        bytes(TAG_RELEASE, user(username), key(requestPubHex, "requestPubHex"), time(initiatedAt, "initiatedAt"), time(issuedAt, "issuedAt"))

    fun pubHex(seed: ByteArray): String = HexUtil.encode(Ed25519Sign.KeyPair.newKeyPairFromSeed(seed).publicKey)
    private fun sign(seed: ByteArray, b: ByteArray) = HexUtil.encode(Ed25519Sign(seed).sign(b))

    /** Where the account's request stands. */
    data class Status(val requestPubHex: String, val adminRootPubHex: String, val initiatedAt: Long, val completesAt: Long, val state: String) {
        val live: Boolean get() = state == "waiting" || state == "ready" || state == "released"
        val ready: Boolean get() = state == "ready" || state == "released"
    }

    /** This phone's half of a request: sealed by [Store] under the device's own protection. */
    data class Pending(
        val requestSeed: ByteArray,
        val wrapKey: ByteArray,
        val digestHex: String?,
        val adminRootPubHex: String,
        val initiatedAt: Long,
        val completesAt: Long,
    ) {
        val requestPubHex: String get() = pubHex(requestSeed)
    }

    interface Store {
        fun load(username: String): Pending?
        fun save(username: String, p: Pending)
        fun forget(username: String)
    }

    /** `.com`: the call's status and JSON body (null when there was none). */
    fun interface Com {
        suspend fun call(method: String, path: String, body: JsonObject?): Pair<Int, JsonObject?>
    }

    class Refused(val status: Int, val code: String?) : Exception(code ?: "admin-key-recovery-$status")

    private fun str(o: JsonObject?, k: String) = (o?.get(k) as? JsonPrimitive)?.content
    private fun long(o: JsonObject?, k: String) = str(o, k)?.toLongOrNull()

    fun statusOf(o: JsonObject?): Status? {
        val r = o?.get("recovery") as? JsonObject ?: return null
        return Status(
            str(r, "requestPubHex") ?: return null, str(r, "adminRootPubHex") ?: return null,
            long(r, "initiatedAt") ?: return null, long(r, "completesAt") ?: return null, str(r, "state") ?: return null,
        )
    }

    private fun path(u: String, tail: String = "") = "/api/users/${java.net.URLEncoder.encode(u, "UTF-8")}/admin-root-recovery$tail"

    suspend fun status(username: String, com: Com): Status? = runCatching { statusOf(com.call("GET", path(username.lowercase()), null).second) }.getOrNull()

    /** Ask for the escrowed admin root (the proof the passkey-checked fetch just minted lasts 5 minutes). */
    suspend fun begin(
        username: String, adminRootPubHex: String, wrapKey: ByteArray, proofToken: String, digestHex: String?,
        com: Com, store: Store, now: () -> Long, rng: SecureRandom = SecureRandom(),
    ): Status {
        val u = username.lowercase()
        val seed = ByteArray(32).also(rng::nextBytes)
        val requestPub = pubHex(seed)
        val issuedAt = now()
        val body = buildJsonObject {
            put("request", buildJsonObject {
                put("username", u); put("requestPubHex", requestPub); put("adminRootPubHex", adminRootPubHex.lowercase()); put("issuedAt", issuedAt)
            })
            put("signature", sign(seed, canonicalRequest(u, requestPub, adminRootPubHex.lowercase(), issuedAt)))
            put("recoveryProof", buildJsonObject { put("token", proofToken) })
        }
        val (status, out) = com.call("POST", path(u), body)
        if (status != 200) throw Refused(status, str(out, "code"))
        val st = statusOf(out) ?: throw Refused(status, null)
        store.save(u, Pending(seed, wrapKey, digestHex, adminRootPubHex.lowercase(), st.initiatedAt, st.completesAt))
        return st
    }

    suspend fun cancel(username: String, com: Com, store: Store, now: () -> Long): Boolean {
        val u = username.lowercase()
        val p = store.load(u) ?: return false
        val issuedAt = now()
        com.call("POST", path(u, "/cancel"), buildJsonObject {
            put("cancel", buildJsonObject { put("username", u); put("requestPubHex", p.requestPubHex); put("issuedAt", issuedAt) })
            put("signature", sign(p.requestSeed, canonicalCancel(u, p.requestPubHex, issuedAt)))
        })
        store.forget(u)
        return true
    }

    /** After the wait: the escrowed copy, opened and checked to be the root the account pins. The caller stores it. */
    suspend fun release(username: String, com: Com, store: Store, now: () -> Long): ByteArray {
        val u = username.lowercase()
        val p = store.load(u) ?: throw Refused(0, "no-request")
        val issuedAt = now()
        val (status, out) = com.call("POST", path(u, "/release"), buildJsonObject {
            put("release", buildJsonObject {
                put("username", u); put("requestPubHex", p.requestPubHex); put("initiatedAt", p.initiatedAt); put("issuedAt", issuedAt)
            })
            put("signature", sign(p.requestSeed, canonicalRelease(u, p.requestPubHex, p.initiatedAt, issuedAt)))
        })
        if (status != 200) throw Refused(status, str(out, "code"))
        val wrapped = str(out, "wrappedAdminRoot") ?: throw Refused(status, null)
        p.digestHex?.let { want ->
            val got = HexUtil.encode(MessageDigest.getInstance("SHA-256").digest(java.util.Base64.getDecoder().decode(wrapped)))
            if (got != want.lowercase()) throw Refused(status, "escrow-mismatch")
        }
        val seed = AdminRootEscrow.unwrapWithKey(wrapped, p.wrapKey)
        if (pubHex(seed) != p.adminRootPubHex || str(out, "adminRootPubHex")?.lowercase() != p.adminRootPubHex) throw Refused(status, "not-the-admin-key")
        store.forget(u)
        return seed
    }

    /** An admin (the admin root, or a device with an admin grant) rejects the request. */
    suspend fun veto(username: String, s: Status, vetoerPubHex: String, signer: (ByteArray) -> ByteArray, com: Com, now: () -> Long) {
        val u = username.lowercase()
        val issuedAt = now()
        val bytes = canonicalVeto(u, s.requestPubHex, s.initiatedAt, s.completesAt, vetoerPubHex, issuedAt)
        val (status, out) = com.call("POST", path(u, "/veto"), buildJsonObject {
            put("veto", buildJsonObject {
                put("username", u); put("requestPubHex", s.requestPubHex); put("initiatedAt", s.initiatedAt)
                put("completesAt", s.completesAt); put("vetoerPubHex", vetoerPubHex); put("issuedAt", issuedAt)
            })
            put("signature", HexUtil.encode(signer(bytes)))
        })
        if (status != 200) throw Refused(status, str(out, "code"))
    }
}
