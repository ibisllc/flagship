package com.flagshipserver.app.core.pq

import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive

/** What a create reserves: the recipe's enrolment secret, the recipe's expiry and the unlock mode. */
class ServerJoinRequest(val enrolmentSecret: ByteArray, val expiresAt: Long, val unlockMode: String)

/**
 * The reserved join slot a new server fills (pq-suites.md §28.12; port of packages/protocol/src/serverJoin.ts). The
 * creating admin phone reserves it in the account history at create; the recipe's enrolment secret derives the key.
 */
object ServerSlot {
    private const val ED_INFO = "flagship/server-join-key/ed25519/v1"
    private const val MLDSA_INFO = "flagship/server-join-key/mldsa65/v1"

    /** HKDF-SHA256 with a 32-byte zero salt, one 32-byte block. */
    private fun derive(secret: ByteArray, info: String): ByteArray {
        fun mac(key: ByteArray, data: ByteArray) = Mac.getInstance("HmacSHA256").run { init(SecretKeySpec(key, "HmacSHA256")); doFinal(data) }
        return mac(mac(ByteArray(32), secret), info.toByteArray(Charsets.UTF_8) + byteArrayOf(1))
    }

    /** The slot key of a recipe's 32-byte enrolment secret: `{ id, edPub, mldsaPub }`. */
    fun joinKey(enrolmentSecret: ByteArray): JsonObject {
        if (enrolmentSecret.size != 32) throw CredentialSessionException("bad-encoding")
        val key = SoftwareHybridKey(derive(enrolmentSecret, ED_INFO), derive(enrolmentSecret, MLDSA_INFO))
        return JsonObject(mapOf(
            "id" to JsonPrimitive(AuthState.credentialId(key.edPub, key.mldsaPub)),
            "edPub" to JsonPrimitive(PqHex.encode(key.edPub)),
            "mldsaPub" to JsonPrimitive(PqHex.encode(key.mldsaPub)),
        ))
    }

    private fun objects(v: JsonElement?) = (v as? JsonArray)?.mapNotNull { it as? JsonObject } ?: emptyList()
    private fun domainOf(o: JsonObject) = CredentialSession.str(o["domain"]) ?: ""

    /** The `slots` of the change that reserves [domain]: replaces its slot, drops expired ones, names what it replaces. */
    fun slots(body: JsonObject, domain: String, key: JsonObject, expiresAt: Long, unlockMode: String, signer: String, now: Long): List<JsonObject> {
        val held = objects(body["servers"]).firstOrNull { domainOf(it) == domain }?.get("serverId")
        val slot = JsonObject(buildMap {
            put("domain", JsonPrimitive(domain)); put("enrolKey", key); put("expiresAt", JsonPrimitive(expiresAt))
            put("unlockMode", JsonPrimitive(unlockMode)); put("by", JsonPrimitive(signer))
            if (held != null) put("replaces", held)
        })
        val kept = objects(body["slots"]).filter { domainOf(it) != domain && (CredentialSession.long(it["expiresAt"]) ?: 0L) > now }
        return (kept + slot).sortedBy { domainOf(it) }
    }

    /** A `change` on [prev] whose only difference is `slots` (empty removes the member), signed by this admin. */
    fun slotsChange(prev: AuthState.State, signer: CredentialSigner, signerCredId: String, slots: List<JsonObject>, now: Long): JsonObject {
        val body = JsonObject(
            (prev.body - "slots") + mapOf<String, JsonElement>(
                "version" to JsonPrimitive((CredentialSession.long(prev.body["version"]) ?: 0L) + 1),
                "prevHash" to JsonPrimitive(prev.stateHash), "transition" to JsonPrimitive("change"),
                "issuedAt" to JsonPrimitive(maxOf(now, (CredentialSession.long(prev.body["issuedAt"]) ?: 0L) + 1)),
            ) + if (slots.isEmpty()) emptyMap() else mapOf("slots" to JsonArray(slots)),
        )
        val s = Credential.sign(signer, AuthState.TAG_AUTH_STATE, AuthState.canonicalJson(body).toByteArray(Charsets.UTF_8))
        if (s.cred != signerCredId) throw CredentialSessionException("signer-unknown")
        return JsonObject(mapOf(
            "body" to body,
            "sigs" to JsonArray(listOf(JsonObject(mapOf("role" to JsonPrimitive("credential"), "cred" to JsonPrimitive(s.cred), "ed" to JsonPrimitive(s.ed), "mldsa" to JsonPrimitive(s.mldsa))))),
            "records" to JsonArray(emptyList()),
        ))
    }

    /** Reserves [domain]'s slot (admin only), compare-and-set with three tries. Returns the slot key's id. */
    suspend fun reserve(
        session: CredentialSession, client: AuthStateClient, signer: suspend () -> CredentialSigner, domain: String,
        enrolmentSecret: ByteArray, expiresAt: Long, unlockMode: String, now: () -> Long = { System.currentTimeMillis() },
        persist: (CredentialChainRecord) -> Unit = {},
    ): String {
        val key = joinKey(enrolmentSecret)
        change(session, client, signer, now, persist) { body -> slots(body, domain, key, expiresAt, unlockMode, session.credId, now()) }
        return CredentialSession.str(key["id"]) ?: ""
    }

    /** Takes back the slot held for [domain] (the server order was cancelled before it joined); no-op without one. */
    suspend fun revoke(
        session: CredentialSession, client: AuthStateClient, signer: suspend () -> CredentialSigner, domain: String,
        now: () -> Long = { System.currentTimeMillis() }, persist: (CredentialChainRecord) -> Unit = {},
    ) = change(session, client, signer, now, persist) { body ->
        val held = objects(body["slots"])
        if (held.none { domainOf(it) == domain }) null else held.filter { domainOf(it) != domain }
    }

    private suspend fun change(
        session: CredentialSession, client: AuthStateClient, signer: suspend () -> CredentialSigner, now: () -> Long,
        persist: (CredentialChainRecord) -> Unit, next: (JsonObject) -> List<JsonObject>?,
    ) {
        if (!session.isAdmin) throw CredentialSessionException("needs-admin-device")
        for (attempt in 1..3) {
            session.refresh(client, signer, now)
            if (!session.isFresh(now())) throw CredentialSessionException("auth-state-stale")
            persist(session.chain)
            val slots = next(session.state.body) ?: return
            val hop = slotsChange(session.state, signer(), session.credId, slots, now())
            AuthState.verifyHop(session.state, hop, session.state.records, now())
            try {
                val posted = client.postHops(session.accountId, listOf(hop))
                val keys = HeadReceiptStore.keys(runCatching { client.receiptKeyCerts() }.getOrDefault(emptyList()), now())
                session.adopt(listOf(hop), posted.head, posted.receipt, now(), keys)
                persist(session.chain)
                return
            } catch (e: AuthStateClient.Refused) {
                if (e.code != "auth-state-conflict" || attempt == 3) throw e
            }
        }
        throw CredentialSessionException("auth-state-conflict")
    }
}
