package com.flagshipserver.app.core.pq

import com.flagshipserver.app.keystore.PhoneCredentialStore
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive

/**
 * The account pin a recipe carries, signed by this phone's admin credential for one order (pq-suites.md §31.6 [P48];
 * port of packages/protocol/src/recipeAuthPin.ts). Vectors: packages/protocol/test-vectors/recipe-auth-pin/.
 */
object RecipeAuthPin {
    const val TAG = "flagship/recipe-auth-pin/v1"

    /** The signed members: everything but `sig`. [joinKeyId] names the reserved slot the head holds. */
    fun body(accountId: String, genesisHash: String, headVersion: Long, headHash: String, serverDomain: String, serial: String, joinKeyId: String, issuedAt: Long, blobDigest: String? = null) =
        JsonObject(listOfNotNull(
            "v" to JsonPrimitive(1), "accountId" to JsonPrimitive(accountId), "genesisHash" to JsonPrimitive(genesisHash),
            "headVersion" to JsonPrimitive(headVersion), "headHash" to JsonPrimitive(headHash),
            "serverDomain" to JsonPrimitive(serverDomain), "serial" to JsonPrimitive(serial),
            "joinKeyId" to JsonPrimitive(joinKeyId), "issuedAt" to JsonPrimitive(issuedAt),
            blobDigest?.let { "blobDigest" to JsonPrimitive(it) },
        ).toMap())

    /** Pins the head [session] verified, for the order [serial] creating [serverDomain]. Only an admin credential signs. */
    fun make(session: CredentialSession, signer: CredentialSigner, serverDomain: String, serial: String, joinKeyId: String, blobDigest: String, issuedAt: Long = System.currentTimeMillis()): JsonObject {
        if (!session.isAdmin) throw CredentialSessionException("needs-admin-device")
        val body = body(session.accountId, session.chain.genesisHash, session.version, session.state.stateHash, serverDomain, serial, joinKeyId, issuedAt, blobDigest)
        val s = Credential.sign(signer, TAG, AuthState.canonicalJson(body).toByteArray(Charsets.UTF_8))
        return JsonObject(body + ("sig" to s.json()))
    }

    /**
     * Reserves the new server's slot in the account history and signs this phone's pin over the head that holds it
     * (§28.12), in the create's one unlock. Null on a profile with no credential (its box cannot join the account).
     */
    suspend fun forThisPhone(
        serverDomain: String,
        serial: String,
        join: ServerJoinRequest,
        blobDigest: String,
        reason: String,
        store: PhoneCredentialStore = PhoneCredentialStore.shared,
        client: AuthStateClient = AuthStateClient(),
    ): JsonObject? {
        if (!store.hasCredential()) return null
        val session = store.session() ?: return null
        val keyId = ServerSlot.reserve(
            session, client, { store.signer(reason) }, serverDomain, join.enrolmentSecret, join.expiresAt, join.unlockMode,
            persist = { store.saveChain(it) },
        )
        return make(session, store.signer(reason), serverDomain, serial, keyId, blobDigest)
    }
}
