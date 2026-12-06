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

    /** The signed members: everything but `sig`. */
    fun body(accountId: String, genesisHash: String, headVersion: Long, headHash: String, serverDomain: String, serial: String, issuedAt: Long) =
        JsonObject(mapOf(
            "v" to JsonPrimitive(1), "accountId" to JsonPrimitive(accountId), "genesisHash" to JsonPrimitive(genesisHash),
            "headVersion" to JsonPrimitive(headVersion), "headHash" to JsonPrimitive(headHash),
            "serverDomain" to JsonPrimitive(serverDomain), "serial" to JsonPrimitive(serial), "issuedAt" to JsonPrimitive(issuedAt),
        ))

    /** Pins the head [session] verified, for the order [serial] creating [serverDomain]. Only an admin credential signs. */
    fun make(session: CredentialSession, signer: CredentialSigner, serverDomain: String, serial: String, issuedAt: Long = System.currentTimeMillis()): JsonObject {
        if (!session.isAdmin) throw CredentialSessionException("needs-admin-device")
        val body = body(session.accountId, session.chain.genesisHash, session.version, session.state.stateHash, serverDomain, serial, issuedAt)
        val s = Credential.sign(signer, TAG, AuthState.canonicalJson(body).toByteArray(Charsets.UTF_8))
        return JsonObject(body + ("sig" to s.json()))
    }

    /**
     * This phone's pin for a new server's recipe; null on a profile with no credential (its box then refuses an
     * encrypted install).
     */
    suspend fun forThisPhone(serverDomain: String, serial: String, reason: String, store: PhoneCredentialStore = PhoneCredentialStore.shared): JsonObject? {
        if (!store.hasCredential()) return null
        val session = store.session() ?: return null
        return make(session, store.signer(reason), serverDomain, serial)
    }
}
