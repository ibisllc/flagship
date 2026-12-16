package com.flagshipserver.app.core.pq

import com.flagshipserver.app.keystore.PhoneCredentialStore
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive

/**
 * This phone's half of a recipe's trust chain (pq-suites.md §31.9): the account key's word that [credential] may sign
 * recipes, for one day. Vectors: packages/protocol/test-vectors/recipe-producer/.
 */
data class RecipeSigner(val delegation: JsonObject, val credential: JsonObject) {
    /** `.com`'s [recipeAccount] completed into the recipe's `recipeTrust`. */
    fun trust(recipeAccount: JsonObject): JsonObject =
        JsonObject(recipeAccount + mapOf("delegation" to delegation, "credential" to credential))

    companion object {
        const val TAG = "flagship/recipe-signer-delegation/v1"

        /** The signed members: everything but `sig`. */
        fun body(accountId: String, accountKeyId: String, credId: String, recordHash: String, now: Long) =
            JsonObject(mapOf(
                "v" to JsonPrimitive(1), "accountId" to JsonPrimitive(accountId), "accountKeyId" to JsonPrimitive(accountKeyId),
                "credId" to JsonPrimitive(credId), "recordHash" to JsonPrimitive(recordHash), "scope" to JsonPrimitive("recipe-sign"),
                "notBefore" to JsonPrimitive(now - 300_000), "notAfter" to JsonPrimitive(now + 86_400_000),
            ))

        /** Signs with the umk-proof key [umk] derives; refuses unless it is the one the head names ([headKeyId]). */
        fun make(umk: ByteArray, accountId: String, headKeyId: String?, credId: String, record: CredentialRecord, now: Long = System.currentTimeMillis()): RecipeSigner {
            val key = SoftwareHybridKey(
                UmkRotation.derive(umk, "flagship/umk-proof/ed25519/v1"),
                UmkRotation.derive(umk, "flagship/umk-proof/mldsa65/v1"),
            )
            try {
                val keyId = PqHex.encode(Credential.credentialId(key.edPub, key.mldsaPub))
                if (keyId != headKeyId) throw CredentialSessionException("recovery-mismatch")
                val body = body(accountId, keyId, credId, record.recordHashHex, now)
                val sig = Credential.sign(key, TAG, AuthState.canonicalJson(body).toByteArray(Charsets.UTF_8))
                val credential = StrictJson.parse(record.canonicalJson) as? JsonObject ?: throw CredentialException("bad-encoding")
                return RecipeSigner(JsonObject(body + ("sig" to sig.json())), credential)
            } finally {
                key.wipe()
            }
        }

        /** Null on a profile with no credential, as [RecipeAuthPin.forThisPhone]. */
        fun forThisPhone(store: PhoneCredentialStore = PhoneCredentialStore.shared, umk: () -> ByteArray): RecipeSigner? {
            if (!store.hasCredential()) return null
            val session = store.session() ?: return null
            val headKey = (session.state.body["umkProofKey"] as? JsonObject)?.get("id") as? JsonPrimitive
            return make(umk(), session.accountId, headKey?.content, session.credId, session.credentialRecord)
        }
    }
}
