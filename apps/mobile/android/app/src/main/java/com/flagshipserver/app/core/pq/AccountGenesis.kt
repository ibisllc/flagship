package com.flagshipserver.app.core.pq

import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import java.security.SecureRandom

/**
 * The genesis of an account created on a phone (docs/architecture-v2/pq-suites.md §28.1, §28.3 [P48]; Q01 P48): the
 * founder's person and this phone's admin credential, signed by that credential alone. The founder carries no recovery
 * factor set yet (backup is offered on Home; factors are added later by this person's own `change`), and the account
 * has no server. Port of iOS `AccountGenesis.swift`.
 */
object AccountGenesis {
    /** What a phone with admin control holds (§28.4: admin implies nothing else). A joining phone asks for the same set. */
    val PHONE_PERMISSIONS = listOf(
        "admin", "order:apps", "order:debug", "order:lifecycle", "order:members", "restore-unlock", "unlock:*",
        "use:apps", "use:calls", "use:directory", "use:household", "use:vault", "wallet",
    )

    /** [hop] is the signed genesis, as posted to `.com` and kept as the chain's first entry. */
    class Made(val accountId: String, val hop: JsonObject, val state: AuthState.State)

    private fun randomHex(n: Int) = PqHex.encode(ByteArray(n).also { SecureRandom().nextBytes(it) })

    fun make(
        umk: ByteArray, record: CredentialRecord, signer: CredentialSigner,
        accountId: String = randomHex(16), personId: String = randomHex(16), issuedAt: Long = System.currentTimeMillis(),
    ): Made {
        if (umk.size != 32) throw CredentialException("bad-encoding")
        val ed = PqHybrid.ed25519PublicKey(UmkRotation.derive(umk, "flagship/umk-proof/ed25519/v1"))
        val ml = PqHybrid.mldsa65PublicKey(UmkRotation.derive(umk, "flagship/umk-proof/mldsa65/v1"))
        val xwing = PqHybrid.xwingPublicKey(UmkRotation.derive(umk, "flagship/disk-backup/x-wing/v1"))
        fun s(v: String) = JsonPrimitive(v)
        fun n(v: Long) = JsonPrimitive(v)
        val credential = JsonObject(mapOf(
            "id" to s(record.credIdHex), "kind" to s(record.kind), "recordHash" to s(record.recordHashHex),
            "custody" to s(record.custody.wire), "permissions" to JsonArray(PHONE_PERMISSIONS.sorted().map(::s)), "person" to s(personId),
        ))
        val body = JsonObject(mapOf(
            "v" to n(1), "accountId" to s(accountId), "version" to n(1), "prevHash" to s("0".repeat(64)),
            "transition" to s("genesis"), "issuedAt" to n(issuedAt), "umkEpoch" to n(1),
            "umkProofKey" to JsonObject(mapOf("id" to s(PqHex.encode(Credential.credentialId(ed, ml))), "edPub" to s(PqHex.encode(ed)), "mldsaPub" to s(PqHex.encode(ml)))),
            "accountBackupRecipient" to JsonObject(mapOf("keyId" to s(PqHex.encode(PqHybrid.pqKeyId(0x0001, xwing))), "xwingPub" to s(PqHex.encode(xwing)))),
            "people" to JsonArray(listOf(JsonObject(mapOf("id" to s(personId), "level" to s("admin"))))),
            "recoveryDelaySec" to n(259_200), "servers" to JsonArray(emptyList()),
            "credentials" to JsonArray(listOf(credential)),
        ))
        val sig = Credential.sign(signer, AuthState.TAG_AUTH_STATE, AuthState.canonicalJson(body).toByteArray(Charsets.UTF_8))
        val recordJson = StrictJson.parse(record.canonicalJson) ?: throw CredentialException("bad-encoding")
        val hop = JsonObject(mapOf(
            "body" to body,
            "sigs" to JsonArray(listOf(JsonObject(mapOf("role" to s("credential"), "cred" to s(sig.cred), "ed" to s(sig.ed), "mldsa" to s(sig.mldsa))))),
            "records" to JsonArray(listOf(recordJson)),
        ))
        // Verified here as `.com` will, so a hop it would refuse never leaves the phone.
        return Made(accountId, hop, AuthState.verifyHop(null, hop, now = issuedAt))
    }
}
