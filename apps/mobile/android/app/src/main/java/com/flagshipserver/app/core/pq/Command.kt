package com.flagshipserver.app.core.pq

import com.flagshipserver.app.core.voici.WebEnvelopes
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import java.security.MessageDigest
import java.security.SecureRandom

/**
 * `flagship/command/v1` (docs/architecture-v2/pq-suites.md §29): the one signed form of every owner order in 0.5.
 * The phone signs with one credential (§27.2); the box and `.com` verify. Port of
 * packages/protocol/src/command.ts (`commandCanonical`, `payloadHash`, `commandHash`, `signCommand`); the
 * deterministic outputs match packages/protocol/test-vectors/command-v1 byte for byte. Clean cutover (§26.1): one
 * version, and an op outside the §29.5 table is refused before anything is signed.
 */
object CommandV1 {
    const val TAG = "flagship/command/v1"

    /** The op names of the §29.5 table (the verifiers check each op's payload, permission and window). */
    val OPS: Set<String> = setOf(
        "server.update", "server.decommission", "server.migrate", "server.self-delete", "server.order", "server.power",
        "server.backup-policy", "server.backup-now", "server.restore", "server.rescue", "debug.grant", "debug.revoke",
        "app.install", "app.uninstall", "app.env", "app.copy", "app.egress", "app.access-list", "app.api-key-create",
        "app.api-key-revoke", "app.db-write", "app.chat-approval", "app.gpu-approval", "members.invite",
        "members.invite-withdraw", "members.rank", "members.access-mode", "members.remove", "keys.swk-deliver",
        "keys.cgk-deliver", "share.update", "recovery.cancel", "com.read-token", "com.server-create", "com.rck-register",
        "com.lock-clear", "com.voici-name", "com.recovery-totp", "com.assurance-connector", "com.lease-deposit",
        "com.unlock-wraps-read", "com.account-rename",
    )

    /** The §29.5 Sens. column (`members.invite` is sensitive above Member, `server.backup-now` is not). */
    private val SENSITIVE_OPS: Set<String> = setOf(
        "server.update", "server.decommission", "server.migrate", "server.self-delete", "server.order", "server.power",
        "server.backup-policy", "server.restore", "server.rescue", "debug.grant", "debug.revoke", "members.rank",
        "members.access-mode", "members.remove", "keys.swk-deliver", "keys.cgk-deliver", "share.update", "recovery.cancel",
        "com.server-create", "com.rck-register", "com.lock-clear", "com.recovery-totp", "com.assurance-connector", "com.account-rename",
    )

    fun isSensitive(op: String, payload: JsonObject): Boolean {
        if (op == "members.invite") return (payload["rank"] as? JsonPrimitive)?.takeIf { it.isString }?.content != "member"
        return op in SENSITIVE_OPS
    }

    /** Every wire field but `sig`. */
    data class Unsigned(
        val op: String,
        val accountId: String,
        val serverId: String,
        val signer: String,
        val authVersion: Long,
        val stateHash: String,
        val payload: JsonObject,
        val nonce: String,
        val issuedAt: Long,
        val expiresAt: Long,
    )

    data class Sig(val cred: String, val ed: String, val mldsa: String)

    data class Signed(val command: Unsigned, val sig: Sig) {
        /** The wire object of §29.1. */
        fun wire(): JsonObject = JsonObject(
            mapOf(
                "v" to JsonPrimitive(1), "op" to JsonPrimitive(command.op), "accountId" to JsonPrimitive(command.accountId),
                "serverId" to JsonPrimitive(command.serverId), "signer" to JsonPrimitive(command.signer),
                "authVersion" to JsonPrimitive(command.authVersion), "stateHash" to JsonPrimitive(command.stateHash),
                "payload" to command.payload, "nonce" to JsonPrimitive(command.nonce),
                "issuedAt" to JsonPrimitive(command.issuedAt), "expiresAt" to JsonPrimitive(command.expiresAt),
                "sig" to JsonObject(mapOf<String, JsonElement>("cred" to JsonPrimitive(sig.cred), "ed" to JsonPrimitive(sig.ed), "mldsa" to JsonPrimitive(sig.mldsa))),
            ),
        )
    }

    private fun sha256(b: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(b)

    /** SHA-256(canonicalJson(payload)), lowercase hex. */
    fun payloadHash(payload: JsonObject): String = PqHex.encode(sha256(WebEnvelopes.canonicalJsonBytes(payload)))

    /** The canonical bytes as text (§29.1). */
    fun canonical(c: Unsigned): String = listOf(
        TAG, c.op, c.accountId, c.serverId, c.signer, c.authVersion.toString(), c.stateHash, payloadHash(c.payload),
        c.nonce, c.issuedAt.toString(), c.expiresAt.toString(),
    ).joinToString("|")

    /** SHA-256(canonical bytes ‖ sig.ed ‖ sig.mldsa), the replay identity (§29.4). */
    fun commandHash(s: Signed): String {
        val ed = PqHex.decode(s.sig.ed) ?: throw PqHybridException("bad-signature")
        val ml = PqHex.decode(s.sig.mldsa) ?: throw PqHybridException("bad-signature")
        return PqHex.encode(sha256(canonical(s.command).toByteArray(Charsets.UTF_8) + ed + ml))
    }

    /** A fresh 16-byte nonce (§26.2). */
    fun nonce(): String = PqHex.encode(ByteArray(16).also { SecureRandom().nextBytes(it) })

    /** Signs with this credential's two seeds (`signer` must be its credential id); [deterministic] only for vectors. */
    fun sign(c: Unsigned, edSeed: ByteArray, mldsaSeed: ByteArray, deterministic: Boolean = false): Signed {
        if (c.op !in OPS) throw PqHybridException("unsupported-version")
        val sk = edSeed + mldsaSeed
        try {
            val s = PqHybrid.hybridSign(sk, TAG, canonical(c).toByteArray(Charsets.UTF_8), deterministic)
            return Signed(c, Sig(c.signer, PqHex.encode(s.copyOfRange(0, 64)), PqHex.encode(s.copyOfRange(64, s.size))))
        } finally {
            sk.fill(0)
        }
    }
}
