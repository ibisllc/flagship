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

    /**
     * §29.5 column F per op (R2): "F" needs a fresh head receipt for the verifier's head, "-" runs on the last
     * effective head, "com" is judged at `.com` on its own head. A test keeps it equal to the vectors.
     */
    val FRESH_CLASSES: Map<String, String> = mapOf(
        "server.update" to "F", "server.decommission" to "F", "server.migrate" to "F", "server.self-delete" to "F",
        "server.order" to "F", "server.power" to "F", "server.backup-policy" to "F", "server.backup-now" to "-",
        "server.restore" to "F", "server.rescue" to "F", "server.disk-backup-verified" to "F", "debug.grant" to "F",
        "debug.revoke" to "-", "app.install" to "F", "app.uninstall" to "F", "app.env" to "F", "app.copy" to "F",
        "app.egress" to "F", "app.access-list" to "F", "app.api-key-create" to "F", "app.api-key-revoke" to "-",
        "app.db-write" to "F", "app.chat-approval" to "F", "app.gpu-approval" to "F", "members.invite" to "com",
        "members.invite-withdraw" to "com", "members.rank" to "F", "members.access-mode" to "F", "members.remove" to "F",
        "keys.swk-deliver" to "F", "keys.cgk-deliver" to "F", "share.update" to "F", "server.op-ack" to "F", "com.read-token" to "com",
        "com.server-create" to "com", "com.rck-register" to "com", "com.lock-clear" to "com", "com.voici-name" to "com",
        "com.recovery-totp" to "com", "com.assurance-connector" to "com", "com.lease-deposit" to "com",
        "com.unlock-wraps-read" to "com", "com.account-rename" to "com", "wallet.reissue" to "com", "com.op-ack" to "com",
    )

    /** The op names of the §29.5 table (the verifiers check each op's payload, permission and window). */
    val OPS: Set<String> = FRESH_CLASSES.keys

    /** The `com` ops judged as sensitive on `.com`'s head (`members.invite` only above Member). */
    private val COM_SENSITIVE_OPS: Set<String> = setOf(
        "members.invite", "com.server-create", "com.rck-register", "com.lock-clear", "com.recovery-totp",
        "com.assurance-connector", "com.account-rename", "com.op-ack",
    )

    /** The payload-conditional rows: with `payload[field]` one of the values the op is routine and not sensitive. */
    private val ROUTINE_WHEN: Map<String, Pair<String, Set<String>>> = mapOf(
        "app.chat-approval" to ("decision" to setOf("deny", "revoke")),
        "app.gpu-approval" to ("decision" to setOf("withdraw")),
        "members.invite" to ("rank" to setOf("member")),
    )

    private fun routine(op: String, payload: JsonObject): Boolean {
        val (field, values) = ROUTINE_WHEN[op] ?: return false
        val v = (payload[field] as? JsonPrimitive)?.takeIf { it.isString }?.content ?: return false
        return v in values
    }

    /** Column F for this op and payload (payload rows applied); an unknown op is "-". */
    fun freshClass(op: String, payload: JsonObject): String {
        val f = FRESH_CLASSES[op] ?: return "-"
        return if (f == "F" && routine(op, payload)) "-" else f
    }

    /** Does the op need a fresh head receipt beside it (column F is "F")? */
    fun needsReceipt(op: String, payload: JsonObject): Boolean = freshClass(op, payload) == "F"

    /** §28.4 R2 "Sensitive operation": column F (payload rows applied), or a `com` op judged as sensitive. */
    fun isSensitive(op: String, payload: JsonObject): Boolean {
        val f = FRESH_CLASSES[op] ?: return false
        if (routine(op, payload)) return false
        return f == "F" || (f == "com" && op in COM_SENSITIVE_OPS)
    }

    /** A fresh `opId` (§26.2, §29.4): u64be(intentAt) ‖ 8 random bytes, chosen once per intent and reused by its retries. */
    fun opId(intentAt: Long, random8: ByteArray = ByteArray(8).also { SecureRandom().nextBytes(it) }): String {
        require(intentAt >= 0 && random8.size == 8)
        val b = ByteArray(16)
        for (i in 0 until 8) b[i] = (intentAt ushr (56 - 8 * i)).toByte()
        random8.copyInto(b, 8)
        return PqHex.encode(b)
    }

    /** opBinding = SHA-256(lp8("flagship/op-binding/v1") ‖ accountId(16) ‖ utf8(serverId) ‖ utf8(op) ‖ payloadHash(32)). */
    fun opBinding(c: Unsigned): String {
        val tag = "flagship/op-binding/v1".toByteArray(Charsets.UTF_8)
        val account = PqHex.decode(c.accountId) ?: throw PqHybridException("bad-encoding")
        val ph = PqHex.decode(payloadHash(c.payload)) ?: throw PqHybridException("bad-encoding")
        return PqHex.encode(
            sha256(byteArrayOf(tag.size.toByte()) + tag + account + c.serverId.toByteArray(Charsets.UTF_8) + c.op.toByteArray(Charsets.UTF_8) + ph),
        )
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
        if ((c.payload["opId"] as? JsonPrimitive)?.isString != true) throw PqHybridException("bad-encoding")
        val sk = edSeed + mldsaSeed
        try {
            val s = PqHybrid.hybridSign(sk, TAG, canonical(c).toByteArray(Charsets.UTF_8), deterministic)
            return Signed(c, Sig(c.signer, PqHex.encode(s.copyOfRange(0, 64)), PqHex.encode(s.copyOfRange(64, s.size))))
        } finally {
            sk.fill(0)
        }
    }
}
