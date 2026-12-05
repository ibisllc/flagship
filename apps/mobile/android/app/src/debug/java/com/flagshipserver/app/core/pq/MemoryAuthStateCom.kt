package com.flagshipserver.app.core.pq

import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import java.security.SecureRandom

/**
 * A minimal in-memory `.com` for the authorization-state routes (debug only: unit tests and the mock gym). It verifies
 * and stores hops like the auth-state service, mints read tokens for any credential of the head and signs no receipt
 * (the interim of [HeadReceiptStore]). Port of iOS `MemoryAuthStateCom.swift`.
 */
class MemoryAuthStateCom(genesis: JsonObject, private val now: () -> Long) {
    val entries = mutableListOf<JsonElement>(genesis)
    private var state: AuthState.State = AuthState.verifyHop(null, genesis, null, now())
    private var tokens = 0

    /** A hop another device publishes just before the next POST (the POST then meets `409 auth-state-conflict`). */
    var raceBeforeNextPost: JsonObject? = null

    fun client() = AuthStateClient(baseUrl = { "https://com.test" }, transport = { method, url, body, bearer -> synchronized(this) { handle(method, url, body, bearer) } })

    private fun j(vararg p: Pair<String, Any?>): String = AuthState.canonicalJson(JsonObject(p.associate { (k, v) ->
        k to when (v) {
            null -> JsonNull
            is JsonElement -> v
            is String -> JsonPrimitive(v)
            is Number -> JsonPrimitive(v)
            is Boolean -> JsonPrimitive(v)
            else -> error("bad value")
        }
    }))

    private fun head() = JsonObject(mapOf("version" to JsonPrimitive(CredentialSession.long(state.body["version"])), "stateHash" to JsonPrimitive(state.stateHash)))

    private fun handle(method: String, url: String, body: String?, bearer: String?): Pair<Int, String> {
        val path = url.substringAfter("https://com.test").substringBefore('?')
        val b = body?.let { StrictJson.parse(it) as? JsonObject }
        if (path == "/api/receipt-keys") return 200 to j("certs" to JsonArray(emptyList()))
        if (path.endsWith("/read-token")) {
            val cmd = b?.get("command") as? JsonObject
            val signer = CredentialSession.str(cmd?.get("signer"))
            if (CredentialSession.str(cmd?.get("op")) != "com.read-token" || signer == null || AuthState.credentialIn(state.body, signer, now()) == null) {
                return 403 to j("code" to "signer-unknown")
            }
            tokens += 1
            return 200 to j("token" to "tok$tokens", "expiresAt" to now() + 86_400_000, "username" to "harbour")
        }
        if (path.endsWith("/auth-state") && method == "GET") {
            if (bearer?.startsWith("tok") != true) return 401 to j("code" to "read-token")
            val after = url.substringAfter("after=", "0").toIntOrNull() ?: 0
            return 200 to j("head" to head(), "hops" to JsonArray(entries.drop(after)), "receipt" to null)
        }
        if (path.endsWith("/auth-state") && method == "POST") {
            raceBeforeNextPost?.let {
                raceBeforeNextPost = null
                state = AuthState.verifyHop(state, it, state.records, now())
                entries += it
            }
            for (hop in (b?.get("hops") as? JsonArray).orEmpty()) {
                val v = CredentialSession.long((hop as? JsonObject)?.get("body")?.let { it as? JsonObject }?.get("version"))
                if (v != (CredentialSession.long(state.body["version"]) ?: 0L) + 1) return 409 to j("code" to "auth-state-conflict")
                state = try {
                    AuthState.verifyHop(state, hop, state.records, now())
                } catch (r: AuthState.Refusal) {
                    return 400 to j("code" to r.code)
                }
                entries += hop
            }
            return 200 to j("ok" to true, "head" to head(), "receipt" to null)
        }
        return 404 to j("code" to "not-found")
    }

    companion object {
        private val rng = SecureRandom()
        private fun random(n: Int) = ByteArray(n).also(rng::nextBytes)
        private fun hex(b: ByteArray) = PqHex.encode(b)

        private fun signerKey(k: SoftwareHybridKey) = mapOf<String, JsonElement>(
            "id" to JsonPrimitive(hex(Credential.credentialId(k.edPub, k.mldsaPub))),
            "edPub" to JsonPrimitive(hex(k.edPub)), "mldsaPub" to JsonPrimitive(hex(k.mldsaPub)),
        )

        /** A genesis founded by an admin phone ([permissions]) with its person's recovery authority. */
        fun genesis(admin: CredentialSigner, record: CredentialRecord, permissions: List<String>, issuedAt: Long): JsonObject {
            val accountId = hex(random(16))
            val person = hex(random(16))
            val ra = SoftwareHybridKey(random(32), random(32))
            val proof = SoftwareHybridKey(random(32), random(32))
            val escrow = PqHybrid.xwingPublicKey(random(32))
            val xwing = PqHybrid.xwingPublicKey(random(32))
            val set = signerKey(ra) + mapOf(
                "escrowKemPub" to JsonPrimitive(hex(escrow)),
                "escrowKemKeyId" to JsonPrimitive(hex(PqHybrid.pqKeyId(PqHybrid.SUITE_HYBRID_SEAL_V1, escrow))),
                "escrowDigest" to JsonPrimitive(hex(random(32))),
            )
            val p = { s: String -> JsonPrimitive(s) }
            val body = JsonObject(mapOf(
                "v" to JsonPrimitive(1), "accountId" to p(accountId), "version" to JsonPrimitive(1), "prevHash" to p("0".repeat(64)),
                "transition" to p("genesis"), "issuedAt" to JsonPrimitive(issuedAt), "umkEpoch" to JsonPrimitive(1),
                "umkProofKey" to JsonObject(signerKey(proof)),
                "accountBackupRecipient" to JsonObject(mapOf("keyId" to p(hex(PqHybrid.pqKeyId(PqHybrid.SUITE_HYBRID_SEAL_V1, xwing))), "xwingPub" to p(hex(xwing)))),
                "people" to JsonArray(listOf(JsonObject(mapOf("id" to p(person), "level" to p("admin"), "recovery" to JsonObject(set))))),
                "recoveryDelaySec" to JsonPrimitive(AuthState.RECOVERY_DELAY_SEC), "servers" to JsonArray(emptyList()),
                "credentials" to JsonArray(listOf(JsonObject(mapOf(
                    "id" to p(record.credIdHex), "kind" to p("phone"), "recordHash" to p(record.recordHashHex), "custody" to p(record.custody.wire),
                    "permissions" to JsonArray(permissions.sorted().map(p)), "person" to p(person),
                )))),
            ))
            val bytes = AuthState.canonicalJson(body).toByteArray(Charsets.UTF_8)
            val c = Credential.sign(admin, AuthState.TAG_AUTH_STATE, bytes)
            val r = Credential.sign(ra, AuthState.TAG_AUTH_STATE, bytes)
            return JsonObject(mapOf(
                "body" to body,
                "sigs" to JsonArray(listOf(
                    JsonObject(mapOf("role" to p("credential"), "cred" to p(c.cred), "ed" to p(c.ed), "mldsa" to p(c.mldsa))),
                    JsonObject(mapOf("role" to p("recovery-authority"), "person" to p(person), "ed" to p(r.ed), "mldsa" to p(r.mldsa))),
                )),
                "records" to JsonArray(listOf(StrictJson.parse(record.canonicalJson)!!)),
            ))
        }
    }
}
