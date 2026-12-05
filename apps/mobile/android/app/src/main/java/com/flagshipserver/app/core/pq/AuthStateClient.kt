package com.flagshipserver.app.core.pq

import com.flagshipserver.app.core.Endpoints
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.longOrNull
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody

/**
 * `.com`'s authorization-state routes as a credential uses them (docs/architecture-v2/pq-suites.md §28.11, §29.5
 * `com.read-token`, §26.7): mint a read token with a signed command, read the chain after a version, publish hops by
 * compare-and-set, and fetch the certified receipt keys. Every check is the caller's (`.com` can withhold, never
 * rewrite). The transport is injectable for tests and the mock gym. Port of iOS `AuthStateClient.swift`.
 */
class AuthStateClient(
    private val baseUrl: () -> String = { Endpoints.controlBaseUrl },
    private val transport: Transport = okHttpTransport(OkHttpClient()),
) {
    /** One HTTP exchange: method, absolute URL, JSON body text or null, bearer token or null → (status, body text). */
    fun interface Transport {
        suspend fun call(method: String, url: String, body: String?, bearer: String?): Pair<Int, String>
    }

    class Refused(val code: String, val status: Int) : Exception("auth-state-client: $code ($status)")

    data class Head(val version: Long, val stateHash: String)
    data class Chain(val head: Head?, val hops: List<JsonElement>, val receipt: JsonElement?)
    data class Posted(val head: Head?, val receipt: JsonElement?)
    data class ReadToken(val token: String, val expiresAt: Long, val username: String?)

    companion object {
        fun okHttpTransport(client: OkHttpClient): Transport = Transport { method, url, body, bearer ->
            withContext(Dispatchers.IO) {
                val b = Request.Builder().url(url).header("cache-control", "no-cache")
                bearer?.let { b.header("authorization", "Bearer $it") }
                if (body != null) b.method(method, body.toRequestBody("application/json".toMediaType())) else b.method(method, null)
                client.newCall(b.build()).execute().use { it.code to (it.body?.string() ?: "") }
            }
        }

        private fun head(e: JsonElement?): Head? {
            val o = e as? JsonObject ?: return null
            val v = (o["version"] as? JsonPrimitive)?.longOrNull ?: return null
            val s = (o["stateHash"] as? JsonPrimitive)?.takeIf { it.isString }?.content ?: return null
            return Head(v, s)
        }

        private fun nonNull(e: JsonElement?): JsonElement? = if (e == null || e is JsonNull) null else e
        private fun str(e: JsonElement?): String? = (e as? JsonPrimitive)?.takeIf { it.isString }?.content
    }

    private fun accountPath(accountId: String, rest: String) = "/api/accounts/$accountId/$rest"

    private suspend fun call(method: String, path: String, body: JsonElement? = null, bearer: String? = null): JsonObject {
        val (status, text) = transport.call(method, baseUrl().trimEnd('/') + path, body?.let { AuthState.canonicalJson(it) }, bearer)
        val parsed = StrictJson.parse(text) as? JsonObject ?: JsonObject(emptyMap())
        if (status !in 200..299) throw Refused(str(parsed["code"]) ?: "http-$status", status)
        return parsed
    }

    /** `POST /api/accounts/<id>/read-token` with a `com.read-token` command: `{ token, expiresAt, username }`. */
    suspend fun readToken(accountId: String, command: JsonObject): ReadToken {
        val b = call("POST", accountPath(accountId, "read-token"), JsonObject(mapOf("command" to command)))
        val t = str(b["token"]) ?: throw Refused("read-token-refused", 200)
        return ReadToken(t, (b["expiresAt"] as? JsonPrimitive)?.longOrNull ?: 0L, str(b["username"]))
    }

    /** `GET /api/accounts/<id>/auth-state?after=<version>` (read token): the entries above `after`, the head, the receipt. */
    suspend fun chain(accountId: String, after: Long, token: String): Chain {
        val b = call("GET", accountPath(accountId, "auth-state") + "?after=$after", bearer = token)
        return Chain(head(b["head"]), (b["hops"] as? JsonArray)?.toList() ?: emptyList(), nonNull(b["receipt"]))
    }

    /** `POST /api/accounts/<id>/auth-state { hops }`: compare-and-set (`409 auth-state-conflict` when another hop won). */
    suspend fun postHops(accountId: String, hops: List<JsonElement>): Posted {
        val b = call("POST", accountPath(accountId, "auth-state"), JsonObject(mapOf("hops" to JsonArray(hops))))
        return Posted(head(b["head"]), nonNull(b["receipt"]))
    }

    /** `POST /api/accounts/<id>/deliveries`: a grant delivery after a widening (pq-suites §33.1, P28 follow-up). */
    suspend fun postGrantDelivery(accountId: String, delivery: JsonObject) {
        call("POST", accountPath(accountId, "deliveries"), delivery)
    }

    /** `GET /api/accounts/<id>/profile` (read token): the sealed display name, or null when none is set (Q01 P15). */
    suspend fun profile(accountId: String, token: String): JsonObject? = call("GET", accountPath(accountId, "profile"), bearer = token)["profile"] as? JsonObject

    /** `POST /api/accounts/<id>/profile { command (com.profile-write), profile: { nonceHex, ciphertextHex } }`. */
    suspend fun postProfile(accountId: String, command: JsonObject, nonceHex: String, ciphertextHex: String) {
        call("POST", accountPath(accountId, "profile"), JsonObject(mapOf(
            "command" to command,
            "profile" to JsonObject(mapOf("nonceHex" to JsonPrimitive(nonceHex), "ciphertextHex" to JsonPrimitive(ciphertextHex))),
        )))
    }

    /** `GET /api/accounts/<id>/device-labels` (read token): each credential's own sealed name, by credId. */
    suspend fun deviceLabels(accountId: String, token: String): Map<String, String> =
        (call("GET", accountPath(accountId, "device-labels"), bearer = token)["labels"] as? JsonObject)
            ?.mapNotNull { (k, v) -> str(v)?.let { k to it } }?.toMap() ?: emptyMap()

    /** `POST /api/accounts/<id>/device-label { command (com.device-label), label }`: the signer's own name. */
    suspend fun postDeviceLabel(accountId: String, command: JsonObject, label: String) {
        call("POST", accountPath(accountId, "device-label"), JsonObject(mapOf("command" to command, "label" to JsonPrimitive(label))))
    }

    /** `POST /api/accounts/<id>/push-token { command (com.push-token), providerToken }`: the token id on a register. */
    suspend fun postPushToken(accountId: String, command: JsonObject, providerToken: String): String? =
        str(call("POST", accountPath(accountId, "push-token"), JsonObject(mapOf("command" to command, "providerToken" to JsonPrimitive(providerToken))))["tokenId"])

    /** `GET /api/receipt-keys`: the receipt-key certificates (empty while none is certified). */
    suspend fun receiptKeyCerts(): List<JsonElement> = (call("GET", "/api/receipt-keys")["certs"] as? JsonArray)?.toList() ?: emptyList()
}
