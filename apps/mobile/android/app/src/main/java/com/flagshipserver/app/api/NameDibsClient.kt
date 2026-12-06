// Name dibs client (`.com`) — Kotlin mirror of iOS NameDibsClient.swift and the
// webapp lib/nameDibs.js wire bodies:
//
//   GET  /api/name-dibs/window     public
//   POST /api/name-dibs/initiate   IRK-signed { request, signature }
//   POST /api/name-dibs/verify     IRK-signed { request, signature }
//
// Wire types are pure; the VM signs with the IRK via core.

package com.flagshipserver.app.api

import com.flagshipserver.app.core.FSStrings
import com.flagshipserver.app.R
import com.flagshipserver.app.core.Endpoints
import com.flagshipserver.app.core.HttpException
import com.flagshipserver.app.core.JsonHttpTransport
import java.net.URLEncoder
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

interface NameDibsClient {
    suspend fun window(): DibsWindow
    suspend fun initiate(body: DibsInitiateBody): DibsClaim
    suspend fun verify(body: DibsVerifyBody): DibsVerifyResult
    suspend fun initiateLink(username: String, serviceId: String, command: JsonObject): DibsClaim =
        throw DibsClientException(501, FSStrings.get(R.string.couldnt_start_the_claim))
    suspend fun verifyLink(username: String, serviceId: String, command: JsonObject): DibsVerifyResult =
        throw DibsClientException(501, FSStrings.get(R.string.couldnt_check_the_claim))
}

@Serializable
data class DibsWindow(
    val configured: Boolean = false,
    val open: Boolean = false,
    val start: Long? = null,
    val end: Long? = null,
    val priceUsd: Int? = null,
)

@Serializable
data class DibsInitiateRequest(val username: String, val name: String, val irkPubHex: String, val issuedAt: Long)

@Serializable
data class DibsInitiateBody(
    val request: DibsInitiateRequest,
    val signature: String,
    /** "link" when the proof is for a voi.ci name; unsigned, as in the webapp. Absent for an account name. */
    val kind: String? = null,
)

@Serializable
data class DibsVerifyRequest(val username: String, val name: String, val nonce: String, val issuedAt: Long)

@Serializable
data class DibsVerifyBody(
    val request: DibsVerifyRequest,
    val signature: String,
    val kind: String? = null,
)

@Serializable
data class DibsPublishDns(val name: String, val type: String = "TXT")

@Serializable
data class DibsPublishHttps(val url: String)

@Serializable
data class DibsPublishAt(val dns: DibsPublishDns, val https: DibsPublishHttps)

/** `.com`'s answer to initiate: what to publish and where. */
@Serializable
data class DibsClaim(
    val name: String,
    val nonce: String,
    val challenge: String,
    val record: String,
    val publishAt: DibsPublishAt,
    val expiresAt: Long = 0,
    val verified: Boolean = false,
)

@Serializable
data class DibsVerifyResult(val name: String, val verified: Boolean, val method: String? = null)

/** A `.com` refusal: `{ error }` as the message, and its `code` (`no-proof`, `proven-elsewhere`, `lookup-failed` …),
 *  which picks the app's own sentence. */
class DibsClientException(val status: Int, override val message: String, val code: String? = null) : RuntimeException(message)

class LiveNameDibsClient(
    private val transport: JsonHttpTransport,
    baseUrl: String = DEFAULT_BASE_URL,
) : NameDibsClient {
    private val base = baseUrl.trimEnd('/')

    companion object {
        val DEFAULT_BASE_URL: String get() = Endpoints.controlBaseUrl
    }

    override suspend fun window(): DibsWindow = wrap {
        transport.getJson("$base/api/name-dibs/window", DibsWindow.serializer())
    }

    override suspend fun initiate(body: DibsInitiateBody): DibsClaim = wrap {
        transport.postJsonForResponse(
            "$base/api/name-dibs/initiate", body,
            serializer = DibsInitiateBody.serializer(),
            responseSerializer = DibsClaim.serializer(),
        )
    }

    override suspend fun verify(body: DibsVerifyBody): DibsVerifyResult = wrap {
        transport.postJsonForResponse(
            "$base/api/name-dibs/verify", body,
            serializer = DibsVerifyBody.serializer(),
            responseSerializer = DibsVerifyResult.serializer(),
        )
    }

    override suspend fun initiateLink(username: String, serviceId: String, command: JsonObject): DibsClaim = wrap {
        transport.postJsonForResponse(linkPath(username, serviceId), envelope(command), JsonObject.serializer(), DibsClaim.serializer())
    }

    override suspend fun verifyLink(username: String, serviceId: String, command: JsonObject): DibsVerifyResult = wrap {
        transport.postJsonForResponse(linkPath(username, serviceId), envelope(command), JsonObject.serializer(), DibsVerifyResult.serializer())
    }

    private fun linkPath(username: String, serviceId: String): String =
        "$base/api/users/${URLEncoder.encode(username, "UTF-8")}/apps/${URLEncoder.encode(serviceId, "UTF-8")}/voici-name"

    private fun envelope(command: JsonObject) = buildJsonObject { put("command", command) }

    private inline fun <T> wrap(block: () -> T): T = try {
        block()
    } catch (e: HttpException) {
        val body = runCatching { Json.parseToJsonElement(e.body).jsonObject }.getOrNull()
        val message = runCatching { body?.get("error")?.jsonPrimitive?.content }.getOrNull()
        val code = runCatching { body?.get("code")?.jsonPrimitive?.content }.getOrNull()
        throw DibsClientException(e.status, message ?: FSStrings.get(R.string.http_2, e.status), code)
    }
}
