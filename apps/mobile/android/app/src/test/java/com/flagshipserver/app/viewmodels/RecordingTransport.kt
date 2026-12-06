package com.flagshipserver.app.viewmodels

import com.flagshipserver.app.core.HttpResponse
import com.flagshipserver.app.core.JsonHttpTransport
import kotlinx.serialization.KSerializer
import kotlinx.serialization.json.Json

// Records the last pod-direct POST (the journal and front-page tests).
class RecordingTransport(private val canned: String) : JsonHttpTransport {
    override val json: Json = Json { ignoreUnknownKeys = true; encodeDefaults = true; explicitNulls = false }
    var lastUrl: String? = null
    var lastBody: String? = null
    fun <T> decode(serializer: KSerializer<T>): T = json.decodeFromString(serializer, lastBody!!)

    override suspend fun execute(method: String, url: String, body: ByteArray?, contentType: String?, extraHeaders: Map<String, String>, accept: Set<Int>): HttpResponse {
        lastUrl = url; return HttpResponse(200, canned.toByteArray(), emptyMap())
    }
    override suspend fun <T> postJson(url: String, body: T, serializer: KSerializer<T>, accept: Set<Int>, extraHeaders: Map<String, String>) {
        lastUrl = url; lastBody = json.encodeToString(serializer, body)
    }
    override suspend fun <T, R> postJsonForResponse(url: String, body: T, serializer: KSerializer<T>, responseSerializer: KSerializer<R>, extraHeaders: Map<String, String>): R {
        lastUrl = url; lastBody = json.encodeToString(serializer, body)
        return json.decodeFromString(responseSerializer, canned)
    }
    override suspend fun <R> getJson(url: String, responseSerializer: KSerializer<R>, extraHeaders: Map<String, String>): R = error("unused")
    override suspend fun deleteJson(url: String, accept: Set<Int>, extraHeaders: Map<String, String>) = error("unused")
}
