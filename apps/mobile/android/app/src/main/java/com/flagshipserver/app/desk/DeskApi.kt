package com.flagshipserver.app.desk

import com.flagshipserver.app.core.HexUtil
import com.google.crypto.tink.subtle.Ed25519Sign
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.longOrNull
import kotlinx.serialization.json.put
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody

/** This phone's place on a helpdesk: ids from the admin's signed desk record, and keys that never leave the phone. */
data class DeskProfile(
    val account: String,
    val orgId: String,
    val desk: String,
    val repId: String,
    val name: String,
    val signSeed: ByteArray,
    val kemSeed: ByteArray,
)

class DeskRefused(val code: String) : Exception(code)

data class CallOfferIn(val callerXwingPub: String, val offerSdp: String, val issuedAt: Long)

data class QueueCall(val callId: String, val state: String, val since: Long, val fromText: Boolean, val note: String?, val offer: CallOfferIn?)

data class Poll(val call: QueueCall?, val inboxKey: String?)

private fun JsonObject.str(k: String) = (this[k] as? JsonPrimitive)?.contentOrNull
private fun JsonObject.long(k: String) = (this[k] as? JsonPrimitive)?.longOrNull

/** The signed desk routes of the helpdesk Worker (apps/voici-desk). */
class DeskApi(
    private val http: OkHttpClient,
    private val origin: String,
    private val profile: DeskProfile,
    private val now: () -> Long = System::currentTimeMillis,
) {
    private val signer = Ed25519Sign(profile.signSeed)

    private fun sign(bytes: ByteArray) = HexUtil.encode(signer.sign(bytes))

    private suspend fun post(route: String, body: JsonObject): JsonObject = withContext(Dispatchers.IO) {
        val request = Request.Builder().url("${origin.trimEnd('/')}/api/desk/${profile.account}/$route")
            .post(body.toString().toRequestBody("application/json".toMediaType())).build()
        http.newCall(request).execute().use { res ->
            val json = runCatching { Json.parseToJsonElement(res.body?.string().orEmpty()) as JsonObject }.getOrNull()
            if (!res.isSuccessful || json == null) throw DeskRefused(json?.str("error") ?: "http-${res.code}")
            json
        }
    }

    /** `counter` must climb across restarts: the caller keeps it. */
    suspend fun shift(on: Boolean, counter: Long) {
        val dir = if (on) "in" else "out"
        val at = now()
        post("shift", buildJsonObject {
            put("orgId", profile.orgId); put("repId", profile.repId); put("desk", profile.desk)
            put("dir", dir); put("counter", counter); put("at", at)
            put("signature", sign(DeskProtocol.shift(profile.orgId, profile.repId, profile.desk, dir, counter, at)))
        })
    }

    suspend fun act(action: String = "poll", callId: String = "", answer: JsonObject? = null): Poll {
        val at = now()
        val got = post("desk", buildJsonObject {
            put("account", profile.account); put("desk", profile.desk)
            put("action", action); put("callId", callId); put("issuedAt", at)
            put("signature", sign(DeskProtocol.queueAction(profile.account, profile.desk, action, callId, at)))
            answer?.let { put("answer", it) }
        })
        val call = (got["call"] as? JsonObject)?.let { c ->
            QueueCall(
                callId = c.str("callId") ?: return@let null,
                state = c.str("state") ?: return@let null,
                since = c.long("since") ?: 0,
                fromText = c.str("fromText") == "true",
                note = c.str("note"),
                offer = (c["offer"] as? JsonObject)?.let { o ->
                    CallOfferIn(o.str("callerXwingPub") ?: return@let null, o.str("offerSdp") ?: return@let null, o.long("issuedAt") ?: return@let null)
                },
            )
        }
        return Poll(call, got.str("inboxKey"))
    }

    fun signAnswer(bytes: ByteArray): String = sign(bytes)
}
