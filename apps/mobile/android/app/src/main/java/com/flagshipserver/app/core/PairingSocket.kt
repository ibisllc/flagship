// The `/qr-pipe` relay socket (v1/v2 pipe frames) that voi.ci sign-in and the call handoff still use; device pairing
// moved to QR pipe v3 (core/pq/QrRelayV3.kt, Q01 P08). These go with P09, which moves those channels to v3.

package com.flagshipserver.app.core

import com.flagshipserver.app.R
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.withTimeout
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.put
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.Response
import okhttp3.WebSocket
import okhttp3.WebSocketListener

/** Errors surfaced by the relay socket. */
sealed class PairingRelayError(message: String) : RuntimeException(message) {
    data class ConnectionFailed(val why: String) : PairingRelayError("Couldn't reach the relay: $why")
    object PeerMissing : PairingRelayError(FSStrings.get(R.string.the_other_device_isnt_connected_yet))
    object SessionExpired : PairingRelayError(FSStrings.get(R.string.this_pairing_code_expired_generate_a))
    data class RelayErr(val msg: String) : PairingRelayError("Relay: $msg")
}

internal data class PairingFrame(
    val kind: String,
    val phonePk: String? = null,
    val ciphertext: String? = null,
    val nonce: String? = null,
    val reason: String? = null,
)

internal class PairingSocket(
    private val client: OkHttpClient,
    private val url: String,
) {
    private val frames = Channel<PairingFrame>(Channel.UNLIMITED)
    private val opened = CompletableDeferred<Unit>()
    private var ws: WebSocket? = null

    suspend fun open() {
        ws = client.newWebSocket(Request.Builder().url(url).build(), object : WebSocketListener() {
            override fun onOpen(webSocket: WebSocket, response: Response) {
                opened.complete(Unit)
            }

            override fun onMessage(webSocket: WebSocket, text: String) {
                val obj = runCatching { json.parseToJsonElement(text) as? JsonObject }.getOrNull() ?: return
                val kind = obj.str("kind") ?: return
                frames.trySend(PairingFrame(kind, obj.str("phonePk"), obj.str("ciphertext"), obj.str("nonce"), obj.str("reason")))
            }

            override fun onClosed(webSocket: WebSocket, code: Int, reason: String) {
                frames.close()
            }

            override fun onFailure(webSocket: WebSocket, t: Throwable, response: Response?) {
                val err: PairingRelayError =
                    if (response?.code == 410) PairingRelayError.SessionExpired
                    else PairingRelayError.ConnectionFailed(t.message ?: "websocket failure")
                opened.completeExceptionally(err)
                frames.close(err)
            }
        })
        opened.await()
    }

    fun send(build: kotlinx.serialization.json.JsonObjectBuilder.() -> Unit) {
        val sock = ws ?: throw PairingRelayError.ConnectionFailed("not open")
        if (!sock.send(buildJsonObject(build).toString())) {
            throw PairingRelayError.ConnectionFailed("the relay connection dropped")
        }
    }

    suspend fun next(): PairingFrame {
        val r = frames.receiveCatching()
        r.getOrNull()?.let { return it }
        throw (r.exceptionOrNull() as? PairingRelayError)
            ?: PairingRelayError.ConnectionFailed(r.exceptionOrNull()?.message ?: "the relay closed the connection")
    }

    fun close() {
        runCatching { ws?.close(1000, "done") }
        ws = null
        frames.close()
    }

    private fun JsonObject.str(key: String): String? = (this[key] as? JsonPrimitive)?.takeIf { it.isString }?.contentOrNull

    companion object {
        private val json = Json { ignoreUnknownKeys = true }
    }
}

internal fun PairingFrame.asTerminalError(): PairingRelayError? = when (kind) {
    "peer-missing" -> PairingRelayError.PeerMissing
    "expired" -> PairingRelayError.SessionExpired
    "error" -> PairingRelayError.RelayErr(reason ?: "unspecified")
    "rebind" -> PairingRelayError.RelayErr("that pairing code is already in use")
    else -> null
}

