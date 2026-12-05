package com.flagshipserver.app.core.pq

import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.Response
import okhttp3.WebSocket
import okhttp3.WebSocketListener

/**
 * The relay leg of QR pipe v3 (docs/architecture-v2/pq-suites.md §34.1, §34.3): `/qr-pipe/<sid>?role=…&v=3` on the
 * control apex, a two-way pipe for one session (apps/com/src/buildRelay.ts "v3"). The displayer connects as `browser`,
 * the scanner as `phone`. The relay sees only the key-agreement frames and AES-GCM boxes; every check is [QrPipeV3]'s.
 * Relay notices (`{ kind }`) are kept apart from pipe frames (`{ t }`); any end of the session (the peer left, expired,
 * a bad frame, the socket closed) fails the next read with `session-closed` or `expired`. One attempt per session:
 * nothing reconnects (re-review R-6). Port of the webapp's `lib/qrRelayV3.js` and iOS `QrRelayV3.swift`.
 */
interface QrRelayV3Pipe {
    /** Sends one frame (sent as its canonical text). */
    suspend fun send(frame: JsonObject)

    /** The next pipe frame, as the text the relay forwarded ([QrPipeV3] parses it strictly). */
    suspend fun next(): JsonElement

    /** Displayer only: returns once the scanner joined the session. */
    suspend fun peerJoined()

    /** Sends `{ "t": "abort" }` (best effort) and closes: the session ends for both sides. */
    suspend fun abort()

    /** Closes the socket (the session ends for the other side too). */
    suspend fun close()
}

enum class QrRelayV3Role { DISPLAYER, SCANNER }

/** Opens the relay for one session; tests pass an in-memory pair. */
typealias QrRelayV3Opener = suspend (sid: ByteArray, role: QrRelayV3Role) -> QrRelayV3Pipe

/** Frames, the peer-joined notice and the end of the session; shared by the live socket and the in-memory pair. */
internal class QrRelayV3Inbox {
    private val frames = Channel<JsonElement>(Channel.UNLIMITED)
    private val joined = CompletableDeferred<Unit>()
    private val lock = Mutex()

    @Volatile
    var ended: String? = null
        private set

    fun push(frame: JsonElement) {
        if (ended == null) frames.trySend(frame)
    }

    fun markJoined() {
        joined.complete(Unit)
    }

    fun fail(code: String) {
        if (ended != null) return
        ended = code
        frames.close(QrPipeException(code))
        joined.completeExceptionally(QrPipeException(code))
    }

    suspend fun next(): JsonElement = lock.withLock {
        val r = frames.receiveCatching()
        r.getOrNull() ?: throw QrPipeException(ended ?: "session-closed")
    }

    suspend fun peerJoined() = joined.await()
}

/** The live relay over an OkHttp web socket. */
class LiveQrRelayV3 private constructor() : QrRelayV3Pipe {
    private val inbox = QrRelayV3Inbox()
    private var ws: WebSocket? = null

    companion object {
        /** `wss://<controlHost>/qr-pipe/<sid>?role=browser|phone&v=3`; returns once the relay accepted the socket. */
        suspend fun open(sid: ByteArray, role: QrRelayV3Role, controlHost: String, secure: Boolean = true, client: OkHttpClient = OkHttpClient()): LiveQrRelayV3 {
            if (sid.size != QrPipeV3.SID_LEN) throw QrPipeException("bad-encoding")
            val r = if (role == QrRelayV3Role.DISPLAYER) "browser" else "phone"
            val url = "${if (secure) "https" else "http"}://$controlHost/qr-pipe/${QrPipeV3.b64u(sid)}?role=$r&v=3"
            val pipe = LiveQrRelayV3()
            val accepted = CompletableDeferred<Unit>()
            pipe.ws = client.newWebSocket(Request.Builder().url(url).build(), pipe.listener(accepted))
            try {
                accepted.await()
            } catch (e: QrPipeException) {
                pipe.ws?.cancel()
                throw e
            }
            return pipe
        }
    }

    private fun listener(accepted: CompletableDeferred<Unit>) = object : WebSocketListener() {
        override fun onMessage(webSocket: WebSocket, text: String) {
            val o = if (text.length <= QrPipeV3.FRAME_MAX) StrictJson.parse(text) as? JsonObject else null
            if (o == null) {
                end("session-closed", webSocket)
                return
            }
            val kind = (o["kind"] as? JsonPrimitive)?.takeIf { it.isString }?.content
            if (kind == null) {
                inbox.push(JsonPrimitive(text))
                return
            }
            when (kind) {
                "accepted" -> accepted.complete(Unit)
                "peer-joined" -> inbox.markJoined()
                else -> end(if (kind == "expired") "expired" else "session-closed", webSocket)
            }
        }

        override fun onClosed(webSocket: WebSocket, code: Int, reason: String) = end("session-closed", null)
        override fun onClosing(webSocket: WebSocket, code: Int, reason: String) = end("session-closed", webSocket)
        override fun onFailure(webSocket: WebSocket, t: Throwable, response: Response?) = end("session-closed", null)

        private fun end(code: String, socket: WebSocket?) {
            inbox.fail(code)
            accepted.completeExceptionally(QrPipeException(code))
            socket?.close(1000, null)
        }
    }

    override suspend fun send(frame: JsonObject) {
        inbox.ended?.let { throw QrPipeException(it) }
        if (ws?.send(AuthState.canonicalJson(frame)) != true) {
            inbox.fail("session-closed")
            throw QrPipeException("session-closed")
        }
    }

    override suspend fun next(): JsonElement = inbox.next()
    override suspend fun peerJoined() = inbox.peerJoined()

    override suspend fun abort() {
        if (inbox.ended == null) ws?.send(AuthState.canonicalJson(QrPipeV3.ABORT_FRAME))
        close()
    }

    override suspend fun close() {
        inbox.fail("session-closed")
        ws?.close(1000, null)
    }
}

/**
 * Two ends of an in-memory relay with the v3 relay's behaviour (frames forwarded as text, `peer-joined` to the
 * displayer, an abort or close ends it for both). Tests and the mock gym.
 */
class MemoryQrRelayV3 private constructor() : QrRelayV3Pipe {
    private val inbox = QrRelayV3Inbox()
    private var peer: MemoryQrRelayV3? = null

    companion object {
        /** (displayer, scanner); the displayer sees `peer-joined` at once. */
        fun pair(): Pair<MemoryQrRelayV3, MemoryQrRelayV3> {
            val d = MemoryQrRelayV3()
            val s = MemoryQrRelayV3()
            d.peer = s
            s.peer = d
            d.inbox.markJoined()
            return d to s
        }
    }

    override suspend fun send(frame: JsonObject) {
        inbox.ended?.let { throw QrPipeException(it) }
        if (QrPipeV3.isAbort(frame)) {
            close()
            return
        }
        peer?.inbox?.push(JsonPrimitive(AuthState.canonicalJson(frame)))
    }

    override suspend fun next(): JsonElement = inbox.next()
    override suspend fun peerJoined() = inbox.peerJoined()
    override suspend fun abort() = close()

    override suspend fun close() {
        peer?.inbox?.fail("session-closed")
        inbox.fail("session-closed")
    }
}
