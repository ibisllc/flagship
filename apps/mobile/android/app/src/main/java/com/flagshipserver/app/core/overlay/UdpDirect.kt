// The overlay's `udp-direct` provider on Android (docs/overlay-network.md §9). In the background, never in front of
// a request: the phone asks two relay echo endpoints from one DatagramSocket it owns, sends its candidates to its own
// box over the relayed TLS (`POST /api/screens/overlay/punch`), checks that the box's STK vouched for the outer QUIC
// key and that this STK derives the overlay address being dialed, and dials the box's candidates from that same
// socket while the box punches back. A connection that comes up is offered to OkHttp as the box's overlay address,
// which LanAwareSocketFactory turns into a loopback bridge: each TCP connection becomes one QUIC stream carrying the
// same TLS the relay carries, so the box's certificate pin and pq-session are unchanged.
//
// The QUIC stack is behind [QuicDialer]: the box's own quinn through the NDK ([QuinnQuicDialer], owner 2026-11-30).
// A build without its library gets [UnavailableQuicDialer]: the provider never offers a path and every request keeps
// the routes it had.

package com.flagshipserver.app.core.overlay

import com.flagshipserver.app.core.HexUtil
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import java.io.InputStream
import java.io.OutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet6Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.NetworkInterface
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketTimeoutException
import java.security.SecureRandom
import java.util.concurrent.ConcurrentHashMap

/** One QUIC connection to a box; each stream carries one TLS connection. */
interface QuicSession {
    val isOpen: Boolean
    fun openStream(): Pair<InputStream, OutputStream>
    fun close()
}

/**
 * What a QUIC stack gives back: the session and the certificate (DER) its handshake showed. [keepsSocket]: the stack
 * reads the caller's socket itself, so the caller must leave it open; otherwise the caller closes it.
 */
class Dialed(val session: QuicSession, val certDer: ByteArray, val keepsSocket: Boolean = true)

fun interface QuicDialer {
    /**
     * Dial every target from [socket] (the socket the echo answers came from, so the punched mapping is the one used)
     * with ALPN [alpn]; the first handshake within [windowMs] wins. The certificate's SubjectPublicKeyInfo must hash to
     * [spkiSha256], the key the STK-signed binding names (checked by the caller before it dials): a stack that can pin
     * fails the handshake on any other key, and the caller checks [Dialed.certDer] again before it opens a stream.
     */
    fun dial(socket: DatagramSocket, targets: List<InetSocketAddress>, alpn: String, spkiSha256: String, windowMs: Long): Dialed?
}

/** No QUIC stack on this build: the provider offers no path (the reason is in the class comment above). */
object UnavailableQuicDialer : QuicDialer {
    override fun dial(socket: DatagramSocket, targets: List<InetSocketAddress>, alpn: String, spkiSha256: String, windowMs: Long): Dialed? = null
}

class UdpDirectRegistry(
    private val dialer: QuicDialer = QuinnQuicDialer.orUnavailable(),
    private val clock: () -> Long = { System.currentTimeMillis() },
    private val scope: CoroutineScope = CoroutineScope(SupervisorJob() + Dispatchers.IO),
    /** The phone's interface addresses that may be host candidates. */
    private val interfaceAddresses: () -> List<InetAddress> = ::localAddresses,
    private val log: (String) -> Unit = {},
) {
    companion object {
        val shared = UdpDirectRegistry()
        const val RETRY_MS = 5 * 60_000L
        private const val ECHO_TIMEOUT_MS = 1_500

        fun localAddresses(): List<InetAddress> = runCatching {
            NetworkInterface.getNetworkInterfaces().toList().filter { it.isUp && !it.isLoopback }.flatMap { it.inetAddresses.toList() }
        }.getOrDefault(emptyList())
    }

    internal class Live(val overlayAddress: String, val bridge: ServerSocket, val session: QuicSession)

    private val live = ConcurrentHashMap<String, Live>()
    private val lastTry = ConcurrentHashMap<String, Long>()
    private val running = ConcurrentHashMap.newKeySet<String>()

    val available: Boolean get() = dialer !== UnavailableQuicDialer

    /** The box's overlay address while a punched connection to it is up. */
    fun overlayAddressFor(host: String): String? = live[host.lowercase()]?.takeIf { it.session.isOpen }?.overlayAddress

    /** The loopback bridge port for an overlay address OkHttp is connecting to. */
    fun bridgePortFor(address: String): Int? {
        val canon = OverlayAddress.parse(address)?.let(OverlayAddress::format) ?: return null
        return live.values.firstOrNull { it.overlayAddress == canon && it.session.isOpen }?.bridge?.localPort
    }

    fun isOverlayRoute(address: String): Boolean = OverlayAddress.isOverlay(address.substringBefore('%'))

    fun markFailed(host: String) {
        live.remove(host.lowercase())?.let { close(it) }
        lastTry[host.lowercase()] = clock()
    }

    fun onNetworkChanged() {
        for (k in live.keys.toList()) live.remove(k)?.let { close(it) }
        lastTry.clear()
    }

    private fun close(l: Live) {
        runCatching { l.bridge.close() }
        runCatching { l.session.close() }
    }

    /**
     * Try a punched path to [box] in the background, at most every [RETRY_MS]. Only for a peer the picker lets see an
     * address: a stranger is never sent an offer (and so never learns a candidate), whatever [post] would do.
     */
    fun refresh(
        box: String,
        stkPub: ByteArray,
        trust: PeerTrust,
        strangerDirectOptIn: Boolean = false,
        post: suspend (JsonObject) -> JsonElement?,
        echo: suspend () -> List<InetSocketAddress>,
    ) {
        if (!PeerPathPicker.mayShowAddress(PeerPathPicker.Policy(trust, strangerDirectOptIn))) return
        if (!available) return
        val b = box.lowercase()
        if (overlayAddressFor(b) != null) return
        val last = lastTry[b]
        if (last != null && clock() - last < RETRY_MS) return
        if (!running.add(b)) return
        lastTry[b] = clock()
        scope.launch {
            try {
                attempt(b, stkPub, post, echo())?.let { live[b] = it }
            } catch (e: Exception) {
                log("udp-direct to $b: ${e.javaClass.simpleName}")
            } finally {
                running.remove(b)
            }
        }
    }

    /** One attempt, start to finish; null when any step says no. Visible for tests. */
    internal suspend fun attempt(box: String, stkPub: ByteArray, post: suspend (JsonObject) -> JsonElement?, echo: List<InetSocketAddress>): Live? {
        val socket = DatagramSocket(0)
        var handedOver = false
        try {
            val answers = reflect(socket, echo.take(4))
            val port = socket.localPort
            val host = interfaceAddresses().mapNotNull { a ->
                val text = (a as? Inet6Address)?.let { it.hostAddress?.substringBefore('%') } ?: a.hostAddress ?: return@mapNotNull null
                com.flagshipserver.app.core.DirectAccess.canonicalIp(text)?.let { OverlayPunch.Candidate("host", it, port) }
            }
            val srflx = answers.map { OverlayPunch.Candidate("srflx", it.mapped.address, it.mapped.port) }
            val local = OverlayPunch.Side(OverlayPunch.offerable(srflx + host), OverlayPunch.classify(answers))
            if (local.candidates.isEmpty()) return null
            val nonce = HexUtil.encode(ByteArray(16).also { SecureRandom().nextBytes(it) })
            val answer = OverlayPunch.parseAnswer(post(OverlayPunch.offerJson(nonce, local.candidates, local.mapping))) as? OverlayPunch.Answer.Ok ?: return null
            if (answer.nonce != nonce) return null
            val overlay = OverlayAddress.address(OverlayAddress.Role.BOX_STK, stkPub)
            val keyHex = HexUtil.encode(stkPub)
            if (OverlayPunch.checkQuicPeer(answer.quicKey, answer.signatureHex, overlay, "box-stk", keyHex, answer.spkiSha256, clock()) != null) return null
            val plan = OverlayPunch.plan(local, answer.side) as? OverlayPunch.Plan.Try ?: return null
            val targets = plan.targets.map { InetSocketAddress(InetAddress.getByName(it.address), it.port) }
            val dialed = dialer.dial(socket, targets, OverlayPunch.ALPN, answer.spkiSha256, minOf(answer.windowMs, OverlayPunch.WINDOW_MS)) ?: return null
            handedOver = dialed.keepsSocket
            // The outer handshake showed a certificate: it must be the one the box's STK vouched for, before a stream
            // (and with it the inner TLS) opens.
            if (OverlayPunch.spkiSha256(dialed.certDer) != answer.spkiSha256) {
                dialed.session.close()
                return null
            }
            return Live(overlay, bridge(dialed.session), dialed.session)
        } finally {
            if (!handedOver) socket.close()
        }
    }

    private fun reflect(socket: DatagramSocket, servers: List<InetSocketAddress>): List<OverlayPunch.EchoAnswer> {
        if (servers.isEmpty()) return emptyList()
        val rng = SecureRandom()
        val asks = servers.map { it to ByteArray(12).also(rng::nextBytes) }
        for ((s, tx) in asks) runCatching { socket.send(DatagramPacket(OverlayPunch.stunRequest(tx), 20, s)) }
        val out = ArrayList<OverlayPunch.EchoAnswer>()
        val deadline = clock() + ECHO_TIMEOUT_MS
        val buf = ByteArray(600)
        val old = socket.soTimeout
        try {
            while (out.size < asks.size) {
                val left = deadline - clock()
                if (left <= 0) break
                socket.soTimeout = left.toInt().coerceAtLeast(1)
                val p = DatagramPacket(buf, buf.size)
                try {
                    socket.receive(p)
                } catch (_: SocketTimeoutException) {
                    break
                }
                val from = InetSocketAddress(p.address, p.port)
                for ((s, tx) in asks) {
                    if (s != from || out.any { it.server == s.toString() }) continue
                    OverlayPunch.parseStunResponse(p.data.copyOf(p.length), tx)?.let { out += OverlayPunch.EchoAnswer(s.toString(), it) }
                }
            }
        } finally {
            socket.soTimeout = old
        }
        return out
    }

    /** A loopback port whose every connection is one stream on [session]. */
    private fun bridge(session: QuicSession): ServerSocket {
        val server = ServerSocket(0, 16, InetAddress.getLoopbackAddress())
        Thread({
            while (!server.isClosed && session.isOpen) {
                val client = runCatching { server.accept() }.getOrNull() ?: break
                Thread({ pipe(client, session) }, "udp-direct-stream").apply { isDaemon = true }.start()
            }
            runCatching { server.close() }
        }, "udp-direct-bridge").apply { isDaemon = true }.start()
        return server
    }

    private fun pipe(client: Socket, session: QuicSession) {
        val (inp, out) = try {
            session.openStream()
        } catch (_: Exception) {
            runCatching { client.close() }
            return
        }
        val up = Thread({
            runCatching { client.getInputStream().copyTo(out) }
            runCatching { out.close() }
        }, "udp-direct-up").apply { isDaemon = true }
        up.start()
        runCatching { inp.copyTo(client.getOutputStream()) }
        runCatching { client.shutdownOutput() }
        up.join(30_000)
        runCatching { inp.close() }
        runCatching { client.close() }
    }
}

/** The punched path as a picker input: proven while its connection is up (it proved itself in the handshake). */
class UdpDirectPathProvider(private val registry: UdpDirectRegistry = UdpDirectRegistry.shared) : PeerPathProvider {
    override fun paths(host: String): List<PeerPathPicker.Path> {
        val a = registry.overlayAddressFor(host) ?: return emptyList()
        return listOf(PeerPathPicker.Path(a, PeerPathKind.UDP_DIRECT, PeerPathState.PROVEN))
    }
}

/** The relays' UDP echo endpoints in a `/api/services/endpoints` body (`udpEcho`), at most four. */
fun udpEchoEndpoints(body: String): List<InetSocketAddress> {
    val o = runCatching { kotlinx.serialization.json.Json.parseToJsonElement(body) as? JsonObject }.getOrNull() ?: return emptyList()
    val list = o["udpEcho"] as? kotlinx.serialization.json.JsonArray ?: return emptyList()
    return list.mapNotNull { e ->
        val x = e as? JsonObject ?: return@mapNotNull null
        val a = (x["address"] as? kotlinx.serialization.json.JsonPrimitive)?.takeIf { it.isString }?.content ?: return@mapNotNull null
        val p = (x["port"] as? kotlinx.serialization.json.JsonPrimitive)?.content?.toIntOrNull()?.takeIf { it in 1..65535 } ?: return@mapNotNull null
        if (com.flagshipserver.app.core.DirectAccess.canonicalIp(a) == null) return@mapNotNull null
        InetSocketAddress(InetAddress.getByName(a), p)
    }.take(4)
}
