// Confirms a QUIC stack can punch for the phone before the provider is built on it (docs/overlay-network.md §9.3):
// kwik (pure Java) dials the box's real overlay binary from a DatagramSocket this code owns and first used for STUN,
// the certificate it shows hashes to what the binary announced, and one stream carries bytes to the box's backend.
// Skipped unless the binary is built (`cd rust && cargo build -p flagship-overlay`). kwik is a test dependency
// only: it is LGPL-3.0, so the app ships UnavailableQuicDialer until the owner decides.

package com.flagshipserver.app.core.overlay

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.int
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assume.assumeTrue
import org.junit.Test
import tech.kwik.core.QuicClientConnection
import java.io.File
import java.io.InputStream
import java.io.OutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.URI
import java.time.Duration
import kotlin.concurrent.thread

/** The QuicDialer the app would ship with kwik: one target at a time (kwik reads the socket it is given). */
class KwikQuicDialer : QuicDialer {
    override fun dial(socket: DatagramSocket, targets: List<InetSocketAddress>, alpn: String, windowMs: Long): Dialed? {
        val each = (windowMs / targets.size.coerceAtLeast(1)).coerceAtLeast(500)
        for (t in targets) {
            val host = t.address.hostAddress!!.let { if (it.contains(':')) "[$it]" else it }
            val conn = QuicClientConnection.newBuilder()
                .uri(URI("https://$host:${t.port}"))
                .applicationProtocol(alpn)
                .noServerCertificateCheck()
                .socketFactory { socket }
                .connectTimeout(Duration.ofMillis(each))
                .build()
            try {
                conn.connect()
            } catch (_: Exception) {
                continue
            }
            val cert = conn.serverCertificateChain.firstOrNull()?.encoded ?: run { conn.close(); return null }
            return Dialed(object : QuicSession {
                override val isOpen get() = conn.isConnected
                override fun openStream(): Pair<InputStream, OutputStream> = conn.createStream(true).let { it.inputStream to it.outputStream }
                override fun close() = conn.close()
            }, cert)
        }
        return null
    }
}

class KwikPunchTest {
    private fun binary(): File? {
        var dir: File? = File(System.getProperty("user.dir") ?: ".").absoluteFile
        repeat(14) {
            val f = File(dir ?: return null, "rust/target/debug/flagship-overlay")
            if (f.canExecute()) return f
            dir = dir?.parentFile
        }
        return null
    }

    @Test fun kwikPunchesThroughOurSocketToTheBoxBinary() {
        val bin = binary()
        assumeTrue("flagship-overlay is not built", bin != null)
        // The box's backend stand-in: echoes bytes.
        val backend = ServerSocket(0, 8, InetAddress.getLoopbackAddress())
        thread(isDaemon = true) { while (true) { val s = runCatching { backend.accept() }.getOrNull() ?: break; thread(isDaemon = true) { runCatching { s.getInputStream().copyTo(s.getOutputStream()) }; s.close() } } }
        // A STUN echo, as a relay runs one.
        val echo = DatagramSocket(0, InetAddress.getLoopbackAddress())
        thread(isDaemon = true) {
            val buf = ByteArray(600)
            while (!echo.isClosed) {
                val p = DatagramPacket(buf, buf.size)
                runCatching { echo.receive(p) }.onFailure { return@thread }
                val tx = p.data.copyOfRange(8, 20)
                val ip = p.address.address
                val port = p.port
                val resp = ByteArray(32)
                resp[0] = 0x01; resp[1] = 0x01; resp[3] = 12
                resp[4] = 0x21; resp[5] = 0x12; resp[6] = 0xa4.toByte(); resp[7] = 0x42
                tx.copyInto(resp, 8)
                resp[21] = 0x20; resp[23] = 8; resp[25] = 1
                val xport = port xor 0x2112
                resp[26] = (xport shr 8).toByte(); resp[27] = xport.toByte()
                val cookie = byteArrayOf(0x21, 0x12, 0xa4.toByte(), 0x42)
                for (i in 0 until 4) resp[28 + i] = (ip[i].toInt() xor cookie[i].toInt()).toByte()
                echo.send(DatagramPacket(resp, resp.size, p.socketAddress))
            }
        }
        val proc = ProcessBuilder(bin!!.path, "--listen", "127.0.0.1:0", "--backend", "127.0.0.1:${backend.localPort}").start()
        try {
            val out = proc.inputStream.bufferedReader()
            val ready = Json.parseToJsonElement(out.readLine()).jsonObject
            val port = ready["port"]!!.jsonPrimitive.int
            val spki = ready["spkiSha256"]!!.jsonPrimitive.content
            // The phone's one socket: STUN first, then QUIC from the same local port.
            val socket = DatagramSocket(0, InetAddress.getLoopbackAddress())
            val tx = ByteArray(12) { it.toByte() }
            socket.send(DatagramPacket(OverlayPunch.stunRequest(tx), 20, InetSocketAddress(InetAddress.getLoopbackAddress(), echo.localPort)))
            val p = DatagramPacket(ByteArray(600), 600)
            socket.soTimeout = 2000
            socket.receive(p)
            val mapped = OverlayPunch.parseStunResponse(p.data.copyOf(p.length), tx)
            assertEquals(OverlayPunch.Mapped("127.0.0.1", socket.localPort), mapped)
            socket.soTimeout = 0
            val target = listOf(InetSocketAddress(InetAddress.getLoopbackAddress(), port))
            // Before the box punches (no offer named this address), the box refuses the connection.
            assertNull(KwikQuicDialer().dial(DatagramSocket(0, InetAddress.getLoopbackAddress()), target, OverlayPunch.ALPN, 1000))
            proc.outputStream.write("""{"id":1,"op":"punch","nonce":"${"ab".repeat(16)}","targets":["127.0.0.1:${socket.localPort}"],"allow":["127.0.0.1"],"windowMs":1000}""".toByteArray() + '\n'.code.toByte())
            proc.outputStream.flush()
            assertEquals(true, Json.parseToJsonElement(out.readLine()).jsonObject["ok"]!!.jsonPrimitive.content.toBoolean())
            val dialed = KwikQuicDialer().dial(socket, target, OverlayPunch.ALPN, 3000)
            assertNotNull(dialed)
            // The certificate kwik saw is the one the binary announced (what the STK-signed binding names).
            assertEquals(spki, OverlayPunch.spkiSha256(dialed!!.certDer))
            val (inp, o) = dialed.session.openStream()
            o.write("over QUIC".toByteArray())
            o.close()
            assertEquals("over QUIC", String(inp.readBytes()))
            dialed.session.close()
        } finally {
            proc.destroy()
            echo.close()
            backend.close()
        }
    }
}
