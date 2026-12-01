// The phone's QUIC stack punching for real (docs/overlay-network.md §9.3): libflagship_overlay_ffi, the box's own quinn
// client built for this host, dials the box's real overlay binary from a DatagramSocket this code owns and first used
// for STUN, through QuinnQuicDialer and its JNI surface. The handshake pins the key the binary announced (another key
// is refused before any stream), and one stream carries bytes to the box's backend. Skipped unless both are built:
// `cd rust && cargo build -p flagship-overlay -p flagship-overlay-ffi`.

package com.flagshipserver.app.core.overlay

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.int
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import java.io.File
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import kotlin.concurrent.thread

/** The host JVM's file descriptor of [socket] (Android takes it from a ParcelFileDescriptor instead). */
private fun hostFd(socket: DatagramSocket): Pair<Int, AutoCloseable?> {
    val delegate = DatagramSocket::class.java.getDeclaredField("delegate").apply { isAccessible = true }.get(socket)
    val channel = delegate.javaClass.getDeclaredField("dc").apply { isAccessible = true }.get(delegate)
    return channel.javaClass.getDeclaredField("fdVal").apply { isAccessible = true }.getInt(channel) to null
}

class QuinnPunchTest {
    private fun built(name: String): File? {
        var dir: File? = File(System.getProperty("user.dir") ?: ".").absoluteFile
        repeat(14) {
            val f = File(dir ?: return null, "rust/target/debug/$name")
            if (f.isFile) return f
            dir = dir?.parentFile
        }
        return null
    }

    private fun library(): File? = built("libflagship_overlay_ffi.dylib") ?: built("libflagship_overlay_ffi.so")

    @Test fun quinnPunchesThroughOurSocketToTheBoxBinary() {
        val bin = built("flagship-overlay")?.takeIf { it.canExecute() }
        assumeTrue("flagship-overlay is not built", bin != null)
        val lib = library()
        assumeTrue("flagship-overlay-ffi is not built", lib != null)
        assertTrue(QuinnQuic.loadFrom(lib!!.path))
        val dialer = QuinnQuicDialer(::hostFd)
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
            // The phone's one socket, on the wildcard address as UdpDirectRegistry opens it: STUN first, then QUIC from
            // the same local port.
            val socket = DatagramSocket(0)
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
            assertNull(dialer.dial(DatagramSocket(0), target, OverlayPunch.ALPN, spki, 1000))
            proc.outputStream.write("""{"id":1,"op":"punch","nonce":"${"ab".repeat(16)}","targets":["127.0.0.1:${socket.localPort}"],"allow":["127.0.0.1"],"windowMs":1000}""".toByteArray() + '\n'.code.toByte())
            proc.outputStream.flush()
            assertEquals(true, Json.parseToJsonElement(out.readLine()).jsonObject["ok"]!!.jsonPrimitive.content.toBoolean())
            // A key other than the one the binding names fails the handshake: no session, no stream.
            assertNull(dialer.dial(DatagramSocket(0).also { other ->
                proc.outputStream.write("""{"id":2,"op":"punch","nonce":"${"cd".repeat(16)}","targets":["127.0.0.1:${other.localPort}"],"allow":["127.0.0.1"],"windowMs":1000}""".toByteArray() + '\n'.code.toByte())
                proc.outputStream.flush()
                out.readLine()
            }, target, OverlayPunch.ALPN, spki.reversed(), 1000))
            val dialed = dialer.dial(socket, target, OverlayPunch.ALPN, spki, 3000)
            assertNotNull(dialed)
            assertFalse(dialed!!.keepsSocket)
            // The certificate quinn saw is the one the binary announced (what the STK-signed binding names).
            assertEquals(spki, OverlayPunch.spkiSha256(dialed.certDer))
            val (inp, o) = dialed.session.openStream()
            o.write("over QUIC".toByteArray())
            o.close()
            assertEquals("over QUIC", String(inp.readBytes()))
            inp.close()
            assertTrue(dialed.session.isOpen)
            dialed.session.close()
            assertFalse(dialed.session.isOpen)
        } finally {
            proc.destroy()
            echo.close()
            backend.close()
        }
    }
}
