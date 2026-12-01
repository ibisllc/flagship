// The overlay's QUIC stack on Android (docs/overlay-network.md §9.3, owner 2026-11-30): the box's own quinn client,
// built for the NDK as libflagship_overlay_ffi.so (rust/crates/flagship-overlay-ffi) and shipped beside the TURN
// responder in the pinned flagship-turn-android.zip. It takes a duplicate of the socket UdpDirectRegistry used for
// STUN and the punch (so the NAT mapping is the one the box punched toward), dials with ALPN flagship-overlay/1, and
// pins the certificate key to the SHA-256 the box's STK-signed binding names: a mismatch fails the handshake before a
// stream opens. A build without the library offers no path (UnavailableQuicDialer).

package com.flagshipserver.app.core.overlay

import android.os.ParcelFileDescriptor
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.DatagramSocket
import java.net.Inet6Address
import java.net.InetSocketAddress
import java.util.concurrent.atomic.AtomicInteger

/** The JNI surface of libflagship_overlay_ffi.so; handles are positive, failures negative ([END] only from a read). */
object QuinnQuic {
    private const val LIB = "flagship_overlay_ffi"
    const val END = -1
    const val ERR_ARGUMENT = -2
    const val ERR_HANDSHAKE = -3
    const val ERR_IO = -4
    const val ERR_HANDLE = -5
    const val ERR_SOCKET = -6
    const val MAX_TARGETS = 8
    const val MAX_WINDOW_MS = 10_000L

    @Volatile private var loaded: Boolean? = null

    /** False in a build without libflagship_overlay_ffi.so. */
    val available: Boolean
        get() = loaded ?: synchronized(this) {
            loaded ?: runCatching { System.loadLibrary(LIB) }.isSuccess.also { loaded = it }
        }

    /** The host JVM's tests load the library built for the host from its path. */
    internal fun loadFrom(path: String): Boolean = synchronized(this) {
        runCatching { System.load(path) }.isSuccess.also { if (it) loaded = true }
    }

    @JvmStatic external fun nativeDial(fd: Int, targets: ByteArray, alpn: ByteArray, spkiSha256: ByteArray, windowMs: Long): Long
    @JvmStatic external fun nativeCertificate(conn: Long): ByteArray?
    @JvmStatic external fun nativeIsOpen(conn: Long): Boolean
    @JvmStatic external fun nativeOpenStream(conn: Long): Long
    @JvmStatic external fun nativeRead(stream: Long, buf: ByteArray, off: Int, len: Int): Int
    @JvmStatic external fun nativeWrite(stream: Long, buf: ByteArray, off: Int, len: Int): Int
    @JvmStatic external fun nativeFinish(stream: Long): Int
    @JvmStatic external fun nativeCloseStream(stream: Long)
    @JvmStatic external fun nativeClose(conn: Long)
}

/**
 * [QuicDialer] over [QuinnQuic]. [socketFd] gives the socket's file descriptor and what to close once the library has
 * taken its own duplicate (on Android a ParcelFileDescriptor; the host JVM's tests read it another way).
 */
class QuinnQuicDialer(
    private val socketFd: (DatagramSocket) -> Pair<Int, AutoCloseable?> = ::androidFd,
) : QuicDialer {
    companion object {
        fun androidFd(socket: DatagramSocket): Pair<Int, AutoCloseable?> =
            ParcelFileDescriptor.fromDatagramSocket(socket).let { it.fd to it }

        /** The dialer this build can ship: quinn when its library loads, else none. */
        fun orUnavailable(): QuicDialer = if (QuinnQuic.available) QuinnQuicDialer() else UnavailableQuicDialer

        internal fun targetLines(targets: List<InetSocketAddress>): String? {
            val lines = targets.take(QuinnQuic.MAX_TARGETS).map { t ->
                val a = t.address ?: return null
                val h = a.hostAddress?.substringBefore('%') ?: return null
                if (a is Inet6Address) "[$h]:${t.port}" else "$h:${t.port}"
            }
            return lines.takeIf { it.isNotEmpty() }?.joinToString("\n")
        }
    }

    override fun dial(socket: DatagramSocket, targets: List<InetSocketAddress>, alpn: String, spkiSha256: String, windowMs: Long): Dialed? {
        if (!QuinnQuic.available) return null
        val lines = targetLines(targets) ?: return null
        val (fd, holder) = runCatching { socketFd(socket) }.getOrNull() ?: return null
        val conn = try {
            QuinnQuic.nativeDial(
                fd,
                lines.toByteArray(Charsets.UTF_8),
                alpn.toByteArray(Charsets.UTF_8),
                spkiSha256.lowercase().toByteArray(Charsets.UTF_8),
                windowMs.coerceIn(1L, QuinnQuic.MAX_WINDOW_MS),
            )
        } finally {
            runCatching { holder?.close() }
        }
        if (conn <= 0) return null
        val cert = QuinnQuic.nativeCertificate(conn) ?: run {
            QuinnQuic.nativeClose(conn)
            return null
        }
        // The library's endpoint holds its own duplicate of the socket, so the caller closes the phone's copy.
        return Dialed(QuinnSession(conn), cert, keepsSocket = false)
    }
}

private class QuinnSession(private val conn: Long) : QuicSession {
    override val isOpen: Boolean get() = QuinnQuic.nativeIsOpen(conn)

    override fun openStream(): Pair<InputStream, OutputStream> {
        val id = QuinnQuic.nativeOpenStream(conn)
        if (id <= 0) throw IOException("quic stream: $id")
        // The stream is forgotten once both halves are closed (or with its connection).
        val halves = AtomicInteger(2)
        val release = { if (halves.decrementAndGet() == 0) QuinnQuic.nativeCloseStream(id) }
        val input = object : InputStream() {
            private var closed = false
            override fun read(): Int {
                val b = ByteArray(1)
                return if (read(b, 0, 1) < 0) -1 else b[0].toInt() and 0xff
            }
            override fun read(b: ByteArray, off: Int, len: Int): Int {
                if (len == 0) return 0
                val n = QuinnQuic.nativeRead(id, b, off, len)
                if (n == QuinnQuic.END) return -1
                if (n < 0) throw IOException("quic read: $n")
                return n
            }
            override fun close() {
                if (closed) return
                closed = true
                release()
            }
        }
        val output = object : OutputStream() {
            private var closed = false
            override fun write(b: Int) = write(byteArrayOf(b.toByte()), 0, 1)
            override fun write(b: ByteArray, off: Int, len: Int) {
                if (len == 0) return
                val r = QuinnQuic.nativeWrite(id, b, off, len)
                if (r < 0) throw IOException("quic write: $r")
            }
            override fun close() {
                if (closed) return
                closed = true
                QuinnQuic.nativeFinish(id)
                release()
            }
        }
        return input to output
    }

    override fun close() = QuinnQuic.nativeClose(conn)
}
