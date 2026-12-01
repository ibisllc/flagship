// The udp-direct provider's flow (docs/overlay-network.md §9) against a fake box and a fake QUIC stack: who is ever
// sent an offer, what an answer must prove before a dial, the certificate check before a stream, and the bridge
// OkHttp's socket factory connects to.

package com.flagshipserver.app.core.overlay

import com.flagshipserver.app.core.HexUtil
import com.flagshipserver.app.core.LanAwareSocketFactory
import com.google.crypto.tink.subtle.Ed25519Sign
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.io.PipedInputStream
import java.io.PipedOutputStream
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.security.MessageDigest

class UdpDirectTest {
    private val seed = ByteArray(32) { 0x31 }
    private val stk = Ed25519Sign.KeyPair.newKeyPairFromSeed(seed).publicKey

    /** Just enough of an X.509 shape for the SPKI walk: [0]{ver}, serial, alg, issuer, validity, subject, spki. */
    private fun cert(spki: ByteArray): ByteArray {
        fun tlv(tag: Int, body: ByteArray) = byteArrayOf(tag.toByte(), body.size.toByte()) + body
        val tbs = tlv(0xa0, tlv(0x02, byteArrayOf(2))) + tlv(0x02, byteArrayOf(1)) + tlv(0x30, ByteArray(0)) + tlv(0x30, ByteArray(0)) +
            tlv(0x30, ByteArray(0)) + tlv(0x30, ByteArray(0)) + spki
        return tlv(0x30, tlv(0x30, tbs))
    }

    private val spki = byteArrayOf(0x30, 0x03, 0x02, 0x01, 0x07)
    private val spkiHex = HexUtil.encode(MessageDigest.getInstance("SHA-256").digest(spki))

    private fun answer(nonce: String, spkiSha: String = spkiHex, signer: ByteArray = seed): JsonObject {
        val now = System.currentTimeMillis()
        val key = OverlayPunch.QuicKey("box-stk", HexUtil.encode(stk), spkiSha, now, now + 3_600_000)
        val sig = HexUtil.encode(Ed25519Sign(signer).sign(OverlayPunch.canonical(key)))
        val binding = JsonObject(mapOf("role" to JsonPrimitive(key.role), "nodeKeyHex" to JsonPrimitive(key.nodeKeyHex), "spkiSha256" to JsonPrimitive(key.spkiSha256), "issuedAt" to JsonPrimitive(key.issuedAt), "expiresAt" to JsonPrimitive(key.expiresAt)))
        return JsonObject(mapOf(
            "v" to JsonPrimitive(1), "nonce" to JsonPrimitive(nonce),
            "candidates" to kotlinx.serialization.json.JsonArray(listOf(OverlayPunch.Candidate("srflx", "93.184.216.34", 4433).json())),
            "mapping" to JsonPrimitive("independent"),
            "quicKey" to JsonObject(mapOf("binding" to binding, "signatureHex" to JsonPrimitive(sig))),
            "windowMs" to JsonPrimitive(3000),
        ))
    }

    /** A QUIC session whose every stream echoes, so the bridge can be read back. */
    private class EchoSession : QuicSession {
        var open = true
        var streams = 0
        override val isOpen get() = open
        override fun openStream(): Pair<java.io.InputStream, java.io.OutputStream> {
            streams++
            val toApp = PipedInputStream(65536)
            val sink = PipedOutputStream(toApp)
            val fromApp = object : java.io.OutputStream() {
                override fun write(b: Int) = sink.write(b)
                override fun write(b: ByteArray, off: Int, len: Int) { sink.write(b, off, len); sink.flush() }
                override fun close() = sink.close()
            }
            return toApp to fromApp
        }
        override fun close() { open = false }
    }

    private class FakeDialer(val certDer: ByteArray, val session: EchoSession = EchoSession()) : QuicDialer {
        var dialed: List<InetSocketAddress>? = null
        var pinned: String? = null
        override fun dial(socket: DatagramSocket, targets: List<InetSocketAddress>, alpn: String, spkiSha256: String, windowMs: Long): Dialed? {
            assertEquals(OverlayPunch.ALPN, alpn)
            pinned = spkiSha256
            dialed = targets
            return Dialed(session, certDer)
        }
    }

    private fun registry(dialer: QuicDialer) = UdpDirectRegistry(dialer, interfaceAddresses = { listOf(InetAddress.getByName("192.168.1.30")) })

    @Test fun aStrangerIsNeverSentAnOffer() {
        var posted = 0
        val r = registry(FakeDialer(cert(spki)))
        r.refresh("home.alice.flagship.services", stk, PeerTrust.STRANGER, post = { posted++; null }, echo = { emptyList() })
        Thread.sleep(100)
        assertEquals(0, posted)
        assertNull(r.overlayAddressFor("home.alice.flagship.services"))
        // A build without a QUIC stack never offers anything either.
        val none = UdpDirectRegistry(UnavailableQuicDialer)
        assertFalse(none.available)
        none.refresh("home.alice.flagship.services", stk, PeerTrust.OWN, post = { posted++; null }, echo = { emptyList() })
        Thread.sleep(50)
        assertEquals(0, posted)
    }

    @Test fun anOwnBoxIsPunchedThenReachedThroughTheBridge() = runBlocking {
        val dialer = FakeDialer(cert(spki))
        val r = registry(dialer)
        var offer: JsonElement? = null
        val live = r.attempt("home.alice.flagship.services", stk, { o -> offer = o; answer(o["nonce"]!!.jsonPrimitive.content) }, emptyList())
        assertNotNull(live)
        // The offer carried the phone's host candidate on its own UDP socket, nothing from `.com`.
        val cands = offer!!.jsonObject["candidates"]!!.jsonArray
        assertEquals("192.168.1.30", cands.single().jsonObject["address"]!!.jsonPrimitive.content)
        assertEquals(listOf(InetSocketAddress(InetAddress.getByName("93.184.216.34"), 4433)), dialer.dialed)
        assertEquals(spkiHex, dialer.pinned)
        // The registry offers the box's overlay address; the socket factory maps it to the bridge.
        val reg = UdpDirectRegistry(dialer)
        val field = UdpDirectRegistry::class.java.getDeclaredField("live").apply { isAccessible = true }
        @Suppress("UNCHECKED_CAST")
        (field.get(reg) as MutableMap<String, Any>)["home.alice.flagship.services"] = live!!
        val overlay = OverlayAddress.address(OverlayAddress.Role.BOX_STK, stk)
        assertEquals(overlay, reg.overlayAddressFor("home.alice.flagship.services"))
        val pick = PeerTransport(listOf(UdpDirectPathProvider(reg), RelayPathProvider)).pick("home.alice.flagship.services")
        assertEquals(listOf(overlay, RelayPathProvider.ID), pick.use)
        val s = LanAwareSocketFactory(udp = reg).createSocket()
        s.connect(InetSocketAddress(InetAddress.getByName(overlay), 443), 2000)
        s.getOutputStream().write("hello".toByteArray())
        s.getOutputStream().flush()
        val got = ByteArray(5)
        var n = 0
        while (n < 5) n += s.getInputStream().read(got, n, 5 - n)
        assertEquals("hello", String(got))
        s.close()
        assertEquals(1, dialer.session.streams)
        reg.markFailed("home.alice.flagship.services")
        assertNull(reg.overlayAddressFor("home.alice.flagship.services"))
    }

    @Test fun anAnswerTheStkDidNotVouchForIsNeverDialed() = runBlocking {
        val dialer = FakeDialer(cert(spki))
        val r = registry(dialer)
        assertNull(r.attempt("b", stk, { o -> answer(o["nonce"]!!.jsonPrimitive.content, signer = ByteArray(32) { 0x41 }) }, emptyList()))
        assertNull(dialer.dialed)
        assertNull(r.attempt("b", stk, { JsonObject(mapOf("v" to JsonPrimitive(1), "nonce" to it["nonce"]!!, "refused" to JsonPrimitive("not-available"))) }, emptyList()))
        assertNull(r.attempt("b", stk, { answer("cd".repeat(16)) }, emptyList()))
        assertNull(dialer.dialed)
    }

    @Test fun aCertificateTheBindingDoesNotNameClosesBeforeAnyStream() = runBlocking {
        val dialer = FakeDialer(cert(byteArrayOf(0x30, 0x03, 0x02, 0x01, 0x08)))
        val r = registry(dialer)
        assertNull(r.attempt("b", stk, { o -> answer(o["nonce"]!!.jsonPrimitive.content) }, emptyList()))
        assertNotNull(dialer.dialed)
        assertFalse(dialer.session.isOpen)
        assertEquals(0, dialer.session.streams)
        assertTrue(OverlayPunch.spkiOf(cert(spki))!!.contentEquals(spki))
        assertEquals(ByteArrayOutputStream().size(), 0)
    }

    @Test fun echoEndpointsComeFromTheEndpointsAnswer() {
        assertEquals(
            listOf(InetSocketAddress(InetAddress.getByName("149.248.216.86"), 3478)),
            udpEchoEndpoints("""{"udpEcho":[{"address":"149.248.216.86","port":3478},{"address":"x","port":1},{"address":"1.2.3.4","port":0}]}"""),
        )
    }
}
