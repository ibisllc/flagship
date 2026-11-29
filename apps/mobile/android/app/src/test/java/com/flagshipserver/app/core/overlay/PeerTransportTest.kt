package com.flagshipserver.app.core.overlay

import com.flagshipserver.app.core.HexUtil
import com.flagshipserver.app.core.LanDirectDns
import com.flagshipserver.app.core.LanDirectRegistry
import com.flagshipserver.app.core.LanHint
import com.flagshipserver.app.core.LanProber
import com.flagshipserver.app.core.TestStk
import com.google.crypto.tink.subtle.Ed25519Sign
import okhttp3.Dns
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import java.net.InetAddress

/** The transport layer in front of LAN-direct (docs/overlay-network.md §4.3): same routes, plus the privacy rule. */
class PeerTransportTest {
    private val box = "home.alice.flagship.services"
    private val umk = ByteArray(32) { 3 }
    private val stkPub = TestStk.pub(umk, box)
    private val signer = Ed25519Sign(TestStk.seed(umk, box))
    private val pin = "cd".repeat(32)
    private val now = 1_000_000L
    private val relayAddr = InetAddress.getByName("149.248.216.86")
    private val relayDns = object : Dns { override fun lookup(hostname: String) = listOf(relayAddr) }

    private fun registry(reachable: Set<String>): LanDirectRegistry {
        val prober = LanProber { _, address, _, _ -> address in reachable }
        val r = LanDirectRegistry(prober, { now }, { it() }, { })
        val h = LanHint.Hint(box, pin, listOf(LanHint.Endpoint("192.168.1.20", 443)), now, now + 3_600_000)
        r.accept(box, LanHint.Envelope(h, HexUtil.encode(signer.sign(LanHint.canonical(h)))), stkPub, pin)
        return r
    }

    @Test fun anOwnBoxGetsTheSameRouteLanDirectGave() {
        val r = registry(setOf("192.168.1.20"))
        val dns = LanDirectDns(r, relayDns)
        assertEquals(listOf(InetAddress.getByName("192.168.1.20"), relayAddr), dns.lookup(box))
        assertEquals(r.lanAddressFor(box), PeerTransport(listOf(LanDirectPathProvider(r), RelayPathProvider)).directAddressFor(box))
    }

    @Test fun anUnprovenOrFailedPathLeavesTheRelay() {
        val dns = LanDirectDns(registry(emptySet()), relayDns)
        assertEquals(listOf(relayAddr), dns.lookup(box))
    }

    @Test fun aStrangerIsNeverProbedNorRoutedToAnAddress() {
        var probes = 0
        val prober = LanProber { _, _, _, _ -> probes++; true }
        val r = LanDirectRegistry(prober, { now }, { it() }, { })
        val h = LanHint.Hint(box, pin, listOf(LanHint.Endpoint("192.168.1.20", 443)), now, now + 3_600_000)
        r.accept(box, LanHint.Envelope(h, HexUtil.encode(signer.sign(LanHint.canonical(h)))), stkPub, pin)
        val stranger = PeerTransport(listOf(LanDirectPathProvider(r), RelayPathProvider), trustOf = { PeerTrust.STRANGER })
        assertNull(stranger.directAddressFor(box))
        assertEquals(0, probes)
        assertEquals(listOf("relay"), stranger.pick(box).use)
        val optedIn = PeerTransport(listOf(LanDirectPathProvider(r), RelayPathProvider), trustOf = { PeerTrust.STRANGER }, strangerDirectOptIn = { true })
        assertEquals("192.168.1.20", optedIn.directAddressFor(box))
    }

    @Test fun theRelayIsAlwaysThere() {
        val t = PeerTransport(listOf(PeerPathProvider { emptyList() }, RelayPathProvider))
        assertEquals(listOf("relay"), t.pick("anything.example").use)
        assertNull(t.directAddressFor("anything.example"))
    }
}
