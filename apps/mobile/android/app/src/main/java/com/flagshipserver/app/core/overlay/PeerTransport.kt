// The transport layer on Android (docs/overlay-network.md §4): "reach this peer; here are the paths I
// know; pick the best working one". Providers offer paths, PeerPathPicker orders them under the
// privacy rule, and LanDirectDns hands OkHttp the result: the chosen address first, then the relay's.
// Every path still runs TLS to the box's own name with its pin, so a path never adds trust.

package com.flagshipserver.app.core.overlay

import com.flagshipserver.app.core.LanDirectRegistry
import com.flagshipserver.app.core.LanHint

fun interface PeerPathProvider {
    /** The paths this provider knows to [host] right now. Never blocks. */
    fun paths(host: String): List<PeerPathPicker.Path>
}

/** LAN-direct and direct access: the endpoint a background probe has proven for this network. */
class LanDirectPathProvider(private val registry: LanDirectRegistry = LanDirectRegistry.shared) : PeerPathProvider {
    override fun paths(host: String): List<PeerPathPicker.Path> {
        val proven = registry.lanAddressFor(host) ?: return emptyList()
        val kind = if (LanHint.isLanAddress(proven)) PeerPathKind.LAN else PeerPathKind.DIRECT
        return listOf(PeerPathPicker.Path(proven, kind, PeerPathState.PROVEN))
    }
}

/** The relay (system DNS, then RelayFallbackDns): always there, never shows the peer an address. */
object RelayPathProvider : PeerPathProvider {
    const val ID = "relay"
    override fun paths(host: String) = listOf(PeerPathPicker.Path(ID, PeerPathKind.RELAY, PeerPathState.UNKNOWN))
}

class PeerTransport(
    private val providers: List<PeerPathProvider> = listOf(LanDirectPathProvider(), UdpDirectPathProvider(), RelayPathProvider),
    /** The only peers routed today are the device's own boxes and its shares' (hints come only from them). */
    private val trustOf: (String) -> PeerTrust = { PeerTrust.OWN },
    private val strangerDirectOptIn: () -> Boolean = { false },
) {
    companion object {
        val shared = PeerTransport()
    }

    fun pick(host: String): PeerPathPicker.Pick {
        val policy = PeerPathPicker.Policy(trustOf(host), strangerDirectOptIn())
        // A peer that may not see an address isn't even probed for one.
        val paths = if (PeerPathPicker.mayShowAddress(policy)) providers.flatMap { it.paths(host) }
        else RelayPathProvider.paths(host)
        return PeerPathPicker.pick(paths, policy)
    }

    /** The address the next connection to [host] tries before the relay's, or null for the relay. */
    fun directAddressFor(host: String): String? = pick(host).use.firstOrNull { it != RelayPathProvider.ID }
}
