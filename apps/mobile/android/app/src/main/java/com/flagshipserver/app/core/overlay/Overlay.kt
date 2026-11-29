// The overlay network, stage 1 (docs/overlay-network.md): addresses from keys in the one Flagship
// ULA /48, and the path picker with the privacy rule. Mirrors packages/protocol/src/overlay.ts;
// both run packages/protocol/test-vectors/overlay.

package com.flagshipserver.app.core.overlay

import java.security.MessageDigest

object OverlayAddress {
    /** Chosen once at random (RFC 4193 §3.2, Global ID 0x214e7edae4). Never changes. */
    const val PREFIX = "fd21:4e7e:dae4::/48"
    private val PREFIX_BYTES = byteArrayOf(0xfd.toByte(), 0x21, 0x4e, 0x7e, 0xda.toByte(), 0xe4.toByte())
    private const val TAG = "flagship/overlay-address/v1"

    enum class Role(val wire: String) { BOX_STK("box-stk"), DEVICE("device");
        companion object { fun of(wire: String): Role? = entries.firstOrNull { it.wire == wire } }
    }

    fun bytes(role: Role, publicKey: ByteArray): ByteArray {
        require(publicKey.size == 32) { "overlay keys are 32-byte Ed25519 keys" }
        val md = MessageDigest.getInstance("SHA-512")
        md.update("$TAG|${role.wire}|".toByteArray(Charsets.UTF_8))
        md.update(publicKey)
        return PREFIX_BYTES + md.digest().copyOfRange(0, 10)
    }

    fun address(role: Role, publicKey: ByteArray): String = format(bytes(role, publicKey))

    private val HEX = Regex("^[0-9a-fA-F:]+$")

    /** 16 bytes from any valid IPv6 text (no zone, no IPv4 tail), or null. */
    fun parse(text: String): ByteArray? {
        if (text.isEmpty() || text.length > 39 || !HEX.matches(text)) return null
        val halves = text.split("::")
        if (halves.size > 2) return null
        fun groups(s: String): List<Int>? {
            if (s.isEmpty()) return emptyList()
            return s.split(":").map { g -> if (g.isEmpty() || g.length > 4) return null else g.toInt(16) }
        }
        val head = groups(halves[0]) ?: return null
        val tail = if (halves.size == 2) groups(halves[1]) ?: return null else emptyList()
        val all = if (halves.size == 2) {
            val fill = 8 - head.size - tail.size
            if (fill < 1) return null
            head + List(fill) { 0 } + tail
        } else {
            if (head.size != 8) return null
            head
        }
        val out = ByteArray(16)
        all.forEachIndexed { i, g ->
            out[2 * i] = (g shr 8).toByte()
            out[2 * i + 1] = (g and 0xff).toByte()
        }
        return out
    }

    /** RFC 5952 text (lowercase, longest run of 2+ zero groups as "::", leftmost on a tie). */
    fun format(bytes: ByteArray): String {
        require(bytes.size == 16)
        val g = IntArray(8) { ((bytes[2 * it].toInt() and 0xff) shl 8) or (bytes[2 * it + 1].toInt() and 0xff) }
        var bestAt = -1
        var bestLen = 0
        var i = 0
        while (i < 8) {
            if (g[i] != 0) { i++; continue }
            var j = i
            while (j < 8 && g[j] == 0) j++
            if (j - i > bestLen) { bestAt = i; bestLen = j - i }
            i = j
        }
        fun hex(a: List<Int>) = a.joinToString(":") { it.toString(16) }
        if (bestLen < 2) return hex(g.toList())
        return hex(g.toList().subList(0, bestAt)) + "::" + hex(g.toList().subList(bestAt + bestLen, 8))
    }

    fun isOverlay(text: String): Boolean {
        val b = parse(text) ?: return false
        return (0 until 6).all { b[it] == PREFIX_BYTES[it] }
    }

    /** Null when [address] is the one [publicKey] derives in [role]; else why not, in the TS order. */
    fun check(address: String, role: Role?, publicKey: ByteArray): String? {
        val b = parse(address) ?: return "malformed"
        if ((0 until 6).any { b[it] != PREFIX_BYTES[it] }) return "not-overlay"
        if (publicKey.size != 32 || role == null) return "bad-key"
        return if (MessageDigest.isEqual(bytes(role, publicKey), b)) null else "key-mismatch"
    }
}

/** How much the caller and the peer already trust each other; all but STRANGER may see addresses. */
enum class PeerTrust(val wire: String) { OWN("own"), CO_MANAGER("co-manager"), MEMBER("member"), STRANGER("stranger") }

enum class PeerPathKind(val wire: String) { LAN("lan"), UDP_DIRECT("udp-direct"), DIRECT("direct"), RELAY("relay");
    /** A path that shows each side the other's network address. */
    val showsAddress: Boolean get() = this != RELAY
}

enum class PeerPathState(val wire: String) { PROVEN("proven"), UNKNOWN("unknown"), FAILED("failed") }

object PeerPathPicker {
    data class Path(val id: String, val kind: PeerPathKind, val state: PeerPathState)
    data class Policy(val trust: PeerTrust, val strangerDirectOptIn: Boolean = false, val tryUnproven: Boolean = false)
    data class Pick(val use: List<String>, val probe: List<String>, val refused: List<String>, val skipped: List<String>)

    fun mayShowAddress(p: Policy): Boolean = p.trust != PeerTrust.STRANGER || p.strangerDirectOptIn

    fun pick(paths: List<Path>, policy: Policy): Pick {
        val relays = ArrayList<String>()
        val refused = ArrayList<String>()
        val skipped = ArrayList<String>()
        val proven = mapOf(PeerPathKind.LAN to ArrayList<String>(), PeerPathKind.UDP_DIRECT to ArrayList(), PeerPathKind.DIRECT to ArrayList())
        val unknown = mapOf(PeerPathKind.LAN to ArrayList<String>(), PeerPathKind.UDP_DIRECT to ArrayList(), PeerPathKind.DIRECT to ArrayList())
        for (p in paths) {
            if (p.kind == PeerPathKind.RELAY) { relays += p.id; continue }
            if (!mayShowAddress(policy)) { refused += p.id; continue }
            when (p.state) {
                PeerPathState.FAILED -> skipped += p.id
                PeerPathState.PROVEN -> proven.getValue(p.kind) += p.id
                PeerPathState.UNKNOWN -> unknown.getValue(p.kind) += p.id
            }
        }
        val use = ArrayList<String>()
        val probe = ArrayList<String>()
        // A proven LAN path, then a punched UDP path, then TCP to a public address (§9.1).
        use += proven.getValue(PeerPathKind.LAN) + proven.getValue(PeerPathKind.UDP_DIRECT) + proven.getValue(PeerPathKind.DIRECT)
        val rest = unknown.getValue(PeerPathKind.LAN) + unknown.getValue(PeerPathKind.UDP_DIRECT) + unknown.getValue(PeerPathKind.DIRECT)
        if (policy.tryUnproven) use += rest else probe += rest
        use += relays
        return Pick(use, probe, refused, skipped)
    }
}
