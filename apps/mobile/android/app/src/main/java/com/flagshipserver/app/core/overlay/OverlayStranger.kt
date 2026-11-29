// The owner's opt-in for showing strangers a direct path (docs/overlay-network.md §10). A path other
// than the relay shows each side the other's network address; people outside the account get one only
// while this is on. One sensitive order per server, signed by an admin device behind a fresh biometric:
//
//   flagship/overlay-stranger-direct/v1|<serverDomain>|<on|off>|<issuedAt>
//
// Port of packages/protocol/src/overlayPunch.ts (the order only). Vectors:
// packages/protocol/test-vectors/overlay/punch.json (strangerOrder).

package com.flagshipserver.app.core.overlay

import com.flagshipserver.app.core.HexUtil
import com.google.crypto.tink.subtle.Ed25519Sign
import kotlinx.serialization.Serializable

object OverlayStranger {
    const val TAG = "flagship/overlay-stranger-direct/v1"
    const val PATH = "/api/screens/overlay/stranger-direct"

    @Serializable
    data class Order(val serverDomain: String, val enabled: Boolean, val issuedAt: Long)

    @Serializable
    data class SignedOrder(val order: Order, val signatureHex: String)

    /** `GET /api/screens/overlay/stranger-direct`. */
    @Serializable
    data class View(val on: Boolean, val issuedAt: Long? = null)

    /** `POST /api/screens/overlay/stranger-direct` answer. */
    @Serializable
    data class Change(val ok: Boolean, val change: String, val strangerDirect: View)

    fun canonical(o: Order): ByteArray {
        require(o.serverDomain.isNotEmpty() && !o.serverDomain.contains('|') && o.issuedAt > 0) { "overlay-stranger order: bad field" }
        return listOf(TAG, o.serverDomain, if (o.enabled) "on" else "off", o.issuedAt.toString()).joinToString("|").toByteArray(Charsets.UTF_8)
    }

    /** Sign with the sensitive-order key (admin root; the IRK only where none is pinned). Callers gate it behind biometrics. */
    fun sign(o: Order, key: Ed25519Sign): String = HexUtil.encode(key.sign(canonical(o)))
}
