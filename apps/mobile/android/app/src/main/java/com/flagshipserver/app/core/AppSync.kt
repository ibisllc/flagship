package com.flagshipserver.app.core

import com.google.crypto.tink.subtle.Ed25519Sign

/**
 * The owner's sync switch for one app (docs/app-sync-and-failover.md §2, §3),
 * signed with the sensitive-order key and sent to every server that has the
 * app (the servers also pass it to each other). It names no server: the master
 * is the app's leader and every other server with the app keeps the copy.
 *
 *   flagship/app-sync/v1|<serviceId>|<on|off>|<issuedAt ms>
 *
 * packages/protocol/src/appSync.ts is the reference and
 * packages/protocol/test-vectors/app-sync/vectors.json the shared vectors
 * (AppSyncVectorsTest).
 */
object AppSync {
    const val CANONICAL_TAG = "flagship/app-sync/v1"

    data class Order(
        val serviceId: String,
        val enabled: Boolean,
        val issuedAt: Long,
    )

    data class Signed(val order: Order, val signatureHex: String)

    fun canonicalBytes(o: Order): ByteArray {
        require(o.serviceId.isNotEmpty()) { "app-sync: empty serviceId" }
        require(o.serviceId.none { it == '|' || it.code <= 0x1f || it.code == 0x7f }) { "app-sync: serviceId contains | or a control character" }
        require(o.issuedAt >= 0 && o.issuedAt <= 9_007_199_254_740_991L) { "app-sync: bad issuedAt" }
        return listOf(CANONICAL_TAG, o.serviceId, if (o.enabled) "on" else "off", o.issuedAt.toString())
            .joinToString("|")
            .toByteArray(Charsets.UTF_8)
    }

    fun sign(key: Ed25519Sign, order: Order): Signed =
        Signed(order, HexUtil.encode(key.sign(canonicalBytes(order))))
}
