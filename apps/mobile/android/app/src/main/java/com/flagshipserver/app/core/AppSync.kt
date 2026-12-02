package com.flagshipserver.app.core

import com.google.crypto.tink.subtle.Ed25519Sign

/**
 * The owner's order to keep an app's data live on several of their servers
 * (docs/app-sync-and-failover.md §3), signed with the sensitive-order key and
 * sent to EVERY server it names:
 *
 *   flagship/app-sync/v1|<serviceId>|<on|off>|<servers, preferred primary first>|<issuedAt ms>
 *
 * packages/protocol/src/appSync.ts is the reference and
 * packages/protocol/test-vectors/app-sync/vectors.json the shared vectors
 * (AppSyncVectorsTest).
 */
object AppSync {
    const val CANONICAL_TAG = "flagship/app-sync/v1"
    const val MAX_SERVERS = 8
    const val MIN_SERVERS = 2

    private val FQDN = Regex("^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$")

    data class Order(
        val serviceId: String,
        val enabled: Boolean,
        val servers: List<String>,
        val issuedAt: Long,
    )

    data class Signed(val order: Order, val signatureHex: String)

    fun canonicalBytes(o: Order): ByteArray {
        require(o.serviceId.isNotEmpty()) { "app-sync: empty serviceId" }
        require(o.serviceId.none { it == '|' || it.code <= 0x1f || it.code == 0x7f }) { "app-sync: serviceId contains | or a control character" }
        require(o.servers.size in MIN_SERVERS..MAX_SERVERS) { "app-sync: name $MIN_SERVERS to $MAX_SERVERS servers" }
        for (s in o.servers) require(FQDN.matches(s)) { "app-sync: bad server $s" }
        require(o.servers.toSet().size == o.servers.size) { "app-sync: a server is named twice" }
        require(o.issuedAt >= 0 && o.issuedAt <= 9_007_199_254_740_991L) { "app-sync: bad issuedAt" }
        return listOf(CANONICAL_TAG, o.serviceId, if (o.enabled) "on" else "off", o.servers.joinToString(","), o.issuedAt.toString())
            .joinToString("|")
            .toByteArray(Charsets.UTF_8)
    }

    fun sign(key: Ed25519Sign, order: Order): Signed =
        Signed(order, HexUtil.encode(key.sign(canonicalBytes(order))))
}
