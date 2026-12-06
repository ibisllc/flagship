// The owner's server order (docs/server-order.md): a `server.order` command v1 (pq-suites.md §29.5; Q01 P32). Kotlin
// mirror of the iOS `ServerOrderWire` and the webapp's `lib/serverOrder.js`.
//
// The first server in the order that is up leads; the role passes down the list while higher servers are down. Servers
// the order doesn't list rank after it, oldest first.

package com.flagshipserver.app.core

import kotlinx.serialization.Serializable

/**
 * The owner's server order as `.com` hands it on (`/pods` `serverOrder`): the `server.order` command v1 it kept. Only the
 * fields a phone reads are decoded; each box verifies the whole command itself.
 */
@Serializable
data class ServerOrderWire(val command: Command? = null) {
    @Serializable
    data class Command(
        val op: String = "",
        val accountId: String = "",
        val issuedAt: Long = 0,
        val payload: Payload = Payload(),
    )

    /** The serverIds (§28.1), first = leader. */
    @Serializable
    data class Payload(val order: List<String> = emptyList())
}

object ServerOrderProtocol {
    const val MAX = 64
    private val HEX64 = Regex("^[0-9a-f]{64}$")

    /** True for a pod that can be named in an order: a registered, unrevoked
     *  server with a known STK. */
    fun orderable(pod: PodInfo): Boolean =
        pod.status != PodInfo.Status.PENDING && !pod.isRevoked &&
            HEX64.matches(pod.identityPubKeyHex.lowercase())

    /** Every pod ranked by [stks]: servers that can be ordered first (listed
     *  ones in list order, then the rest), then pending and revoked ones;
     *  within each, oldest first (registration time), then by fqdn. Pods with
     *  no known registration time come last, in the order given. */
    fun rank(pods: List<PodInfo>, stks: List<String>?): List<PodInfo> {
        val pos = (stks ?: emptyList()).withIndex().associate { (i, s) -> s.lowercase() to i }
        return pods.sortedWith(
            compareBy<PodInfo>(
                { if (orderable(it) || (it.status != PodInfo.Status.PENDING && !it.isRevoked)) 0 else 1 },
                { pos[it.identityPubKeyHex.lowercase()] ?: Int.MAX_VALUE },
                { if (it.registeredAt > 0) it.registeredAt else Long.MAX_VALUE },
            ).thenComparator { a, b ->
                if (a.registeredAt > 0 && b.registeredAt > 0) a.fqdn.lowercase().compareTo(b.fqdn.lowercase()) else 0
            },
        )
    }

    /** True when the pod counts as up for leadership. */
    fun isUp(pod: PodInfo): Boolean =
        pod.status == PodInfo.Status.ONLINE && pod.cameOnline && !pod.isRevoked

    /** The leader of an already-ranked list: the first pod that is up, else
     *  the first unrevoked one, else the first. */
    fun leader(ranked: List<PodInfo>): PodInfo? =
        ranked.firstOrNull(::isUp) ?: ranked.firstOrNull { !it.isRevoked } ?: ranked.firstOrNull()
}
