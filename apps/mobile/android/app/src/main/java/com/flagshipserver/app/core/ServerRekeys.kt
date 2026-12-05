package com.flagshipserver.app.core

import kotlinx.serialization.json.JsonObject

/**
 * What the servers hold from the old account key, replaced after a change (docs/account-key-rotation.md
 * "Servers"). Mirrors the webapp's lib/serverRekeys.js and iOS ServerRekeys.swift.
 *
 *  - The gossip key (CGK) and each server's workload key (SWK) come from the account key. The admin
 *    device that changed it sends each server both, derived from the new account key, sealed to the
 *    server and signed by the admin root (with its hybrid half when this device holds one), through
 *    `.com`'s re-key lane, which keeps them for a server that is off.
 *  - The disk's keyslot (`flagship/disk-rekey/v1`): built only from a passphrase the caller holds ([build]'s
 *    `diskKeys`); `.com`'s disk-key backup (pq-suites.md §31.2) is the account's and never read here. Its
 *    re-seal after a change is keyd's at `umk-rotate` (Q01 P27).
 *  - The change ends every session a server held: each kept device pairs itself again under the new
 *    account key, with the session token it already has.
 *  - A re-key lost on the way (the app closed after `.com` took the change, before the outbox held them)
 *    is rebuilt from what each server still reports due ([dueFamilies], AccountKeyService.resendDue).
 */
object ServerRekeys {
    /** [boxKemPub]: the box's receive key verified under its STK binding (pq-suites.md §23); re-keys go only to a server with one. */
    data class Target(val serverDomain: String, val boxPub: ByteArray, val boxKemPub: ByteArray? = null)
    data class Item(val serverDomain: String, val carrier: JsonObject)

    /** Live servers with a key this device pinned (nothing is sealed to an unpinned key). */
    fun targets(servers: List<Pair<String, Boolean>>, pinned: (String) -> ByteArray?): List<Target> =
        servers.filter { !it.second }.mapNotNull { (domain, _) ->
            val d = domain.lowercase()
            pinned(d)?.takeIf { it.size == 32 }?.let { Target(d, it) }
        }

    /**
     * The re-keys per server for the hop to [toEpoch]; [adminRoot] is the root the servers pin after it. [families]
     * limits them (a resend builds only what a server reports due); a disk re-key needs the server's passphrase in
     * [diskKeys] and the new account key [newIrk]; an SWK one needs [oldUmk].
     */
    fun build(
        targets: List<Target>, toEpoch: Long, oldUmk: ByteArray?, newUmk: ByteArray, issuedAt: Long,
        adminRoot: (ByteArray) -> ByteArray, hybrid: ((String, ByteArray) -> ByteArray)?,
        families: Map<String, Set<String>>? = null, diskKeys: Map<String, ByteArray> = emptyMap(),
        newIrk: ((ByteArray) -> ByteArray)? = null,
    ): List<Item> {
        val cgk = CloudGossip.deriveCGK(newUmk)
        return targets.flatMap { t ->
            val kem = t.boxKemPub ?: return@flatMap emptyList<Item>()
            val want = families?.get(t.serverDomain) ?: setOf("cgk", "swk", "disk")
            val out = mutableListOf<Item>()
            if ("cgk" in want) out += Item(t.serverDomain, AccountKeyRotation.cgkRekeyCarrier(t.serverDomain, toEpoch, cgk, kem, issuedAt, adminRoot, hybrid))
            if ("swk" in want && oldUmk != null) {
                val oldSwk = ServerKeys.deriveSwk(oldUmk, t.serverDomain)
                val newSwk = ServerKeys.deriveSwk(newUmk, t.serverDomain)
                out += Item(t.serverDomain, AccountKeyRotation.swkRekeyCarrier(t.serverDomain, toEpoch, oldSwk, newSwk, kem, issuedAt, adminRoot, hybrid))
                oldSwk.fill(0); newSwk.fill(0)
            }
            val disk = diskKeys[t.serverDomain]
            if ("disk" in want && disk != null && newIrk != null) {
                out += Item(t.serverDomain, AccountKeyRotation.diskRekeyCarrier(t.serverDomain, toEpoch, disk, kem, issuedAt, adminRoot, newIrk, hybrid))
            }
            out
        }.also { cgk.fill(0) }
    }

    /**
     * The servers with nothing waiting in the outbox ([waiting]) that verified the change to [keyEpoch] and still list
     * re-keys as due, with those families.
     */
    fun dueFamilies(statuses: Map<String, com.flagshipserver.app.api.AccountKeyBoxStatus>, keyEpoch: Long, waiting: Set<String>): Map<String, Set<String>> =
        statuses.mapKeys { it.key.lowercase() }
            .filter { (d, st) -> st.trustedEpoch == keyEpoch && st.rekeyDue.isNotEmpty() && d !in waiting }
            .mapValues { it.value.rekeyDue.toSet() }
}
