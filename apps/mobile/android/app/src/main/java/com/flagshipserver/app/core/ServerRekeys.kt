package com.flagshipserver.app.core

import com.flagshipserver.app.core.pq.PqHex
import com.flagshipserver.app.core.pq.PqHybrid
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import java.security.MessageDigest

/**
 * What the servers hold from the old account key, replaced after a change (docs/account-key-rotation.md
 * "Servers"). Mirrors the webapp's lib/serverRekeys.js and iOS ServerRekeys.swift.
 *
 *  - The gossip key (CGK) and each server's workload key (SWK) come from the account key. The admin
 *    device that changed it sends each server both, derived from the new account key, sealed to the
 *    server and signed by the admin root (with its hybrid half when this device holds one), through
 *    `.com`'s re-key lane, which keeps them for a server that is off.
 *  - The disk key's copy on `.com` was sealed to the old account key: it is opened with that key and
 *    sealed again to the new one, under `flagship/luks-rekey-confirm/v1` signed by the new key.
 *  - The change ends every session a server held: each kept device pairs itself again under the new
 *    account key, with the session token it already has.
 */
object ServerRekeys {
    data class Target(val serverDomain: String, val boxPub: ByteArray)
    data class Item(val serverDomain: String, val carrier: JsonObject)

    /** Live servers with a key this device pinned (nothing is sealed to an unpinned key). */
    fun targets(servers: List<Pair<String, Boolean>>, pinned: (String) -> ByteArray?): List<Target> =
        servers.filter { !it.second }.mapNotNull { (domain, _) ->
            val d = domain.lowercase()
            pinned(d)?.takeIf { it.size == 32 }?.let { Target(d, it) }
        }

    /** Both re-keys per server for the hop to [toEpoch]; [adminRoot] is the root the servers pin after it. */
    fun build(
        targets: List<Target>, toEpoch: Long, oldUmk: ByteArray, newUmk: ByteArray, issuedAt: Long,
        adminRoot: (ByteArray) -> ByteArray, hybrid: ((String, ByteArray) -> ByteArray)?,
    ): List<Item> {
        val cgk = CloudGossip.deriveCGK(newUmk)
        return targets.flatMap { t ->
            val oldSwk = ServerKeys.deriveSwk(oldUmk, t.serverDomain)
            val newSwk = ServerKeys.deriveSwk(newUmk, t.serverDomain)
            listOf(
                Item(t.serverDomain, AccountKeyRotation.cgkRekeyCarrier(t.serverDomain, toEpoch, cgk, t.boxPub, issuedAt, adminRoot, hybrid)),
                Item(t.serverDomain, AccountKeyRotation.swkRekeyCarrier(t.serverDomain, toEpoch, oldSwk, newSwk, t.boxPub, issuedAt, adminRoot, hybrid)),
            ).also { oldSwk.fill(0); newSwk.fill(0) }
        }.also { cgk.fill(0) }
    }

    /**
     * The body of `POST /api/server/:host/sealed-luks-key/rekey`: the disk key opened with [oldIrkSeed], sealed to
     * the new account key, its digest confirmed by [newIrkSeed]. Null when the copy does not open with the old
     * key (already sealed again, or not this account's).
     */
    fun resealBody(serverDomain: String, sealedOnFile: ByteArray, oldIrkSeed: ByteArray, newIrkSeed: ByteArray, toEpoch: Long, issuedAt: Long): JsonObject? {
        val diskKey = runCatching { SecretSeal.openWithEd25519Seed(sealedOnFile, oldIrkSeed) }.getOrNull() ?: return null
        val again = SecretSeal.sealForEd25519Recipient(diskKey, PqHybrid.ed25519PublicKey(newIrkSeed))
        diskKey.fill(0)
        val digest = PqHex.encode(MessageDigest.getInstance("SHA-256").digest(again))
        val domain = serverDomain.lowercase()
        val sig = PqHybrid.ed25519Sign(newIrkSeed, AccountKeyRotation.canonicalLuksRekeyConfirm(domain, toEpoch, digest, issuedAt))
        return buildJsonObject {
            put("confirm", buildJsonObject { put("serverDomain", domain); put("toEpoch", toEpoch); put("sealedKeyDigestHex", digest); put("issuedAt", issuedAt) })
            put("sealedKey", PqHex.encode(again))
            put("signatureHex", PqHex.encode(sig))
        }
    }
}
