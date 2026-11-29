// "My account was renamed" (docs/naming-recovery-and-name-change.md §5, "Re-home as built"). Same rules as the webapp's
// lib/accountRenamed.js and iOS AccountRenamed.swift.
//
// After another device renamed the account, `.com` answers this device's own-account calls with `404
// account-not-found`, the same answer a deleted account gets (AccountGone.kt). Before "This account was removed"
// shows, the device asks `GET /api/accounts/<old>/renamed`, signed with its account device key for the old name (the
// directory request it already signs). Only a device of the renamed account gets the new name. The device then carries
// its copy of the account to the new name: its key slots move, the device key `.com` knows is kept (a key derived
// from the old name is stored under the new profile), and the app state takes the new name.

package com.flagshipserver.app.core

import com.google.crypto.tink.subtle.Ed25519Sign
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull
import java.security.SecureRandom

object AccountRenamed {
    private val NAME = Regex("^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")

    data class Found(val username: String, val names: List<String>)

    /** What the move touches on this device; the Keystore and AppState in the app, fakes in the tests. */
    interface Ops {
        /** Moves every key slot of the profile [old] to [new] and makes it active (needs the open session). */
        fun moveProfile(old: String, new: String)
        /** The account device key stored for [deviceId] on the (now moved) profile, if any. */
        fun keptSeed(deviceId: String): ByteArray?
        /** The device key derived from the account key for the OLD name, for a device that never stored one. */
        fun derivedSeed(old: String, deviceId: String): ByteArray?
        fun storeSeed(deviceId: String, seed: ByteArray)
        fun storeDeviceId(deviceId: String)
        /** The app shows the account under [new] (profile list, current user, read tokens). */
        fun renamed(old: String, new: String)
        /** The data apex the account's servers are named under (`flagship.services`). */
        val dataApex: String get() = "flagship.services"
        /** This device's per-server records (key pins, box sessions, ...), each carried to the servers' new names. */
        fun serverRecords(): List<ServerRecords> = emptyList()
        /**
         * Quantum-safe state: the ML-DSA keys this phone holds for the account (the account-irk and admin-root keys
         * bind again under the new name) and the policy states it replayed (anti-rollback across the rename).
         */
        fun movePqState(old: String, new: String) {}
    }

    /** One kind of per-server record this device keeps, by server name. */
    interface ServerRecords {
        fun domains(): List<String>
        /** The record of [from] now also (or only) belongs to [to]; never overwrites a record [to] already has. */
        fun carry(from: String, to: String)
    }

    private val LABEL = Regex("^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")

    /**
     * `<server>.<old>.<apex>` → `<server>.<new>.<apex>`, or null when it isn't one of the old name's servers. Mirrors
     * `renamedServerDomain` (packages/protocol/src/accountRename.ts; vectors `test-vectors/name-change/` renamedDomains).
     */
    fun renamedServerDomain(serverDomain: String, old: String, new: String, apex: String): String? {
        val d = serverDomain.lowercase()
        val o = old.lowercase()
        val n = new.lowercase()
        val a = apex.lowercase().trim('.')
        val tail = ".$o.$a"
        if (!d.endsWith(tail) || n == o || !LABEL.matches(n)) return null
        val server = d.removeSuffix(tail)
        if (!LABEL.matches(server)) return null
        return "$server.$n.$a"
    }

    /** Carries each record of a server of [old] to its name under [new]. Returns the (from, to) pairs carried. */
    fun carryServers(old: String, new: String, apex: String, records: List<ServerRecords>): List<Pair<String, String>> {
        val moved = mutableListOf<Pair<String, String>>()
        for (r in records) {
            for (d in runCatching { r.domains() }.getOrDefault(emptyList())) {
                val to = renamedServerDomain(d, old, new, apex) ?: continue
                if (runCatching { r.carry(d.lowercase(), to) }.isSuccess) moved += d.lowercase() to to
            }
        }
        return moved.distinct()
    }

    fun path(old: String): String = "/api/accounts/${java.net.URLEncoder.encode(old.lowercase(), "UTF-8")}/renamed"

    /** The directory request headers for the question, signed by the account device key for the old name. */
    fun headers(old: String, deviceId: String, seed: ByteArray, now: Long, requestId: String = randomHex(16)): Map<String, String> {
        val pub = HexUtil.encode(Ed25519Sign.KeyPair.newKeyPairFromSeed(seed).publicKey)
        val bytes = AccountMetadata.canonicalDirectoryRequest(old.lowercase(), deviceId, pub, "GET", path(old), requestId, now)
        return mapOf(
            "x-flagship-device-id" to deviceId,
            "x-flagship-device-pub" to pub,
            "x-flagship-request-id" to requestId,
            "x-flagship-issued-at" to now.toString(),
            "x-flagship-signature" to HexUtil.encode(Ed25519Sign(seed).sign(bytes)),
        )
    }

    /** `.com`'s answer: the new name for this device's own renamed account, else null (deleted, not ours). */
    fun parse(old: String, status: Int, body: String): Found? {
        if (status != 200) return null
        val o = runCatching { SecurityNoticeProtocol.json.parseToJsonElement(body) as? JsonObject }.getOrNull() ?: return null
        if ((o["renamed"] as? JsonPrimitive)?.contentOrNull != "true") return null
        val username = (o["username"] as? JsonPrimitive)?.takeIf { it.isString }?.content?.lowercase() ?: return null
        if (!NAME.matches(username) || username == old.lowercase()) return null
        val names = (o["names"] as? JsonArray)?.mapNotNull { (it as? JsonPrimitive)?.takeIf { p -> p.isString }?.content?.takeIf(NAME::matches) }
            ?: listOf(old.lowercase(), username)
        return Found(username, names)
    }

    /** Carries this device's copy of the account from [old] to [new]. Safe to run twice. */
    fun adopt(old: String, new: String, deviceId: String, ops: Ops) {
        val o = old.lowercase()
        val n = new.lowercase()
        ops.moveProfile(o, n)
        // The key `.com` registered: a stored one moved with the profile; one derived from the old name is kept.
        if (ops.keptSeed(deviceId) == null) ops.derivedSeed(o, deviceId)?.let { ops.storeSeed(deviceId, it) }
        ops.storeDeviceId(deviceId)
        // The same boxes under their new names: their key pins (so the entitlement request a re-homed box sends under
        // its new name is answered without a first-contact prompt) and this device's sessions with them.
        carryServers(o, n, ops.dataApex, ops.serverRecords())
        ops.movePqState(o, n)
        ops.renamed(o, n)
    }

    /**
     * Asks and, when the account was renamed, adopts the new name. [ask] performs the GET with the given headers and
     * returns (status, body). True when the device now holds the account under its new name.
     */
    suspend fun follow(
        old: String,
        deviceId: String,
        seed: ByteArray,
        ops: Ops,
        now: Long = System.currentTimeMillis(),
        ask: suspend (path: String, headers: Map<String, String>) -> Pair<Int, String>,
    ): Boolean {
        val (status, body) = runCatching { ask(path(old), headers(old, deviceId, seed, now)) }.getOrNull() ?: return false
        val found = parse(old, status, body) ?: return false
        adopt(old, found.username, deviceId, ops)
        return true
    }

    private fun randomHex(n: Int) = HexUtil.encode(ByteArray(n).also(SecureRandom()::nextBytes))
}
