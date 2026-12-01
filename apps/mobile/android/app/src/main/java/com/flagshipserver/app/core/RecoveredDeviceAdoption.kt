package com.flagshipserver.app.core

import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.longOrNull

/**
 * Which device of the account this phone is, after a recovery or any unlock whose device id `.com` never confirmed
 * (docs/multi-device.md "A recovered device"). Mirror of iOS `RecoveredDeviceAdoption`. The account's live devices
 * come from `GET /api/users/:u/device-grants` under a read token the account key mints. In order:
 *  1. the current id is a live device whose key this phone holds: keep it;
 *  2. a live device whose key this phone holds (stored here) or derives (only for an id it has evidence for: the id
 *     kept at sign-out, or one its PQ device keys name): adopt that id;
 *  3. the id kept at sign-out is still live but its key is gone: the admin root gives it a new key (same scopes);
 *  4. otherwise register the current id as a member device.
 * Whatever it settles on is saved, so a later cold start never registers yet another device. A derived key alone
 * never adopts another id: a member device still on its derived key would match too.
 */
object RecoveredDeviceAdoption {
    sealed interface Outcome {
        data object AlreadyConfirmed : Outcome
        data class Kept(val deviceId: String) : Outcome
        data class Adopted(val deviceId: String) : Outcome
        data class Reclaimed(val deviceId: String) : Outcome
        data class Registered(val deviceId: String) : Outcome
        data object Unavailable : Outcome
    }

    data class LiveDevice(val deviceId: String, val devicePubHex: String, val scopes: List<String>)

    class Deps(
        val confirmedId: () -> String?,
        val formerId: () -> String?,
        val localIds: () -> List<String> = { emptyList() },
        val grants: suspend () -> JsonObject?,
        val storedKeyPub: (String) -> String?,
        val derivedKeyPub: (String) -> String?,
        /** Gives the kept id's entry a new key under the admin root; false without one. */
        val reclaim: suspend (deviceId: String, oldPubHex: String, scopes: List<String>) -> Boolean,
        /** "registered", "present" or "skipped" (AccountKeyService.registerSelfIfMissing). */
        val register: suspend (String) -> String,
        val adopt: (String) -> Unit,
        val confirm: (String) -> Unit,
        val now: () -> Long = { System.currentTimeMillis() },
    )

    private val DEVICE_ID = Regex("^[0-9a-f]{32}$")
    private val PUB = Regex("^[0-9a-f]{64}$")

    suspend fun run(account: String, currentId: String, deps: Deps): Outcome {
        val current = currentId.lowercase()
        if (deps.confirmedId()?.lowercase() == current) return Outcome.AlreadyConfirmed
        val body = deps.grants() ?: return Outcome.Unavailable
        val live = liveDevices(body, account, deps.now())
        val former = deps.formerId()?.lowercase()
        val local = (deps.localIds().map { it.lowercase() } + current + listOfNotNull(former)).toSet()
        fun ours(d: LiveDevice): Boolean {
            if (deps.storedKeyPub(d.deviceId)?.lowercase() == d.devicePubHex) return true
            if (d.deviceId !in local) return false
            return deps.derivedKeyPub(d.deviceId)?.lowercase() == d.devicePubHex
        }
        fun settle(id: String) { deps.adopt(id); deps.confirm(id) }
        if (live.any { it.deviceId == current && ours(it) }) { settle(current); return Outcome.Kept(current) }
        live.firstOrNull { ours(it) }?.let { settle(it.deviceId); return Outcome.Adopted(it.deviceId) }
        if (former != null) {
            val d = live.firstOrNull { it.deviceId == former }
            if (d != null && deps.reclaim(d.deviceId, d.devicePubHex, d.scopes)) { settle(d.deviceId); return Outcome.Reclaimed(d.deviceId) }
        }
        return when (deps.register(current)) {
            "registered", "present" -> { settle(current); Outcome.Registered(current) }
            else -> Outcome.Unavailable
        }
    }

    /** The live (unrevoked, unexpired) devices in a `/device-grants` body, one per device, scopes merged, sorted by id. */
    fun liveDevices(body: JsonObject, account: String, now: Long): List<LiveDevice> {
        val user = account.lowercase()
        val byId = sortedMapOf<String, Pair<String, MutableSet<String>>>()
        for (raw in (body["grants"] as? JsonArray).orEmpty()) {
            val g = raw as? JsonObject ?: continue
            fun str(k: String) = (g[k] as? JsonPrimitive)?.takeIf { it.isString }?.content
            if (str("username")?.lowercase() != user) continue
            val id = str("deviceId")?.lowercase()?.takeIf { DEVICE_ID.matches(it) } ?: continue
            val pub = str("devicePubHex")?.lowercase()?.takeIf { PUB.matches(it) } ?: continue
            val exp = (g["expiresAt"] as? JsonPrimitive)?.longOrNull ?: continue
            if (exp <= now) continue
            val revoked = g["revokedAt"]
            if (revoked != null && revoked !is JsonNull) continue
            val scopes = (g["scopes"] as? JsonArray).orEmpty().mapNotNull { (it as? JsonPrimitive)?.takeIf { p -> p.isString }?.content }
            val have = byId[id]
            if (have == null) byId[id] = pub to scopes.toMutableSet()
            else if (have.first == pub) have.second.addAll(scopes)
        }
        val order = DeviceCapabilityGrant.DEVICE_SCOPE_ORDER
        return byId.map { (id, v) -> LiveDevice(id, v.first, order.filter { it in v.second }) }
    }
}
