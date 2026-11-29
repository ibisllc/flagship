package com.flagshipserver.app.keystore

import com.flagshipserver.app.R
import com.flagshipserver.app.api.FlagshipServerClient
import com.flagshipserver.app.core.AdminKeyRecovery
import com.flagshipserver.app.core.FSStrings
import com.flagshipserver.app.core.HexUtil
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put

/**
 * The phone's side of recovering the admin key after the device that held it is lost (docs/account-key-rotation.md
 * "Lost the device that held the admin key"): this profile's request, kept in the encrypted preferences, and the calls
 * to `.com`.
 */
object AdminKeyRecoveryService {
    private val now: () -> Long = { System.currentTimeMillis() }

    private object PrefsStore : AdminKeyRecovery.Store {
        private fun str(o: JsonObject, k: String) = (o[k] as? JsonPrimitive)?.content

        override fun load(username: String): AdminKeyRecovery.Pending? = runCatching {
            val o = Json.parseToJsonElement(Keystore.adminKeyRecoveryState() ?: return null) as JsonObject
            if (str(o, "username") != username.lowercase()) return null
            AdminKeyRecovery.Pending(
                requestSeed = HexUtil.decode(str(o, "requestSeedHex")!!)!!,
                wrapKey = HexUtil.decode(str(o, "wrapKeyHex")!!)!!,
                digestHex = str(o, "digestHex"),
                adminRootPubHex = str(o, "adminRootPubHex")!!,
                initiatedAt = str(o, "initiatedAt")!!.toLong(),
                completesAt = str(o, "completesAt")!!.toLong(),
            )
        }.getOrNull()

        override fun save(username: String, p: AdminKeyRecovery.Pending) {
            Keystore.setAdminKeyRecoveryState(buildJsonObject {
                put("username", username.lowercase())
                put("requestSeedHex", HexUtil.encode(p.requestSeed)); put("wrapKeyHex", HexUtil.encode(p.wrapKey))
                p.digestHex?.let { put("digestHex", it) }
                put("adminRootPubHex", p.adminRootPubHex); put("initiatedAt", p.initiatedAt); put("completesAt", p.completesAt)
            }.toString())
        }

        override fun forget(username: String) = Keystore.setAdminKeyRecoveryState(null)
    }

    val store: AdminKeyRecovery.Store get() = PrefsStore

    fun com(server: FlagshipServerClient) = AdminKeyRecovery.Com { method, path, body -> server.adminRootRecoveryCall(method, path, body) }

    /** Right after a cloud recovery whose admin-root escrow `.com` held back: ask for it while the proof is fresh. */
    suspend fun begin(server: FlagshipServerClient, username: String, wrapKey: ByteArray, proofToken: String, digestHex: String?): AdminKeyRecovery.Status? =
        runCatching {
            val root = server.accountKeyState(username).adminRootPubHex ?: return null
            AdminKeyRecovery.begin(username, root, wrapKey, proofToken, digestHex, com(server), store, now)
        }.getOrNull()

    fun pending(username: String): AdminKeyRecovery.Pending? = store.load(username)

    suspend fun status(server: FlagshipServerClient, username: String): AdminKeyRecovery.Status? = AdminKeyRecovery.status(username, com(server))

    suspend fun cancel(server: FlagshipServerClient, username: String): Boolean = AdminKeyRecovery.cancel(username, com(server), store, now)

    /** After the wait: the escrowed root, checked and stored on this phone as its admin root. */
    suspend fun finish(server: FlagshipServerClient, username: String) {
        val seed = AdminKeyRecovery.release(username, com(server), store, now)
        try {
            Keystore.importAdminRoot(seed)
        } finally {
            seed.fill(0)
        }
    }

    /** An admin of this phone rejects the account's request (the admin key's unlock). */
    suspend fun veto(server: FlagshipServerClient, username: String, s: AdminKeyRecovery.Status) {
        val key = Keystore.adminSigningKey(FSStrings.get(R.string.akrec_reject_reason))
        val pub = Keystore.adminSigningPubHex() ?: throw AdminKeyRecovery.Refused(0, "not-admin")
        AdminKeyRecovery.veto(username, s, pub, { b -> key.sign(b) }, com(server), now)
    }
}
