// Which owner AID each box we were invited to belongs to (docs/app-apis.md §5,
// "Who the app sees"). Mirror of the webapp's lib/knockIdentity.js.
//
// Invites bind the friend's id for the app, deriveAppAccountId(UMK,
// accountZone, serviceRef), so a knock on a box we were invited to signs with our id for the
// knock's app. We only offer one to boxes we were invited to: the redeem flow
// remembers the box (and its owner AID, from the invite link's `a=`).
//
// Holds only public keys and box names, so plain SharedPreferences.

package com.flagshipserver.app.core

import android.content.Context
import android.content.SharedPreferences
import kotlinx.serialization.builtins.MapSerializer
import kotlinx.serialization.builtins.serializer
import kotlinx.serialization.json.Json

interface InviteOwnerBook {
    /** Remember that [serverDomain]'s owner is [ownerAidHex]. The latest redeem
     *  wins (a transferred box has a new owner). */
    fun remember(serverDomain: String, ownerAidHex: String)

    /** The owner AID (lowercase hex) remembered for the box [serverId], or null.
     *  An invite opened on an app's own host (`<app>.<box>`) counts for the box. */
    fun ownerFor(serverId: String): String?

    /** Remember that this phone joined [serviceRef] on [serverDomain] (identity rollovers after an account-key change). */
    fun rememberApp(serverDomain: String, serviceRef: String) {}

    /** The apps this phone joined: box name and app id. */
    fun joinedApps(): List<Pair<String, String>> = emptyList()

    companion object {
        val APP_REF = Regex("^[a-z0-9](?:[a-z0-9-]{0,126}[a-z0-9])?$")

        private val HEX64 = Regex("^[0-9a-f]{64}$")

        fun normHost(host: String): String = host.trim().lowercase().trimEnd('.')

        fun normAid(aidHex: String): String? = aidHex.trim().lowercase().takeIf { HEX64.matches(it) }

        internal fun lookup(all: Map<String, String>, serverId: String): String? {
            val host = normHost(serverId)
            if (host.isEmpty()) return null
            val hit = all[host] ?: all.entries.firstOrNull { it.key.endsWith(".$host") }?.value
            return hit?.let { normAid(it) }
        }
    }
}

class SharedPreferencesInviteOwnerBook(
    private val prefs: SharedPreferences,
    private val storageKey: String = "flagship.inviteOwners.v1",
) : InviteOwnerBook {
    private val json = Json { ignoreUnknownKeys = true }
    private val mapSerializer = MapSerializer(String.serializer(), String.serializer())

    @Synchronized
    override fun remember(serverDomain: String, ownerAidHex: String) {
        val host = InviteOwnerBook.normHost(serverDomain)
        val aid = InviteOwnerBook.normAid(ownerAidHex) ?: return
        if (host.isEmpty()) return
        val next = readAll().toMutableMap()
        next[host] = aid
        prefs.edit().putString(storageKey, json.encodeToString(mapSerializer, next)).apply()
    }

    @Synchronized
    override fun ownerFor(serverId: String): String? = InviteOwnerBook.lookup(readAll(), serverId)

    private val appsSerializer = MapSerializer(String.serializer(), kotlinx.serialization.builtins.ListSerializer(String.serializer()))
    private val appsKey get() = "$storageKey.apps"

    private fun readApps(): Map<String, List<String>> {
        val raw = prefs.getString(appsKey, null) ?: return emptyMap()
        return runCatching { json.decodeFromString(appsSerializer, raw) }.getOrDefault(emptyMap())
    }

    @Synchronized
    override fun rememberApp(serverDomain: String, serviceRef: String) {
        val host = InviteOwnerBook.normHost(serverDomain)
        if (host.isEmpty() || !InviteOwnerBook.APP_REF.matches(serviceRef)) return
        val next = readApps().toMutableMap()
        next[host] = (next[host].orEmpty() + serviceRef).distinct()
        prefs.edit().putString(appsKey, json.encodeToString(appsSerializer, next)).apply()
    }

    @Synchronized
    override fun joinedApps(): List<Pair<String, String>> = readApps().flatMap { (h, refs) -> refs.map { h to it } }

    private fun readAll(): Map<String, String> {
        val raw = prefs.getString(storageKey, null) ?: return emptyMap()
        return runCatching { json.decodeFromString(mapSerializer, raw) }.getOrDefault(emptyMap())
    }

    companion object {
        fun fromContext(context: Context): SharedPreferencesInviteOwnerBook =
            SharedPreferencesInviteOwnerBook(
                context.getSharedPreferences("flagship.inviteOwners", Context.MODE_PRIVATE),
            )
    }
}

class InMemoryInviteOwnerBook : InviteOwnerBook {
    val entries = mutableMapOf<String, String>()
    val apps = mutableListOf<Pair<String, String>>()

    @Synchronized
    override fun rememberApp(serverDomain: String, serviceRef: String) {
        val p = InviteOwnerBook.normHost(serverDomain) to serviceRef
        if (p.first.isNotEmpty() && InviteOwnerBook.APP_REF.matches(serviceRef) && p !in apps) apps += p
    }

    @Synchronized
    override fun joinedApps(): List<Pair<String, String>> = apps.toList()

    @Synchronized
    override fun remember(serverDomain: String, ownerAidHex: String) {
        val host = InviteOwnerBook.normHost(serverDomain)
        val aid = InviteOwnerBook.normAid(ownerAidHex) ?: return
        if (host.isNotEmpty()) entries[host] = aid
    }

    @Synchronized
    override fun ownerFor(serverId: String): String? = InviteOwnerBook.lookup(entries, serverId)
}

/** The process-wide book, attached to SharedPreferences at app start. */
object InviteOwners {
    @Volatile
    var book: InviteOwnerBook = InMemoryInviteOwnerBook()
        private set

    fun attach(context: Context) {
        if (book is SharedPreferencesInviteOwnerBook) return
        book = SharedPreferencesInviteOwnerBook.fromContext(context.applicationContext)
    }
}
