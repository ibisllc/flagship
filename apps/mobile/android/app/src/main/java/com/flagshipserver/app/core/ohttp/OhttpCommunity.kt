// Community OHTTP relays (docs/outbound-proxy.md "Community relays"): the CA-signed list and this device's sticky
// weighted pick. The Kotlin twin of packages/protocol/src/ohttpCommunity.ts, pinned by
// test-vectors/ohttp/community.json. Every failure here only means "no community relays": the listed relays and the
// direct fallback are unchanged.

package com.flagshipserver.app.core.ohttp

import android.content.Context
import com.flagshipserver.app.core.CheckedEd25519Verify
import com.flagshipserver.app.core.HexUtil
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.doubleOrNull
import kotlinx.serialization.json.longOrNull
import java.net.URI
import java.security.MessageDigest
import java.security.SecureRandom

/** One relay of `.com`'s community list. */
data class CommunityRelay(val url: String, val operatorKey: String, val weight: Int)

object OhttpCommunity {
    const val LIST_TAG = "flagship/ohttp-relay-list/v1"
    const val PICK_TAG = "flagship/ohttp-relay-pick/v1"
    const val LIST_MAX = 40
    const val LIST_TTL_MS = 48 * 3_600_000L
    const val PICK_MAX = 2
    const val PICK_EPOCH_MS = 7 * 86_400_000L
    const val WEIGHT_MAX = 10
    private const val CLOCK_SKEW_MS = 5 * 60_000L
    private val HEX64 = Regex("^[0-9a-f]{64}$")
    private val HEX128 = Regex("^[0-9a-f]{128}$")

    /** https, as the URL parser writes it, no user, query or fragment, no `|`, at most 200 characters, not forbidden. */
    fun relayUrlOk(url: String, controlApex: String): Boolean {
        if (url.length > 200 || '|' in url || '?' in url || '#' in url || url.any { it.isWhitespace() }) return false
        val u = runCatching { URI(url) }.getOrNull() ?: return false
        val host = u.host ?: return false
        if (u.scheme != "https" || host.isEmpty() || u.rawUserInfo != null || u.rawQuery != null || u.rawFragment != null) return false
        if (host != host.lowercase() || u.rawPath.isNullOrEmpty()) return false
        val rebuilt = "https://$host${if (u.port >= 0) ":${u.port}" else ""}${u.rawPath}"
        if (rebuilt != url) return false
        return !OhttpPrivacy.isForbiddenRelayHost(host, controlApex)
    }

    fun listBytes(issuedAt: Long, expiresAt: Long, relays: List<CommunityRelay>): ByteArray {
        val s = StringBuilder("$LIST_TAG|$issuedAt|$expiresAt|${relays.size}")
        for (r in relays) s.append("|${r.url}|${r.operatorKey}|${r.weight}")
        return s.toString().toByteArray(Charsets.UTF_8)
    }

    private fun str(v: JsonElement?): String? = (v as? JsonPrimitive)?.takeIf { it.isString }?.content
    private fun long(v: JsonElement?): Long? = (v as? JsonPrimitive)?.takeIf { !it.isString }?.let { p ->
        p.longOrNull ?: p.doubleOrNull?.takeIf { it == Math.floor(it) && Math.abs(it) <= 9.007199254740991E15 }?.toLong()
    }

    /** The relays of a signed list, or null (then the device ignores the community list). */
    fun verifyList(v: JsonElement?, caKeys: List<String>, now: Long, controlApex: String): List<CommunityRelay>? {
        val o = v as? JsonObject ?: return null
        if (long(o["v"]) != 1L) return null
        val issuedAt = long(o["issuedAt"]) ?: return null
        val expiresAt = long(o["expiresAt"]) ?: return null
        val list = o["relays"] as? JsonArray ?: return null
        val caKey = str(o["caKey"])?.takeIf { HEX64.matches(it) } ?: return null
        val sig = str(o["sig"])?.takeIf { HEX128.matches(it) } ?: return null
        if (caKey !in caKeys.map { it.lowercase() }) return null
        if (expiresAt <= issuedAt || expiresAt - issuedAt > LIST_TTL_MS || now < issuedAt - CLOCK_SKEW_MS || now >= expiresAt) return null
        if (list.size > LIST_MAX) return null
        val relays = list.map { e ->
            val r = e as? JsonObject ?: return null
            val url = str(r["url"])?.takeIf { relayUrlOk(it, controlApex) } ?: return null
            val key = str(r["operatorKey"])?.takeIf { HEX64.matches(it) } ?: return null
            val w = long(r["weight"])?.takeIf { it in 1..WEIGHT_MAX.toLong() } ?: return null
            CommunityRelay(url, key, w.toInt())
        }
        val ok = runCatching {
            CheckedEd25519Verify(HexUtil.decode(caKey)!!).verify(HexUtil.decode(sig)!!, listBytes(issuedAt, expiresAt, relays))
            true
        }.getOrDefault(false)
        return if (ok) relays else null
    }

    /** This device's pick: at most [max] relays, from different operators, weighted, fixed for the week. */
    fun pick(relays: List<CommunityRelay>, seedHex: String, now: Long, max: Int = PICK_MAX): List<String> {
        if (!HEX64.matches(seedHex)) return emptyList()
        val epoch = Math.floorDiv(now, PICK_EPOCH_MS)
        var pool = relays.filter { it.weight >= 1 }
        val out = mutableListOf<String>()
        var round = 0
        while (round < max && pool.isNotEmpty()) {
            val total = pool.sumOf { it.weight.toLong() }
            val h = MessageDigest.getInstance("SHA-256").digest("$PICK_TAG|$seedHex|$epoch|$round".toByteArray(Charsets.UTF_8))
            var x = 0L
            for (i in 0 until 6) x = (x shl 8) or (h[i].toLong() and 0xff)
            var ticket = x % total
            var chosen = pool.last()
            for (r in pool) {
                if (ticket < r.weight) {
                    chosen = r
                    break
                }
                ticket -= r.weight
            }
            out.add(chosen.url)
            pool = pool.filter { it.operatorKey != chosen.operatorKey }
            round++
        }
        return out
    }

    /** The community URLs a private request tries first (never one of the listed relays), or empty on any failure. */
    fun relayUrls(config: OhttpPublicConfig, caKeys: List<String>, seedHex: String?, now: Long, controlApex: String): List<String> {
        val community = config.community ?: return emptyList()
        if (seedHex == null) return emptyList()
        val relays = verifyList(community, caKeys, now, controlApex) ?: return emptyList()
        val listed = config.relays.map { it.url }.toSet()
        return pick(relays, seedHex, now).filter { it !in listed }
    }

    /** This device's pick seed: 32 random bytes made once and kept on the device, never sent. */
    fun deviceSeed(context: Context): String? = runCatching {
        val prefs = context.getSharedPreferences("flagship.ohttp", Context.MODE_PRIVATE)
        prefs.getString("relay-seed", null)?.takeIf { HEX64.matches(it) }
            ?: HexUtil.encode(ByteArray(32).also(SecureRandom()::nextBytes)).also { prefs.edit().putString("relay-seed", it).apply() }
    }.getOrNull()
}
