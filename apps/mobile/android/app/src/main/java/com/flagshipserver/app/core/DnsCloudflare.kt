package com.flagshipserver.app.core

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.doubleOrNull
import kotlinx.serialization.json.longOrNull
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonObject
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.RequestBody.Companion.toRequestBody

/**
 * Cloudflare as a DNS host for a custom domain (docs/app-sync-and-failover.md §6a):
 * a thin, fixed mapping of a [DnsPlan.Diff] onto Cloudflare's documented v4 DNS
 * records API. A port of packages/protocol/src/dnsCloudflare.ts.
 *
 * The token is the one the user pasted on this device; it is sent to Cloudflare
 * only. Nothing is deleted and nothing is retried: the first answer that isn't a
 * success stops the run with Cloudflare's own error text.
 */
class DnsCloudflare(
    private val token: String,
    private val http: Http,
    baseUrl: String = API_BASE,
) {
    data class Response(val status: Int, val body: String?)

    /** One HTTPS call; [body] is JSON when set. */
    fun interface Http {
        suspend fun call(url: String, method: String, headers: Map<String, String>, body: String?): Response
    }

    class Error(val code: String, message: String, val status: Int = 0) : Exception(message)

    data class Zone(val id: String, val name: String)
    data class Read(val zone: Zone, val existing: List<DnsPlan.Record>, val diff: DnsPlan.Diff)
    data class Applied(val created: List<DnsPlan.Record>, val updated: List<DnsPlan.Record>)

    private val base = baseUrl.trimEnd('/')

    companion object {
        const val API_BASE = "https://api.cloudflare.com/client/v4"
        const val CODE_CLOUDFLARE = "cloudflare"
        const val CODE_ZONE_NOT_FOUND = "zone-not-found"
        const val CODE_CONFLICTS = "conflicts"
        const val CODE_UNEXPECTED = "unexpected-answer"

        private val json = Json { ignoreUnknownKeys = true }
        private val CAA_CONTENT = Regex("^(\\d+)\\s+(\\S+)\\s+\"([^\"]*)\"$")

        /** JavaScript's encodeURIComponent, so the URLs are byte-identical to the TS adapter's. */
        fun encodeUriComponent(s: String): String {
            val out = StringBuilder()
            for (b in s.toByteArray(Charsets.UTF_8)) {
                val c = b.toInt() and 0xff
                val ch = c.toChar()
                if (c < 0x80 && (ch.isLetterOrDigit() || ch in "-_.!~*'()")) out.append(ch)
                else out.append('%').append("0123456789ABCDEF"[c shr 4]).append("0123456789ABCDEF"[c and 0xf])
            }
            return out.toString()
        }

        /** The body Cloudflare takes for one of the plan's records: never proxied, automatic TTL. */
        fun recordBody(r: DnsPlan.Record): JsonObject {
            if (r.type == "CAA") {
                val m = CAA_CONTENT.find(r.content.trim()) ?: throw Error(CODE_UNEXPECTED, "CAA content: ${r.content}")
                return buildJsonObject {
                    put("type", "CAA")
                    put("name", r.name)
                    put("ttl", 1)
                    putJsonObject("data") {
                        put("flags", m.groupValues[1].toLong())
                        put("tag", m.groupValues[2])
                        put("value", m.groupValues[3])
                    }
                }
            }
            return buildJsonObject {
                put("type", r.type)
                put("name", r.name)
                put("content", r.content)
                put("ttl", 1)
                put("proxied", false)
            }
        }

        private fun str(e: JsonElement?): String? = (e as? JsonPrimitive)?.takeIf { it.isString }?.content
        private fun num(e: JsonElement?): String? {
            val p = (e as? JsonPrimitive)?.takeIf { !it.isString } ?: return null
            p.longOrNull?.let { return it.toString() }
            return p.doubleOrNull?.let { d -> if (d == Math.floor(d) && !d.isInfinite()) d.toLong().toString() else d.toString() }
        }

        internal fun errorText(env: JsonObject?, status: Int): String {
            val parts = (env?.get("errors") as? JsonArray).orEmpty().mapNotNull { e ->
                val o = e as? JsonObject ?: return@mapNotNull null
                val msg = str(o["message"]) ?: return@mapNotNull null
                val code = num(o["code"])
                if (code != null) "$code: $msg" else msg
            }.filter { it.isNotEmpty() }
            return if (parts.isNotEmpty()) parts.joinToString("; ") else "HTTP $status"
        }

        internal fun toRecord(o: JsonObject): DnsPlan.Record? {
            val id = str(o["id"]) ?: return null
            val type = str(o["type"]) ?: return null
            val name = str(o["name"]) ?: return null
            var content = str(o["content"]) ?: ""
            val data = o["data"] as? JsonObject
            if (type == "CAA" && data != null) {
                val tag = str(data["tag"])
                val value = str(data["value"])
                if (tag != null && value != null) content = "${num(data["flags"]) ?: "0"} $tag \"$value\""
            }
            val proxied = (o["proxied"] as? JsonPrimitive)?.takeIf { !it.isString }?.content == "true"
            return DnsPlan.Record(type, name.lowercase().removeSuffix("."), content, id = id, proxied = if (proxied) true else null)
        }
    }

    private suspend fun call(method: String, path: String, body: JsonObject? = null): JsonObject {
        val headers = LinkedHashMap<String, String>()
        headers["authorization"] = "Bearer $token"
        if (body != null) headers["content-type"] = "application/json"
        val res = http.call("$base$path", method, headers, body?.toString())
        val env = runCatching { res.body?.let { json.parseToJsonElement(it) as? JsonObject } }.getOrNull()
        val success = (env?.get("success") as? JsonPrimitive)?.takeIf { !it.isString }?.content == "true"
        if (res.status !in 200..299 || !success) throw Error(CODE_CLOUDFLARE, errorText(env, res.status), res.status)
        return env!!
    }

    /** The zone holding [domain]: the domain itself, else the nearest parent that isn't a public suffix. */
    suspend fun findZone(domain: String): Zone {
        val labels = domain.lowercase().removeSuffix(".").split(".")
        for (i in 0 until labels.size - 1) {
            val name = labels.subList(i, labels.size).joinToString(".")
            if (DnsPlan.isPublicSuffix(name)) break
            val env = call("GET", "/zones?name=${encodeUriComponent(name)}")
            val result = env["result"] as? JsonArray ?: throw Error(CODE_UNEXPECTED, "zones: no result list")
            val hit = result.firstOrNull { z ->
                val o = z as? JsonObject
                str(o?.get("id")) != null && str(o?.get("name"))?.lowercase() == name
            }
            if (hit != null) return Zone(str((hit as JsonObject)["id"])!!, name)
        }
        throw Error(CODE_ZONE_NOT_FOUND, domain)
    }

    /** Every record Cloudflare holds at each of [names] (exact names). */
    suspend fun listRecords(zoneId: String, names: List<String>): List<DnsPlan.Record> {
        val out = ArrayList<DnsPlan.Record>()
        for (name in names.map { it.lowercase() }.distinct()) {
            var page = 1
            while (true) {
                val env = call(
                    "GET",
                    "/zones/${encodeUriComponent(zoneId)}/dns_records?name=${encodeUriComponent(name)}&per_page=100&page=$page",
                )
                val result = env["result"] as? JsonArray ?: throw Error(CODE_UNEXPECTED, "dns_records: no result list")
                for (r in result) {
                    val rec = (r as? JsonObject)?.let(::toRecord)
                        ?: throw Error(CODE_UNEXPECTED, "dns_records: a record without id, type or name")
                    out += rec
                }
                val pages = num((env["result_info"] as? JsonObject)?.get("total_pages"))?.toDoubleOrNull() ?: 1.0
                if (page >= pages) break
                page++
            }
        }
        return out
    }

    /** The zone and the diff for a plan, read from Cloudflare. */
    suspend fun diffPlan(plan: DnsPlan.Plan): Read {
        val zone = findZone(plan.domain)
        val existing = listRecords(zone.id, listOf(plan.www, plan.domain))
        return Read(zone, existing, DnsPlan.diff(plan, existing))
    }

    /**
     * Apply a diff's create and update lines, in that order, one call each.
     * Refuses a diff with conflicts, and an update without the record id
     * Cloudflare gave. Stops at the first refusal; what was applied before it
     * stays applied.
     */
    suspend fun applyDiff(zoneId: String, diff: DnsPlan.Diff): Applied {
        if (diff.conflict.isNotEmpty()) {
            throw Error(CODE_CONFLICTS, diff.conflict.joinToString(", ") { "${it.record.name} ${it.record.type}" })
        }
        for (u in diff.update) {
            if (u.from.id.isNullOrEmpty()) throw Error(CODE_UNEXPECTED, "no record id for ${u.from.name} ${u.from.type}")
        }
        val created = ArrayList<DnsPlan.Record>()
        val updated = ArrayList<DnsPlan.Record>()
        val zone = encodeUriComponent(zoneId)
        for (r in diff.create) {
            val env = call("POST", "/zones/$zone/dns_records", recordBody(r))
            created += (env["result"] as? JsonObject)?.let(::toRecord) ?: r
        }
        for (u in diff.update) {
            val env = call("PATCH", "/zones/$zone/dns_records/${encodeUriComponent(u.from.id!!)}", recordBody(u.to))
            updated += (env["result"] as? JsonObject)?.let(::toRecord) ?: u.to
        }
        return Applied(created, updated)
    }
}

/** The adapter's HTTPS calls over OkHttp, straight to Cloudflare (never through `.com`). */
class OkHttpDnsHttp(private val client: okhttp3.OkHttpClient = okhttp3.OkHttpClient()) : DnsCloudflare.Http {
    override suspend fun call(url: String, method: String, headers: Map<String, String>, body: String?): DnsCloudflare.Response =
        kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
            val req = okhttp3.Request.Builder().url(url).apply {
                for ((k, v) in headers) header(k, v)
                method(method, body?.toRequestBody("application/json".toMediaType()))
            }.build()
            client.newCall(req).execute().use { res -> DnsCloudflare.Response(res.code, res.body?.string()) }
        }
}
