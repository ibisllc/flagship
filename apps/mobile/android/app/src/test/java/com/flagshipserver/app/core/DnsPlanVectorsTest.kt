// Runs every plan, diff and refusal in packages/protocol/test-vectors/dns-plan/vectors.json
// (docs/app-sync-and-failover.md §6a), read from disk so a drift fails here.

package com.flagshipserver.app.core

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.boolean
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.File

class DnsPlanVectorsTest {

    private fun vectorsFile(): File {
        val rel = "packages/protocol/test-vectors/dns-plan/vectors.json"
        val candidates = ArrayList<File>()
        System.getProperty("user.dir")?.let { candidates.add(File(it)) }
        runCatching { javaClass.protectionDomain?.codeSource?.location?.toURI()?.let { candidates.add(File(it)) } }
        for (start in candidates) {
            var dir: File? = start.absoluteFile
            var hops = 0
            while (dir != null && hops < 14) {
                val f = File(dir, rel)
                if (f.isFile) return f
                dir = dir.parentFile
                hops += 1
            }
        }
        fail("could not locate $rel")
        error("unreachable")
    }

    private val root: JsonObject by lazy { Json.parseToJsonElement(vectorsFile().readText()).jsonObject }
    private fun JsonObject.s(k: String): String = this[k]!!.jsonPrimitive.content
    private fun strings(e: JsonElement?): List<String> = e?.jsonArray?.map { it.jsonPrimitive.content }.orEmpty()

    private fun record(o: JsonObject) = DnsPlan.Record(
        type = o.s("type"), name = o.s("name"), content = o.s("content"),
        id = (o["id"] as? JsonPrimitive)?.content,
        proxied = (o["proxied"] as? JsonPrimitive)?.booleanOrNull,
    )

    private fun json(r: DnsPlan.Record): JsonObject = buildJsonObject {
        put("type", r.type)
        put("name", r.name)
        put("content", r.content)
        r.id?.let { put("id", it) }
        r.proxied?.let { put("proxied", it) }
    }

    private fun plan(o: JsonObject) = DnsPlan.Plan(
        domain = o.s("domain"), www = o.s("www"), apexMode = o.s("apexMode"),
        records = o["records"]!!.jsonArray.map { record(it.jsonObject) },
    )

    private fun json(r: DnsPlan.Result): JsonObject = when (r) {
        is DnsPlan.Result.Refused -> buildJsonObject { put("ok", false); put("problem", r.problem) }
        is DnsPlan.Result.Ok -> buildJsonObject {
            put("ok", true)
            put("plan", buildJsonObject {
                put("domain", r.plan.domain)
                put("www", r.plan.www)
                put("apexMode", r.plan.apexMode)
                put("records", buildJsonArray { r.plan.records.forEach { add(json(it)) } })
            })
        }
    }

    private fun json(d: DnsPlan.Diff): JsonObject = buildJsonObject {
        put("create", buildJsonArray { d.create.forEach { add(json(it)) } })
        put("update", buildJsonArray { d.update.forEach { u -> add(buildJsonObject { put("from", json(u.from)); put("to", json(u.to)) }) } })
        put("conflict", buildJsonArray { d.conflict.forEach { c -> add(buildJsonObject { put("record", json(c.record)); put("reason", c.reason) }) } })
    }

    @Test fun everyPlanMatches() {
        val cases = root["plans"]!!.jsonArray.map { it.jsonObject }
        assertTrue(cases.size >= 20)
        for (c in cases) {
            val i = c["input"]!!.jsonObject
            val relay = i["relayAddresses"]!!.jsonObject
            val got = DnsPlan.plan(
                DnsPlan.Input(
                    domain = i.s("domain"),
                    appTarget = i.s("appTarget"),
                    relayIpv4 = strings(relay["ipv4"]),
                    relayIpv6 = strings(relay["ipv6"]),
                    apexMode = i.s("apexMode"),
                    domainHasNoCaa = (i["domainHasNoCaa"] as? JsonPrimitive)?.boolean,
                ),
            )
            assertEquals(c.s("name"), c["result"], json(got))
        }
    }

    @Test fun everyDiffMatches() {
        val cases = root["diffs"]!!.jsonArray.map { it.jsonObject }
        assertTrue(cases.size >= 15)
        for (c in cases) {
            val got = DnsPlan.diff(plan(c["plan"]!!.jsonObject), (c["existing"] as JsonArray).map { record(it.jsonObject) })
            assertEquals(c.s("name"), c["result"], json(got))
        }
    }

    @Test fun ipv6IsWrittenAsTheUrlParserWritesIt() {
        assertEquals("2a09:8280:1::110:d2b6:0", DnsPlan.canonicalIpv6("2A09:8280:0001:0000:0000:0110:D2B6:0000"))
        assertEquals("::1", DnsPlan.canonicalIpv6("0:0:0:0:0:0:0:1"))
        assertEquals("::ffff:102:304", DnsPlan.canonicalIpv6("::ffff:1.2.3.4"))
        assertEquals("1:0:2::", DnsPlan.canonicalIpv6("1:0:2:0:0:0:0:0"))
        assertEquals(null, DnsPlan.canonicalIpv6("2a09::zz"))
        assertEquals(null, DnsPlan.canonicalIpv6("1::2::3"))
        assertEquals(null, DnsPlan.canonicalIpv6("::ffff:1.02.3.4"))
    }

    @Test fun aHostEndingInAHexNumberIsRefusedAsTheUrlParserDoes() {
        assertEquals(null, DnsPlan.asciiHostname("example.0x1f"))
        assertEquals("xn--bcher-kva.example", DnsPlan.asciiHostname("Bücher.example."))
    }
}
