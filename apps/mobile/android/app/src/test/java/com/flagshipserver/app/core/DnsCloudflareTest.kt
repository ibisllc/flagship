// Mirrors packages/protocol/tests/dnsCloudflare.test.ts against a fake HTTP layer:
// the documented v4 endpoints, never proxied, never deleting, never retrying.

package com.flagshipserver.app.core

import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

class DnsCloudflareTest {

    data class Call(val method: String, val url: String, val auth: String?, val body: JsonElement?)

    private class Fake(val answer: (Call, Int) -> Pair<Int, String>) : DnsCloudflare.Http {
        val calls = ArrayList<Call>()
        override suspend fun call(url: String, method: String, headers: Map<String, String>, body: String?): DnsCloudflare.Response {
            val c = Call(method, url, headers["authorization"], body?.let { Json.parseToJsonElement(it) })
            calls += c
            val (status, text) = answer(c, calls.size)
            return DnsCloudflare.Response(status, text)
        }
    }

    private fun ok(result: String, extra: String = "") = 200 to """{"success":true,"errors":[],"result":$result$extra}"""
    private val base = "https://api.cloudflare.com/client/v4"
    private fun j(s: String): JsonObject = Json.parseToJsonElement(s).jsonObject

    private fun relayPlan(): DnsPlan.Plan {
        val r = DnsPlan.plan(
            DnsPlan.Input(
                domain = "example.com",
                appTarget = "notes.plucky-avocet.flagship.services",
                relayIpv4 = listOf("149.248.216.86"),
                relayIpv6 = emptyList(),
                apexMode = DnsPlan.APEX_RELAY,
                domainHasNoCaa = true,
            ),
        )
        return (r as DnsPlan.Result.Ok).plan
    }

    private suspend fun expectError(code: String, block: suspend () -> Unit): DnsCloudflare.Error {
        try {
            block()
        } catch (e: DnsCloudflare.Error) {
            assertEquals(code, e.code)
            return e
        }
        fail("expected $code")
        error("unreachable")
    }

    @Test fun findsTheZoneAndSendsTheTokenToCloudflareOnly() = runBlocking {
        val f = Fake { _, _ -> ok("""[{"id":"z1","name":"example.com"}]""") }
        assertEquals(DnsCloudflare.Zone("z1", "example.com"), DnsCloudflare("t0k", f).findZone("example.com"))
        assertEquals(listOf(Call("GET", "$base/zones?name=example.com", "Bearer t0k", null)), f.calls)
    }

    @Test fun walksUpToTheParentZoneNeverPastAPublicSuffix() = runBlocking {
        val f = Fake { c, _ -> if (c.url.endsWith("name=example.co.uk")) ok("""[{"id":"z2","name":"example.co.uk"}]""") else ok("[]") }
        assertEquals(DnsCloudflare.Zone("z2", "example.co.uk"), DnsCloudflare("t", f).findZone("shop.example.co.uk"))
        assertEquals(listOf("$base/zones?name=shop.example.co.uk", "$base/zones?name=example.co.uk"), f.calls.map { it.url })
        val g = Fake { _, _ -> ok("[]") }
        expectError(DnsCloudflare.CODE_ZONE_NOT_FOUND) { DnsCloudflare("t", g).findZone("example.co.uk") }
        assertEquals(listOf("$base/zones?name=example.co.uk"), g.calls.map { it.url })
    }

    @Test fun stopsWithCloudflaresOwnErrorText() = runBlocking {
        val f = Fake { _, _ -> 403 to """{"success":false,"errors":[{"code":9109,"message":"Invalid access token"}]}""" }
        val e = expectError(DnsCloudflare.CODE_CLOUDFLARE) { DnsCloudflare("bad", f).findZone("example.com") }
        assertEquals("9109: Invalid access token", e.message)
        assertEquals(403, e.status)
        assertEquals(1, f.calls.size)
    }

    @Test fun treatsA200WithoutSuccessAsAFailure() = runBlocking {
        val f = Fake { _, _ -> 200 to """{"success":false,"errors":[]}""" }
        val e = expectError(DnsCloudflare.CODE_CLOUDFLARE) { DnsCloudflare("t", f).findZone("example.com") }
        assertEquals("HTTP 200", e.message)
    }

    @Test fun listsEachNameFollowsPagesAndReadsCaaFromData() = runBlocking {
        val f = Fake { c, _ ->
            when {
                c.url.contains("name=www.example.com") ->
                    ok("""[{"id":"r1","type":"CNAME","name":"www.example.com","content":"example.netlify.app","proxied":true}]""")
                c.url.endsWith("&page=1") ->
                    ok("""[{"id":"r2","type":"A","name":"example.com","content":"203.0.113.7","proxied":false}]""", ""","result_info":{"total_pages":2}""")
                else ->
                    ok("""[{"id":"r3","type":"CAA","name":"example.com","content":"","data":{"flags":0,"tag":"issue","value":"letsencrypt.org"}}]""", ""","result_info":{"total_pages":2}""")
            }
        }
        val recs = DnsCloudflare("t", f).listRecords("z1", listOf("www.example.com", "example.com"))
        assertEquals(
            listOf(
                DnsPlan.Record("CNAME", "www.example.com", "example.netlify.app", id = "r1", proxied = true),
                DnsPlan.Record("A", "example.com", "203.0.113.7", id = "r2"),
                DnsPlan.Record("CAA", "example.com", "0 issue \"letsencrypt.org\"", id = "r3"),
            ),
            recs,
        )
        assertEquals(
            listOf(
                "$base/zones/z1/dns_records?name=www.example.com&per_page=100&page=1",
                "$base/zones/z1/dns_records?name=example.com&per_page=100&page=1",
                "$base/zones/z1/dns_records?name=example.com&per_page=100&page=2",
            ),
            f.calls.map { it.url },
        )
    }

    @Test fun createsAndUpdatesWithTheDocumentedEndpointsNeverProxiedNeverDeleting() = runBlocking {
        val plan = relayPlan()
        lateinit var f: Fake
        f = Fake { c, n ->
            when {
                c.url.contains("/zones?name=") -> ok("""[{"id":"z1","name":"example.com"}]""")
                c.method == "GET" && c.url.contains("name=www.example.com") ->
                    ok("""[{"id":"r1","type":"CNAME","name":"www.example.com","content":"plucky-avocet.flagship.services"}]""")
                c.method == "GET" -> ok("[]")
                else -> {
                    val body = c.body!!.jsonObject.toMutableMap()
                    body["id"] = Json.parseToJsonElement("\"new-$n\"")
                    ok(JsonObject(body).toString())
                }
            }
        }
        val cf = DnsCloudflare("t", f)
        val read = cf.diffPlan(plan)
        assertTrue(read.diff.conflict.isEmpty())
        val applied = cf.applyDiff(read.zone.id, read.diff)
        val writes = f.calls.filter { it.method != "GET" }
        assertEquals(
            listOf("POST $base/zones/z1/dns_records", "POST $base/zones/z1/dns_records", "PATCH $base/zones/z1/dns_records/r1"),
            writes.map { "${it.method} ${it.url}" },
        )
        assertEquals(
            listOf(
                j("""{"type":"A","name":"example.com","content":"149.248.216.86","ttl":1,"proxied":false}"""),
                j("""{"type":"CAA","name":"example.com","ttl":1,"data":{"flags":0,"tag":"issue","value":"letsencrypt.org"}}"""),
                j("""{"type":"CNAME","name":"www.example.com","content":"notes.plucky-avocet.flagship.services","ttl":1,"proxied":false}"""),
            ),
            writes.map { it.body },
        )
        assertFalse(f.calls.any { it.method == "DELETE" })
        assertEquals(2, applied.created.size)
        assertEquals(1, applied.updated.size)
    }

    @Test fun refusesADiffWithConflictsBeforeAnyCall() = runBlocking {
        val f = Fake { _, _ -> ok("{}") }
        val plan = relayPlan()
        expectError(DnsCloudflare.CODE_CONFLICTS) {
            DnsCloudflare("t", f).applyDiff(
                "z1",
                DnsPlan.Diff(
                    create = plan.records,
                    update = emptyList(),
                    conflict = listOf(DnsPlan.Conflict(DnsPlan.Record("A", "www.example.com", "203.0.113.5", id = "r9"), DnsPlan.Reason.WWW_HAS_OTHER_RECORD)),
                ),
            )
        }
        assertTrue(f.calls.isEmpty())
    }

    @Test fun stopsAtTheFirstRefusalWithoutRetrying() = runBlocking {
        val plan = relayPlan()
        val f = Fake { _, n ->
            if (n == 2) 400 to """{"success":false,"errors":[{"code":81057,"message":"Record already exists."}]}"""
            else ok("""{"id":"x"}""")
        }
        val e = expectError(DnsCloudflare.CODE_CLOUDFLARE) {
            DnsCloudflare("t", f).applyDiff("z1", DnsPlan.Diff(plan.records, emptyList(), emptyList()))
        }
        assertEquals("81057: Record already exists.", e.message)
        assertEquals(400, e.status)
        assertEquals(2, f.calls.size)
    }

    @Test fun refusesAnUpdateWithoutTheHostsRecordId() = runBlocking {
        val f = Fake { _, _ -> ok("{}") }
        val r = DnsPlan.Record("CNAME", "www.example.com", "notes.plucky-avocet.flagship.services")
        expectError(DnsCloudflare.CODE_UNEXPECTED) {
            DnsCloudflare("t", f).applyDiff(
                "z1",
                DnsPlan.Diff(emptyList(), listOf(DnsPlan.Update(r.copy(content = "old.plucky-avocet.flagship.services"), r)), emptyList()),
            )
        }
        assertTrue(f.calls.isEmpty())
    }
}
