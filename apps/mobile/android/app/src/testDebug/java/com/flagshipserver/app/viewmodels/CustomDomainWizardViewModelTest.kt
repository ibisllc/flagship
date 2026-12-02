// The custom-domain wizard (docs/app-sync-and-failover.md §6a): the plan for any
// DNS host, a Cloudflare check that adds the CAA line only once the zone shows
// none, conflicts that block Apply, and an apply that is read back.

package com.flagshipserver.app.viewmodels

import com.flagshipserver.app.core.DnsCloudflare
import com.flagshipserver.app.core.DnsPlan
import com.flagshipserver.app.viewmodels.CustomDomainWizardViewModel.Auto
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class CustomDomainWizardViewModelTest {

    private val target = "notes.harry.flagship.services"

    /** A tiny in-memory Cloudflare zone for example.com. */
    private class Zone(val records: MutableList<String> = mutableListOf()) : DnsCloudflare.Http {
        val calls = mutableListOf<String>()
        override suspend fun call(url: String, method: String, headers: Map<String, String>, body: String?): DnsCloudflare.Response {
            calls += "$method $url"
            assertEquals("Bearer tok", headers["authorization"])
            assertTrue(url.startsWith(DnsCloudflare.API_BASE))
            return when {
                url.contains("/zones?name=example.com") -> DnsCloudflare.Response(200, """{"success":true,"result":[{"id":"z1","name":"example.com"}]}""")
                url.contains("/zones?name=") -> DnsCloudflare.Response(200, """{"success":true,"result":[]}""")
                method == "GET" -> {
                    val name = Regex("name=([^&]+)").find(url)!!.groupValues[1]
                    DnsCloudflare.Response(200, """{"success":true,"result":[${records.filter { it.contains("\"name\":\"$name\"") }.joinToString(",")}]}""")
                }
                method == "POST" -> {
                    val rec = body!!.removeSuffix("}") + ""","id":"n${records.size}"}"""
                    records += rec
                    DnsCloudflare.Response(200, """{"success":true,"result":$rec}""")
                }
                else -> DnsCloudflare.Response(405, """{"success":false,"errors":[{"code":1,"message":"no"}]}""")
            }
        }
    }

    private fun vm(zone: Zone) = CustomDomainWizardViewModel(target, { listOf("149.248.216.86") to listOf("2a09:8280:1::110:d2b6:0") }, zone)

    @Test fun plansForAnyHostAndRefusesInPlainWords() = runTest {
        val vm = vm(Zone())
        vm.setDomain("www.example.com")
        assertEquals(DnsPlan.Result.Refused(DnsPlan.Problem.DOMAIN_STARTS_WITH_WWW), vm.plan.value)
        vm.setDomain("Example.com")
        val plan = (vm.plan.value as DnsPlan.Result.Ok).plan
        assertEquals(listOf(DnsPlan.Record("CNAME", "www.example.com", target)), plan.records)
        vm.setApexMode(DnsPlan.APEX_RELAY)
        assertEquals(listOf("CNAME", "A", "AAAA"), (vm.plan.value as DnsPlan.Result.Ok).plan.records.map { it.type })
    }

    @Test fun checksAppliesAndReadsBack() = runTest {
        val zone = Zone()
        val vm = vm(zone)
        vm.setDomain("example.com")
        vm.setToken(" tok ")
        vm.check()
        val ready = vm.auto.value as Auto.Ready
        assertEquals(listOf("CNAME", "CAA"), ready.diff.create.map { it.type })
        vm.apply()
        assertTrue(vm.auto.value is Auto.Done)
        assertTrue(zone.calls.none { it.startsWith("DELETE") || it.startsWith("PATCH") })
    }

    @Test fun aConflictBlocksApply() = runTest {
        val zone = Zone(mutableListOf("""{"id":"r1","type":"A","name":"www.example.com","content":"203.0.113.5"}"""))
        val vm = vm(zone)
        vm.setDomain("example.com")
        vm.setToken("tok")
        vm.check()
        val ready = vm.auto.value as Auto.Ready
        assertEquals(DnsPlan.Reason.WWW_HAS_OTHER_RECORD, ready.diff.conflict.single().reason)
        val before = zone.calls.size
        vm.apply()
        assertEquals(before, zone.calls.size)
    }

    @Test fun aZoneTheTokenCantSeeIsSaidPlainly() = runTest {
        val vm = vm(Zone())
        vm.setDomain("other.org")
        vm.setToken("tok")
        vm.check()
        assertTrue(vm.auto.value is Auto.Failed)
    }
}
