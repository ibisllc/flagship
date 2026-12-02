// The custom-domain wizard (docs/app-sync-and-failover.md §6a): the plan for any
// DNS host, and the DNS host's own one-click setup (Domain Connect) once the
// domain is ordered; any answer but a link shows nothing extra.

package com.flagshipserver.app.viewmodels

import com.flagshipserver.app.core.DnsPlan
import com.flagshipserver.app.core.DomainConnect
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class CustomDomainWizardViewModelTest {

    private val target = "notes.harry.flagship.services"
    private val relay = listOf("149.248.216.86") to listOf("2a09:8280:1::110:d2b6:0")

    private fun vm(connect: suspend (String) -> DomainConnect.Link?) = CustomDomainWizardViewModel(target, { relay }, connect)

    @Test fun plansForAnyHostAndRefusesInPlainWords() = runTest {
        val vm = vm { null }
        vm.setDomain("www.example.com")
        assertEquals(DnsPlan.Result.Refused(DnsPlan.Problem.DOMAIN_STARTS_WITH_WWW), vm.plan.value)
        vm.setDomain("Example.com")
        val plan = (vm.plan.value as DnsPlan.Result.Ok).plan
        assertEquals(listOf(DnsPlan.Record("CNAME", "www.example.com", target)), plan.records)
        vm.setApexMode(DnsPlan.APEX_RELAY)
        assertEquals(listOf("CNAME", "A", "AAAA"), (vm.plan.value as DnsPlan.Result.Ok).plan.records.map { it.type })
    }

    @Test fun asksForTheOneClickLinkWithTheBareDomainsHandling() = runTest {
        val asked = mutableListOf<String>()
        val link = DomainConnect.Link("Cloudflare", "https://dash.cloudflare.com/domainconnect/v2/domainTemplates/providers/flagshipserver.com/services/app-domain/apply?domain=example.com&sig=x")
        val vm = vm { mode -> asked += mode; link }
        vm.setDomain("example.com")
        vm.findOneClick()
        assertEquals(link, vm.oneClick.value)
        vm.setApexMode(DnsPlan.APEX_RELAY)
        assertNull(vm.oneClick.value)
        vm.findOneClick()
        assertEquals(listOf(DnsPlan.APEX_FORWARD, DnsPlan.APEX_RELAY), asked)
    }

    @Test fun noDomainConnectOrAnErrorShowsNothingExtra() = runTest {
        val none = vm { null }
        none.setDomain("example.com")
        none.findOneClick()
        assertNull(none.oneClick.value)
        val failing = vm { throw java.io.IOException("offline") }
        failing.setDomain("example.com")
        failing.findOneClick()
        assertNull(failing.oneClick.value)
    }

    @Test fun onlyAPlainHttpsLinkIsTaken() {
        val ok = """{"provider":"Cloudflare","applyUrl":"https://dash.cloudflare.com/domainconnect/v2/x?sig=y","keyHost":"_dck1"}"""
        assertEquals(DomainConnect.Link("Cloudflare", "https://dash.cloudflare.com/domainconnect/v2/x?sig=y"), DomainConnect.parse(200, ok))
        assertNull(DomainConnect.parse(404, """{"code":"no-domain-connect","error":"x"}"""))
        assertNull(DomainConnect.parse(404, """{"code":"template-not-supported","error":"x"}"""))
        assertNull(DomainConnect.parse(503, """{"code":"not-configured","error":"x"}"""))
        assertNull(DomainConnect.parse(200, """{"provider":"Evil","applyUrl":"javascript:alert(1)"}"""))
        assertNull(DomainConnect.parse(200, """{"provider":"Evil","applyUrl":"http://example.com/apply"}"""))
        assertNull(DomainConnect.parse(200, """{"provider":"","applyUrl":"https://example.com/apply"}"""))
        assertNull(DomainConnect.parse(200, "not json"))
    }
}
