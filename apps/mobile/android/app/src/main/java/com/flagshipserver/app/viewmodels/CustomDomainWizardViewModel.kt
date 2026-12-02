// The custom-domain wizard (docs/app-sync-and-failover.md §6, §6a): the exact
// records for any DNS host, and "Set it up for me" with Cloudflare. The plan and
// the diff are DnsPlan's fixed rules; the Cloudflare calls are DnsCloudflare's
// fixed mapping. The token the user pastes lives only in this object, is sent
// only to api.cloudflare.com, and is gone when the screen is left.

package com.flagshipserver.app.viewmodels

import androidx.lifecycle.ViewModel
import com.flagshipserver.app.R
import com.flagshipserver.app.core.DnsCloudflare
import com.flagshipserver.app.core.DnsPlan
import com.flagshipserver.app.core.FSStrings
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

class CustomDomainWizardViewModel(
    /** The app's main name, `<label>.<user>.<apex>`. */
    val appTarget: String,
    /** The relay's published addresses (`.com` `/api/services/endpoints`): (IPv4, IPv6). */
    private val relayAddresses: suspend () -> Pair<List<String>, List<String>>,
    private val http: DnsCloudflare.Http,
) : ViewModel() {

    sealed interface Auto {
        data object Idle : Auto
        data object Working : Auto
        /** What Cloudflare holds and what would change. */
        data class Ready(val zone: DnsCloudflare.Zone, val plan: DnsPlan.Plan, val diff: DnsPlan.Diff) : Auto
        /** Applied and read back: nothing left to change. */
        data class Done(val plan: DnsPlan.Plan) : Auto
        data class Failed(val reason: String) : Auto
    }

    private val _domain = MutableStateFlow("")
    val domain: StateFlow<String> = _domain.asStateFlow()

    private val _apexMode = MutableStateFlow(DnsPlan.APEX_FORWARD)
    val apexMode: StateFlow<String> = _apexMode.asStateFlow()

    private val _relay = MutableStateFlow<Pair<List<String>, List<String>>?>(null)

    private val _plan = MutableStateFlow<DnsPlan.Result?>(null)
    val plan: StateFlow<DnsPlan.Result?> = _plan.asStateFlow()

    private val _auto = MutableStateFlow<Auto>(Auto.Idle)
    val auto: StateFlow<Auto> = _auto.asStateFlow()

    private val _relayFailed = MutableStateFlow(false)
    val relayFailed: StateFlow<Boolean> = _relayFailed.asStateFlow()

    /** Held in memory only, never saved, never sent anywhere but Cloudflare. */
    private var token: String = ""

    fun setDomain(v: String) {
        _domain.value = v
        _auto.value = Auto.Idle
        replan()
    }

    suspend fun setApexMode(mode: String) {
        _apexMode.value = mode
        _auto.value = Auto.Idle
        if (mode == DnsPlan.APEX_RELAY && _relay.value == null) loadRelay()
        replan()
    }

    fun setToken(v: String) {
        token = v.trim()
        if (_auto.value !is Auto.Working) _auto.value = Auto.Idle
    }

    val hasToken: Boolean get() = token.isNotEmpty()

    override fun onCleared() {
        token = ""
    }

    private suspend fun loadRelay() {
        try {
            _relay.value = relayAddresses()
            _relayFailed.value = false
        } catch (e: CancellationException) {
            throw e
        } catch (_: Throwable) {
            _relayFailed.value = true
        }
    }

    private fun input(noCaa: Boolean?): DnsPlan.Input {
        val relay = _relay.value
        return DnsPlan.Input(
            domain = _domain.value,
            appTarget = appTarget,
            relayIpv4 = relay?.first.orEmpty(),
            relayIpv6 = relay?.second.orEmpty(),
            apexMode = _apexMode.value,
            domainHasNoCaa = noCaa,
        )
    }

    private fun replan() {
        _plan.value = if (_domain.value.isBlank()) null else DnsPlan.plan(input(null))
    }

    /** The plan's ASCII domain once it is valid. */
    val plannedDomain: String? get() = (_plan.value as? DnsPlan.Result.Ok)?.plan?.domain

    /** Read the zone from Cloudflare and show what would change. */
    suspend fun check() {
        if (token.isEmpty()) return
        val first = _plan.value as? DnsPlan.Result.Ok ?: return
        _auto.value = Auto.Working
        _auto.value = try {
            val cf = DnsCloudflare(token, http)
            val read = cf.diffPlan(first.plan)
            // The CAA line is planned only once the host has shown it holds no CAA at the domain.
            val noCaa = read.existing.none { it.type.equals("CAA", ignoreCase = true) && it.name == first.plan.domain }
            val plan = if (noCaa) (DnsPlan.plan(input(true)) as? DnsPlan.Result.Ok)?.plan ?: first.plan else first.plan
            val diff = DnsPlan.diff(plan, read.existing)
            if (diff.isEmpty) Auto.Done(plan) else Auto.Ready(read.zone, plan, diff)
        } catch (e: CancellationException) {
            throw e
        } catch (e: DnsCloudflare.Error) {
            Auto.Failed(errorText(e, first.plan.domain))
        } catch (t: Throwable) {
            Auto.Failed(FSStrings.get(R.string.dns_cloudflare_unreachable))
        }
    }

    /** Apply the shown diff, then read the records back. */
    suspend fun apply() {
        val ready = _auto.value as? Auto.Ready ?: return
        if (ready.diff.conflict.isNotEmpty() || token.isEmpty()) return
        _auto.value = Auto.Working
        _auto.value = try {
            val cf = DnsCloudflare(token, http)
            cf.applyDiff(ready.zone.id, ready.diff)
            val back = cf.listRecords(ready.zone.id, listOf(ready.plan.www, ready.plan.domain))
            val left = DnsPlan.diff(ready.plan, back)
            if (left.isEmpty) Auto.Done(ready.plan) else Auto.Ready(ready.zone, ready.plan, left)
        } catch (e: CancellationException) {
            throw e
        } catch (e: DnsCloudflare.Error) {
            Auto.Failed(errorText(e, ready.plan.domain))
        } catch (t: Throwable) {
            Auto.Failed(FSStrings.get(R.string.dns_cloudflare_unreachable))
        }
    }

    companion object {
        fun errorText(e: DnsCloudflare.Error, domain: String): String = when (e.code) {
            DnsCloudflare.CODE_ZONE_NOT_FOUND -> FSStrings.get(R.string.dns_zone_not_found, domain)
            DnsCloudflare.CODE_CLOUDFLARE -> FSStrings.get(R.string.dns_cloudflare_said, e.message ?: "")
            else -> FSStrings.get(R.string.dns_cloudflare_unexpected, e.message ?: "")
        }

        fun problemText(problem: String): String = when (problem) {
            DnsPlan.Problem.DOMAIN_STARTS_WITH_WWW -> FSStrings.get(R.string.dns_problem_www)
            DnsPlan.Problem.DOMAIN_PUBLIC_SUFFIX -> FSStrings.get(R.string.dns_problem_public_suffix)
            DnsPlan.Problem.DOMAIN_OWN_ZONE -> FSStrings.get(R.string.dns_problem_own_zone)
            DnsPlan.Problem.TARGET_INVALID -> FSStrings.get(R.string.dns_problem_target)
            DnsPlan.Problem.RELAY_ADDRESS_INVALID, DnsPlan.Problem.RELAY_ADDRESSES_MISSING -> FSStrings.get(R.string.dns_problem_relay)
            else -> FSStrings.get(R.string.dns_problem_invalid)
        }

        /** One record as a line: `www.example.com CNAME notes.alice.flagship.services`. */
        fun line(r: DnsPlan.Record): String = "${r.name}  ${r.type}  ${r.content}"

        fun conflictText(c: DnsPlan.Conflict): String = when (c.reason) {
            DnsPlan.Reason.WWW_HAS_OTHER_RECORD -> FSStrings.get(R.string.dns_conflict_www_other, c.record.name, c.record.type, c.record.content)
            DnsPlan.Reason.WWW_CNAME_ELSEWHERE -> FSStrings.get(R.string.dns_conflict_www_elsewhere, c.record.name, c.record.content)
            DnsPlan.Reason.APEX_ADDRESS_NOT_RELAY -> FSStrings.get(R.string.dns_conflict_apex_address, c.record.name, c.record.content)
            DnsPlan.Reason.APEX_HAS_CNAME -> FSStrings.get(R.string.dns_conflict_apex_cname, c.record.name, c.record.content)
            DnsPlan.Reason.CAA_PRESENT -> FSStrings.get(R.string.dns_conflict_caa, c.record.name, c.record.content)
            else -> line(c.record)
        }

        /** The registrars "Buy a domain" links to: plain links, nothing sold here. */
        val REGISTRARS: List<Pair<String, String>> = listOf(
            "Cloudflare Registrar" to "https://www.cloudflare.com/products/registrar/",
            "Porkbun" to "https://porkbun.com/",
            "Namecheap" to "https://www.namecheap.com/",
            "Gandi" to "https://www.gandi.net/",
        )
    }
}
