// The custom-domain wizard (docs/app-sync-and-failover.md §6, §6a): the exact
// records for any DNS host (DnsPlan's fixed rules), always shown and copyable;
// once the domain is ordered, the DNS host's own one-click setup when it offers
// Domain Connect. Flagship never touches a DNS account: no token exists here.

package com.flagshipserver.app.viewmodels

import androidx.lifecycle.ViewModel
import com.flagshipserver.app.R
import com.flagshipserver.app.core.DnsPlan
import com.flagshipserver.app.core.DomainConnect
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
    /** `.com`'s Domain Connect link for the ordered domain, by bare-domain handling; null when the host has none. */
    private val domainConnect: suspend (apexMode: String) -> DomainConnect.Link?,
) : ViewModel() {

    private val _domain = MutableStateFlow("")
    val domain: StateFlow<String> = _domain.asStateFlow()

    private val _apexMode = MutableStateFlow(DnsPlan.APEX_FORWARD)
    val apexMode: StateFlow<String> = _apexMode.asStateFlow()

    private val _relay = MutableStateFlow<Pair<List<String>, List<String>>?>(null)

    private val _plan = MutableStateFlow<DnsPlan.Result?>(null)
    val plan: StateFlow<DnsPlan.Result?> = _plan.asStateFlow()

    private val _relayFailed = MutableStateFlow(false)
    val relayFailed: StateFlow<Boolean> = _relayFailed.asStateFlow()

    /** The DNS host's one-click setup for the ordered domain; null when there is none (or not yet asked). */
    private val _oneClick = MutableStateFlow<DomainConnect.Link?>(null)
    val oneClick: StateFlow<DomainConnect.Link?> = _oneClick.asStateFlow()

    private var asking = 0

    fun setDomain(v: String) {
        _domain.value = v
        clearOneClick()
        replan()
    }

    suspend fun setApexMode(mode: String) {
        _apexMode.value = mode
        clearOneClick()
        if (mode == DnsPlan.APEX_RELAY && _relay.value == null) loadRelay()
        replan()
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

    private fun replan() {
        val relay = _relay.value
        _plan.value = if (_domain.value.isBlank()) null else DnsPlan.plan(
            DnsPlan.Input(
                domain = _domain.value,
                appTarget = appTarget,
                relayIpv4 = relay?.first.orEmpty(),
                relayIpv6 = relay?.second.orEmpty(),
                apexMode = _apexMode.value,
                domainHasNoCaa = null,
            ),
        )
    }

    /** The plan's ASCII domain once it is valid. */
    val plannedDomain: String? get() = (_plan.value as? DnsPlan.Result.Ok)?.plan?.domain

    fun clearOneClick() {
        asking += 1
        _oneClick.value = null
    }

    /**
     * Ask `.com` for the DNS host's one-click setup, once the domain is ordered.
     * Any answer but a link (no Domain Connect, template not taken yet, not
     * configured, offline) shows nothing extra: the records are on screen anyway.
     */
    suspend fun findOneClick() {
        val ticket = ++asking
        val mode = _apexMode.value
        val link = try {
            domainConnect(mode)
        } catch (e: CancellationException) {
            throw e
        } catch (_: Throwable) {
            null
        }
        if (ticket == asking) _oneClick.value = link
    }

    companion object {
        fun problemText(problem: String): String = when (problem) {
            DnsPlan.Problem.DOMAIN_STARTS_WITH_WWW -> FSStrings.get(R.string.dns_problem_www)
            DnsPlan.Problem.DOMAIN_PUBLIC_SUFFIX -> FSStrings.get(R.string.dns_problem_public_suffix)
            DnsPlan.Problem.DOMAIN_OWN_ZONE -> FSStrings.get(R.string.dns_problem_own_zone)
            DnsPlan.Problem.TARGET_INVALID -> FSStrings.get(R.string.dns_problem_target)
            DnsPlan.Problem.RELAY_ADDRESS_INVALID, DnsPlan.Problem.RELAY_ADDRESSES_MISSING -> FSStrings.get(R.string.dns_problem_relay)
            else -> FSStrings.get(R.string.dns_problem_invalid)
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
