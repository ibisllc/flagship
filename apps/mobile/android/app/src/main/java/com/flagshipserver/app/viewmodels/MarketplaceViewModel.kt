// Marketplace browse, install and report. `load()` pulls the catalog from the
// server's BFF; `install(listing, serverId)` signs the owner's
// `flagship/marketplace-install/v1` order for the bundle the listing pins with
// the OWNER IRK (biometric, never silent) and POSTs it to
// `/api/screens/marketplace/install`, which builds exactly that bundle;
// `report(...)` sends a reason to `.com`. Mirror of the webapp's
// lib/installService.js + views/marketplace.js (docs/marketplace.md).

package com.flagshipserver.app.viewmodels

import com.flagshipserver.app.core.FSStrings
import com.flagshipserver.app.R
import com.flagshipserver.app.api.MARKETPLACE_REPORT_REASONS
import com.flagshipserver.app.api.MarketplaceInstallEnvelope
import com.flagshipserver.app.api.MarketplaceInstallGate
import com.flagshipserver.app.api.MarketplaceInstallOrder
import com.flagshipserver.app.api.MarketplaceListing
import com.flagshipserver.app.api.ScreensClient
import com.flagshipserver.app.api.boxError
import com.flagshipserver.app.api.marketplaceInstallCanonicalBytes
import com.flagshipserver.app.api.userFacing
import com.flagshipserver.app.core.HexUtil
import com.flagshipserver.app.keystore.Keystore
import com.google.crypto.tink.subtle.Ed25519Sign
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

class MarketplaceViewModel(
    private val client: ScreensClient,
    /** Signing seam — production derives the OWNER IRK from the Keystore
     *  (biometric on every install). Tests inject a fixed keypair so the
     *  recorded signature is verifiable. Mirror of FrontPageViewModel.signer. */
    private val signer: suspend (reason: String) -> Ed25519Sign = { r -> Keystore.deriveIRK(r) },
    private val now: () -> Long = { System.currentTimeMillis() },
) {
    private val _state = MutableStateFlow<LoadingState<List<MarketplaceListing>>>(LoadingState.Idle)
    val state: StateFlow<LoadingState<List<MarketplaceListing>>> = _state.asStateFlow()

    private val _searchQuery = MutableStateFlow("")
    val searchQuery: StateFlow<String> = _searchQuery.asStateFlow()
    fun setSearchQuery(q: String) { _searchQuery.value = q }

    /** Listings filtered by the current [searchQuery] (title / summary /
     *  creator, case-insensitive). Empty until [load] succeeds. */
    val filtered: List<MarketplaceListing>
        get() {
            val listings = (_state.value as? LoadingState.Loaded)?.value ?: return emptyList()
            val q = _searchQuery.value.trim().lowercase()
            if (q.isEmpty()) return listings
            return listings.filter {
                it.title.lowercase().contains(q) ||
                    it.summary.lowercase().contains(q) ||
                    it.creator.lowercase().contains(q)
            }
        }

    suspend fun load() {
        _state.value = LoadingState.Loading
        try {
            _state.value = LoadingState.Loaded(client.marketplaceBrowse().listings)
        } catch (t: Throwable) {
            _state.value = LoadingState.Failed(t.message ?: "couldn't load the marketplace")
        }
    }

    /** Per-install lifecycle for the detail screen's CTA. */
    sealed interface InstallState {
        data object Idle : InstallState
        data object Installing : InstallState
        data class Succeeded(val serviceId: String) : InstallState
        data class Failed(val message: String) : InstallState
        /** The listing failed its security scan (`installGate` "block", or
         *  grade F). Servers refuse it, so nothing was signed or posted and
         *  there is no way to install it anyway. */
        data object BlockedByScan : InstallState
    }

    private val _installState = MutableStateFlow<InstallState>(InstallState.Idle)
    val installState: StateFlow<InstallState> = _installState.asStateFlow()

    fun resetInstall() { _installState.value = InstallState.Idle }

    /**
     * Install [listing] on the server at [serverId] (its FQDN). The owner signs
     * the canonical bytes of `flagship/marketplace-install/v1` naming the
     * bundle SHA-256 the listing showed; the server installs exactly that
     * bundle or refuses with its own sentence (`listing-changed`, …).
     */
    suspend fun install(listing: MarketplaceListing, serverId: String) {
        if (MarketplaceInstallGate.of(listing) == MarketplaceInstallGate.BLOCK) {
            _installState.value = InstallState.BlockedByScan
            return
        }
        val bundle = listing.bundleSha256
        if (bundle == null || !BUNDLE_SHA256.matches(bundle)) {
            _installState.value = InstallState.Failed(FSStrings.get(R.string.marketplace_no_code_bundle))
            return
        }
        _installState.value = InstallState.Installing
        try {
            val order = MarketplaceInstallOrder(
                serverId = serverId,
                creator = listing.creator,
                slug = listing.slug,
                bundleSha256Hex = bundle,
                issuedAt = now(),
            )
            val bytes = marketplaceInstallCanonicalBytes(order)
            val irk = signer(FSStrings.get(R.string.install_3, listing.creator, listing.slug))
            val signature = irk.sign(bytes)
            val resp = client.installFromMarketplace(
                MarketplaceInstallEnvelope(request = order, signature = HexUtil.encode(signature)),
            )
            _installState.value = InstallState.Succeeded(resp.serviceId)
        } catch (c: CancellationException) {
            throw c
        } catch (t: Throwable) {
            _installState.value = InstallState.Failed(t.boxError() ?: t.userFacing())
        }
    }

    /** A listing report's lifecycle. */
    sealed interface ReportState {
        data object Idle : ReportState
        data object Sending : ReportState
        data object Sent : ReportState
        data object Failed : ReportState
    }

    private val _reportState = MutableStateFlow<ReportState>(ReportState.Idle)
    val reportState: StateFlow<ReportState> = _reportState.asStateFlow()

    fun resetReport() { _reportState.value = ReportState.Idle }

    /** Report [creator]/[slug] to `.com` for [reason] (one of [MARKETPLACE_REPORT_REASONS]). */
    suspend fun report(creator: String, slug: String, reason: String) {
        if (reason !in MARKETPLACE_REPORT_REASONS) {
            _reportState.value = ReportState.Failed
            return
        }
        _reportState.value = ReportState.Sending
        _reportState.value = try {
            client.reportMarketplaceListing(creator, slug, reason)
            ReportState.Sent
        } catch (c: CancellationException) {
            throw c
        } catch (_: Throwable) {
            ReportState.Failed
        }
    }

    private companion object {
        val BUNDLE_SHA256 = Regex("^[0-9a-f]{64}$")
    }
}
