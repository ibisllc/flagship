// MarketplaceViewModel — browse loads the catalog into LoadingState; install
// signs the owner's `flagship/marketplace-install/v1` order for the bundle the
// listing pins with the OWNER IRK and POSTs it; a failed scan posts nothing;
// report sends one of `.com`'s reasons. Mirror of the webapp's
// lib/installService.js + views/marketplace.js.

package com.flagshipserver.app.viewmodels

import com.flagshipserver.app.api.MarketplaceListing
import com.flagshipserver.app.api.MockScreensClient
import com.flagshipserver.app.api.marketplaceInstallCanonicalBytes
import com.flagshipserver.app.core.HexUtil
import com.google.crypto.tink.subtle.Ed25519Sign
import com.google.crypto.tink.subtle.Ed25519Verify
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

class MarketplaceViewModelTest {

    private fun client() = MockScreensClient(simulatedLatencyMs = 0)

    private val server = "home.harry.flagship.services"

    private fun listing(
        scanGrade: String? = "A",
        installGate: String? = "allow",
        bundleSha256: String? = "ab".repeat(32),
    ) = MarketplaceListing(
        creator = "trent", slug = "scratchpad", title = "Scratchpad", summary = "Notes",
        screenshots = emptyList(), installCount = 1, requiresLlmKey = false,
        scanGrade = scanGrade, alreadyInstalled = false,
        bundleSha256 = bundleSha256, installGate = installGate,
    )

    private fun anySigner(): suspend (String) -> Ed25519Sign = { Ed25519Sign(Ed25519Sign.KeyPair.newKeyPair().privateKey) }

    @Test fun load_populatesListings() = runTest {
        val vm = MarketplaceViewModel(client = client())
        vm.load()
        val loaded = vm.state.value as LoadingState.Loaded
        assertEquals(listOf("trent", "wendy", "peggy"), loaded.value.map { it.creator })
    }

    @Test fun filtered_appliesSearchQuery() = runTest {
        val vm = MarketplaceViewModel(client = client())
        vm.load()
        vm.setSearchQuery("wish")
        assertEquals(listOf("wendy"), vm.filtered.map { it.creator })
        vm.setSearchQuery("")
        assertEquals(3, vm.filtered.size)
    }

    @Test fun install_signsTheOrder_andPostsIt() = runTest {
        val kp = Ed25519Sign.KeyPair.newKeyPair()
        val mock = client()
        var reason: String? = null
        val vm = MarketplaceViewModel(
            client = mock,
            signer = { r -> reason = r; Ed25519Sign(kp.privateKey) },
            now = { 1_700_000_000_000L },
        )
        vm.install(listing(), server)

        val state = vm.installState.value as MarketplaceViewModel.InstallState.Succeeded
        assertEquals("trent--scratchpad", state.serviceId)
        assertNotNull(reason)

        assertEquals(1, mock.installCalls.size)
        val recorded = mock.installCalls[0]
        assertEquals(server, recorded.request.serverId)
        assertEquals("trent", recorded.request.creator)
        assertEquals("scratchpad", recorded.request.slug)
        assertEquals("ab".repeat(32), recorded.request.bundleSha256Hex)
        assertEquals(1_700_000_000_000L, recorded.request.issuedAt)

        // The signature is over the canonical bytes, which the server recomputes.
        val sig = HexUtil.decode(recorded.signature)
        assertNotNull(sig)
        Ed25519Verify(kp.publicKey).verify(sig!!, marketplaceInstallCanonicalBytes(recorded.request))
        assertTrue(
            String(marketplaceInstallCanonicalBytes(recorded.request), Charsets.UTF_8)
                .startsWith("flagship/marketplace-install/v1|$server|trent|scratchpad|"),
        )
    }

    @Test fun install_surfacesTheServersSentence() = runTest {
        val mock = client().apply {
            installShouldFail = true
            installFailureMessage = "This listing changed since you looked at it."
        }
        val vm = MarketplaceViewModel(client = mock, signer = anySigner())
        vm.install(listing(), server)
        val state = vm.installState.value as MarketplaceViewModel.InstallState.Failed
        assertEquals("This listing changed since you looked at it.", state.message)
    }

    @Test fun install_blockedGate_postsNothing() = runTest {
        val mock = client()
        var signed = false
        val vm = MarketplaceViewModel(client = mock, signer = { signed = true; Ed25519Sign(Ed25519Sign.KeyPair.newKeyPair().privateKey) })
        vm.install(listing(scanGrade = "A", installGate = "block"), server)
        assertTrue(vm.installState.value is MarketplaceViewModel.InstallState.BlockedByScan)
        assertEquals(0, mock.installCalls.size)
        assertTrue(!signed)
    }

    @Test fun install_gradeF_withoutGate_isBlocked() = runTest {
        val mock = client()
        val vm = MarketplaceViewModel(client = mock, signer = anySigner())
        vm.install(listing(scanGrade = "F", installGate = null), server)
        assertTrue(vm.installState.value is MarketplaceViewModel.InstallState.BlockedByScan)
        assertEquals(0, mock.installCalls.size)
    }

    @Test fun install_missingBundle_failsWithoutPosting() = runTest {
        val mock = client()
        var signed = false
        val vm = MarketplaceViewModel(client = mock, signer = { signed = true; Ed25519Sign(Ed25519Sign.KeyPair.newKeyPair().privateKey) })
        vm.install(listing(bundleSha256 = null), server)
        assertTrue(vm.installState.value is MarketplaceViewModel.InstallState.Failed)
        assertEquals(0, mock.installCalls.size)
        assertTrue(!signed)

        vm.install(listing(bundleSha256 = "not-a-hash"), server)
        assertTrue(vm.installState.value is MarketplaceViewModel.InstallState.Failed)
        assertEquals(0, mock.installCalls.size)
    }

    @Test fun install_unscanned_proceeds() = runTest {
        val mock = client()
        val vm = MarketplaceViewModel(client = mock, signer = anySigner())
        vm.install(listing(scanGrade = null, installGate = "caution"), server)
        assertTrue(vm.installState.value is MarketplaceViewModel.InstallState.Succeeded)
        assertEquals(1, mock.installCalls.size)
    }

    @Test fun install_signerFailure_failsWithoutPosting() = runTest {
        val mock = client()
        val vm = MarketplaceViewModel(client = mock, signer = { error("biometric cancelled") })
        vm.install(listing(), server)
        assertTrue(vm.installState.value is MarketplaceViewModel.InstallState.Failed)
        assertEquals(0, mock.installCalls.size)
    }

    @Test fun report_postsTheReason() = runTest {
        val mock = client()
        val vm = MarketplaceViewModel(client = mock)
        vm.report("trent", "scratchpad", "scam")
        assertEquals(listOf(MockScreensClient.ListingReport("trent", "scratchpad", "scam")), mock.reportCalls)
        assertEquals(MarketplaceViewModel.ReportState.Sent, vm.reportState.value)
    }

    @Test fun report_unknownReason_postsNothing() = runTest {
        val mock = client()
        val vm = MarketplaceViewModel(client = mock)
        vm.report("trent", "scratchpad", "boring")
        assertEquals(0, mock.reportCalls.size)
        assertEquals(MarketplaceViewModel.ReportState.Failed, vm.reportState.value)
    }

    @Test fun report_failure_isFailed() = runTest {
        val mock = client().apply { reportShouldFail = true }
        val vm = MarketplaceViewModel(client = mock)
        vm.report("trent", "scratchpad", "malware")
        assertEquals(1, mock.reportCalls.size)
        assertEquals(MarketplaceViewModel.ReportState.Failed, vm.reportState.value)
    }
}
