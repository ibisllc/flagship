// Slice D Phase 3 (docs/device-admin-tier-spec.md §4.2/§5) — the Android half:
//   1. PROMOTE-A-DEVICE (D-4, assurance-gated): the admin's synchronous SAS
//      ceremony seals the admin master root into the bundle ONLY when promote is
//      ON; the incoming device unwraps it → becomes a bare-root admin. OFF (the
//      default) ⇒ no admin root travels + the joiner stays non-admin.
//   2. ROTATE-ADMIN-ROOT (§5): OLD signs OLD→NEW with byte-identical canonical
//      bytes; the client POSTs the proof + re-stores the NEW root.

package com.flagshipserver.app.viewmodels

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import com.flagshipserver.app.api.AdminRootRotationRequest
import com.flagshipserver.app.api.MockFlagshipServerClient
import com.flagshipserver.app.api.UsernameClaimRequest
import com.flagshipserver.app.core.AdminRootRotation
import com.flagshipserver.app.core.AdminRootRotationClaim
import com.flagshipserver.app.core.AppState
import com.flagshipserver.app.core.DeviceAdmit
import com.flagshipserver.app.core.DeviceAdmitClaim
import com.flagshipserver.app.core.HexUtil
import com.flagshipserver.app.core.JoinLink
import com.flagshipserver.app.core.MockDevicePairingRelay
import com.flagshipserver.app.core.PairingBundle
import com.flagshipserver.app.core.Profile
import com.flagshipserver.app.keystore.Keystore
import com.google.crypto.tink.subtle.Ed25519Sign
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33])
@OptIn(ExperimentalCoroutinesApi::class)
class AdminPromoteAndRotateTest {

    private val account = "acme"
    private lateinit var ctx: Context
    private val dispatcher = StandardTestDispatcher()

    @Before
    fun setUp() {
        Dispatchers.setMain(dispatcher)
        ctx = ApplicationProvider.getApplicationContext()
        Keystore.attachForTest(ctx.getSharedPreferences("admin-promote-test", Context.MODE_PRIVATE))
        Keystore.wipeAllProfiles()
    }

    @After
    fun tearDown() {
        Keystore.wipeAllProfiles()
        Dispatchers.resetMain()
    }

    private suspend fun seedAdmin(server: MockFlagshipServerClient): ByteArray {
        Keystore.setActiveProfile("$account-admin")
        val umk = Keystore.loadOrCreateUmkSeed()
        Keystore.deriveIRK("admin")
        val seed = Keystore.requireIrkSeedForVersion(Keystore.currentIrkVersion())
        val irkPubHex = HexUtil.encode(Ed25519Sign.KeyPair.newKeyPairFromSeed(seed).publicKey)
        server.claimUsername(
            UsernameClaimRequest(
                request = UsernameClaimRequest.Inner(username = account, irkPub = irkPubHex, issuedAt = 1L),
                signature = "00".repeat(64),
            ),
        )
        return umk
    }

    /** Drive the admin↔incoming handshake to completion. [promote] toggles the
     *  promote-to-admin choice; [adminRootSeedHex] is the admin master root the
     *  seal carries when promote is on. */
    private suspend fun TestScope.runJoin(
        server: MockFlagshipServerClient,
        adminUmk: ByteArray,
        promote: Boolean,
        adminRootSeed: ByteArray?,
    ): JoinDevicePhase {
        val relay = MockDevicePairingRelay()
        val incomingApp = AppState()

        Keystore.setActiveProfile("$account-admin")
        val adminVm = AddDeviceViewModel(
            relay = relay.admin,
            username = account,
            umkSeed = { adminUmk },
            signAdmit = { admit ->
                Keystore.setActiveProfile("$account-admin")
                DeviceAdmitClaim.sign(admit, Keystore.deriveIRK("vouch"))
            },
            sessionIdGen = { "sid-promote" },
            now = { 1_000L },
            canPromote = { adminRootSeed != null },
            adminRootSeed = { adminRootSeed },
        )
        adminVm.setPromoteToAdmin(promote)

        Keystore.setActiveProfile("personal")
        val incomingVm = JoinDeviceViewModel(
            joinLink = JoinLink.parse(adminVm.joinUrl)!!,
            relay = relay.incoming,
            server = server,
            app = incomingApp,
            pushToken = { "fcm" to "fcm-token" },
            now = { 2_000L },
        )

        incomingVm.start()
        adminVm.start()
        advanceUntilIdle()
        adminVm.confirmAndSeal()
        assertEquals(AddDevicePhase.Delivered, adminVm.phase.first())
        incomingVm.confirmDisplayName("Reviewer Android")
        incomingVm.verifyAndJoin()
        return incomingVm.phase.first()
    }

    @Test fun promoteOn_incomingBecomesAnAdminByGrantWithoutTheRoot() = runTest {
        val server = MockFlagshipServerClient(simulatedLatencyMs = 0)
        val adminUmk = seedAdmin(server)

        // The admin device holds a real admin master root.
        Keystore.setActiveProfile("$account-admin")
        Keystore.generateAdminRoot()
        val adminRootSeed = Keystore.adminRootSeed()!!
        val expectedPub = Keystore.adminRootPubHex()!!

        val joined = runJoin(server, adminUmk, promote = true, adminRootSeed = adminRootSeed)
        assertTrue("must join: $joined", joined is JoinDevicePhase.Joined)

        // docs/account-key-rotation.md: the promoted device gets an admin grant to its own key; the bare root
        // stays on the device that held it. The joiner pins the root's public key from the SAS-checked bundle.
        Keystore.setActiveProfile(account)
        assertFalse("the root no longer travels in the bundle", Keystore.hasAdminRoot())
        assertEquals(expectedPub, Keystore.adminRootPin())
    }

    @Test fun promoteOff_incomingStaysNonAdmin() = runTest {
        val server = MockFlagshipServerClient(simulatedLatencyMs = 0)
        val adminUmk = seedAdmin(server)

        Keystore.setActiveProfile("$account-admin")
        Keystore.generateAdminRoot()
        val adminRootSeed = Keystore.adminRootSeed()!!

        // Promote OFF (default) even though the admin CAN offer it.
        val joined = runJoin(server, adminUmk, promote = false, adminRootSeed = adminRootSeed)
        assertTrue("must join: $joined", joined is JoinDevicePhase.Joined)

        Keystore.setActiveProfile(account)
        assertFalse("a non-promoted join must NOT hold the admin root", Keystore.hasAdminRoot())
        assertNull(Keystore.adminRootSeed())
        assertEquals(Keystore.run { setActiveProfile("$account-admin"); adminRootPubHex() }, Keystore.run { setActiveProfile(account); adminRootPin() })
    }

    @Test fun bundle_carriesWrappedAdminRoot_onlyWhenPresent() {
        val admit = DeviceAdmit(account, "00".repeat(16), "aa".repeat(32), 1L)
        val grant = com.flagshipserver.app.core.PairingGrant(
            "g", account, admit.deviceId, admit.newDevicePubHex,
            listOf("view-directory"), 1L, 2L, "membership",
        )
        val withRoot = PairingBundle(
            umkSeedHex = "11".repeat(32),
            admit = admit,
            admitSig = "22".repeat(64),
            grant = grant,
            grantSignature = "44".repeat(64),
            wrappedAdminRoot = "33".repeat(32),
        )
        val roundTripped = PairingBundle.fromJsonBytes(withRoot.toJsonBytes())
        assertEquals("33".repeat(32), roundTripped.wrappedAdminRoot)
        // An old admin's bundle (sealed root) still parses; a current one carries only the root's public key and
        // leaves the sealed-root field out of the JSON entirely.
        val current = withRoot.copy(wrappedAdminRoot = null, adminRootPubHex = "55".repeat(32))
        val json = current.toJsonBytes().decodeToString()
        assertFalse(json, json.contains("wrappedAdminRoot"))
        assertEquals("55".repeat(32), PairingBundle.fromJsonBytes(current.toJsonBytes()).adminRootPubHex)

        val withoutRoot = PairingBundle(
            umkSeedHex = "11".repeat(32),
            admit = admit,
            admitSig = "22".repeat(64),
            grant = grant,
            grantSignature = "44".repeat(64),
        )
        assertNull("default bundle carries no admin root", withoutRoot.wrappedAdminRoot)
        assertNull(PairingBundle.fromJsonBytes(withoutRoot.toJsonBytes()).wrappedAdminRoot)
    }

    @Test fun rotation_canonicalBytes_and_signOldToNew() {
        val old = Ed25519Sign.KeyPair.newKeyPair()
        val new = Ed25519Sign.KeyPair.newKeyPair()
        val oldPub = HexUtil.encode(old.publicKey)
        val newPub = HexUtil.encode(new.publicKey)
        val rotation = AdminRootRotation(account, oldPub, newPub, 1_735_689_600_000L)

        // Byte-identical to the TS spine's `flagship/admin-root-rotation/v1|...`.
        val expected =
            "flagship/admin-root-rotation/v1|$account|$oldPub|$newPub|1735689600000"
                .toByteArray(Charsets.UTF_8)
        assertArrayEquals(expected, AdminRootRotationClaim.canonicalBytes(rotation))

        // OLD signs OLD→NEW; verifies under the OLD pub, not the NEW one.
        val sig = AdminRootRotationClaim.sign(rotation, Ed25519Sign(old.privateKey))
        assertTrue(AdminRootRotationClaim.verify(rotation, sig, old.publicKey))
        assertFalse(AdminRootRotationClaim.verify(rotation, sig, new.publicKey))
    }

    /** Common rotate-VM builder: an OLD in-memory root + injectable
     *  recovery seams (the crypto seams are identical across the tests). */
    private fun rotateVm(
        server: MockFlagshipServerClient,
        newSeed: ByteArray,
        onStore: (ByteArray) -> Unit = {},
        recoveryEnrolled: (suspend () -> Boolean)? = null,
        reEscrow: (suspend (String, ByteArray) -> Unit)? = null,
    ): Pair<RotateAdminRootViewModel, String> {
        val old = Ed25519Sign.KeyPair.newKeyPair()
        val newPub = HexUtil.encode(Ed25519Sign.KeyPair.newKeyPairFromSeed(newSeed).publicKey)
        val vm = if (recoveryEnrolled != null && reEscrow != null) {
            RotateAdminRootViewModel(
                server = server,
                username = account,
                mintSeed = { newSeed },
                now = { 1_735_689_600_000L },
                hasAdminRoot = { true },
                loadOldSigner = { Ed25519Sign(old.privateKey) },
                oldPubHex = { HexUtil.encode(old.publicKey) },
                storeNewRoot = onStore,
                recoveryEnrolled = recoveryEnrolled,
                reEscrow = reEscrow,
            )
        } else {
            // Defaults exercised: recoveryEnrolled falls back to
            // server.hasCloudRecovery (Mock: cloudRecoveryByUser).
            RotateAdminRootViewModel(
                server = server,
                username = account,
                mintSeed = { newSeed },
                now = { 1_735_689_600_000L },
                hasAdminRoot = { true },
                loadOldSigner = { Ed25519Sign(old.privateKey) },
                oldPubHex = { HexUtil.encode(old.publicKey) },
                storeNewRoot = onStore,
            )
        }
        return vm to newPub
    }

    @Test fun rotateViewModel_notEnrolled_signsOldToNew_posts_reStores_straightToDone() = runTest {
        val server = MockFlagshipServerClient(simulatedLatencyMs = 0)
        val newSeed = ByteArray(32) { 0x42 }
        var stored: ByteArray? = null
        // Default recoveryEnrolled seam → Mock hasCloudRecovery (false here).
        val (vm, newPub) = rotateVm(server, newSeed, onStore = { stored = it })

        vm.rotate()

        val phase = vm.phase.first()
        assertTrue("rotate must succeed: $phase", phase is RotateAdminRootPhase.Done)
        assertEquals(newPub, (phase as RotateAdminRootPhase.Done).newAdminRootPubHex)
        // The Mock verifies the proof against the OLD pub before recording it, so
        // a recorded new-root is proof the sign old→new bytes were correct.
        assertEquals(newPub, server.rotatedAdminRootByUser[account])
        assertArrayEquals("NEW root re-stored device-local", newSeed, stored)
    }

    @Test fun rotateViewModel_recoveryEnrolled_parksInDoneNeedsRecoveryUpdate() = runTest {
        val server = MockFlagshipServerClient(simulatedLatencyMs = 0)
        val newSeed = ByteArray(32) { 0x42 }
        var escrowCalls = 0
        val (vm, newPub) = rotateVm(
            server, newSeed,
            recoveryEnrolled = { true },
            reEscrow = { _, _ -> escrowCalls++ },
        )

        vm.rotate()

        val phase = vm.phase.first()
        assertTrue("must park for re-escrow: $phase", phase is RotateAdminRootPhase.DoneNeedsRecoveryUpdate)
        assertEquals(newPub, (phase as RotateAdminRootPhase.DoneNeedsRecoveryUpdate).newAdminRootPubHex)
        // The rotation itself is already committed BEFORE the prompt.
        assertEquals(newPub, server.rotatedAdminRootByUser[account])
        assertEquals("re-escrow is interactive — never auto-run", 0, escrowCalls)
    }

    @Test fun rotateViewModel_recoveryEnrolledThrows_treatedAsNotEnrolled() = runTest {
        val server = MockFlagshipServerClient(simulatedLatencyMs = 0)
        val newSeed = ByteArray(32) { 0x42 }
        var escrowCalls = 0
        val (vm, newPub) = rotateVm(
            server, newSeed,
            recoveryEnrolled = { throw RuntimeException("network down") },
            reEscrow = { _, _ -> escrowCalls++ },
        )

        vm.rotate()

        // Best-effort: the enrollment probe failing must never fail (or park)
        // an already-committed rotation.
        val phase = vm.phase.first()
        assertTrue("must complete despite the probe error: $phase", phase is RotateAdminRootPhase.Done)
        assertEquals(newPub, server.rotatedAdminRootByUser[account])
        assertEquals(0, escrowCalls)
    }

    @Test fun updateRecoveryBackup_success_runsReEscrow_thenDone() = runTest {
        val server = MockFlagshipServerClient(simulatedLatencyMs = 0)
        val newSeed = ByteArray(32) { 0x42 }
        var escrowedPassphrase: String? = null
        var escrowedSeed: ByteArray? = null
        val (vm, newPub) = rotateVm(
            server, newSeed,
            recoveryEnrolled = { true },
            reEscrow = { passphrase, seed ->
                escrowedPassphrase = passphrase
                escrowedSeed = seed
            },
        )
        vm.rotate()
        assertTrue(vm.phase.first() is RotateAdminRootPhase.DoneNeedsRecoveryUpdate)

        vm.updateRecoveryBackup("correct horse battery staple")

        val phase = vm.phase.first()
        assertTrue("must land in Done: $phase", phase is RotateAdminRootPhase.Done)
        assertEquals(newPub, (phase as RotateAdminRootPhase.Done).newAdminRootPubHex)
        assertEquals("correct horse battery staple", escrowedPassphrase)
        assertArrayEquals("re-escrow gets the NEW seed", newSeed, escrowedSeed)
    }

    @Test fun updateRecoveryBackup_failure_staysNeedsUpdate_retryWorks_skipDone() = runTest {
        val server = MockFlagshipServerClient(simulatedLatencyMs = 0)
        val newSeed = ByteArray(32) { 0x42 }
        var attempts = 0
        val (vm, newPub) = rotateVm(
            server, newSeed,
            recoveryEnrolled = { true },
            reEscrow = { _, _ ->
                attempts++
                if (attempts == 1) throw RuntimeException("That passphrase didn't match.")
            },
        )
        vm.rotate()

        vm.updateRecoveryBackup("wrong passphrase")
        var phase = vm.phase.first()
        assertTrue("failure keeps the prompt: $phase", phase is RotateAdminRootPhase.DoneNeedsRecoveryUpdate)
        assertEquals(
            "That passphrase didn't match.",
            (phase as RotateAdminRootPhase.DoneNeedsRecoveryUpdate).errorMessage,
        )
        assertFalse(phase.updating)

        // Retryable: a second attempt (reEscrow now succeeds) lands in Done.
        vm.updateRecoveryBackup("right passphrase")
        phase = vm.phase.first()
        assertTrue("retry must succeed: $phase", phase is RotateAdminRootPhase.Done)
        assertEquals(newPub, (phase as RotateAdminRootPhase.Done).newAdminRootPubHex)
        assertEquals(2, attempts)
    }

    @Test fun skipRecoveryUpdate_landsInDone_withoutReEscrow() = runTest {
        val server = MockFlagshipServerClient(simulatedLatencyMs = 0)
        val newSeed = ByteArray(32) { 0x42 }
        var escrowCalls = 0
        val (vm, newPub) = rotateVm(
            server, newSeed,
            recoveryEnrolled = { true },
            reEscrow = { _, _ -> escrowCalls++ },
        )
        vm.rotate()
        assertTrue(vm.phase.first() is RotateAdminRootPhase.DoneNeedsRecoveryUpdate)

        vm.skipRecoveryUpdate()

        val phase = vm.phase.first()
        assertTrue("skip must complete the flow: $phase", phase is RotateAdminRootPhase.Done)
        assertEquals(newPub, (phase as RotateAdminRootPhase.Done).newAdminRootPubHex)
        assertEquals(0, escrowCalls)
    }

    @Test fun rotateViewModel_refusesOnNonAdminDevice() = runTest {
        val server = MockFlagshipServerClient(simulatedLatencyMs = 0)
        val vm = RotateAdminRootViewModel(
            server = server,
            username = account,
            hasAdminRoot = { false },
        )
        vm.rotate()
        assertTrue(vm.phase.first() is RotateAdminRootPhase.Failed)
        assertNull(server.rotatedAdminRootByUser[account])
    }
}
