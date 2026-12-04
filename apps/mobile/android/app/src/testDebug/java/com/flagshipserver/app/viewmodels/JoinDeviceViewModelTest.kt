// Focused unit tests for JoinDeviceViewModel — the INCOMING side of
// cross-device QR pairing. DevicePairingFlowTest exercises the full
// admin↔incoming relay path end-to-end; this file pins the VM contract
// in isolation: a happy-path admit transitions through Connecting →
// VerifySas → Joining → Joined, and a 4xx admit response from .com
// surfaces as Failed without joining the account.

package com.flagshipserver.app.viewmodels

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import com.flagshipserver.app.api.MockFlagshipServerClient
import com.flagshipserver.app.api.UsernameClaimRequest
import com.flagshipserver.app.core.AppState
import com.flagshipserver.app.core.DeviceAdmit
import com.flagshipserver.app.core.DeviceAdmitClaim
import com.flagshipserver.app.core.HexUtil
import com.flagshipserver.app.core.JoinLink
import com.flagshipserver.app.core.MockDevicePairingRelay
import com.flagshipserver.app.core.PairingBundle
import com.flagshipserver.app.core.PairingGrant
import com.flagshipserver.app.core.DeviceCapabilityGrant
import com.flagshipserver.app.core.QrSession
import com.flagshipserver.app.core.pq.DevicePairingPq
import com.flagshipserver.app.keystore.Keystore
import com.google.crypto.tink.subtle.Ed25519Sign
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.test.runTest
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import com.flagshipserver.app.keystore.IrkLineage
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33])
class JoinDeviceViewModelTest {

    private val account = "techstars"
    private lateinit var ctx: Context

    /** Materials carried across the staged handshake. */
    private data class Stage(
        val server: MockFlagshipServerClient,
        val relay: MockDevicePairingRelay,
        val app: AppState,
        val adminUmk: ByteArray,
        val adminIrkSeed: ByteArray,
        val adminEphemeral: QrSession,
        val vm: JoinDeviceViewModel,
    )

    @Before fun setUp() {
        ctx = ApplicationProvider.getApplicationContext()
        Keystore.attachForTest(ctx.getSharedPreferences("join-vm-test", Context.MODE_PRIVATE))
        Keystore.wipeAllProfiles()
    }

    @After fun tearDown() {
        Keystore.wipeAllProfiles()
    }

    /** Stand up an admin identity on the Mock + drive the relay forward
     *  to the point where the incoming VM is in VerifySas. The incoming
     *  device's fresh Ed25519 pubkey is captured from the buffered hello
     *  so the test can mint a binding admit. */
    private suspend fun runUpToVerifySas(
        creator: IrkLineage.Scheme = IrkLineage.OWN,
        pushToken: Pair<String, String>? = "fcm" to "fcm-tok-X",
    ): Stage {
        val server = MockFlagshipServerClient(simulatedLatencyMs = 0)
        val relay = MockDevicePairingRelay()
        val app = AppState()

        // Seed the admin's account on .com so getUsernameRecord resolves
        // its IRK pub (the verifier the VM uses).
        Keystore.setActiveProfile("$account-admin")
        val adminUmk = Keystore.loadOrCreateUmkSeed()
        Keystore.deriveIRK("admin")
        // The account's registered IRK as the creating client derived it.
        val adminIrkSeed = if (creator == IrkLineage.OWN) Keystore.requireIrkSeedForVersion(Keystore.currentIrkVersion())
            else IrkLineage.seed(adminUmk, creator, 1)
        val adminIrkPub = Ed25519Sign.KeyPair.newKeyPairFromSeed(adminIrkSeed).publicKey
        server.claimUsername(
            UsernameClaimRequest(
                request = UsernameClaimRequest.Inner(
                    username = account,
                    irkPub = HexUtil.encode(adminIrkPub),
                    issuedAt = 1L,
                ),
                signature = "00".repeat(64),
            ),
        )

        // Admin's ephemeral X25519 session — drives the SAS + AEAD key
        // the VM derives against on the incoming side.
        val adminEphemeral = QrSession.fresh()
        val joinLink = JoinLink(sid = "sid-test", adminPubKey = adminEphemeral.phonePubKey)

        // Re-point the Keystore at a fresh profile for the INCOMING side
        // (mirrors a real device that doesn't yet hold this account).
        Keystore.setActiveProfile("incoming-tmp")

        val vm = JoinDeviceViewModel(
            joinLink = joinLink,
            relay = relay.incoming,
            server = server,
            app = app,
            pushToken = { pushToken },
            now = { 10_000L },
        )
        vm.start()
        assertTrue(vm.phase.first() is JoinDevicePhase.VerifySas)

        // The admin completes its half of the ECDH symmetric pair — both
        // sides now hold the same kEnc + the same matchCode.
        val helloPub = relay.admin.awaitPeerHello("sid-test")
        assertEquals("hello is hello key || device pub || device id", H + 48, helloPub.size)
        DevicePairingPq.splitHelloKey(helloPub.copyOfRange(0, H)).let { adminEphemeral.pairV2(it.x25519, it.kem) }

        return Stage(server, relay, app, adminUmk, adminIrkSeed, adminEphemeral, vm)
    }

    /** Device pairing v2: the hello key's length, and the admin's inner hybrid seal to the incoming's pairing key. */
    private val H = DevicePairingPq.HELLO_KEY_LEN

    private fun pqSeal(stage: Stage, helloPub: ByteArray, deviceId: String, bundle: ByteArray): ByteArray {
        val hello = DevicePairingPq.splitHelloKey(helloPub.copyOfRange(0, H))
        return DevicePairingPq.sealBundle(hello.kem, stage.adminEphemeral.phonePubKey, hello.x25519, deviceId, bundle, 10_000L)
    }

    private fun bundleFor(stage: Stage, admit: DeviceAdmit): PairingBundle {
        val signer = Ed25519Sign(stage.adminIrkSeed)
        val grant = PairingGrant(
            grantId = "grant-test",
            username = admit.username,
            deviceId = admit.deviceId,
            devicePubHex = admit.newDevicePubHex,
            scopes = listOf("view-directory"),
            issuedAt = admit.issuedAt,
            expiresAt = admit.issuedAt + 86_400_000,
            signerRoot = "membership",
        )
        return PairingBundle(
            umkSeedHex = HexUtil.encode(stage.adminUmk),
            admit = admit,
            admitSig = HexUtil.encode(DeviceAdmitClaim.sign(admit, signer)),
            grant = grant,
            grantSignature = HexUtil.encode(signer.sign(DeviceCapabilityGrant.canonicalBytes(
                grant.grantId, grant.username, grant.deviceId, grant.devicePubHex,
                grant.scopes, grant.issuedAt, grant.expiresAt,
            ))),
        )
    }

    @Test fun happyPath_admitsAndSurfacesQuarantine() = runTest {
        val s = runUpToVerifySas()
        val helloPub = s.relay.admin.awaitPeerHello("sid-test")
        val devicePubHex = HexUtil.encode(helloPub.copyOfRange(H, H + 32))
        val deviceId = HexUtil.encode(helloPub.copyOfRange(H + 32, H + 48))

        // Admin signs the admit + seals the bundle.
        val admit = DeviceAdmit(account, deviceId, devicePubHex.lowercase(), 10_000L)
        val sealed = s.adminEphemeral.seal(pqSeal(s, helloPub, deviceId, bundleFor(s, admit).toJsonBytes()))
        s.relay.admin.deliver(sealed.ciphertextB64u, sealed.nonceB64u)

        // Drive the join.
        s.vm.confirmDisplayName("Reviewer Android")
        s.vm.verifyAndJoin()
        val phase = s.vm.phase.first()
        assertTrue("happy path must JOIN: $phase", phase is JoinDevicePhase.Joined)
        val quarantineUntil = (phase as JoinDevicePhase.Joined).quarantineUntil
        assertNotNull("quarantine surfaces", quarantineUntil)
        assertTrue(quarantineUntil!! > 10_000L)

        // .com saw the admit, the new profile is active.
        assertNotNull("admit POSTed to .com", s.server.lastDeviceAdmit)
        assertEquals(account, s.server.lastDeviceAdmit!!.first)
        assertEquals(account, s.app.currentUser.first())
        assertTrue("account opened on success", s.app.isPaired.first())
        // The join registers the phone's real push token, never an empty one.
        assertEquals("fcm", s.server.lastDeviceAdmit!!.second.request?.platform)
        assertEquals("fcm-tok-X", s.server.lastDeviceAdmit!!.second.request?.providerToken)
    }

    @Test fun joinWithoutAPushToken_sendsNoRegistration() = runTest {
        val s = runUpToVerifySas(pushToken = null)
        val helloPub = s.relay.admin.awaitPeerHello("sid-test")
        val devicePubHex = HexUtil.encode(helloPub.copyOfRange(H, H + 32))
        val deviceId = HexUtil.encode(helloPub.copyOfRange(H + 32, H + 48))
        val admit = DeviceAdmit(account, deviceId, devicePubHex.lowercase(), 10_000L)
        val sealed = s.adminEphemeral.seal(pqSeal(s, helloPub, deviceId, bundleFor(s, admit).toJsonBytes()))
        s.relay.admin.deliver(sealed.ciphertextB64u, sealed.nonceB64u)
        s.vm.confirmDisplayName("Reviewer Android")
        s.vm.verifyAndJoin()
        assertTrue(s.vm.phase.first() is JoinDevicePhase.Joined)
        val req = s.server.lastDeviceAdmit!!.second
        assertNull("no push registration without a token", req.request)
        assertNull(req.signature)
        assertEquals("android", req.platformClass)
    }

    /** An account made on the webapp or iOS registers that client's IRK: the joined device adopts
     *  it, so its IRK signatures verify (Windows acceptance 2026-11-05 follow-up). */
    @Test fun joinsAnAccountMadeOnAnotherClient_andSignsWithItsRegisteredKey() = runTest {
        for (creator in listOf(IrkLineage.Scheme.WEB, IrkLineage.Scheme.IOS)) {
            Keystore.wipeAllProfiles()
            val s = runUpToVerifySas(creator)
            val helloPub = s.relay.admin.awaitPeerHello("sid-test")
            val devicePubHex = HexUtil.encode(helloPub.copyOfRange(H, H + 32))
            val deviceId = HexUtil.encode(helloPub.copyOfRange(H + 32, H + 48))
            val admit = DeviceAdmit(account, deviceId, devicePubHex.lowercase(), 10_000L)
            val sealed = s.adminEphemeral.seal(pqSeal(s, helloPub, deviceId, bundleFor(s, admit).toJsonBytes()))
            s.relay.admin.deliver(sealed.ciphertextB64u, sealed.nonceB64u)
            s.vm.confirmDisplayName("Reviewer Android")
            s.vm.verifyAndJoin()
            assertTrue("$creator: ${s.vm.phase.first()}", s.vm.phase.first() is JoinDevicePhase.Joined)

            Keystore.setActiveProfile(account)
            Keystore.deriveIRK("test")
            val current = Ed25519Sign.KeyPair.newKeyPairFromSeed(Keystore.requireIrkSeedForVersion(Keystore.currentIrkVersion())).publicKey
            assertEquals("$creator", IrkLineage.key(s.adminUmk, creator, 1).pubHex, HexUtil.encode(current))
            // Its next rotation lands in this app's own scheme.
            val next = Ed25519Sign.KeyPair.newKeyPairFromSeed(Keystore.requireIrkSeedForVersion(2)).publicKey
            assertEquals("$creator", IrkLineage.key(s.adminUmk, IrkLineage.Scheme.ANDROID, 2).pubHex, HexUtil.encode(next))
        }
    }

    @Test fun serverRejectsAdmit_failsWithoutJoining() = runTest {
        val s = runUpToVerifySas()
        // Server flips to 401-on-admit before the VM POSTs. The Mock
        // throws HttpException(401, "invalid admit proof") which the VM
        // catches and surfaces via humanize() as a Failed phase.
        s.server.admitShouldRejectProof = true

        val helloPub = s.relay.admin.awaitPeerHello("sid-test")
        val devicePubHex = HexUtil.encode(helloPub.copyOfRange(H, H + 32))
        val deviceId = HexUtil.encode(helloPub.copyOfRange(H + 32, H + 48))
        val admit = DeviceAdmit(account, deviceId, devicePubHex.lowercase(), 10_000L)
        val sealed = s.adminEphemeral.seal(pqSeal(s, helloPub, deviceId, bundleFor(s, admit).toJsonBytes()))
        s.relay.admin.deliver(sealed.ciphertextB64u, sealed.nonceB64u)

        s.vm.confirmDisplayName("Reviewer Android")
        s.vm.verifyAndJoin()
        val phase = s.vm.phase.first()
        assertTrue("a 4xx admit must NOT join: $phase", phase is JoinDevicePhase.Failed)
        val msg = (phase as JoinDevicePhase.Failed).message
        // humanize() rewrites 401 / invalid-admit into a user-readable
        // "the account rejected this invite" copy. Pin the user-facing
        // wording so a regression on humanize() trips this test.
        assertTrue(
            "humanized 401 must point at a fresh code: $msg",
            msg.contains("rejected", ignoreCase = true) ||
                msg.contains("fresh code", ignoreCase = true),
        )
        assertFalse("a rejected admit must not open the account", s.app.isPaired.first())
    }

    @Test fun admitBoundToWrongDevice_failsClosed() = runTest {
        val s = runUpToVerifySas()
        // Admin builds an admit binding a DIFFERENT device pubkey — i.e.
        // a captured admit re-aimed at this device. The VM must reject
        // it BEFORE calling .com (no network in the failure branch).
        val wrongDevicePub = "ab".repeat(32)
        val helloPub = s.relay.admin.awaitPeerHello("sid-test")
        val deviceId = HexUtil.encode(helloPub.copyOfRange(H + 32, H + 48))
        val admit = DeviceAdmit(account, deviceId, wrongDevicePub, 10_000L)
        val sealed = s.adminEphemeral.seal(pqSeal(s, helloPub, deviceId, bundleFor(s, admit).toJsonBytes()))
        s.relay.admin.deliver(sealed.ciphertextB64u, sealed.nonceB64u)

        s.vm.confirmDisplayName("Reviewer Android")
        s.vm.verifyAndJoin()
        val phase = s.vm.phase.first()
        assertTrue("wrong-device admit must fail closed: $phase", phase is JoinDevicePhase.Failed)
        assertNull("a re-aimed admit must NEVER reach .com", s.server.lastDeviceAdmit)
        assertFalse("a rejected admit must not open the account", s.app.isPaired.first())
    }
}
