// Phase 3 (login redesign) — pin the REAL single/multi login state
// machine on Android. Mock WebAuthn only (the live CredentialManager
// wrapper is a separate human/device task).
//
// Contracts (mirror docs/login-and-account-redesign.md "The unified
// login decision tree" + the iOS LoginViewModel tests):
//
//   1. recovery.present == false → a STATE (NoCloudBackup), never an
//      error: single vs multi flagged so the host renders distinct copy.
//      The account does NOT open.
//   2. single (recovery.present) → PRF unwrap → TakeoverReady(7d) → on
//      confirm: installUmk(recovered seed) + re-pair initiated (NO
//      totpProof) + device labelled "admin" + onboarding completed with
//      the RESOLVED username + ZERO pods.
//   3. multi (recovery.present, totpEnrolled) → PRF unwrap →
//      AwaitingSecondFactor → re-pair MUST NOT fire before the second
//      factor → on factor + confirm: re-pair carries totpProof
//      (method tags totp vs recovery) + same install/admin/onboard.
//
// installUmk is asserted by reading the Keystore UMK seed back after the
// takeover; re-pair correctness by inspecting mock.lastRePairInitiate.

package com.flagshipserver.app.viewmodels

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import com.flagshipserver.app.api.AccountResolution
import com.flagshipserver.app.api.MockFlagshipServerClient
import com.flagshipserver.app.api.RecoveryEnvelopeRequest
import com.flagshipserver.app.core.AcmeAccountKey
import com.flagshipserver.app.core.AppState
import com.flagshipserver.app.core.HexUtil
import com.flagshipserver.app.keystore.Keystore
import com.flagshipserver.app.keystore.MockWebAuthnProvider
import com.flagshipserver.app.keystore.Recovery
import com.flagshipserver.app.keystore.RecoveryDerivation
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.test.runTest
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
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
class LoginFlowTest {

    private val credentialId = "ab".repeat(32)        // hex-shaped Mock cred
    private val recoveredSeed = ByteArray(32) { (it + 1).toByte() }

    private companion object {
        const val GATED_PASSPHRASE = "correct horse battery staple"
    }

    @Before
    fun setUp() {
        val ctx = ApplicationProvider.getApplicationContext<Context>()
        Keystore.attachForTest(ctx.getSharedPreferences("login-flow-test", Context.MODE_PRIVATE))
        Keystore.wipe()
    }

    @After
    fun tearDown() {
        Keystore.wipe()
    }

    private val webauthn = MockWebAuthnProvider()

    /** The passphrase every seeded record uses. */
    private val gatedPassphrase = "correct horse battery"

    /** Seed a recovery record for [username] the way every record is since 0.5: the UMK wrapped
     *  under the passkey's PRF output over the passphrase's salt, the passkey's attestation held by
     *  `.com` (so it checks the assertion), nothing derived from the passphrase stored. */
    private suspend fun seedFor(server: MockFlagshipServerClient, username: String, acmeScalar: ByteArray? = null) {
        val secrets = RecoveryDerivation.derivePassphraseSecrets(gatedPassphrase, username)
        val prfSecret = webauthn.prfAssertWithSalt(credentialId, secrets.prfSalt)
        val wrapped = Recovery.wrap(recoveredSeed, prfSecret)
        server.registerRecoveryEnvelope(
            com.flagshipserver.app.keystore.makeRecoveryUpload(
                username = username, credentialIdHex = credentialId, wrappedUmk = wrapped,
                wrappedAcmeAccountKey = acmeScalar?.let { AcmeAccountKey.wrapForEscrow(it, prfSecret) },
                umkSeed = recoveredSeed,
            ),
        )
    }

    /** A record for both accounts the tests sign in as ("harry" single, "hilton" multi). */
    private suspend fun seedRecoveryEnvelope(server: MockFlagshipServerClient) {
        seedFor(server, "harry")
        seedFor(server, "hilton")
    }

    private suspend fun seedGatedRecoveryEnvelope(server: MockFlagshipServerClient) = seedFor(server, "harry")

    /** Seed a record that ALSO escrows an ACME account key (#28), wrapped under the same PRF
     *  secret. Returns the raw scalar so the caller can assert it's restored into the Keystore. */
    private suspend fun seedRecoveryEnvelopeWithAcme(server: MockFlagshipServerClient): ByteArray {
        val acmeScalar = AcmeAccountKey.generateScalar()
        seedFor(server, "harry", acmeScalar)
        return acmeScalar
    }

    /** A registered-IRK pub that deliberately MISMATCHES the recovered
     *  UMK's derived IRK, so a single-device takeover takes the Phase-B
     *  re-pair-with-grace path (the historical behavior these tests pin).
     *  The Phase-A instant-pair tests pass the truly-derived pub instead. */
    private val mismatchedRegisteredPub = "cd".repeat(32)

    private fun resolution(
        username: String,
        kind: String,
        recoveryPresent: Boolean,
        totpEnrolled: Boolean = false,
        grace: String = if (kind == "multi") "24h-totp" else "3d",
        registeredIrkPubHex: String? = mismatchedRegisteredPub,
        hasFetchGate: Boolean = recoveryPresent,
    ) = AccountResolution(
        username = username,
        exists = true,
        kind = kind,
        recovery = AccountResolution.RecoveryState(
            present = recoveryPresent,
            hasFetchGate = hasFetchGate,
            credentialId = if (recoveryPresent) credentialId else null,
        ),
        totpEnrolled = totpEnrolled,
        graceModel = grace,
        registeredIrkPubHex = registeredIrkPubHex,
    )

    /** The IRK pubkey the recovered UMK seed derives at v1 — the value
     *  the account is registered under in the common sign-out → recover
     *  round-trip. Computed the same way Keystore.deriveIRK(v1) does
     *  (HKDF-SHA256(umk, salt="flagship/irk/v1", info="ed25519-seed")). */
    private fun recoveredIrkPubHex(): String {
        val mac = javax.crypto.Mac.getInstance("HmacSHA256")
        mac.init(javax.crypto.spec.SecretKeySpec("flagship/irk/v1".toByteArray(), "HmacSHA256"))
        val prk = mac.doFinal(recoveredSeed)
        mac.init(javax.crypto.spec.SecretKeySpec(prk, "HmacSHA256"))
        mac.update("ed25519-seed".toByteArray())
        mac.update(1.toByte())
        val seed = mac.doFinal().copyOf(32)
        return HexUtil.encode(
            com.google.crypto.tink.subtle.Ed25519Sign.KeyPair.newKeyPairFromSeed(seed).publicKey,
        )
    }

    private fun vm(res: AccountResolution, server: MockFlagshipServerClient, app: AppState) =
        LoginViewModel(
            resolution = res,
            server = server,
            app = app,
            webauthn = webauthn,
            now = { 1_000L },
        )

    // ─── 1. recovery.present == false → STATE, not error ──────────────

    @Test fun begin_singleNoCloudBackup_rendersStateAndDoesNotOpen() = runTest {
        val server = MockFlagshipServerClient(simulatedLatencyMs = 0)
        val app = AppState()
        val m = vm(resolution("harry", "single", recoveryPresent = false), server, app)

        m.begin()

        assertEquals(LoginPhase.NoCloudBackup(single = true), m.phase.first())
        assertFalse("no-backup must not open the account", app.isPaired.first())
        assertNull(server.lastRePairInitiate)
    }

    @Test fun begin_multiNoCloudBackup_flagsMultiCopy() = runTest {
        val server = MockFlagshipServerClient(simulatedLatencyMs = 0)
        val app = AppState()
        val m = vm(resolution("hilton", "multi", recoveryPresent = false, totpEnrolled = true), server, app)

        m.begin()

        assertEquals(LoginPhase.NoCloudBackup(single = false), m.phase.first())
        assertFalse(app.isPaired.first())
    }

    // ─── 1b. passphrase-gated takeover (Task #74) ─────────────────────

    /** Enroll a record through the shared ceremony (with the passkey's
     *  attestation, which `.com` needs); the passkey ceremony folds the
     *  prfSalt into the secret exactly like
     *  MockWebAuthnProvider.prfAssertWithSalt, so the restore round-trips. */
    private suspend fun enrollGated(server: MockFlagshipServerClient, username: String) {
        val ceremony = object : com.flagshipserver.app.keystore.CloudRecoveryEnrollment.PasskeyCeremony {
            override suspend fun create(username: String, prfEvalInput: ByteArray) =
                credentialId to webauthn.prfAssertWithSalt(credentialId, prfEvalInput)
            override suspend fun createWithAttestation(username: String, prfEvalInput: ByteArray) =
                com.flagshipserver.app.keystore.CloudRecoveryEnrollment.CreatedCredential(
                    credentialId, webauthn.prfAssertWithSalt(credentialId, prfEvalInput),
                    com.flagshipserver.app.core.RecoveryPasskey.base64url(byteArrayOf(0xa3.toByte(), 1, 2, 3)),
                )
            override suspend fun assert(credentialId: String, prfEvalInput: ByteArray) =
                webauthn.prfAssertWithSalt(credentialId, prfEvalInput)
        }
        com.flagshipserver.app.keystore.CloudRecoveryEnrollment.enroll(
            server = server,
            passkeys = ceremony,
            irk = com.flagshipserver.app.keystore.irkForUmk(recoveredSeed),
            irkPubHex = com.flagshipserver.app.keystore.irkPubHexForUmk(recoveredSeed),
            username = username,
            umkSeed = recoveredSeed,
            passphrase = GATED_PASSPHRASE,
            passphraseConfirm = GATED_PASSPHRASE,
            acmeScalar = null,
            now = 1_000L,
        )
    }

    private fun gatedResolution(username: String, kind: String) = AccountResolution(
        username = username,
        exists = true,
        kind = kind,
        recovery = AccountResolution.RecoveryState(
            present = true,
            hasFetchGate = true,
            credentialId = credentialId,
        ),
        totpEnrolled = kind == "multi",
        graceModel = if (kind == "multi") "24h-totp" else "3d",
    )

    @Test fun begin_gatedRecord_awaitsPassphrase_doesNotFetch() = runTest {
        val server = MockFlagshipServerClient(simulatedLatencyMs = 0)
        enrollGated(server, "harry")
        val m = vm(gatedResolution("harry", "single"), server, AppState())

        m.begin()

        assertEquals(LoginPhase.AwaitingPassphrase(single = true), m.phase.first())
    }

    @Test fun gated_correctPassphrase_unwraps_landsOnTakeoverReady() = runTest {
        val server = MockFlagshipServerClient(simulatedLatencyMs = 0)
        enrollGated(server, "harry")
        val app = AppState()
        val m = vm(gatedResolution("harry", "single"), server, app)

        m.begin()
        m.submitPassphrase(GATED_PASSPHRASE)

        assertEquals(
            LoginPhase.TakeoverReady(AccountResolution.GraceModel.ThreeDay),
            m.phase.first(),
        )
        assertNull("nothing committed before confirm", server.lastRePairInitiate)
        assertFalse(app.isPaired.first())
    }

    @Test fun gated_wrongPassphrase_failsTheUnwrap() = runTest {
        val server = MockFlagshipServerClient(simulatedLatencyMs = 0)
        enrollGated(server, "harry")
        val m = vm(gatedResolution("harry", "single"), server, AppState())

        m.begin()
        m.submitPassphrase("the wrong passphrase entirely")

        // `.com` released the ciphertext for the passkey; the wrong passphrase picked another PRF salt.
        assertEquals(LoginPhase.Failed("That passphrase didn't match."), m.phase.first())
    }

    /** A record set up before the passkey check (`hasFetchGate` false) can never be downloaded. */
    @Test fun begin_recordWithoutThePasskeysKey_saysSetUpAgain() = runTest {
        val server = MockFlagshipServerClient(simulatedLatencyMs = 0)
        server.seedLegacyRecovery("harry")
        val m = vm(resolution("harry", "single", recoveryPresent = true, hasFetchGate = false), server, AppState())

        m.begin()

        assertEquals(
            LoginPhase.Failed("This cloud recovery was set up before the passkey check and can't be used. Set up cloud recovery again from a device that is still signed in."),
            m.phase.first(),
        )
        assertTrue(server.passkeyFetches.isEmpty())
    }

    /** The admin's code check: the code goes with the fetch, asked through the prompt before the passkey. */
    @Test fun gated_codeCheckOn_withoutAPrompt_failsInItsSentence() = runTest {
        val server = MockFlagshipServerClient(simulatedLatencyMs = 0)
        enrollGated(server, "harry")
        server.recoveryTotpSecrets["harry"] = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
        val m = vm(gatedResolution("harry", "single"), server, AppState())

        m.begin()
        m.submitPassphrase(GATED_PASSPHRASE)

        assertEquals(LoginPhase.Failed("Enter the 6-digit code from your authenticator app."), m.phase.first())
        assertTrue("no passkey sheet without the code", server.passkeyFetches.isEmpty())
    }

    @Test fun gated_multi_unwraps_thenGatesOnSecondFactor() = runTest {
        val server = MockFlagshipServerClient(simulatedLatencyMs = 0)
        enrollGated(server, "hilton")
        val m = vm(gatedResolution("hilton", "multi"), server, AppState())

        m.begin()
        assertEquals(LoginPhase.AwaitingPassphrase(single = false), m.phase.first())
        m.submitPassphrase(GATED_PASSPHRASE)

        // Multi must still collect the second factor BEFORE re-pair.
        assertEquals(LoginPhase.AwaitingSecondFactor, m.phase.first())
        assertNull(server.lastRePairInitiate)
    }

    // ─── 2. single takeover ───────────────────────────────────────────

    @Test fun single_unwrap_landsOnTakeoverReady7d() = runTest {
        val server = MockFlagshipServerClient(simulatedLatencyMs = 0)
        seedRecoveryEnvelope(server)
        val app = AppState()
        val m = vm(resolution("harry", "single", recoveryPresent = true), server, app)

        m.begin()
        m.submitPassphrase(gatedPassphrase)

        assertEquals(
            LoginPhase.TakeoverReady(AccountResolution.GraceModel.ThreeDay),
            m.phase.first(),
        )
        // Nothing committed yet — the user can still back out.
        assertNull(server.lastRePairInitiate)
        assertFalse(app.isPaired.first())
    }

    @Test fun single_confirm_initiates_thenComplete_pairsAndLabelsAdmin() = runTest {
        val server = MockFlagshipServerClient(simulatedLatencyMs = 0)
        seedGatedRecoveryEnvelope(server)
        val app = AppState()
        val m = vm(
            resolution("harry", "single", recoveryPresent = true, hasFetchGate = true),
            server, app,
        )

        m.begin()
        m.submitPassphrase(gatedPassphrase)
        m.confirmTakeover()

        // Phase 4: confirm INITIATES + installs UMK + stages the rotation,
        // but does NOT pair — the grace clock is running server-side.
        assertTrue("confirm lands on Grace", m.phase.first() is LoginPhase.Grace)
        assertArrayEquals(recoveredSeed, Keystore.currentUmkSeed())
        assertFalse("not paired during grace", app.isPaired.first())
        val (user, body, _) = server.lastRePairInitiate!!
        assertEquals("harry", user)
        assertEquals("harry", body.request.username)
        assertNull("single takeover carries no totpProof", body.totpProof)
        assertTrue(verifyRePair(body))
        assertNotNull("pending rotation staged for completion", Keystore.pendingIrkRotationVersion())

        // Phase 4: completeTakeover finalizes — pairs, labels admin,
        // activates the staged IRK rotation (pending → current).
        m.completeTakeover()
        assertEquals(LoginPhase.Opened, m.phase.first())
        assertTrue(app.isPaired.first())
        assertEquals("harry", app.currentUser.first())
        assertTrue(app.pods.first().isEmpty())
        assertNull(
            "a recovered device is NOT named locally: administrator status is a "
                + "capability in its signed grant, and any display name is an "
                + "encrypted self-profile its owner writes later",
            app.activeProfile?.deviceDisplayName,
        )
        assertNull("pending rotation cleared after completion", Keystore.pendingIrkRotationVersion())
    }

    // #28 — a takeover from an envelope that escrowed the ACME account key
    // restores BOTH the UMK and the account-key scalar into the recovered
    // profile's Keystore slot. confirmTakeover switches to the "harry"
    // profile (setActiveProfile) before installing, so the scalar lands
    // there.
    @Test fun single_confirm_restoresEscrowedAcmeAccountKey() = runTest {
        val server = MockFlagshipServerClient(simulatedLatencyMs = 0)
        val escrowedScalar = seedRecoveryEnvelopeWithAcme(server)
        val app = AppState()
        val m = vm(resolution("harry", "single", recoveryPresent = true), server, app)

        m.begin()
        m.submitPassphrase(gatedPassphrase)
        // No account key on this fresh device before the takeover.
        Keystore.setActiveProfile("harry")
        assertFalse(Keystore.hasAcmeAccountKey())
        Keystore.setActiveProfile(null)

        m.confirmTakeover()

        // UMK restored + the ACME account key restored into the active
        // (recovered) profile.
        assertArrayEquals(recoveredSeed, Keystore.currentUmkSeed())
        assertEquals("harry", Keystore.activeProfile())
        assertTrue("account key restored", Keystore.hasAcmeAccountKey())
        assertArrayEquals(escrowedScalar, Keystore.acmeAccountKeyScalar())
    }

    // A takeover from a legacy envelope WITHOUT an escrowed account key
    // still succeeds and simply restores no account key (backward-compat).
    @Test fun single_confirm_withoutEscrowedAcme_restoresNoAccountKey() = runTest {
        val server = MockFlagshipServerClient(simulatedLatencyMs = 0)
        seedRecoveryEnvelope(server)
        val app = AppState()
        val m = vm(resolution("harry", "single", recoveryPresent = true), server, app)

        m.begin()
        m.submitPassphrase(gatedPassphrase)
        m.confirmTakeover()

        assertArrayEquals(recoveredSeed, Keystore.currentUmkSeed())
        assertFalse("no account key when none was escrowed", Keystore.hasAcmeAccountKey())
    }

    // ─── 2b. Recovery Phase A vs B — recovered-key-matches-registered ──

    /** PHASE A — the registered IRK still matches the recovered UMK's IRK
     *  (the common sign-out → recover round-trip: key wiped locally, never
     *  rotated server-side). The single takeover must pair INSTANTLY
     *  (Opened) with NO re-pair and NO grace. This is the load-bearing
     *  path that makes a Tier-2 SIGN OUT come back cleanly. */
    @Test fun single_recoveredKeyMatchesRegistered_instantPair() = runTest {
        val server = MockFlagshipServerClient(simulatedLatencyMs = 0)
        seedRecoveryEnvelope(server)
        val app = AppState()
        val m = vm(
            resolution(
                "harry", "single", recoveryPresent = true,
                // The account is registered under the SAME IRK the recovered
                // UMK derives — exactly what recovery restores.
                registeredIrkPubHex = recoveredIrkPubHex(),
            ),
            server, app,
        )

        m.begin()
        m.submitPassphrase(gatedPassphrase)
        m.confirmTakeover()

        // Phase A: instant pair — no grace, no re-pair, no staged rotation.
        assertEquals(LoginPhase.Opened, m.phase.first())
        assertTrue("Phase A opens the account immediately", app.isPaired.first())
        assertEquals("harry", app.currentUser.first())
        assertNull(
            "a recovered device is NOT named locally: administrator status is a "
                + "capability in its signed grant, and any display name is an "
                + "encrypted self-profile its owner writes later",
            app.activeProfile?.deviceDisplayName,
        )
        assertArrayEquals(recoveredSeed, Keystore.currentUmkSeed())
        assertNull("Phase A (key matches) must NOT initiate a re-pair", server.lastRePairInitiate)
        assertNull("no rotation staged on the instant path", Keystore.pendingIrkRotationVersion())
    }

    /** PHASE A across clients — an account made (or last re-paired) on the webapp or iOS holds
     *  their derivation of the UMK. Cloud recovery on this phone finds it (IrkLineage), adopts
     *  it and opens at once: no needless grace for a person who changed platform. */
    @Test fun single_accountMadeOnAnotherClient_instantPair_adoptsItsKey() = runTest {
        val cases = listOf(
            com.flagshipserver.app.keystore.IrkLineage.Scheme.WEB to 1,
            com.flagshipserver.app.keystore.IrkLineage.Scheme.IOS to 1,
            com.flagshipserver.app.keystore.IrkLineage.Scheme.IOS to 3,
            com.flagshipserver.app.keystore.IrkLineage.Scheme.ANDROID to 2,
        )
        for ((scheme, version) in cases) {
            Keystore.wipe()
            val server = MockFlagshipServerClient(simulatedLatencyMs = 0)
            seedRecoveryEnvelope(server)
            val app = AppState()
            val registered = com.flagshipserver.app.keystore.IrkLineage.key(recoveredSeed, scheme, version).pubHex
            val m = vm(resolution("harry", "single", recoveryPresent = true, registeredIrkPubHex = registered), server, app)
            m.begin()
            m.submitPassphrase(gatedPassphrase)
            m.confirmTakeover()
            assertEquals("$scheme v$version", LoginPhase.Opened, m.phase.first())
            assertNull("$scheme v$version: no re-pair", server.lastRePairInitiate)
            Keystore.setActiveProfile("harry")
            assertEquals(version, Keystore.currentIrkVersion())
            assertEquals("$scheme v$version", registered, Keystore.irkPubHex())
        }
    }

    /** MULTI across clients — the re-pair displaces the key the account really holds and rotates
     *  to this app's scheme one version past it. */
    @Test fun multi_accountMadeOnTheWebapp_rePairsAgainstItsKey() = runTest {
        val server = MockFlagshipServerClient(simulatedLatencyMs = 0)
        seedRecoveryEnvelope(server)
        val app = AppState()
        val webV1 = com.flagshipserver.app.keystore.IrkLineage.key(recoveredSeed, com.flagshipserver.app.keystore.IrkLineage.Scheme.WEB, 1).pubHex
        val m = vm(resolution("harry", "multi", recoveryPresent = true, totpEnrolled = true, registeredIrkPubHex = webV1), server, app)
        m.begin()
        m.submitPassphrase(gatedPassphrase)
        m.submitSecondFactor("123456", isRecoveryCode = false)
        m.confirmTakeover()
        assertTrue(m.phase.first() is LoginPhase.Grace)
        val body = server.lastRePairInitiate!!.second
        assertEquals(webV1, body.request.oldIrkPub)
        assertEquals(
            com.flagshipserver.app.keystore.IrkLineage.key(recoveredSeed, com.flagshipserver.app.keystore.IrkLineage.Scheme.ANDROID, 2).pubHex,
            body.request.newIrkPub,
        )
        assertTrue(verifyRePair(body))
    }

    /** PHASE A — a pre-Phase-B Worker that surfaces NO registered IRK
     *  (null) also stays on the instant path rather than forcing a
     *  needless re-pair. */
    @Test fun single_noRegisteredIrk_staysInstant() = runTest {
        val server = MockFlagshipServerClient(simulatedLatencyMs = 0)
        seedRecoveryEnvelope(server)
        val app = AppState()
        val m = vm(
            resolution("harry", "single", recoveryPresent = true, registeredIrkPubHex = null),
            server, app,
        )

        m.begin()
        m.submitPassphrase(gatedPassphrase)
        m.confirmTakeover()

        assertEquals(LoginPhase.Opened, m.phase.first())
        assertNull("null registered IRK ⇒ Phase A instant pair", server.lastRePairInitiate)
    }

    /** PHASE B — the registered IRK rotated since the recovery envelope was
     *  written (another device ran Replace / Wipe). The recovered key is
     *  stale, so the takeover must run a REAL re-pair against the live key
     *  behind a grace window, carrying oldIrkPub = registeredIrkPubHex. */
    @Test fun single_recoveredKeyRotated_rePairsWithGrace() = runTest {
        val server = MockFlagshipServerClient(simulatedLatencyMs = 0)
        seedGatedRecoveryEnvelope(server)
        val app = AppState()
        val rotatedPub = "ab".repeat(32)
        val m = vm(
            resolution(
                "harry", "single", recoveryPresent = true,
                registeredIrkPubHex = rotatedPub, hasFetchGate = true,
            ),
            server, app,
        )

        m.begin()
        m.submitPassphrase(gatedPassphrase)
        m.confirmTakeover()

        assertTrue("Phase B re-pairs behind grace", m.phase.first() is LoginPhase.Grace)
        assertFalse("not paired during grace", app.isPaired.first())
        val (_, body, _) = server.lastRePairInitiate!!
        assertEquals(
            "the re-pair must displace the REGISTERED (rotated) key",
            rotatedPub.lowercase(), body.request.oldIrkPub.lowercase(),
        )
        assertTrue(verifyRePair(body))
        assertNotNull("pending rotation staged for completion", Keystore.pendingIrkRotationVersion())
    }

    // ─── 2c. #52 — credential on the SINGLE-device initiate ───────────

    /** #52 — a single-device account WITH a second factor enrolled: the
     *  cloud 401s the bare Phase-B initiate, the VM routes into the
     *  existing AwaitingSecondFactor state (same UX as multi), and the
     *  post-factor retry carries the proof BESIDE the signed envelope. */
    @Test fun single_credentialEnrolled_gatesOnSecondFactor_thenRetriesWithProof() = runTest {
        val server = MockFlagshipServerClient(simulatedLatencyMs = 0)
        seedRecoveryEnvelope(server)
        // The Mock mirrors the Worker: TOTP enrolled ⇒ proof required
        // even on a single account.
        server.totpEnrolledAtByUser["harry"] = 1L
        val app = AppState()
        val rotatedPub = "ab".repeat(32)
        val m = vm(
            resolution("harry", "single", recoveryPresent = true, registeredIrkPubHex = rotatedPub),
            server, app,
        )

        m.begin()
        m.submitPassphrase(gatedPassphrase)
        // The server no longer takes the recovery proof (spent or expired), so only the code will do.
        server.gatedProofsMinted.clear()
        m.confirmTakeover()

        assertEquals(
            "the cloud-demanded factor routes into AwaitingSecondFactor",
            LoginPhase.AwaitingSecondFactor, m.phase.first(),
        )
        assertFalse("not paired while the factor is missing", app.isPaired.first())
        assertNull("the bare attempt rode no proof", server.lastRePairInitiate!!.second.totpProof)

        m.submitSecondFactor("123456", isRecoveryCode = false)
        assertEquals(
            LoginPhase.TakeoverReady(AccountResolution.GraceModel.ThreeDay),
            m.phase.first(),
        )
        m.confirmTakeover()

        assertTrue("the proof-carrying retry lands in grace", m.phase.first() is LoginPhase.Grace)
        val (_, body, _) = server.lastRePairInitiate!!
        assertEquals("123456", body.totpProof?.code)
        assertEquals("totp", body.totpProof?.method)
        assertEquals(
            "the retry still displaces the REGISTERED (rotated) key",
            rotatedPub.lowercase(), body.request.oldIrkPub.lowercase(),
        )
        assertTrue(verifyRePair(body))
    }

    /** #52 — a recovery code (non-TOTP) clears the single-device gate
     *  with method 'recovery'. */
    @Test fun single_credentialEnrolled_recoveryCode_tagsRecoveryMethod() = runTest {
        val server = MockFlagshipServerClient(simulatedLatencyMs = 0)
        seedRecoveryEnvelope(server)
        server.recoveryCodesByUser["harry"] = listOf("AAAA-BBBB")
        val app = AppState()
        val m = vm(
            resolution("harry", "single", recoveryPresent = true, registeredIrkPubHex = "ab".repeat(32)),
            server, app,
        )

        m.begin()
        m.submitPassphrase(gatedPassphrase)
        // The server no longer takes the recovery proof (spent or expired), so only the code will do.
        server.gatedProofsMinted.clear()
        m.confirmTakeover()
        assertEquals(LoginPhase.AwaitingSecondFactor, m.phase.first())

        m.submitSecondFactor("AAAA-BBBB", isRecoveryCode = true)
        m.confirmTakeover()

        assertTrue(m.phase.first() is LoginPhase.Grace)
        val (_, body, _) = server.lastRePairInitiate!!
        assertEquals("AAAA-BBBB", body.totpProof?.code)
        assertEquals("recovery", body.totpProof?.method)
    }

    /** A single account with no TOTP and no recovery codes takes NO
     *  second-factor detour — its cloud-recovery passphrase is the
     *  credential, and the proof of clearing that gate rides the
     *  initiate. (It is not "grace-only": `.com` refuses an initiate
     *  that carries no credential at all.) */
    @Test fun single_cloudCredentialOnly_goesStraightToGraceWithProof() = runTest {
        val server = MockFlagshipServerClient(simulatedLatencyMs = 0)
        seedGatedRecoveryEnvelope(server)
        val app = AppState()
        val m = vm(
            resolution(
                "harry", "single", recoveryPresent = true,
                registeredIrkPubHex = "ab".repeat(32), hasFetchGate = true,
            ),
            server, app,
        )

        m.begin()
        m.submitPassphrase(gatedPassphrase)
        m.confirmTakeover()

        assertTrue("no enrollment ⇒ straight to grace", m.phase.first() is LoginPhase.Grace)
        assertNull(server.lastRePairInitiate!!.second.totpProof)
    }

    // ─── 3. multi takeover requires the second factor ─────────────────

    @Test fun multi_unwrap_gatesOnSecondFactor_beforeRePair() = runTest {
        val server = MockFlagshipServerClient(simulatedLatencyMs = 0)
        seedRecoveryEnvelope(server)
        val app = AppState()
        val m = vm(resolution("hilton", "multi", recoveryPresent = true, totpEnrolled = true), server, app)

        m.begin()
        m.submitPassphrase(gatedPassphrase)

        // The passkey unwrapped, but the Worker requires a second factor
        // first — we must NOT have initiated re-pair yet.
        assertEquals(LoginPhase.AwaitingSecondFactor, m.phase.first())
        assertNull("multi must collect TOTP/recovery code BEFORE re-pair", server.lastRePairInitiate)
        assertFalse(app.isPaired.first())
    }

    @Test fun multi_confirmWithoutFactor_bouncesBackToAwaiting() = runTest {
        val server = MockFlagshipServerClient(simulatedLatencyMs = 0)
        seedRecoveryEnvelope(server)
        val app = AppState()
        val m = vm(resolution("hilton", "multi", recoveryPresent = true, totpEnrolled = true), server, app)

        m.begin()
        m.submitPassphrase(gatedPassphrase)
        // Defensive: a confirm with no factor staged must not re-pair.
        m.confirmTakeover()

        assertEquals(LoginPhase.AwaitingSecondFactor, m.phase.first())
        assertNull(server.lastRePairInitiate)
        assertFalse(app.isPaired.first())
    }

    @Test fun multi_totpProof_carriesTotpMethod_andCompletesTakeover() = runTest {
        val server = MockFlagshipServerClient(simulatedLatencyMs = 0)
        seedRecoveryEnvelope(server)
        val app = AppState()
        val m = vm(resolution("hilton", "multi", recoveryPresent = true, totpEnrolled = true), server, app)

        m.begin()
        m.submitPassphrase(gatedPassphrase)
        m.submitSecondFactor("123456", isRecoveryCode = false)
        assertEquals(
            LoginPhase.TakeoverReady(AccountResolution.GraceModel.TwentyFourHourTotp),
            m.phase.first(),
        )
        m.confirmTakeover()

        // confirm INITIATES (with totpProof) and lands on Grace.
        assertTrue(m.phase.first() is LoginPhase.Grace)
        assertArrayEquals(recoveredSeed, Keystore.currentUmkSeed())
        val (_, body, _) = server.lastRePairInitiate!!
        assertNotNull("multi takeover MUST carry totpProof", body.totpProof)
        assertEquals("123456", body.totpProof?.code)
        assertEquals("totp", body.totpProof?.method)
        assertTrue(verifyRePair(body))

        // completeTakeover finalizes — pairs + admin label.
        m.completeTakeover()
        assertEquals(LoginPhase.Opened, m.phase.first())
        assertEquals("hilton", app.currentUser.first())
        assertNull(
            "a recovered device is NOT named locally: administrator status is a "
                + "capability in its signed grant, and any display name is an "
                + "encrypted self-profile its owner writes later",
            app.activeProfile?.deviceDisplayName,
        )
    }

    @Test fun multi_recoveryCode_tagsRecoveryMethod() = runTest {
        val server = MockFlagshipServerClient(simulatedLatencyMs = 0)
        seedRecoveryEnvelope(server)
        val app = AppState()
        val m = vm(resolution("hilton", "multi", recoveryPresent = true, totpEnrolled = true), server, app)

        m.begin()
        m.submitPassphrase(gatedPassphrase)
        m.submitSecondFactor("AAAA-BBBB", isRecoveryCode = true)
        m.confirmTakeover()

        val (_, body, _) = server.lastRePairInitiate!!
        assertEquals("AAAA-BBBB", body.totpProof?.code)
        assertEquals("recovery", body.totpProof?.method)
    }

    @Test fun multi_emptyFactor_surfacesError_andDoesNotAdvance() = runTest {
        val server = MockFlagshipServerClient(simulatedLatencyMs = 0)
        seedRecoveryEnvelope(server)
        val app = AppState()
        val m = vm(resolution("hilton", "multi", recoveryPresent = true, totpEnrolled = true), server, app)

        m.begin()
        m.submitPassphrase(gatedPassphrase)
        m.submitSecondFactor("   ", isRecoveryCode = false)

        assertTrue(m.phase.first() is LoginPhase.Failed)
        assertNull(server.lastRePairInitiate)
    }

    // ─── helper: re-pair signature verification ───────────────────────

    /** Verify the NEW IRK signed the re-pair canonical bytes. Mirrors
     *  the Worker's verifyRePairInitiate (signature checked against the
     *  body's newIrkPub). */
    private fun verifyRePair(body: com.flagshipserver.app.api.RePairInitiateRequest): Boolean {
        val canonical = com.flagshipserver.app.core.RePairInitiateClaim.canonicalBytes(
            username = body.request.username,
            newIrkPubHex = body.request.newIrkPub,
            oldIrkPubHex = body.request.oldIrkPub,
            issuedAt = body.request.issuedAt,
        )
        val verifier = com.google.crypto.tink.subtle.Ed25519Verify(
            HexUtil.decode(body.request.newIrkPub)!!,
        )
        return try {
            verifier.verify(HexUtil.decode(body.signature)!!, canonical)
            true
        } catch (t: Throwable) {
            false
        }
    }
}
