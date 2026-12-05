// SEC-REPAIR-001 on Android (0.5): enrolment sends the passkey's attestation beside the signed v3
// record (nothing derived from the passphrase); recovery derives the PRF salt first, reads the
// metadata, asks for the authenticator code when the admin turned the code check on, then `.com`'s
// challenge, ONE passkey sheet that evaluates the PRF and signs it, then fetches with that assertion
// (and the code). A record from before the passkey check is never released: set it up again. A wrong
// passphrase fails the unwrap on the device. The refusals read as sentences.

package com.flagshipserver.app.keystore

import android.content.Context
import com.flagshipserver.app.api.FlagshipServerClient
import com.flagshipserver.app.api.GatedRecoveryEnvelope
import com.flagshipserver.app.api.MockFlagshipServerClient
import com.flagshipserver.app.api.RecoveryChallenge
import com.flagshipserver.app.api.RecoveryEnvelopeRequest
import com.flagshipserver.app.core.HexUtil
import com.flagshipserver.app.core.HttpException
import com.flagshipserver.app.core.PasskeyCheckError
import com.flagshipserver.app.core.RecoveryPasskeyText
import com.flagshipserver.app.core.RecoveryUpdatePromptStore
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RuntimeEnvironment
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33])
class RecoveryPasskeyFlowTest {
    private val username = "demo1234"
    private val passphrase = "a whole sentence I will remember"
    private val umkSeed = ByteArray(32) { (it + 3).toByte() }

    /** Every call the recovery makes, in order. */
    private class Recording(private val d: MockFlagshipServerClient) : FlagshipServerClient by d {
        val calls = mutableListOf<String>()
        var uploaded: RecoveryEnvelopeRequest? = null
        override suspend fun registerRecoveryEnvelope(req: RecoveryEnvelopeRequest) = d.registerRecoveryEnvelope(req).also { uploaded = req }
        override suspend fun recoveryRecordState(username: String) = d.recoveryRecordState(username).also { calls += "meta" }
        override suspend fun recoveryChallenge(username: String): RecoveryChallenge = d.recoveryChallenge(username).also { calls += "challenge" }
        override suspend fun fetchRecovery(username: String, issuedAt: Long, passkey: JsonObject, totpCode: String?): GatedRecoveryEnvelope {
            calls += if (totpCode == null) "fetch" else "fetch+code"
            return d.fetchRecovery(username, issuedAt, passkey, totpCode)
        }
    }

    /** The real manager over the gym's fake passkey app, noting each sheet. */
    private class Sheets(private val inner: PasskeyCeremonyAdapter, private val calls: MutableList<String>) : CloudRecoveryEnrollment.PasskeyCeremony by inner {
        override suspend fun assert(credentialId: String, prfEvalInput: ByteArray): ByteArray = inner.assert(credentialId, prfEvalInput).also { calls += "sheet" }
        override suspend fun assertForRecovery(credentialId: String, prfEvalInput: ByteArray, challenge: String): Pair<ByteArray, String?> =
            inner.assertForRecovery(credentialId, prfEvalInput, challenge).also { calls += "sheet:$challenge" }
    }

    private fun adapter() = PasskeyCeremonyAdapter(
        PasskeyRecoveryManager(FakePasskeyApp(), retryDelayMs = 0),
        Robolectric.buildActivity(android.app.Activity::class.java).get(),
    )

    private suspend fun enroll(server: FlagshipServerClient, ceremony: CloudRecoveryEnrollment.PasskeyCeremony = adapter()) =
        CloudRecoveryEnrollment.enroll(
            server = server, passkeys = ceremony, irk = irkForUmk(umkSeed), irkPubHex = irkPubHexForUmk(umkSeed),
            username = username, umkSeed = umkSeed, passphrase = passphrase, passphraseConfirm = passphrase,
            acmeScalar = null, now = System.currentTimeMillis(),
        )

    /** A ceremony that makes passkeys without an attestation (an older passkey app path). */
    private class NoAttestation(private val inner: PasskeyCeremonyAdapter) : CloudRecoveryEnrollment.PasskeyCeremony {
        override suspend fun create(username: String, prfEvalInput: ByteArray) = inner.create(username, prfEvalInput)
        override suspend fun assert(credentialId: String, prfEvalInput: ByteArray) = inner.assert(credentialId, prfEvalInput)
    }

    @Test fun enrolmentSendsThePasskeysAttestationBesideTheSignedRecord() = runTest {
        val mock = MockFlagshipServerClient(simulatedLatencyMs = 0)
        val server = Recording(mock)
        val r = enroll(server)
        assertTrue(r.passkeyChecked)
        val att = server.uploaded!!.passkeyAttestationObject
        assertNotNull(att)
        assertFalse("base64url, no padding", att!!.contains('=') || att.contains('+') || att.contains('/'))
        val state = mock.recoveryRecordState(username)!!
        assertTrue(state.passkeyRequired)
        assertFalse(state.passkeyMissing)
        // v3: the upload carries nothing derived from the passphrase.
        val wire = com.flagshipserver.app.core.OkHttpJsonTransport.defaultJson.encodeToString(RecoveryEnvelopeRequest.serializer(), server.uploaded!!)
        assertFalse(wire.contains("fetchToken"))
        assertFalse(wire.contains("prfSalt"))
        assertTrue(String(server.uploaded!!.claim.canonicalBytes()).startsWith("flagship/recovery-record/v3|"))
    }

    @Test fun anEnrolmentWithoutAnAttestationIsRefused() = runTest {
        val mock = MockFlagshipServerClient(simulatedLatencyMs = 0)
        try {
            enroll(mock, NoAttestation(adapter()))
            fail("every record needs its passkey")
        } catch (e: HttpException) {
            assertEquals(400, e.status)
            assertTrue(e.body.contains("passkey-attestation-required"))
        }
        assertNull(mock.recoveryRecordState(username))
    }

    @Test fun recoveryAsksForTheChallengeThenOneSheetThenFetchesWithTheAssertion() = runTest {
        val mock = MockFlagshipServerClient(simulatedLatencyMs = 0)
        enroll(mock)
        val server = Recording(mock)
        val result = CloudRecoveryEnrollment.restore(server, Sheets(adapter(), server.calls), username, passphrase, System.currentTimeMillis())
        assertEquals(HexUtil.encode(umkSeed), HexUtil.encode(result.umkSeed))
        assertNotNull(result.recoveryProofToken)
        assertEquals(4, server.calls.size)
        assertEquals(listOf("meta", "challenge"), server.calls.take(2))
        assertTrue("the sheet signs .com's challenge", server.calls[2].startsWith("sheet:"))
        assertEquals("fetch", server.calls[3])
        val sent = mock.passkeyFetches.single()
        assertEquals(server.calls[2].removePrefix("sheet:"), sent["challenge"]!!.jsonPrimitive.content)
        val assertion = sent["assertion"]!!.jsonObject
        assertEquals(setOf("credentialId", "authenticatorData", "clientDataJSON", "signature"), assertion.keys)
        assertEquals(listOf<String?>(null), mock.recoveryFetchCodes)
    }

    @Test fun theFetchBodyCarriesOnlyTheAssertionTheTimeAndTheCode() {
        val passkey = kotlinx.serialization.json.buildJsonObject { put("challenge", kotlinx.serialization.json.JsonPrimitive("c")) }
        val json = com.flagshipserver.app.core.OkHttpJsonTransport.defaultJson
        val plain = json.parseToJsonElement(json.encodeToString(com.flagshipserver.app.api.GatedRecoveryFetchRequest.serializer(),
            com.flagshipserver.app.api.GatedRecoveryFetchRequest(issuedAt = 5, passkey = passkey))).jsonObject
        assertEquals(setOf("issuedAt", "passkey"), plain.keys)
        val withCode = json.parseToJsonElement(json.encodeToString(com.flagshipserver.app.api.GatedRecoveryFetchRequest.serializer(),
            com.flagshipserver.app.api.GatedRecoveryFetchRequest(issuedAt = 5, passkey = passkey, totpCode = "123456"))).jsonObject
        assertEquals(setOf("issuedAt", "passkey", "totpCode"), withCode.keys)
        assertEquals("123456", withCode["totpCode"]!!.jsonPrimitive.content)
    }

    @Test fun aWrongPassphraseFailsTheUnwrapOnTheDevice() = runTest {
        val mock = MockFlagshipServerClient(simulatedLatencyMs = 0)
        enroll(mock)
        try {
            CloudRecoveryEnrollment.restore(mock, adapter(), username, "not the passphrase at all", System.currentTimeMillis())
            fail("another passphrase selects another PRF salt")
        } catch (e: CloudRecoveryEnrollment.ValidationError) {
            assertEquals("That passphrase didn't match.", e.message)
        }
        // `.com` saw the passkey's assertion and nothing about the passphrase.
        assertEquals(1, mock.passkeyFetches.size)
    }

    @Test fun aKeyedRecordWithoutAnAssertionIsRefusedInASentence() = runTest {
        val mock = MockFlagshipServerClient(simulatedLatencyMs = 0)
        enroll(mock)
        // A ceremony that can't sign a challenge: nothing is fetched.
        try {
            CloudRecoveryEnrollment.restore(mock, NoAttestation(adapter()), username, passphrase, System.currentTimeMillis())
            fail("a record releases nothing without the passkey")
        } catch (e: PasskeyCheckError) {
            assertEquals(RecoveryPasskeyText.REQUIRED, e.code)
            assertEquals("This recovery needs your passkey. Try again and choose your Flagship passkey.", e.message)
        }
        assertTrue(mock.passkeyFetches.isEmpty())
    }

    @Test fun aRecordFromBeforeThePasskeyCheckMustBeSetUpAgain() = runTest {
        val mock = MockFlagshipServerClient(simulatedLatencyMs = 0)
        mock.seedLegacyRecovery(username)
        val state = mock.recoveryRecordState(username)!!
        assertTrue(state.passkeyMissing)
        val server = Recording(mock)
        try {
            CloudRecoveryEnrollment.restore(server, Sheets(adapter(), server.calls), username, passphrase, System.currentTimeMillis())
            fail("a record without the passkey's key is never released")
        } catch (e: PasskeyCheckError) {
            assertEquals(RecoveryPasskeyText.SET_UP_AGAIN, e.code)
            assertEquals(
                "This cloud recovery was set up before the passkey check and can't be used. Set up cloud recovery again from a device that is still signed in.",
                e.message,
            )
        }
        assertEquals("no challenge, no sheet", listOf("meta"), server.calls)
    }

    @Test fun withoutAChallengeNothingIsReleased() = runTest {
        val keyed = MockFlagshipServerClient(simulatedLatencyMs = 0)
        enroll(keyed)
        keyed.recoveryChallengeUnavailable = true
        try {
            CloudRecoveryEnrollment.restore(keyed, adapter(), username, passphrase, System.currentTimeMillis())
            fail("every record needs the challenge")
        } catch (e: PasskeyCheckError) {
            assertEquals("Passkey recovery isn't available right now. Try again later.", e.message)
        }
    }

    @Test fun theCodeIsAskedBeforeThePasskeySheetAndSentWithTheFetch() = runTest {
        val mock = MockFlagshipServerClient(simulatedLatencyMs = 0)
        enroll(mock)
        mock.recoveryTotpSecrets[username] = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
        val server = Recording(mock)
        val asked = mutableListOf<String?>()
        val result = CloudRecoveryEnrollment.restore(
            server, Sheets(adapter(), server.calls), username, passphrase, System.currentTimeMillis(),
            codes = { err -> asked += err; server.calls += "code"; "123 456" },
        )
        assertEquals(HexUtil.encode(umkSeed), HexUtil.encode(result.umkSeed))
        assertEquals(listOf<String?>(null), asked)
        assertEquals(listOf("meta", "code", "challenge"), server.calls.take(3))
        assertTrue(server.calls[3].startsWith("sheet:"))
        assertEquals("fetch+code", server.calls[4])
        assertEquals(listOf<String?>("123456"), mock.recoveryFetchCodes)
    }

    @Test fun withoutACodeTheRecoveryStopsBeforeThePasskeySheet() = runTest {
        val mock = MockFlagshipServerClient(simulatedLatencyMs = 0)
        enroll(mock)
        mock.recoveryTotpSecrets[username] = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
        val server = Recording(mock)
        try {
            // No code prompt on screen: the default source answers null.
            CloudRecoveryEnrollment.restore(server, Sheets(adapter(), server.calls), username, passphrase, System.currentTimeMillis())
            fail("the code check is on")
        } catch (e: PasskeyCheckError) {
            assertEquals(RecoveryPasskeyText.TOTP_REQUIRED, e.code)
            assertEquals("Enter the 6-digit code from your authenticator app.", e.message)
        }
        assertEquals(listOf("meta"), server.calls)
        assertTrue(mock.passkeyFetches.isEmpty())
    }

    @Test fun aWrongCodeIsAskedForAgainWithTheSamePasskeyAnswer() = runTest {
        val mock = MockFlagshipServerClient(simulatedLatencyMs = 0)
        enroll(mock)
        mock.recoveryTotpSecrets[username] = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
        val server = Recording(mock)
        val answers = ArrayDeque(listOf("000000", "123456"))
        val asked = mutableListOf<String?>()
        val result = CloudRecoveryEnrollment.restore(
            server, Sheets(adapter(), server.calls), username, passphrase, System.currentTimeMillis(),
            codes = { err -> asked += err; answers.removeFirst() },
        )
        assertEquals(HexUtil.encode(umkSeed), HexUtil.encode(result.umkSeed))
        assertEquals(listOf(null, "That code isn't right. Check the time on your phone and try again."), asked)
        assertEquals("one passkey sheet", 1, server.calls.count { it.startsWith("sheet:") })
        assertEquals(listOf<String?>("000000", "123456"), mock.recoveryFetchCodes)
        assertEquals(mock.passkeyFetches[0]["challenge"], mock.passkeyFetches[1]["challenge"])
    }

    @Test fun aCodeRefusedEveryTimeEndsInItsSentence() = runTest {
        val mock = MockFlagshipServerClient(simulatedLatencyMs = 0)
        enroll(mock)
        mock.recoveryTotpSecrets[username] = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
        try {
            CloudRecoveryEnrollment.restore(mock, adapter(), username, passphrase, System.currentTimeMillis(), codes = { "000000" })
            fail("the code never matches")
        } catch (e: PasskeyCheckError) {
            assertEquals(RecoveryPasskeyText.TOTP_INVALID, e.code)
            assertEquals("That code isn't right. Check the time on your phone and try again.", e.message)
        }
        assertEquals(1 + CloudRecoveryEnrollment.MAX_CODE_RETRIES, mock.recoveryFetchCodes.size)
    }

    @Test fun reEscrowAfterARotationAlsoProvesThePasskey() = runTest {
        val mock = MockFlagshipServerClient(simulatedLatencyMs = 0)
        enroll(mock)
        CloudRecoveryEnrollment.reEscrowAdminRoot(
            mock, adapter(), irkForUmk(umkSeed), irkPubHexForUmk(umkSeed), username, passphrase, ByteArray(32) { 0x42 }, System.currentTimeMillis(),
        )
        assertEquals(1, mock.passkeyFetches.size)
        assertFalse("the same credential keeps .com's passkey check", mock.recoveryRecordState(username)!!.passkeyMissing)
    }

    /** Wipe & restart sends the NEW credential's attestation: the one register() just made. */
    @Test fun wipeRestartHasTheNewPasskeysAttestation() = runTest {
        val activity = Robolectric.buildActivity(android.app.Activity::class.java).get()
        val provider = PlatformWebAuthnProvider({ activity }, { username }, PasskeyRecoveryManager(FakePasskeyApp(), retryDelayMs = 0))
        val id = provider.register(ByteArray(32) { 0x33 })
        val att = provider.attestationFor(id)
        assertNotNull(att)
        assertNull(provider.attestationFor("00".repeat(16)))
        val body = com.flagshipserver.app.api.WipeRestartRequest(
            request = com.flagshipserver.app.api.WipeRestartRequest.Inner(username, "a".repeat(64), "b".repeat(64), id, "AAAA", 1L),
            signature = "c".repeat(128),
            idempotencyKey = "d".repeat(32),
            newPasskeyAttestationObject = att,
        )
        val wire = com.flagshipserver.app.core.OkHttpJsonTransport.defaultJson.encodeToString(com.flagshipserver.app.api.WipeRestartRequest.serializer(), body)
        assertTrue(wire.contains("\"newPasskeyAttestationObject\":\"$att\""))
        val without = com.flagshipserver.app.core.OkHttpJsonTransport.defaultJson.encodeToString(com.flagshipserver.app.api.WipeRestartRequest.serializer(), body.copy(newPasskeyAttestationObject = null))
        assertFalse(without.contains("newPasskeyAttestationObject"))
    }

    @Test fun refusalCodesBecomeSentences() {
        fun body(code: String, status: Int = 403) = HttpException(status, """{"error":"x","code":"$code"}""")
        assertEquals("The passkey check expired. Try again.", (RecoveryPasskeyText.translate(body("passkey-challenge")) as PasskeyCheckError).message)
        assertEquals("That passkey isn't the one your account recovery uses.", (RecoveryPasskeyText.translate(body("passkey-invalid")) as PasskeyCheckError).message)
        assertEquals("Passkey recovery isn't available right now. Try again later.", RecoveryPasskeyText.forCode("passkey-unavailable"))
        assertEquals("This recovery needs your passkey. Try again and choose your Flagship passkey.", RecoveryPasskeyText.forCode("passkey-required"))
        assertEquals("Enter the 6-digit code from your authenticator app.", (RecoveryPasskeyText.translate(body("recovery-totp-required")) as PasskeyCheckError).message)
        assertEquals("That code isn't right. Check the time on your phone and try again.", (RecoveryPasskeyText.translate(body("recovery-totp-invalid")) as PasskeyCheckError).message)
        assertEquals("The code check isn't available right now. Try again later.", (RecoveryPasskeyText.translate(body("recovery-totp-unavailable", 503)) as PasskeyCheckError).message)
        assertEquals(
            "This cloud recovery was set up before the passkey check and can't be used. Set up cloud recovery again from a device that is still signed in.",
            (RecoveryPasskeyText.translate(body("recovery-set-up-again", 409)) as PasskeyCheckError).message,
        )
        val other = HttpException(403, "forbidden")
        assertTrue(RecoveryPasskeyText.translate(other) === other)
        assertNull(RecoveryPasskeyText.codeOf(HttpException(409, """{"code":"stale"}""")))
    }

    @Test fun settingUpAgainIsOfferedOncePerAccount() {
        val ctx = RuntimeEnvironment.getApplication().applicationContext as Context
        val store = RecoveryUpdatePromptStore.fromContext(ctx)
        assertTrue(RecoveryUpdatePromptStore.shouldAsk(recordExists = true, passkeyMissing = true, asked = store.asked("Alice")))
        store.markAsked("alice")
        assertFalse(RecoveryUpdatePromptStore.shouldAsk(true, true, store.asked("ALICE")))
        assertTrue("another account on this device is asked on its own", RecoveryUpdatePromptStore.shouldAsk(true, true, store.asked("bob")))
        assertFalse(RecoveryUpdatePromptStore.shouldAsk(recordExists = true, passkeyMissing = false, asked = false))
        assertFalse(RecoveryUpdatePromptStore.shouldAsk(recordExists = false, passkeyMissing = false, asked = false))
    }
}
