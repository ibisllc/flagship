// "Ask for a code when recovering": turning it on begins with a fresh secret from `.com`, takes one
// code, and sends the admin-signed flagship/recovery-totp/v1 "on" naming that secret's digest with
// `pending` + `code`; turning it off sends the signed "off" alone. Refusals read as sentences.

package com.flagshipserver.app.viewmodels

import com.flagshipserver.app.api.MockFlagshipServerClient
import com.flagshipserver.app.api.PqSignatureWire
import com.flagshipserver.app.core.HexUtil
import com.flagshipserver.app.core.RecoveryTotpChange
import com.google.crypto.tink.subtle.Ed25519Sign
import com.google.crypto.tink.subtle.Ed25519Verify
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.jsonObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class RecoveryTotpViewModelTest {
    private val seed = ByteArray(32) { 0x66 }
    private val adminPub = Ed25519Sign.KeyPair.newKeyPairFromSeed(seed).publicKey
    private val pq = PqSignatureWire("hybrid-ed25519-mldsa65/v1", "ab".repeat(16))
    private val signed = mutableListOf<ByteArray>()

    private fun vm(server: MockFlagshipServerClient, withPq: Boolean = true) = RecoveryTotpViewModel(
        server = server,
        username = { "Alice" },
        sign = { _, canonical ->
            signed += canonical
            HexUtil.encode(Ed25519Sign(seed).sign(canonical)) to (if (withPq) pq else null)
        },
        now = { 1_765_000_000_000L },
    )

    @Test fun turningOnSendsTheSignedChangeWithPendingAndCode() = runTest {
        val server = MockFlagshipServerClient(simulatedLatencyMs = 0)
        val m = vm(server)
        m.begin()
        val setup = m.phase.value as RecoveryTotpPhase.Setup
        assertEquals("JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP", setup.begin.secret)
        assertTrue("begin stores nothing", server.recoveryTotpChanges.isEmpty())

        m.confirm("123 456")

        assertEquals(RecoveryTotpPhase.Idle, m.phase.value)
        assertTrue(m.enabled.value)
        val req = server.recoveryTotpChanges.single()
        assertEquals("alice", req.change.username)
        assertTrue(req.change.enabled)
        assertEquals(RecoveryTotpChange.secretDigestHex(setup.begin.secret), req.change.secretDigestHex)
        assertEquals(1_765_000_000_000L, req.change.issuedAt)
        assertTrue(Regex("^[0-9a-f]{32}$").matches(req.change.nonceHex))
        assertEquals(setup.begin.pending, req.pending)
        assertEquals("123456", req.code)
        assertEquals(pq, req.pqSignature)
        // The admin signed exactly the canonical bytes `.com` checks.
        assertEquals(String(req.change.canonicalBytes()), String(signed.single()))
        Ed25519Verify(adminPub).verify(HexUtil.decode(req.signature)!!, req.change.canonicalBytes())
        assertTrue(server.recoveryRecordStateTotp("alice"))
    }

    @Test fun theOnBodyOnTheWireHasExactlyTheSignedFields() = runTest {
        val server = MockFlagshipServerClient(simulatedLatencyMs = 0)
        val m = vm(server, withPq = false)
        m.begin()
        m.confirm("123456")
        val json = com.flagshipserver.app.core.OkHttpJsonTransport.defaultJson
        val wire = json.parseToJsonElement(json.encodeToString(com.flagshipserver.app.api.RecoveryTotpChangeRequest.serializer(), server.recoveryTotpChanges.single())).jsonObject
        assertEquals(setOf("change", "signature", "pending", "code"), wire.keys)
        assertEquals(setOf("username", "enabled", "secretDigestHex", "issuedAt", "nonceHex"), wire["change"]!!.jsonObject.keys)
    }

    @Test fun aWrongCodeKeepsTheSecretOnScreen() = runTest {
        val server = MockFlagshipServerClient(simulatedLatencyMs = 0)
        val m = vm(server)
        m.begin()
        m.confirm("000000")
        val setup = m.phase.value as RecoveryTotpPhase.Setup
        assertEquals("That code isn't right. Check the time on your phone and try again.", setup.error)
        assertFalse(m.enabled.value)
        m.confirm("123456")
        assertTrue(m.enabled.value)
    }

    @Test fun aShortCodeIsNotSent() = runTest {
        val server = MockFlagshipServerClient(simulatedLatencyMs = 0)
        val m = vm(server)
        m.begin()
        m.confirm("12345")
        assertEquals("Enter the 6-digit code from your authenticator app.", (m.phase.value as RecoveryTotpPhase.Setup).error)
        assertTrue(server.recoveryTotpChanges.isEmpty())
    }

    @Test fun turningOffSendsTheSignedOffAlone() = runTest {
        val server = MockFlagshipServerClient(simulatedLatencyMs = 0)
        val m = vm(server)
        m.begin(); m.confirm("123456")
        m.turnOff()
        assertFalse(m.enabled.value)
        val req = server.recoveryTotpChanges.last()
        assertFalse(req.change.enabled)
        assertEquals("none", req.change.secretDigestHex)
        assertNull(req.pending)
        assertNull(req.code)
        assertEquals("flagship/recovery-totp/v1|alice|off|none|1765000000000|${req.change.nonceHex}", String(req.change.canonicalBytes()))
        Ed25519Verify(adminPub).verify(HexUtil.decode(req.signature)!!, req.change.canonicalBytes())
        assertFalse(server.recoveryRecordStateTotp("alice"))
        val json = com.flagshipserver.app.core.OkHttpJsonTransport.defaultJson
        val wire = json.parseToJsonElement(json.encodeToString(com.flagshipserver.app.api.RecoveryTotpChangeRequest.serializer(), req)).jsonObject
        assertEquals(setOf("change", "signature", "pqSignature"), wire.keys)
    }

    @Test fun aNonAdminDeviceHearsTheAdminOnlySentence() = runTest {
        val server = MockFlagshipServerClient(simulatedLatencyMs = 0).apply { recoveryTotpAdminOnly = true }
        val m = vm(server)
        m.turnOff()
        assertEquals(
            RecoveryTotpPhase.Failed("Only an admin device of this account can change the code check on cloud recovery."),
            m.phase.value,
        )
    }

    @Test fun anExpiredSetUpStartsOver() = runTest {
        val server = MockFlagshipServerClient(simulatedLatencyMs = 0)
        val m = RecoveryTotpViewModel(
            server = object : com.flagshipserver.app.api.FlagshipServerClient by server {
                override suspend fun recoveryTotpBegin(username: String) = server.recoveryTotpBegin(username).copy(pending = "expired")
            },
            username = { "alice" },
            sign = { _, c -> HexUtil.encode(Ed25519Sign(seed).sign(c)) to null },
        )
        m.begin()
        m.confirm("123456")
        assertEquals(RecoveryTotpPhase.Failed("Set-up expired. Start again."), m.phase.value)
    }

    private suspend fun MockFlagshipServerClient.recoveryRecordStateTotp(u: String) = recoveryTotpSecrets.containsKey(u)
}
