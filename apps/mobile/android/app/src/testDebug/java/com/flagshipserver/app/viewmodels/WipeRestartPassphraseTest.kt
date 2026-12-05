// Q01 P11: Reset account keys (Wipe & restart) escrows the new account key under the recovery
// passkey AND the recovery passphrase. The fixed `flagship/recovery/v1` PRF salt is gone: its
// PRF output needed no passphrase, so the passkey alone opened the record.

package com.flagshipserver.app.viewmodels

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import com.flagshipserver.app.api.MockFlagshipServerClient
import com.flagshipserver.app.keystore.Keystore
import com.flagshipserver.app.keystore.MockWebAuthnProvider
import com.flagshipserver.app.keystore.Recovery
import com.flagshipserver.app.keystore.RecoveryDerivation
import kotlinx.coroutines.test.runTest
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33])
class WipeRestartPassphraseTest {
    private val passphrase = "correct horse battery"

    @Before fun setUp() {
        val ctx = ApplicationProvider.getApplicationContext<Context>()
        Keystore.attachForTest(ctx.getSharedPreferences("wipe-restart-passphrase-test", Context.MODE_PRIVATE))
        Keystore.wipeAllProfiles()
        Keystore.setActiveProfile("alice")
        Keystore.installUmk(ByteArray(32) { (it * 5 + 1).toByte() })
    }

    @After fun tearDown() = Keystore.wipeAllProfiles()

    @Test fun theNewRecordIsSaltedWithThePassphrase_notAFixedSalt() = runTest {
        val server = MockFlagshipServerClient(simulatedLatencyMs = 0)
        val webAuthn = MockWebAuthnProvider()
        val vm = WipeRestartViewModel(server = server, webAuthn = webAuthn, username = { "alice" }, hasAdminRoot = { false })
        vm.run(currentEtag = null, passphrase = passphrase)
        val sent = requireNotNull(server.lastWipeRestart) { "no wipe-restart posted (${vm.phase.value})" }
        val salt = RecoveryDerivation.derivePassphraseSecrets(passphrase, "alice").prfSalt
        assertEquals(1, webAuthn.registeredSalts.size)
        assertArrayEquals(salt, webAuthn.registeredSalts.single())
        val body = sent.second
        val good = webAuthn.prfAssertWithSalt(body.request.newCredentialId, salt)
        assertEquals(32, Recovery.unwrap(body.request.newWrappedUmk, good).size)
        val fixed = webAuthn.prfAssertWithSalt(body.request.newCredentialId, "flagship/recovery/v1".toByteArray())
        try {
            Recovery.unwrap(body.request.newWrappedUmk, fixed)
            fail("the old fixed salt must not open the new record")
        } catch (_: javax.crypto.AEADBadTagException) {
        }
    }

    @Test fun aShortPassphraseFailsBeforeAnyPasskeyOrPost() = runTest {
        val server = MockFlagshipServerClient(simulatedLatencyMs = 0)
        val webAuthn = MockWebAuthnProvider()
        val vm = WipeRestartViewModel(server = server, webAuthn = webAuthn, username = { "alice" }, hasAdminRoot = { false })
        vm.run(currentEtag = null, passphrase = "short")
        assertTrue(vm.phase.value is WipeRestartPhase.Failed)
        assertTrue(webAuthn.registeredSalts.isEmpty())
        assertNull(server.lastWipeRestart)
    }
}
