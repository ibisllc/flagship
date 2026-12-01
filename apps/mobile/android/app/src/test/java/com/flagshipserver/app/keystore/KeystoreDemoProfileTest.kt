// A demo account's device holds no account keys by design (the operator runs
// the account): nothing in the keystore may mint a UMK, an IRK or an admin key
// for it. Before this, a demo journal tap minted a random UMK.

package com.flagshipserver.app.keystore

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33])
class KeystoreDemoProfileTest {

    @Before
    fun setUp() {
        val ctx = ApplicationProvider.getApplicationContext<Context>()
        Keystore.attachForTest(ctx.getSharedPreferences("keystore-demo-test", Context.MODE_PRIVATE))
        Keystore.setActiveProfile(null)
        Keystore.wipe()
    }

    @After
    fun tearDown() {
        Keystore.isDemoProfile = { false }
    }

    @Test
    fun aDemoProfileNeverGetsANewUmk() {
        Keystore.isDemoProfile = { true }
        assertThrows(Keystore.DemoAccountHoldsNoKeys::class.java) { Keystore.loadOrCreateUmkSeed() }
        assertFalse(Keystore.hasUmkSeed())
    }

    @Test
    fun aDemoProfileNeverDerivesAnIrkOrAnAdminKey() {
        Keystore.isDemoProfile = { true }
        assertThrows(Keystore.DemoAccountHoldsNoKeys::class.java) { runBlocking { Keystore.deriveIRK() } }
        assertThrows(Keystore.DemoAccountHoldsNoKeys::class.java) { runBlocking { Keystore.adminSigningKey() } }
        assertFalse(Keystore.hasUmkSeed())
    }

    @Test
    fun theRefusalReadsAsTheSampleAccountLine() {
        assertEquals(
            "This is a sample account. Its server's admin tools are only for the real owner.",
            Keystore.DemoAccountHoldsNoKeys().message,
        )
    }

    @Test
    fun aRealProfileStillGetsItsUmk() {
        val seed = Keystore.loadOrCreateUmkSeed()
        assertEquals(32, seed.size)
        assertTrue(Keystore.hasUmkSeed())
    }
}
