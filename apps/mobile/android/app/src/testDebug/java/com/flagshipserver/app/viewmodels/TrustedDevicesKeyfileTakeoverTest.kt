// Mirrors the webapp's trusted-devices keyfileTakeoverPending: a takeover this phone's key started and `.com` still
// holds pending shows its card (which reopens the countdown); an objected or finished one, or a Replace this phone
// runs itself, does not.

package com.flagshipserver.app.viewmodels

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import com.flagshipserver.app.api.MockFlagshipServerClient
import com.flagshipserver.app.api.PendingRePair
import com.flagshipserver.app.keystore.IrkLineage
import com.flagshipserver.app.keystore.Keystore
import kotlinx.coroutines.test.runTest
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33])
class TrustedDevicesKeyfileTakeoverTest {
    private val umk = ByteArray(32) { (it + 1).toByte() }

    @Before fun setUp() {
        val ctx = ApplicationProvider.getApplicationContext<Context>()
        Keystore.attachForTest(ctx.getSharedPreferences("trusted-keyfile-takeover-test", Context.MODE_PRIVATE))
        Keystore.wipeAllProfiles()
        Keystore.setActiveProfile("kestrel")
        Keystore.installUmk(umk)
    }

    @After fun tearDown() { Keystore.wipeAllProfiles() }

    private fun row(newPub: String, objectedAt: Long? = null) =
        PendingRePair(newIrkPub = newPub, oldIrkPub = IrkLineage.key(umk, IrkLineage.OWN, 1).pubHex, initiatedAt = 1L, completesAt = 99L, objectedAt = objectedAt)

    private suspend fun load(pending: PendingRePair?): TrustedDevicesViewModel {
        val server = MockFlagshipServerClient(simulatedLatencyMs = 0)
        if (pending != null) server.pendingRePairByUser = mapOf("kestrel" to pending)
        return TrustedDevicesViewModel(server = server, username = { "kestrel" }).also { it.loadPendingRePair() }
    }

    @Test fun ownPendingTakeover_showsItsCard() = runTest {
        val v2 = IrkLineage.key(umk, IrkLineage.OWN, 2).pubHex
        val t = load(row(v2)).keyfileTakeover.value
        assertEquals(2, t?.version)
        assertEquals(99L, t?.completesAt)
        assertEquals("kestrel", t?.username)
    }

    @Test fun objected_someoneElses_orThisPhonesOwnReplace_showNoCard() = runTest {
        val v2 = IrkLineage.key(umk, IrkLineage.OWN, 2).pubHex
        assertNull(load(row(v2, objectedAt = 5L)).keyfileTakeover.value)
        assertNull(load(null).keyfileTakeover.value)
        assertNull(load(row(IrkLineage.key(ByteArray(32) { 9 }, IrkLineage.OWN, 2).pubHex)).keyfileTakeover.value)
        Keystore.setPendingIrkRotationVersion(2)
        assertNull(load(row(v2)).keyfileTakeover.value)
    }
}
