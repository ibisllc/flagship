// Mirrors apps/web/tests/keyfileImportTakeover.test.ts "a key-file takeover can be cancelled by the key it would
// install": the objection is signed by the new key, `.com` (the mock mirrors handleObjectRePair) marks the row
// objected, a second cancel finds nothing, and a key other than the row's is never sent.

package com.flagshipserver.app.viewmodels

import com.flagshipserver.app.api.MockFlagshipServerClient
import com.flagshipserver.app.api.PendingRePair
import com.flagshipserver.app.api.RePairObjectOutcome
import com.flagshipserver.app.api.RePairObjectRequest
import com.flagshipserver.app.core.HexUtil
import com.flagshipserver.app.core.HttpException
import com.flagshipserver.app.core.KeyfileSignIn
import com.flagshipserver.app.core.RePairCompleteClaim
import com.flagshipserver.app.keystore.IrkLineage
import com.google.crypto.tink.subtle.Ed25519Verify
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33])
class KeyfileTakeoverViewModelTest {
    private val umk = ByteArray(32) { (it + 1).toByte() }
    private val now = 1_700_000_060_000L
    private val newKey = IrkLineage.key(umk, IrkLineage.OWN, 2)
    private val row = PendingRePair(
        newIrkPub = newKey.pubHex,
        oldIrkPub = IrkLineage.key(umk, IrkLineage.OWN, 1).pubHex,
        initiatedAt = now - 60_000,
        completesAt = now + 3 * 86_400_000L,
    )

    private fun server() = MockFlagshipServerClient(simulatedLatencyMs = 0).also { it.pendingRePairByUser = mapOf("kestrel" to row) }

    private fun vm(server: MockFlagshipServerClient, version: Int = 2, adopted: MutableList<Int> = mutableListOf()) =
        KeyfileTakeoverViewModel(
            server = server,
            takeover = KeyfileSignIn.OwnTakeover("kestrel", 2, newKey.pubHex, row.completesAt),
            now = { now },
            newKey = { IrkLineage.key(umk, IrkLineage.OWN, version) },
            adoptInstalled = { adopted += it },
        )

    @Test fun cancel_marksTheRowObjected_signedByTheNewKey_andASecondCancelFindsNothing() = runTest {
        val s = server()
        val m = vm(s)
        m.cancel()
        assertEquals(KeyfileTakeoverPhase.Cancelled, m.phase.value)
        val sent = s.lastRePairObject!!.second
        assertEquals(newKey.pubHex, sent.request.newIrkPub)
        assertEquals(now, sent.request.issuedAt)
        Ed25519Verify(HexUtil.decode(newKey.pubHex)!!).verify(
            HexUtil.decode(sent.signature)!!,
            KeyfileSignIn.objectBytes("kestrel", newKey.pubHex, now),
        )
        assertEquals(now, s.pendingRePairByUser["kestrel"]!!.objectedAt)

        s.pendingRePairByUser = emptyMap()
        val again = vm(s)
        again.cancel()
        assertEquals("gone on .com: nothing left to cancel", KeyfileTakeoverPhase.Cancelled, again.phase.value)
    }

    @Test fun aKeyOtherThanTheOneTheRowInstalls_isNeverSent() = runTest {
        val s = server()
        val m = vm(s, version = 3)
        m.cancel()
        assertTrue(m.phase.value is KeyfileTakeoverPhase.Failed)
        assertNull(s.lastRePairObject)
        assertNull(s.pendingRePairByUser["kestrel"]!!.objectedAt)
    }

    @Test fun dotCom_refusesAnObjectionNamingAnotherKey() = runTest {
        val s = server()
        val other = IrkLineage.key(umk, IrkLineage.OWN, 3)
        val body = RePairObjectRequest(
            RePairObjectRequest.Inner("kestrel", other.pubHex, now),
            HexUtil.encode(other.signer().sign(KeyfileSignIn.objectBytes("kestrel", other.pubHex, now))),
        )
        try {
            s.objectRePair("kestrel", body)
            fail("expected 409")
        } catch (e: HttpException) {
            assertEquals(409, e.status)
        }
        assertNull(s.pendingRePairByUser["kestrel"]!!.objectedAt)
        s.pendingRePairByUser = emptyMap()
        assertEquals(RePairObjectOutcome.GONE, s.objectRePair("kestrel", body))
    }

    @Test fun finish_signsTheCompletionWithTheNewKey_andAdoptsIt() = runTest {
        val s = server()
        val adopted = mutableListOf<Int>()
        val m = vm(s, adopted = adopted)
        m.finish()
        assertEquals(KeyfileTakeoverPhase.Finished, m.phase.value)
        val sent = s.lastRePairComplete!!.second
        assertEquals(newKey.pubHex, sent.request.newIrkPub)
        Ed25519Verify(HexUtil.decode(newKey.pubHex)!!).verify(
            HexUtil.decode(sent.signature)!!,
            RePairCompleteClaim.canonicalBytes("kestrel", newKey.pubHex, now),
        )
        assertEquals(listOf(2), adopted)
    }
}
