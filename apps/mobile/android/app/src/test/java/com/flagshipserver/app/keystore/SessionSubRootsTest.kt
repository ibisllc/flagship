package com.flagshipserver.app.keystore

import com.flagshipserver.app.core.ServerKeys
import com.flagshipserver.app.core.pq.CredentialSession
import com.flagshipserver.app.core.pq.SubRootException
import com.flagshipserver.app.core.pq.SubRoots
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.fail
import org.junit.Test

// Q01 P15: a profile without its own credential still derives from its UMK with the old formulas; a credential's
// missing `use:*` root is refused with the permission named.
class SessionSubRootsTest {
    private val umk = ByteArray(32) { 7 }

    private class Legacy(private val umk: ByteArray, private val open: Boolean) : SessionSubRoots.Source {
        override fun profileTag() = "test"
        override fun session(): CredentialSession? = null
        override suspend fun kemBackupSeed(reason: String) = error("no credential")
        override fun kemBackupSeedIfOpen(): ByteArray? = null
        override suspend fun legacyUmk(reason: String) = umk.copyOf()
        override fun legacyUmkIfOpen(): ByteArray? = if (open) umk.copyOf() else null
    }

    @After fun reset() {
        SessionSubRoots.source = SessionSubRoots.KeystoreSource
        SessionSubRoots.clear()
    }

    @Test fun legacyProfileKeepsTheUmkFormulas() = runBlocking {
        SessionSubRoots.source = Legacy(umk, open = true)
        assertArrayEquals(umk, SessionSubRoots.root(SubRoots.VISITOR, "test"))
        assertArrayEquals(ServerKeys.deriveHouseholdKey(umk), SessionSubRoots.root(SubRoots.HOUSEHOLD, "test"))
        assertArrayEquals(SubRoots.walletKeyFromUmk(umk), SessionSubRoots.rootIfOpen(SubRoots.WALLET))
    }

    @Test fun nothingOpenMeansNoRootWithoutAPrompt() {
        SessionSubRoots.source = Legacy(umk, open = false)
        assertNull(SessionSubRoots.rootIfOpen(SubRoots.THREAD))
    }

    @Test fun aMissingRootNamesItsPermission() {
        try {
            SubRoots.requireSubRoot(SubRoots.heldSubRoots(mapOf(SubRoots.VISITOR to ByteArray(32))), SubRoots.THREAD)
            fail("no refusal")
        } catch (e: SubRootException) {
            assertEquals("needs-approval", e.code)
            assertEquals("use:calls", e.need)
        }
    }
}
