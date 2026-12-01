package com.flagshipserver.app.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class AdminOrderGateTest {
    /** The webapp's rule (lib/addServerGate.js): the admin root, or a demo account. */
    @Test
    fun adminRootOrDemoAccount() {
        assertTrue(AdminOrderGate.allows(holdsAdminRoot = true, isDemoAccount = false))
        assertTrue(AdminOrderGate.allows(holdsAdminRoot = false, isDemoAccount = true))
        assertFalse(AdminOrderGate.allows(holdsAdminRoot = false, isDemoAccount = false))
    }

    /** The server page (iOS AdminOrderGate.ServerPageTools): a demo account gets one line instead of the admin
     *  cards, whether or not the device looks like an admin. */
    @Test
    fun serverPageGivesADemoAccountOneLineInsteadOfAdminCards() {
        assertEquals(AdminOrderGate.ServerPageTools.FULL, AdminOrderGate.serverPage(holdsAdminRoot = true, isDemoAccount = false))
        assertEquals(AdminOrderGate.ServerPageTools.READ_ONLY, AdminOrderGate.serverPage(holdsAdminRoot = false, isDemoAccount = false))
        assertEquals(AdminOrderGate.ServerPageTools.SAMPLE_ACCOUNT, AdminOrderGate.serverPage(holdsAdminRoot = false, isDemoAccount = true))
        assertEquals(AdminOrderGate.ServerPageTools.SAMPLE_ACCOUNT, AdminOrderGate.serverPage(holdsAdminRoot = true, isDemoAccount = true))
        assertEquals(null, AdminOrderGate.ServerPageTools.FULL.line)
        assertEquals(AdminOrderGate.SERVER, AdminOrderGate.ServerPageTools.READ_ONLY.line)
        assertEquals(
            "This is a sample account. Its server's admin tools are only for the real owner.",
            AdminOrderGate.ServerPageTools.SAMPLE_ACCOUNT.line,
        )
        assertTrue(AdminOrderGate.ServerPageTools.READ_ONLY.showsCards)
        assertFalse(AdminOrderGate.ServerPageTools.SAMPLE_ACCOUNT.showsCards)
    }

    @Test
    fun sentencesMatchTheOtherApps() {
        assertEquals("Only an admin device can remove an app.", AdminOrderGate.UNINSTALL)
        assertEquals("Only an admin device can change where this app runs.", AdminOrderGate.RUNS_ON)
    }
}
