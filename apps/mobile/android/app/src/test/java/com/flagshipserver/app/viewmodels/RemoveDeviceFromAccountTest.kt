// pq-suites §33.1 (Q01 P28): a refused credential edit ends in the sentence a person reads, never a transport string.

package com.flagshipserver.app.viewmodels

import com.flagshipserver.app.core.HttpException
import com.flagshipserver.app.core.pq.AuthStateClient
import com.flagshipserver.app.core.pq.Revocation
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.UnknownHostException

class RemoveDeviceFromAccountTest {
    @Test fun theLastAdminAndALostRaceSayWhatHappened() {
        assertEquals("This is the last admin device. Add another admin device first. Nothing was changed.", TrustedDevicesViewModel.editFailure(Revocation.Failure("no-admin-left")))
        assertEquals("The device list changed meanwhile. Nothing was changed. Try again.", TrustedDevicesViewModel.editFailure(AuthStateClient.Refused("auth-state-conflict", 409)))
        assertEquals("Only an admin device of this account can change other devices.", TrustedDevicesViewModel.editFailure(AuthStateClient.Refused("permission-denied", 403)))
    }

    @Test fun aTransportRefusalCarriesNoStatusOrJson() {
        val reason = TrustedDevicesViewModel.editFailure(HttpException(500, """{"error":"boom"}"""))
        assertTrue("no status line or JSON reaches the screen: $reason", !reason.contains("500") && !reason.contains("{"))
    }

    @Test fun beingOfflineSaysSo() {
        val reason = TrustedDevicesViewModel.editFailure(UnknownHostException("flagshipserver.com"))
        assertTrue(reason, !reason.contains("flagshipserver.com"))
        assertTrue(reason, reason.isNotBlank())
    }
}
