package com.flagshipserver.app.phoneroute

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class PhoneRouteIdentityTest {
    private val dev = "ab".repeat(16)

    @Test fun theOpenSessionWins() {
        assertEquals(PhoneRouteIdentity("alice", "s1"), PhoneRouteIdentity.resolve("alice", "s1", false, "bob", dev) { _, _ -> true })
    }

    @Test fun withNoSessionTheKeptIdentityServesOnlyACall() {
        assertNull(PhoneRouteIdentity.resolve(null, null, callActive = false, "alice", dev) { _, _ -> true })
        assertEquals(PhoneRouteIdentity("alice", dev), PhoneRouteIdentity.resolve(null, null, callActive = true, "alice", dev) { _, _ -> true })
    }

    @Test fun nothingKeptMeansNoRoute() {
        assertNull(PhoneRouteIdentity.resolve(null, null, true, "alice", dev) { _, _ -> false })
        assertNull(PhoneRouteIdentity.resolve(null, null, true, null, dev) { _, _ -> true })
        assertNull(PhoneRouteIdentity.resolve(null, null, true, "alice", "not-hex") { _, _ -> true })
        assertNull(PhoneRouteIdentity.resolve("", "", true, "alice", null) { _, _ -> true })
    }
}
