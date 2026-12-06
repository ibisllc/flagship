package com.flagshipserver.app.core

import org.junit.Assert.assertEquals
import org.junit.Test

class ServerCreateCommandsTest {
    /** Computed by `rckRegisterServerRef` in packages/protocol/src/routing.ts. */
    @Test
    fun rckServerRefMatchesTheProtocolPackage() {
        assertEquals("907712c5ce8121d39191e367f9545c37c789279d616579f11814cabf81604b52", RckRegister.serverRef("home.harry.flagship.services"))
        assertEquals(RckRegister.serverRef("home.harry.flagship.services"), RckRegister.serverRef("HOME.Harry.flagship.services"))
    }

    @Test
    fun theMarkerIsSixtyFourZeroBytes() {
        assertEquals(64, ServerCreateCommands.AUTH_CODE_MARKER.size)
        assertEquals(true, ServerCreateCommands.AUTH_CODE_MARKER.all { it == 0.toByte() })
    }
}
