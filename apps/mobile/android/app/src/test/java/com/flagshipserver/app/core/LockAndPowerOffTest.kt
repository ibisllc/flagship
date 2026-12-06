// PowerMode: the two modes of a `server.power` command (the old power-off PhoneOrder bytes are gone, Q01 P32).

package com.flagshipserver.app.core

import org.junit.Assert.assertEquals
import org.junit.Test

class LockAndPowerOffTest {

    // ---- enum wire round-trips ----

    @Test fun powerMode_wire_roundTrips() {
        assertEquals(PowerMode.OFF, PowerMode.fromWire("off"))
        assertEquals(PowerMode.RESTART, PowerMode.fromWire("restart"))
        assertEquals(null, PowerMode.fromWire("halt"))
        assertEquals("off", PowerMode.OFF.wire)
        assertEquals("restart", PowerMode.RESTART.wire)
    }
}
