// PowerOffViewModel — sends a `server.power` command v1 through the commander (Q01 P32): the op, the action and the
// delivery (straight to the box, never the lane), the biometric reason, and the refusals' sentences.

package com.flagshipserver.app.viewmodels

import com.flagshipserver.app.core.BoxCommandDelivery
import com.flagshipserver.app.core.BoxCommandRefusal
import com.flagshipserver.app.core.MockBoxCommander
import com.flagshipserver.app.core.PowerMode
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.JsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class PowerOffViewModelTest {
    private val server = "home.harry.flagship.services"

    @Test fun off_sendsAPowerCommandToTheBox() = runTest {
        val c = MockBoxCommander()
        val vm = PowerOffViewModel(serverDomain = server, commander = c)
        vm.run(PowerMode.OFF)
        assertTrue(vm.phase.value is PowerOffPhase.Completed)
        val sent = c.sent.single()
        assertEquals("server.power", sent.op)
        assertEquals(server, sent.serverDomain)
        assertEquals(JsonPrimitive("power-off"), sent.payload["action"])
        assertEquals(BoxCommandDelivery.BOX, sent.delivery)
    }

    @Test fun restart_landsRestartInThePayload() = runTest {
        val c = MockBoxCommander()
        val vm = PowerOffViewModel(serverDomain = server, commander = c)
        vm.run(PowerMode.RESTART)
        val phase = vm.phase.value
        assertTrue(phase is PowerOffPhase.Completed && phase.mode == PowerMode.RESTART)
        assertEquals(JsonPrimitive("restart"), c.sent.single().payload["action"])
    }

    @Test fun aDeviceWithoutThePermissionSendsNothing() = runTest {
        val c = MockBoxCommander().apply { allowed = false }
        val vm = PowerOffViewModel(serverDomain = server, commander = c)
        vm.run(PowerMode.OFF)
        val p = vm.phase.value as PowerOffPhase.Failed
        assertEquals(BoxCommandRefusal("permission-denied").sentence, p.message)
        assertTrue(c.sent.isEmpty())
    }

    @Test fun theBoxRefusingSurfacesItsSentence() = runTest {
        val c = MockBoxCommander().apply { nextError = BoxCommandRefusal("auth-state-stale", 409) }
        val vm = PowerOffViewModel(serverDomain = server, commander = c)
        vm.run(PowerMode.OFF)
        val p = vm.phase.value as PowerOffPhase.Failed
        assertEquals(BoxCommandRefusal("auth-state-stale").sentence, p.message)
    }

    @Test fun anUnreachableBoxFailsWithoutFallingBackToTheLane() = runTest {
        val c = MockBoxCommander().apply { nextError = java.io.IOException("offline") }
        val vm = PowerOffViewModel(serverDomain = server, commander = c)
        vm.run(PowerMode.RESTART)
        assertTrue(vm.phase.value is PowerOffPhase.Failed)
    }
}
