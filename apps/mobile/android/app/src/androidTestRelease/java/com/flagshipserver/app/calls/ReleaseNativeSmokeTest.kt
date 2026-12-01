// Only in the release smoke (-Pflagship.releaseSmoke, app/build.gradle.kts): runs against the R8 release build, so a
// class or native binding R8 drops shows here before a store build. WebRtcLibraryTest (src/androidTestWebrtc) runs
// beside it and makes the peer connection; this one loads the TURN responder and the overlay's QUIC library and
// crosses into each.

package com.flagshipserver.app.calls

import androidx.test.ext.junit.runners.AndroidJUnit4
import com.flagshipserver.app.core.overlay.QuinnQuic
import com.flagshipserver.app.phoneroute.CallTurnGate
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class ReleaseNativeSmokeTest {
    @Test
    fun callsAreReadyOnThisBuild() {
        // The app's own check: bundled, the TURN library and libwebrtc load.
        assertEquals(CallSupport.State.Ready, CallSupport.state)
    }

    @Test
    fun turnResponderOpensAndAnswers() {
        val r = TurnResponder.open(CallTurnGate.Credential("smoke", "smoke-secret"), TurnResponder.AUDIO_RATE_BYTES_PER_S)
        assertNotNull("TurnResponder.open", r)
        r!!.onClientBytes(ByteArray(20))
        r.close()
    }

    @Test
    fun overlayQuicLibraryLoadsAndRefusesBadArguments() {
        assertTrue("libflagship_overlay_ffi.so", QuinnQuic.available)
        val b = "x".toByteArray()
        assertEquals(QuinnQuic.ERR_ARGUMENT.toLong(), QuinnQuic.nativeDial(-1, b, b, b, 100))
        assertFalse(QuinnQuic.nativeIsOpen(1L))
        assertEquals(QuinnQuic.ERR_HANDLE.toLong(), QuinnQuic.nativeOpenStream(1L))
    }
}
