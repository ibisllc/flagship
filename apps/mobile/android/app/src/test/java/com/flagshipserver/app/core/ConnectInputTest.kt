// "Connect to an existing account": what the one field does with what's typed
// or pasted. Mirrors iOS ConnectInputTests and apps/web/tests/webappConnectAccount.test.ts.

package com.flagshipserver.app.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ConnectInputTest {
    private val httpsLink = com.flagshipserver.app.core.pq.QrDisplayer("enrol").url(Endpoints.controlHost)
    private val bareCode = httpsLink.substringAfter('#')

    @Test fun aV3JoinLinkOrItsFragmentJoins() {
        for (link in listOf(httpsLink, bareCode, "#$bareCode")) {
            val c = ConnectInput.classify("  $link\n")
            assertTrue(link, c is ConnectInput.Pairing && c.link == link)
            val r = ConnectInput.readField(link)
            assertTrue(link, r is ConnectInput.Field.Join && r.link == link)
        }
    }

    @Test fun anAccountNameSignsInLowercased() {
        assertEquals(ConnectInput.Field.SignIn("bright-maple"), ConnectInput.readField("  Bright-Maple "))
        assertEquals(ConnectInput.Field.SignIn("demo"), ConnectInput.readField("@demo"))
        assertEquals(ConnectInput.Field.None, ConnectInput.readField("  "))
        // The account-name format (D12): may start with a digit, up to 30 characters.
        assertEquals(ConnectInput.Field.SignIn("50cent"), ConnectInput.readField("50cent"))
        assertEquals(ConnectInput.Field.SignIn("a".repeat(30)), ConnectInput.readField("a".repeat(30)))
    }

    @Test fun aMalformedAccountNameSaysWhatIsWrong() {
        assertEquals(ConnectInput.Field.Error(VoiciName.problemText(VoiciName.Problem.TooShort)), ConnectInput.readField("ab"))
        assertEquals(ConnectInput.Field.Error(VoiciName.problemText(VoiciName.Problem.TooLong)), ConnectInput.readField("a".repeat(31)))
        assertEquals(ConnectInput.Field.Error(VoiciName.problemText(VoiciName.Problem.Hyphens)), ConnectInput.readField("a--b"))
        assertEquals(ConnectInput.Field.Error(VoiciName.problemText(VoiciName.Problem.Characters)), ConnectInput.readField("not a code!"))
    }

    @Test fun otherLinksAreRefusedInASentence() {
        assertEquals(ConnectInput.Field.Error(ConnectInput.BAD_LINK), ConnectInput.readField("https://${Endpoints.controlHost}/share#s=1"))
        assertEquals(ConnectInput.Field.Error(ConnectInput.BAD_LINK), ConnectInput.readField("https://${Endpoints.controlHost}/join?sid=abc"))
        assertEquals(ConnectInput.Field.Error(ConnectInput.BAD_LINK), ConnectInput.readField("https://${Endpoints.controlHost}/join#v=3&c=enrol&s=x"))
        val msg = ConnectInput.BAD_LINK
        assertTrue(msg, msg.first().isUpperCase() && msg.endsWith("."))
    }

    @Test fun deviceNameDefaultsToTheSettingsNameThenTheModel() {
        assertEquals("Harry's Galaxy S26", DeviceDisplayName.pick(" Harry's Galaxy S26 ", "SM-S948U1"))
        assertEquals("SM-S948U1", DeviceDisplayName.pick("  ", "SM-S948U1"))
        assertEquals("SM-S948U1", DeviceDisplayName.pick(null, "SM-S948U1"))
        assertNull(DeviceDisplayName.pick(null, " "))
    }
}
