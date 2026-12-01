// "Connect to an existing account": what the one field does with what's typed
// or pasted. Mirrors iOS ConnectInputTests and apps/web/tests/webappConnectAccount.test.ts.

package com.flagshipserver.app.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ConnectInputTest {
    private val pk = "A".repeat(43)
    private val httpsLink = "https://${JoinLink.HOST}/join?sid=abc123&pk=$pk"
    private val legacyLink = "flagship://join?sid=abc123&pk=$pk"
    private val bareCode = "sid=abc123&pk=$pk"

    @Test fun everyPairingFormTheJoinParserReadsJoins() {
        for (link in listOf(httpsLink, legacyLink, bareCode)) {
            val c = ConnectInput.classify("  $link\n")
            assertTrue(link, c is ConnectInput.Pairing && c.link.sid == "abc123")
            val r = ConnectInput.readField(link)
            assertTrue(link, r is ConnectInput.Field.Join && r.link.sid == "abc123")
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
        assertEquals(ConnectInput.Field.Error(ConnectInput.BAD_LINK), ConnectInput.readField("https://${JoinLink.HOST}/share#s=1"))
        assertEquals(ConnectInput.Field.Error(ConnectInput.BAD_LINK), ConnectInput.readField("https://${JoinLink.HOST}/join?sid=abc"))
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
