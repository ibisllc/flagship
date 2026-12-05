// Welcome offers "Create your account" + one "Connect to an existing account",
// whose page holds one field for an account name (sign in) or a pairing link
// or code (join), then Scan a code below the "or". Mirrors iOS
// OnboardingSmokeTests and the web gym's connect scenarios.

package com.flagshipserver.app.ui.onboarding

import androidx.compose.ui.test.assertCountEquals
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTextInput
import com.flagshipserver.app.core.ConnectInput
import com.flagshipserver.app.ui.theme.FlagshipTheme
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33], qualifiers = "w411dp-h891dp")
class ConnectAccountComposeTest {
    @get:Rule val composeRule = createComposeRule()

    private fun openConnectPage() {
        composeRule.setContent { FlagshipTheme { OnboardingFlow(onFinished = {}) } }
        composeRule.onNodeWithTag("welcome-create").assertIsDisplayed()
        composeRule.onAllNodesWithText("I already have an account").assertCountEquals(0)
        composeRule.onAllNodesWithText("Join with a pairing code").assertCountEquals(0)
        composeRule.onNodeWithTag("welcome-connect").performClick()
        composeRule.onNodeWithTag("connect-account").assertIsDisplayed()
    }

    @Test fun connectPageHoldsOneFieldAndScan() {
        openConnectPage()
        composeRule.onNodeWithText("Account name or pairing link").assertIsDisplayed()
        composeRule.onNodeWithTag("connect-name-field").assertIsDisplayed()
        composeRule.onNodeWithTag("connect-name-continue").assertIsDisplayed()
        composeRule.onNodeWithTag("connect-or").assertIsDisplayed()
        composeRule.onNodeWithText("Settings → Trusted devices → Add a device").performScrollTo().assertIsDisplayed()
        composeRule.onNodeWithTag("connect-scan").performScrollTo().assertIsDisplayed()
        composeRule.onAllNodesWithTag("connect-pair-field").assertCountEquals(0)
        composeRule.onAllNodesWithTag("connect-pair-continue").assertCountEquals(0)
        composeRule.onAllNodesWithText("Sign in with your account name").assertCountEquals(0)

        composeRule.onNodeWithTag("connect-name-field").performTextInput("https://${com.flagshipserver.app.core.Endpoints.controlHost}/share#s=1")
        composeRule.onNodeWithTag("connect-name-continue").performClick()
        composeRule.onNodeWithText(ConnectInput.BAD_LINK).performScrollTo().assertIsDisplayed()
    }

    @Test fun pairingLinkInTheFieldOpensTheJoinFlow() {
        openConnectPage()
        composeRule.onNodeWithTag("connect-name-field")
            .performTextInput(com.flagshipserver.app.core.pq.QrDisplayer("enrol").url(com.flagshipserver.app.core.Endpoints.controlHost))
        composeRule.onNodeWithTag("connect-name-continue").performClick()
        composeRule.waitForIdle()
        composeRule.onNodeWithContentDescription("join-device").assertIsDisplayed()
    }

    @Test fun pastedBareCodeInTheFieldOpensTheJoinFlow() {
        openConnectPage()
        composeRule.onNodeWithTag("connect-name-field")
            .performTextInput(com.flagshipserver.app.core.pq.QrDisplayer("enrol").url(com.flagshipserver.app.core.Endpoints.controlHost).substringAfter('#'))
        composeRule.onNodeWithTag("connect-name-continue").performClick()
        composeRule.waitForIdle()
        composeRule.onNodeWithContentDescription("join-device").assertIsDisplayed()
    }

    @Test fun scanACodeOpensTheScanner() {
        openConnectPage()
        composeRule.onNodeWithTag("connect-scan").performScrollTo().performClick()
        composeRule.waitForIdle()
        composeRule.onNodeWithContentDescription("join-device-scan").assertIsDisplayed()
    }

    @Test fun anUnknownNameShowsTheInlineState() {
        openConnectPage()
        composeRule.onNodeWithTag("connect-name-field").performTextInput("nobody-here")
        composeRule.onNodeWithTag("connect-name-continue").performClick()
        composeRule.waitUntil(5_000) {
            composeRule.onAllNodesWithText("No Flagship account by that name").fetchSemanticsNodes().isNotEmpty()
        }
    }
}
