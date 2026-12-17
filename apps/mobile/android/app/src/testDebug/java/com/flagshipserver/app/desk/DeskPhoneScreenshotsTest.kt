package com.flagshipserver.app.desk

import android.graphics.Bitmap
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTextInput
import androidx.compose.ui.unit.Density
import com.flagshipserver.app.ui.screens.desk.DeskHomeActions
import com.flagshipserver.app.ui.screens.desk.DeskHomeScreen
import com.flagshipserver.app.ui.screens.desk.DeskJoinScreen
import com.flagshipserver.app.ui.screens.desk.DeskJoinUi
import com.flagshipserver.app.ui.screens.desk.DeskPhonesScreen
import com.flagshipserver.app.ui.theme.FS
import com.flagshipserver.app.ui.theme.FlagshipTheme
import com.flagshipserver.app.viewmodels.DeskPhonesUi
import org.junit.Assume.assumeTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode
import java.io.File
import java.io.FileOutputStream

/** Pictures of the rep-phone screens: `DESK_SCREENSHOTS_DIR=… ./gradlew :app:testDebugUnitTest --tests '*DeskPhoneScreenshots*'`. */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(sdk = [33], qualifiers = "w411dp-h891dp-xhdpi")
open class DeskPhoneScreenshotsTest {
    @get:Rule val composeRule = createAndroidComposeRule<androidx.activity.ComponentActivity>()

    protected open val suffix = ""
    protected open val fontScale = 1f
    private val outDir: String? = System.getenv("DESK_SCREENSHOTS_DIR")

    @Before fun only() = assumeTrue(outDir != null)

    private fun show(dark: Boolean = false, content: @Composable () -> Unit) {
        composeRule.setContent {
            val density = LocalDensity.current
            CompositionLocalProvider(LocalDensity provides Density(density.density, fontScale)) {
                FlagshipTheme(darkTheme = dark) { Box(Modifier.fillMaxSize().background(FS.colors.bg)) { content() } }
            }
        }
        composeRule.waitForIdle()
    }

    private fun save(name: String) {
        composeRule.waitForIdle()
        val view = composeRule.activity.window.decorView
        val bmp = Bitmap.createBitmap(view.width, view.height, Bitmap.Config.ARGB_8888)
        view.draw(android.graphics.Canvas(bmp))
        File(outDir!!).mkdirs()
        FileOutputStream(File(outDir, "$name$suffix.png")).use { bmp.compress(Bitmap.CompressFormat.PNG, 100, it) }
    }

    private val marie = DeskEntry("a", "Marie Ngo", "2c".repeat(32), "3d".repeat(1216))
    private val roster = DeskRoster(
        desks = listOf(DeskEntry("b", "Brice", "1a".repeat(32), "3d".repeat(1216)), DeskEntry("c", "Aïcha", "1b".repeat(32), "3d".repeat(1216))),
        waiting = listOf(marie),
    )

    private fun phones(ui: DeskPhonesUi) = @Composable { DeskPhonesScreen(ui, DeskInviteCode.make("0a".repeat(16), "acme"), {}, {}, {}) }

    @Test fun admin_list() { show(content = phones(DeskPhonesUi(roster))); save("01-phones") }
    @Test fun admin_dark() { show(dark = true, content = phones(DeskPhonesUi(roster))); save("01-phones-dark") }
    @Test fun admin_add() {
        show(content = phones(DeskPhonesUi(DeskRoster(roster.desks, emptyList()), withoutNotes = true)))
        composeRule.onNodeWithTag("desk-new-phone").performScrollTo().performClick()
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("desk-invite-qr").performScrollTo()
        save("02-phones-add")
    }
    @Test fun admin_remove() {
        show(content = phones(DeskPhonesUi(DeskRoster(roster.desks, emptyList()))))
        composeRule.onNodeWithTag("desk-remove-b").performScrollTo().performClick()
        composeRule.waitForIdle()
        saveDialog("03-phones-remove")
    }

    /** A dialog is its own window: draw that one. */
    private fun saveDialog(name: String) {
        val view = org.robolectric.shadows.ShadowDialog.getLatestDialog()?.window?.decorView ?: return
        val bmp = Bitmap.createBitmap(view.width, view.height, Bitmap.Config.ARGB_8888)
        view.draw(android.graphics.Canvas(bmp))
        File(outDir!!).mkdirs()
        FileOutputStream(File(outDir, "$name$suffix.png")).use { bmp.compress(Bitmap.CompressFormat.PNG, 100, it) }
    }

    private fun join(ui: DeskJoinUi) = @Composable {
        DeskJoinScreen(ui, scanner = { Box(Modifier.fillMaxWidth().aspectRatio(1f).background(FS.colors.surfaceSunken)) }, {}, {}, {})
    }

    @Test fun join_scan() { show(content = join(DeskJoinUi())); save("04-join-scan") }
    @Test fun join_name() {
        show(content = join(DeskJoinUi(account = "acme")))
        composeRule.onNodeWithTag("desk-join-name").performTextInput("Marie Ngo")
        save("05-join-name")
    }
    @Test fun join_waiting() { show(content = join(DeskJoinUi(account = "acme", code = "048213"))); save("06-join-waiting") }
    @Test fun join_failed() { show(content = join(DeskJoinUi(failed = true))); save("07-join-failed") }
    @Test fun rep_home() {
        show { DeskHomeScreen(DeskHomeUi(org = DeskOrg("acme", "voi.ci/acme")), DeskHomeActions(showPage = false)) }
        save("08-rep-home")
    }
}

@Config(sdk = [33], qualifiers = "w360dp-h640dp-xhdpi")
class DeskPhoneScreenshotsSmallTest : DeskPhoneScreenshotsTest() {
    override val suffix = "-360x640-font130"
    override val fontScale = 1.3f
}

@Config(sdk = [33], qualifiers = "fr-rFR-w411dp-h891dp-xhdpi")
class DeskPhoneScreenshotsFrenchTest : DeskPhoneScreenshotsTest() {
    override val suffix = "-fr"
}
