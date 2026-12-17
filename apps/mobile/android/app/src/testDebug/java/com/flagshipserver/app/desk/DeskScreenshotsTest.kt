package com.flagshipserver.app.desk

import android.graphics.Bitmap
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import com.flagshipserver.app.ui.screens.desk.DeskCallsScreen
import com.flagshipserver.app.ui.screens.desk.DeskHomeScreen
import com.flagshipserver.app.ui.screens.desk.DeskPageEditorScreen
import com.flagshipserver.app.ui.screens.desk.DeskPreviewScreen
import com.flagshipserver.app.ui.screens.desk.DeskSlideEditScreen
import com.flagshipserver.app.ui.screens.desk.DeskTimesheetScreen
import com.flagshipserver.app.ui.screens.desk.IncomingCallScreen
import com.flagshipserver.app.ui.screens.desk.OperatorActions
import com.flagshipserver.app.ui.screens.desk.OperatorScreen
import com.flagshipserver.app.ui.theme.FS
import com.flagshipserver.app.ui.theme.FlagshipTheme
import kotlinx.coroutines.runBlocking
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

/**
 * Pictures of the helpdesk screens with example data, no emulator needed:
 * `DESK_SCREENSHOTS_DIR=$PWD/../../../docs/helpdesk-screens ./gradlew :app:testDebugUnitTest --tests '*DeskScreenshotsTest' --rerun`
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(sdk = [33], qualifiers = "w411dp-h891dp-xhdpi")
class DeskScreenshotsTest {
    @get:Rule val composeRule = createAndroidComposeRule<androidx.activity.ComponentActivity>()

    private val outDir: String? = System.getenv("DESK_SCREENSHOTS_DIR")
    // 14:20 local on a fixed day, so the pictures don't change with the clock.
    private val day = java.util.GregorianCalendar(2027, 0, 12).timeInMillis
    private val repo = MockDeskRepository(now = day + (14 * 60 + 20) * 60_000L)
    private val content = MockDeskRepository.content

    @Before fun only() = assumeTrue(outDir != null)

    private fun shoot(name: String, dark: Boolean = false, content: @Composable () -> Unit) {
        composeRule.setContent {
            FlagshipTheme(darkTheme = dark) { Box(Modifier.fillMaxSize().background(FS.colors.bg)) { content() } }
        }
        composeRule.waitForIdle()
        val view = composeRule.activity.window.decorView
        val bmp = Bitmap.createBitmap(view.width, view.height, Bitmap.Config.ARGB_8888)
        view.draw(android.graphics.Canvas(bmp))
        File(outDir!!).mkdirs()
        FileOutputStream(File(outDir, "android-$name.png")).use { bmp.compress(Bitmap.CompressFormat.PNG, 100, it) }
    }

    private fun home(on: Boolean) = runBlocking {
        repo.clockedIn = on
        DeskHomeUi(
            org = repo.org(), queue = repo.queue(),
            calls = if (on) repo.calls().filter { it.rep == "Brice" } else emptyList(),
            clockedInSince = if (on) repo.myShifts().first().startedAt else null,
        )
    }

    @Test fun home_off() = home(false).let { ui -> shoot("01-home-clocked-out") { DeskHomeScreen(ui) {} } }
    @Test fun home_on() = home(true).let { ui -> shoot("02-home-waiting") { DeskHomeScreen(ui) {} } }
    @Test fun home_on_dark() = home(true).let { ui -> shoot("02-home-waiting-dark", dark = true) { DeskHomeScreen(ui) {} } }
    @Test fun incoming() = shoot("03-incoming-call") { IncomingCallScreen(IncomingCall("c", "Nadine M.", 70), "Acme Assurance", {}, {}) }

    private fun call(tab: CallTab, step: Int, slide: String) = OperatorUi(
        callId = "c", caller = "Nadine M.", seconds = 154, tab = tab, content = content, step = step, slideId = slide,
        received = mapOf("name" to "Nadine Mbarga"), suggested = mapOf("policy" to "AC-20931"),
        notes = "Rear bumper, no injuries.",
    )

    @Test fun op_script() = shoot("04-call-script") { OperatorScreen(call(CallTab.SCRIPT, 1, "steps"), OperatorActions()) }
    @Test fun op_slides() = shoot("05-call-slides") { OperatorScreen(call(CallTab.SLIDES, 1, "steps"), OperatorActions()) }
    @Test fun op_form() = shoot("06-call-form") { OperatorScreen(call(CallTab.FORM, 2, "claim"), OperatorActions()) }

    private val edited = EditorUi(draft = content.copy(version = 4), published = content.copy(theme = PageTheme.SEA))

    @Test fun editor() = shoot("07-editor-page") { DeskPageEditorScreen(edited, {}, {}, {}, {}, {}, {}, {}) }
    @Test fun editor_slide() = shoot("08-editor-slide") { DeskSlideEditScreen(content.slides[1], content.theme, true, true, {}, {}, {}, {}) }
    @Test fun editor_form() = shoot("09-editor-form") { DeskSlideEditScreen(content.slides[2], content.theme, true, true, {}, {}, {}, {}) }
    @Test fun preview() = shoot("10-editor-preview") { DeskPreviewScreen(edited, 0, "Acme Assurance", {}, {}) }

    @Test fun calls() = runBlocking { repo.calls() }.let { calls -> shoot("11-admin-calls") { DeskCallsScreen(calls, null, {}, {}) } }
    @Test fun timesheet() = runBlocking { repo.timesheet(day) }.let { shifts ->
        shoot("12-admin-clocked-in") { DeskTimesheetScreen(shifts, day + 8 * 3600_000L, day + 17 * 3600_000L, {}) }
    }
}
