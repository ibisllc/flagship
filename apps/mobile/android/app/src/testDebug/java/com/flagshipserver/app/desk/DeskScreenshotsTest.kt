package com.flagshipserver.app.desk

import android.graphics.Bitmap
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.unit.Density
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import com.flagshipserver.app.ui.screens.desk.DeskCallsScreen
import com.flagshipserver.app.ui.screens.desk.DeskHomeActions
import com.flagshipserver.app.ui.screens.desk.DeskHomeScreen
import com.flagshipserver.app.ui.screens.desk.EditorActions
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
open class DeskScreenshotsTest {
    @get:Rule val composeRule = createAndroidComposeRule<androidx.activity.ComponentActivity>()

    protected open val suffix = ""
    protected open val fontScale = 1f

    private val outDir: String? = System.getenv("DESK_SCREENSHOTS_DIR")
    // 14:20 local on a fixed day, so the pictures don't change with the clock.
    private val day = java.util.GregorianCalendar(2027, 0, 12).timeInMillis
    private val repo = MockDeskRepository(now = day + (14 * 60 + 20) * 60_000L)
    private val content = MockDeskRepository.content

    @Before fun only() = assumeTrue(outDir != null)

    private fun shoot(name: String, dark: Boolean = false, content: @Composable () -> Unit) {
        composeRule.setContent {
            val density = LocalDensity.current
            CompositionLocalProvider(LocalDensity provides Density(density.density, fontScale)) {
                FlagshipTheme(darkTheme = dark) { Box(Modifier.fillMaxSize().background(FS.colors.bg)) { content() } }
            }
        }
        composeRule.waitForIdle()
        save(name)
    }

    private fun save(name: String) {
        val view = composeRule.activity.window.decorView
        val bmp = Bitmap.createBitmap(view.width, view.height, Bitmap.Config.ARGB_8888)
        view.draw(android.graphics.Canvas(bmp))
        File(outDir!!).mkdirs()
        FileOutputStream(File(outDir, "android-$name$suffix.png")).use { bmp.compress(Bitmap.CompressFormat.PNG, 100, it) }
    }

    private fun home(on: Boolean) = runBlocking {
        repo.clockedIn = on
        DeskHomeUi(
            org = repo.org(),
            queue = if (on) repo.queue() else QueueState(0),
            team = repo.team(),
            calls = repo.calls().filter { it.rep == "Brice" || it.toCallBack },
            clockedInSince = if (on) repo.myShifts().first().startedAt else null,
        )
    }

    @Test fun home_off() = home(false).let { ui -> shoot("01-home-off") { DeskHomeScreen(ui, DeskHomeActions()) } }
    @Test fun home_on() = home(true).let { ui -> shoot("02-home-waiting") { DeskHomeScreen(ui, DeskHomeActions()) } }
    @Test fun home_on_dark() = home(true).let { ui -> shoot("02-home-waiting-dark", dark = true) { DeskHomeScreen(ui, DeskHomeActions()) } }

    private val ringing = IncomingCall("c", "Nadine M.", 70, "After an accident", wantsVideo = true)

    @Test fun incoming() = shoot("03-incoming-call") { IncomingCallScreen(ringing, "Acme Assurance", {}, {}) }

    private fun call(tab: CallTab, step: Int, slide: String) = OperatorUi(
        callId = "c", caller = "Nadine M.", seconds = 154, tab = tab, content = content, step = step, slideId = slide,
        received = mapOf("name" to "Nadine Mbarga"), suggested = mapOf("policy" to "AC-20931"),
        notes = "Rear bumper, no injuries.", noteSaved = true,
    )

    private fun operator(name: String, ui: OperatorUi, dark: Boolean = false) = shoot(name, dark) { OperatorScreen(ui, OperatorActions()) }

    @Test fun op_script() = operator("04-call-script", call(CallTab.SCRIPT, 1, "steps"))
    @Test fun op_script_dark() = operator("04-call-script-dark", call(CallTab.SCRIPT, 1, "steps"), dark = true)
    @Test fun op_slides() = operator("05-call-slides", call(CallTab.SLIDES, 1, "steps").copy(previewId = "claim"))
    @Test fun op_form() = operator("06-call-form", call(CallTab.FORM, 2, "claim"))
    @Test fun op_ended() = operator("07-call-ended", call(CallTab.FORM, 2, "claim").copy(ended = true, outcome = CallOutcome.CALL_BACK))

    private val edited = EditorUi(draft = content, published = content.copy(theme = PageTheme.SEA))

    @Test fun editor() = shoot("08-editor-page") { DeskPageEditorScreen(edited, "voi.ci/acme", EditorActions()) }
    @Test fun editor_slides() {
        shoot("09-editor-page-slides") { DeskPageEditorScreen(edited.copy(published = content, justPublished = true), "voi.ci/acme", EditorActions()) }
        composeRule.onNodeWithTag("desk-add-slide").performScrollTo()
        composeRule.waitForIdle()
        save("09-editor-page-slides")
    }
    @Test fun editor_slide() = shoot("10-editor-slide") { DeskSlideEditScreen(content.slides[1], content.theme, content.businessName, {}, {}, {}) }
    @Test fun editor_form() = shoot("11-editor-form") { DeskSlideEditScreen(content.slides[2], content.theme, content.businessName, {}, {}, {}) }
    @Test fun preview() = shoot("12-editor-preview") { DeskPreviewScreen(edited, 0, {}, {}) }

    private val officeHours = content.copy(hours = com.flagshipserver.app.core.voici.VoiciCallHours("1111100", "0800", "1700", "Africa/Douala"))

    private fun shootScrolled(name: String, to: String, ui: EditorUi) {
        shoot(name) { DeskPageEditorScreen(ui, "voi.ci/acme", EditorActions()) }
        composeRule.onNodeWithTag(to).performScrollTo()
        composeRule.waitForIdle()
        save(name)
    }

    @Test fun editor_hours() = shootScrolled("15-editor-hours", "desk-opens", EditorUi(draft = officeHours, published = officeHours))
    @Test fun editor_limits() = shootScrolled("16-editor-limits", "desk-sms-daily", EditorUi(draft = officeHours, published = content))
    @Test fun editor_only_content() = shoot("17-editor-role") {
        DeskPageEditorScreen(EditorUi(draft = content, published = content, access = PageAccess(settings = false)), "voi.ci/acme", EditorActions())
    }
    @Test fun editor_review() = shoot("18-editor-review") {
        DeskPageEditorScreen(EditorUi(draft = content, published = null, access = PageAccess(needsReview = true)), "voi.ci/acme", EditorActions())
    }
    @Test fun editor_problem() = content.copy(businessName = "").let { c ->
        shoot("19-editor-needs-name") { DeskPageEditorScreen(EditorUi(draft = c, published = content), "voi.ci/acme", EditorActions()) }
    }
    @Test fun editor_refused() = shoot("20-editor-refused") { DeskPageEditorScreen(EditorUi(failure = PageFailure.NOT_ALLOWED), "voi.ci/acme", EditorActions()) }

    @Test fun calls() = runBlocking { repo.calls() }.let { calls -> shoot("13-admin-calls") { DeskCallsScreen(calls, null, repo.now, {}, {}, {}) } }
    @Test fun timesheet() = runBlocking { repo.timesheet(day) }.let { shifts ->
        shoot("14-admin-hours") { DeskTimesheetScreen(shifts, day + 8 * 3600_000L, day + 17 * 3600_000L, repo.now, {}, {}) }
    }
}

/** A small old phone with large text. */
@Config(sdk = [33], qualifiers = "w360dp-h640dp-xhdpi")
class DeskScreenshotsSmallTest : DeskScreenshotsTest() {
    override val suffix = "-360x640-font130"
    override val fontScale = 1.3f
}

@Config(sdk = [33], qualifiers = "fr-rFR-w411dp-h891dp-xhdpi")
class DeskScreenshotsFrenchTest : DeskScreenshotsTest() {
    override val suffix = "-fr"
}
