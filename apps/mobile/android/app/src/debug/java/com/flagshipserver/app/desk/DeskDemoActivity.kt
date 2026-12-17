package com.flagshipserver.app.desk

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.activity.viewModels
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.lifecycle.ViewModel
import com.flagshipserver.app.ui.screens.desk.DeskCallsScreen
import com.flagshipserver.app.ui.screens.desk.DeskHomeActions
import com.flagshipserver.app.ui.screens.desk.DeskHomeScreen
import com.flagshipserver.app.ui.screens.desk.DeskPageEditorScreen
import com.flagshipserver.app.ui.screens.desk.DeskPreviewScreen
import com.flagshipserver.app.ui.screens.desk.DeskSlideEditScreen
import com.flagshipserver.app.ui.screens.desk.DeskTimesheetScreen
import com.flagshipserver.app.ui.screens.desk.EditorActions
import com.flagshipserver.app.ui.screens.desk.IncomingCallScreen
import com.flagshipserver.app.ui.screens.desk.OperatorActions
import com.flagshipserver.app.ui.screens.desk.OperatorScreen
import com.flagshipserver.app.ui.theme.FlagshipTheme
import kotlinx.coroutines.delay

class DeskDemoViewModels : ViewModel() {
    val repo = MockDeskRepository(now = System.currentTimeMillis())
    val home = DeskHomeViewModel(repo)
    val call = OperatorViewModel(repo, "demo", "Nadine M.")
    val editor = DeskEditorViewModel(repo) { "slide${System.nanoTime()}" }
}

private enum class Screen { HOME, INCOMING, CALL, CALLS, HOURS, PAGE, SLIDE, PREVIEW }

class DeskDemoActivity : ComponentActivity() {
    private val models: DeskDemoViewModels by viewModels()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent { FlagshipTheme { Box(Modifier.fillMaxSize()) { Demo(models) } } }
    }
}

@Composable
private fun Demo(models: DeskDemoViewModels) {
    var screen by remember { mutableStateOf(Screen.HOME) }
    BackHandler(screen != Screen.HOME) { screen = if (screen == Screen.SLIDE || screen == Screen.PREVIEW) Screen.PAGE else Screen.HOME }
    val home by models.home.ui.collectAsState()
    val call by models.call.ui.collectAsState()
    val editor by models.editor.ui.collectAsState()
    LaunchedEffect(Unit) { models.home.load(); models.call.load(); models.editor.load() }
    when (screen) {
        Screen.HOME -> {
            LaunchedEffect(home.clockedInSince) {
                if (home.clockedInSince != null) { delay(8_000); screen = Screen.INCOMING }
            }
            DeskHomeScreen(
                home,
                DeskHomeActions(
                    onClock = models.home::setClockedIn,
                    onCalls = { screen = Screen.CALLS },
                    onHours = { screen = Screen.HOURS },
                    onPage = { screen = Screen.PAGE },
                ),
            )
        }
        Screen.INCOMING -> IncomingCallScreen(
            IncomingCall("demo", "Nadine M.", 70, "After an accident", wantsVideo = true),
            home.org?.name.orEmpty(), { screen = Screen.CALL }, { screen = Screen.HOME },
        )
        Screen.CALL -> {
            LaunchedEffect(call.ended) {
                var seconds = call.seconds
                while (!call.ended) { delay(1_000); models.call.tick(++seconds) }
            }
            OperatorScreen(
                call,
                OperatorActions(
                    onTab = models.call::tab, onStep = models.call::goToStep, onPreview = models.call::preview,
                    onShow = models.call::show, onShowForm = models.call::showForm, onSuggest = models.call::suggest,
                    onNotes = models.call::notes, onMic = models.call::toggleMic, onCamera = models.call::toggleCamera,
                    onHangUp = models.call::hangUp, onOutcome = models.call::outcome, onCallBackDay = models.call::callBack,
                    onDone = { screen = Screen.HOME },
                ),
            )
        }
        Screen.CALLS -> {
            var rep by remember { mutableStateOf<String?>(null) }
            DeskCallsScreen(home.calls, rep, models.repo.now, { rep = it }, {}, { screen = Screen.HOME })
        }
        Screen.HOURS -> {
            var offset by remember { mutableIntStateOf(0) }
            val day = java.util.Calendar.getInstance().apply {
                timeInMillis = models.repo.now
                set(java.util.Calendar.HOUR_OF_DAY, 0); set(java.util.Calendar.MINUTE, 0)
                add(java.util.Calendar.DAY_OF_MONTH, offset)
            }.timeInMillis
            var shifts by remember { mutableStateOf(emptyList<Shift>()) }
            LaunchedEffect(day) { shifts = models.repo.timesheet(day) }
            DeskTimesheetScreen(shifts, day + 8 * 3_600_000L, day + 17 * 3_600_000L, models.repo.now, { offset += it }, { screen = Screen.HOME })
        }
        Screen.PAGE, Screen.SLIDE, Screen.PREVIEW -> Page(models, editor, screen) { screen = it }
    }
}

@Composable
private fun Page(models: DeskDemoViewModels, ui: EditorUi, screen: Screen, go: (Screen) -> Unit) {
    var open by remember { mutableStateOf<String?>(null) }
    var index by remember { mutableIntStateOf(0) }
    val draft = ui.draft ?: return
    val slide = draft.slides.firstOrNull { it.id == open }
    when {
        screen == Screen.SLIDE && slide != null -> DeskSlideEditScreen(
            slide, draft.theme, draft.businessName, models.editor::slide,
            { models.editor.remove(slide.id); go(Screen.PAGE) }, { go(Screen.PAGE) },
        )
        screen == Screen.PREVIEW -> DeskPreviewScreen(ui, index, { index = it }, { go(Screen.PAGE) })
        else -> DeskPageEditorScreen(
            ui, "voi.ci/acme",
            EditorActions(
                onBack = { go(Screen.HOME) }, onName = models.editor::businessName, onAbout = models.editor::about,
                onBlock = models.editor::block, onTheme = models.editor::theme,
                onOpenSlide = { open = it; go(Screen.SLIDE) },
                onAddSlide = { open = models.editor.addSlide(it); go(Screen.SLIDE) },
                onMove = models.editor::move, onPreview = { go(Screen.PREVIEW) }, onPublish = models.editor::publish,
            ),
        )
    }
}
