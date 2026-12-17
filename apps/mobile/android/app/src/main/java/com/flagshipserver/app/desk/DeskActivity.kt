package com.flagshipserver.app.desk

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.SideEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.core.content.ContextCompat
import com.flagshipserver.app.core.LiveOrgHttp
import com.flagshipserver.app.core.OkHttpJsonTransport
import com.flagshipserver.app.ui.screens.QRScanner
import com.flagshipserver.app.ui.screens.desk.DeskCallsScreen
import com.flagshipserver.app.ui.screens.desk.DeskHomeActions
import com.flagshipserver.app.ui.screens.desk.DeskHomeScreen
import com.flagshipserver.app.ui.screens.desk.DeskJoinScreen
import com.flagshipserver.app.ui.screens.desk.DeskTimesheetScreen
import com.flagshipserver.app.ui.screens.desk.IncomingCallScreen
import com.flagshipserver.app.ui.screens.desk.OperatorActions
import com.flagshipserver.app.ui.screens.desk.OperatorScreen
import com.flagshipserver.app.ui.theme.FlagshipTheme
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.launch
import java.util.Calendar

/**
 * The rep's side: Settings → Start work, and what a ringing desk opens (over the lock screen while it rings or a call
 * is up, never otherwise). Joining the helpdesk happens here the first time.
 */
class DeskActivity : ComponentActivity() {
    private val wantsAnswer = MutableStateFlow(false)
    private val invite = MutableStateFlow<String?>(null)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        read(intent)
        val join = DeskJoinViewModel(DeskPhoneStore(applicationContext), DeskOrgClient(LiveOrgHttp(OkHttpJsonTransport())))
        setContent {
            FlagshipTheme {
                Box(Modifier.fillMaxSize()) {
                    val added by join.added.collectAsState()
                    val session = if (added) remember { DeskSession.get(this@DeskActivity) } else null
                    if (session == null) Join(join) else Desk(session, onErased = join::startOver)
                }
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        read(intent)
    }

    private fun read(intent: Intent?) {
        if (intent?.action == ACTION_ANSWER) wantsAnswer.value = true
        intent?.getStringExtra(EXTRA_INVITE)?.let { invite.value = it }
    }

    @Composable
    private fun Join(model: DeskJoinViewModel) {
        val ui by model.ui.collectAsState()
        val scanned by invite.collectAsState()
        LaunchedEffect(scanned) {
            scanned?.let { model.scan(it); invite.value = null }
        }
        var camera by remember { mutableStateOf(granted(Manifest.permission.CAMERA)) }
        val ask = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { camera = it }
        LaunchedEffect(ui.account == null) { if (ui.account == null && invite.value == null && !camera) ask.launch(Manifest.permission.CAMERA) }
        LaunchedEffect(ui.code) {
            while (ui.code != null) {
                model.check()
                delay(3_000)
            }
        }
        DeskJoinScreen(ui, scanner = { if (camera) QRScanner(model::scan) }, onSend = model::send, onStartOver = model::startOver, onBack = ::finish)
    }

    @Composable
    private fun Desk(session: DeskSession, onErased: () -> Unit) {
        val erased by session.erased.collectAsState()
        LaunchedEffect(erased) { if (erased) onErased() }
        // Removed while off shift: nothing else would tell this phone.
        LaunchedEffect(session) { session.forgetIfRemoved() }
        val repo = session.repo
        val scope = rememberCoroutineScope()
        val home = remember { DeskHomeViewModel(repo) }
        val ui by home.ui.collectAsState()
        val incoming by repo.incoming.collectAsState()
        val ended by repo.ended.collectAsState()
        val onShift by session.onShift.collectAsState()
        val answer by wantsAnswer.collectAsState()
        var call by remember { mutableStateOf<OperatorViewModel?>(null) }
        var page by remember { mutableStateOf<String?>(null) }
        var rep by remember { mutableStateOf<String?>(null) }
        var day by remember { mutableStateOf(0) }
        val start = rememberLauncherForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) { home.setClockedIn(true) }

        SideEffect {
            val over = incoming != null || call != null
            if (Build.VERSION.SDK_INT >= 27) {
                setShowWhenLocked(over)
                setTurnScreenOn(over)
            }
        }
        LaunchedEffect(onShift) {
            if (onShift) DeskShiftService.start(this@DeskActivity)
            home.load()
            // The service polls; the screen only re-reads what it found.
            while (onShift) {
                delay(2_000)
                home.load()
            }
        }
        val pickUp: (IncomingCall) -> Unit = { ringing ->
            scope.launch {
                DeskRinger.clear(this@DeskActivity)
                if (repo.answer()) {
                    DeskShiftService.start(this@DeskActivity, DeskShiftService.ACTION_IN_CALL)
                    call = OperatorViewModel(repo, ringing.id, "")
                }
            }
        }
        LaunchedEffect(answer, incoming?.id) {
            val ringing = incoming
            if (answer && ringing != null) {
                wantsAnswer.value = false
                pickUp(ringing)
            }
        }
        // Opened again during a call (the screen was closed, the service kept it up).
        LaunchedEffect(Unit) { repo.liveCallId?.let { call = OperatorViewModel(repo, it, "") } }
        LaunchedEffect(ended) { call?.takeIf { it.ui.value.callId == ended }?.hangUp() }

        val open = call
        val ringing = incoming
        when {
            open != null -> {
                val state by open.ui.collectAsState()
                LaunchedEffect(open) {
                    open.load()
                    var seconds = 0
                    while (!open.ui.value.ended) {
                        delay(1_000)
                        open.tick(++seconds)
                    }
                }
                BackHandler { moveTaskToBack(true) }
                OperatorScreen(
                    state,
                    OperatorActions(
                        onTab = open::tab, onStep = open::goToStep, onPreview = open::preview, onShow = open::show,
                        onShowForm = open::showForm, onSuggest = open::suggest, onNotes = open::notes,
                        onMic = { open.toggleMic(); repo.setMuted(!open.ui.value.micOn) }, onCamera = {},
                        onHangUp = { scope.launch { repo.hangUp() }; open.hangUp() },
                        onOutcome = open::outcome,
                        onDone = { call = null; home.load() },
                    ),
                )
            }
            ringing != null -> IncomingCallScreen(
                ringing, session.profile.account,
                onAnswer = { if (granted(Manifest.permission.RECORD_AUDIO)) pickUp(ringing) else start.launch(PERMISSIONS) },
                onDecline = { scope.launch { DeskRinger.clear(this@DeskActivity); runCatching { repo.decline() } } },
            )
            page == "calls" -> {
                BackHandler { page = null }
                DeskCallsScreen(ui.calls, rep, System.currentTimeMillis(), { rep = it }, { page = null })
            }
            page == "hours" -> {
                BackHandler { page = null }
                val from = Calendar.getInstance().apply {
                    set(Calendar.HOUR_OF_DAY, 0); set(Calendar.MINUTE, 0); set(Calendar.SECOND, 0); set(Calendar.MILLISECOND, 0)
                    add(Calendar.DAY_OF_MONTH, day)
                }.timeInMillis
                val to = from + 24 * 3_600_000L
                DeskTimesheetScreen(ui.shifts.filter { it.startedAt in from until to }, from, to, System.currentTimeMillis(), { day = minOf(0, day + it) }, { page = null })
            }
            else -> DeskHomeScreen(
                ui,
                DeskHomeActions(
                    onClock = { on -> if (on) start.launch(PERMISSIONS) else home.setClockedIn(false) },
                    onCalls = { page = "calls" }, onHours = { page = "hours" }, showPage = false,
                ),
            )
        }
    }

    private fun granted(permission: String) = ContextCompat.checkSelfPermission(this, permission) == PackageManager.PERMISSION_GRANTED

    companion object {
        private const val EXTRA_INVITE = "invite"

        /** Opens the join screen for the helpdesk a scanned `/desk-join` link names. */
        fun join(context: android.content.Context, link: String) {
            context.startActivity(Intent(context, DeskActivity::class.java).putExtra(EXTRA_INVITE, link))
        }

        const val ACTION_SHOW = "com.flagshipserver.app.desk.SHOW"
        const val ACTION_ANSWER = "com.flagshipserver.app.desk.ANSWER"
        private val PERMISSIONS =
            if (Build.VERSION.SDK_INT >= 33) arrayOf(Manifest.permission.RECORD_AUDIO, Manifest.permission.POST_NOTIFICATIONS)
            else arrayOf(Manifest.permission.RECORD_AUDIO)
    }
}
