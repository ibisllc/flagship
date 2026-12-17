package com.flagshipserver.app.desk

import android.Manifest
import android.os.Bundle
import android.util.Log
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import com.flagshipserver.app.calls.CallMediaFactory
import com.flagshipserver.app.core.Endpoints
import com.flagshipserver.app.core.HexUtil
import com.flagshipserver.app.core.pq.PqHybrid
import com.flagshipserver.app.ui.screens.desk.DeskHomeActions
import com.flagshipserver.app.ui.screens.desk.DeskHomeScreen
import com.flagshipserver.app.ui.screens.desk.IncomingCallScreen
import com.flagshipserver.app.ui.screens.desk.OperatorActions
import com.flagshipserver.app.ui.screens.desk.OperatorScreen
import com.flagshipserver.app.ui.theme.FlagshipTheme
import com.google.crypto.tink.subtle.Ed25519Sign
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import okhttp3.OkHttpClient
import java.security.SecureRandom

/**
 * The desk screens against a real helpdesk Worker, for a test phone. The phone makes its keys on first launch and
 * logs their public halves, which an org admin puts in its desk record (no app screen for that yet):
 *
 *   adb shell am start -n com.flagshipserver.app/.desk.DeskLiveActivity --es account acme \
 *     --es org <32 hex> --es desk <16 hex> --es rep <32 hex> [--es origin https://voi.ci]
 */
class DeskLiveActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val prefs = EncryptedSharedPreferences.create(
            this, "flagship.desk", MasterKey.Builder(this).setKeyScheme(MasterKey.KeyScheme.AES256_GCM).build(),
            EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
            EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM,
        )
        fun seed(name: String): ByteArray = prefs.getString(name, null)?.let { HexUtil.decode(it) }
            ?: ByteArray(32).also { SecureRandom().nextBytes(it); prefs.edit().putString(name, HexUtil.encode(it)).commit() }
        val sign = seed("sign")
        val kem = seed("kem")
        Log.i("FlagshipDesk", "deskPub=" + HexUtil.encode(Ed25519Sign.KeyPair.newKeyPairFromSeed(sign).publicKey))
        Log.i("FlagshipDesk", "kemPub=" + HexUtil.encode(PqHybrid.hybridSealKeygen(kem).publicKey))
        val account = intent.getStringExtra("account")
        val org = intent.getStringExtra("org")
        val desk = intent.getStringExtra("desk")
        val rep = intent.getStringExtra("rep")
        if (account == null || org == null || desk == null || rep == null) return finish()
        val profile = DeskProfile(account, org, desk, rep, intent.getStringExtra("name") ?: rep.take(6), sign, kem)
        val origin = intent.getStringExtra("origin") ?: Endpoints.voiciOrigin
        val http = OkHttpClient()
        val api = DeskApi(http, origin, profile)
        val counter = object : DeskCounter {
            override fun next(): Long {
                val n = prefs.getLong("counter", 0) + 1
                prefs.edit().putLong("counter", n).commit()
                return n
            }
        }
        val repo = LiveDeskRepository(profile, api, counter, account, "voi.ci/$account", { DeskCall(profile, api, CallMediaFactory.make(this)) })
        val route = DeskPhoneRoute(applicationContext, http, profile)
        requestPermissions(arrayOf(Manifest.permission.RECORD_AUDIO), 1)
        val home = DeskHomeViewModel(repo)
        setContent {
            FlagshipTheme {
                Box(Modifier.fillMaxSize()) {
                    val scope = rememberCoroutineScope()
                    val ui by home.ui.collectAsState()
                    val incoming by repo.incoming.collectAsState()
                    val ended by repo.ended.collectAsState()
                    var call by remember { mutableStateOf<OperatorViewModel?>(null) }
                    LaunchedEffect(Unit) {
                        home.load()
                        while (true) {
                            if (repo.onShift) route.open() else route.close()
                            runCatching { repo.poll() }
                            delay(2_000)
                        }
                    }
                    LaunchedEffect(ended) { call?.takeIf { it.ui.value.callId == ended }?.hangUp() }
                    val open = call
                    val ringing = incoming
                    when {
                        open != null -> {
                            val state by open.ui.collectAsState()
                            LaunchedEffect(open) {
                                open.load()
                                var seconds = 0
                                while (!open.ui.value.ended) { delay(1_000); open.tick(++seconds) }
                            }
                            OperatorScreen(
                                state,
                                OperatorActions(
                                    onTab = open::tab, onStep = open::goToStep, onPreview = open::preview,
                                    onShow = open::show, onShowForm = open::showForm, onSuggest = open::suggest,
                                    onNotes = open::notes, onMic = { open.toggleMic(); repo.setMuted(!open.ui.value.micOn) },
                                    onCamera = {}, onHangUp = { scope.launch { repo.hangUp() }; open.hangUp() },
                                    onOutcome = open::outcome, onCallBackDay = open::callBack,
                                    onDone = { call = null; home.load() },
                                ),
                            )
                        }
                        ringing != null -> IncomingCallScreen(
                            ringing, account,
                            onAnswer = { scope.launch { if (repo.answer()) call = OperatorViewModel(repo, ringing.id, "") } },
                            onDecline = { scope.launch { runCatching { repo.decline() } } },
                        )
                        else -> DeskHomeScreen(ui, DeskHomeActions(onClock = home::setClockedIn, onCalls = {}, onHours = {}, onPage = {}))
                    }
                }
            }
        }
    }
}
