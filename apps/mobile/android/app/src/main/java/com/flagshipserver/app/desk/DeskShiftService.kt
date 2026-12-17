package com.flagshipserver.app.desk

import android.Manifest
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import androidx.core.app.ServiceCompat
import androidx.core.content.ContextCompat
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch

/**
 * Runs while this phone is on shift: holds the desk's name open so a caller can reach it, asks the queue every two
 * seconds, and rings. The system restarts it if it stops the app; a `desk-ring` push restarts it too.
 */
class DeskShiftService : Service() {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private var loop: Job? = null

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val session = DeskSession.get(this)
        val org = session?.profile?.account.orEmpty()
        // Every start of a foreground service must post its notification, even one that stops at once.
        foreground(org, withMic = false)
        if (session == null || !session.onShift.value) {
            stopSelf()
            return START_NOT_STICKY
        }
        if (intent?.action == ACTION_DECLINE) {
            DeskRinger.clear(this)
            scope.launch { runCatching { session.repo.decline() } }
        }
        if (intent?.action == ACTION_IN_CALL) foreground(org, withMic = true)
        if (loop?.isActive != true) {
            scope.launch {
                var ringing: String? = null
                session.repo.incoming.collect { call ->
                    if (call?.id == ringing) return@collect
                    ringing = call?.id
                    if (call == null) DeskRinger.clear(this@DeskShiftService) else DeskRinger.ring(this@DeskShiftService, org)
                }
            }
            // A first certificate can take minutes: opening the name never holds up the queue.
            scope.launch { while (isActive) { runCatching { session.route.open() }; delay(ROUTE_RETRY_MS) } }
            loop = scope.launch {
                while (isActive) {
                    runCatching { session.repo.poll() }
                    delay(POLL_MS)
                }
            }
        }
        return START_STICKY
    }

    /** The microphone type only once a call is up: Android refuses it to a service started in the background. */
    private fun foreground(org: String, withMic: Boolean) {
        var types = 0
        if (Build.VERSION.SDK_INT >= 30) {
            types = ServiceInfo.FOREGROUND_SERVICE_TYPE_PHONE_CALL
            if (withMic && ContextCompat.checkSelfPermission(this, Manifest.permission.RECORD_AUDIO) == PackageManager.PERMISSION_GRANTED) {
                types = types or ServiceInfo.FOREGROUND_SERVICE_TYPE_MICROPHONE
            }
        }
        runCatching { ServiceCompat.startForeground(this, DeskRinger.SHIFT_NOTIF_ID, DeskRinger.onShift(this, org), types) }
            .onFailure { stopSelf() }
    }

    override fun onDestroy() {
        scope.cancel()
        DeskRinger.clear(this)
        super.onDestroy()
    }

    companion object {
        const val ACTION_DECLINE = "com.flagshipserver.app.desk.DECLINE"
        const val ACTION_IN_CALL = "com.flagshipserver.app.desk.IN_CALL"
        const val PUSH_CATEGORY = "desk-ring"
        private const val POLL_MS = 2_000L
        private const val ROUTE_RETRY_MS = 15_000L

        fun start(context: Context, action: String? = null) {
            runCatching { ContextCompat.startForegroundService(context, Intent(context, DeskShiftService::class.java).setAction(action)) }
        }

        fun stop(context: Context) {
            context.stopService(Intent(context, DeskShiftService::class.java))
        }

        /** A `desk-ring` push: nothing in it to trust, so just make sure the queue is being asked. */
        fun onPush(context: Context) {
            if (DeskSession.get(context)?.onShift?.value == true) start(context)
        }
    }
}
