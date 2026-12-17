package com.flagshipserver.app.desk

import android.content.Context
import android.util.Log
import com.flagshipserver.app.calls.CallMediaFactory
import com.flagshipserver.app.core.Endpoints
import com.flagshipserver.app.core.LiveOrgHttp
import com.flagshipserver.app.core.OkHttpJsonTransport
import com.flagshipserver.app.phoneroute.PhoneTlsKey
import com.flagshipserver.app.push.PushTransport
import com.flagshipserver.app.push.PushTransportStore
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.tasks.await
import okhttp3.OkHttpClient

/**
 * This phone's desk, one per process: the screens, the shift service and a push wake all use the same queue, calls and
 * desk name. Null until an admin has added the phone.
 */
class DeskSession private constructor(private val context: Context, val store: DeskPhoneStore, val profile: DeskProfile) {
    private val http = OkHttpClient()
    private val api = DeskApi(http, Endpoints.voiciOrigin, profile)
    val route = DeskPhoneRoute(context, http, profile)
    val repo = LiveDeskRepository(
        profile, api, store, profile.account, "voi.ci/${profile.account}",
        { DeskCall(profile, api, CallMediaFactory.make(context)) },
        onShiftChange = ::shiftChanged,
        onRefusedAsDesk = { scope.launch { forgetIfRemoved() } },
    )
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)

    private val _erased = MutableStateFlow(false)
    /** This desk has been erased from the phone: the screens go back to joining. */
    val erased: StateFlow<Boolean> = _erased

    private val _onShift = MutableStateFlow(false)
    val onShift: StateFlow<Boolean> = _onShift

    init {
        store.onShiftSince?.let { repo.resume(it); _onShift.value = true }
    }

    /** Erases this desk if `.com` says the admin removed it; no answer changes nothing. */
    suspend fun forgetIfRemoved() {
        val removed = runCatching {
            DeskOrgClient(LiveOrgHttp(OkHttpJsonTransport(http))).status(profile.orgId, profile.desk, store::sign) == null
        }.getOrDefault(false)
        if (removed && !_erased.value) forget(context)
    }

    private fun shiftChanged(since: Long?) {
        store.onShiftSince = since
        _onShift.value = since != null
        if (since != null) {
            DeskShiftService.start(context)
            scope.launch { registerPush() }
        } else {
            DeskRinger.clear(context)
            route.close()
            DeskShiftService.stop(context)
        }
    }

    /** So the queue can wake this phone if the system stops the app. Without it the phone rings while the app runs. */
    private suspend fun registerPush() {
        runCatching {
            val transports = PushTransportStore.from(context)
            val (platform, token) = if (transports.transport == PushTransport.UNIFIEDPUSH) {
                "unifiedpush" to transports.unifiedPushToken
            } else {
                "fcm" to com.google.firebase.messaging.FirebaseMessaging.getInstance().token.await()
            }
            if (token.isNullOrEmpty() || transports.transport == PushTransport.NONE) return
            DeskOrgClient(LiveOrgHttp(OkHttpJsonTransport(http))).registerPush(profile.orgId, profile.desk, platform, token, store::sign)
        }.onFailure { Log.w("FlagshipDesk", "push registration failed: ${it.javaClass.simpleName}") }
    }

    companion object {
        @Volatile private var current: DeskSession? = null

        @Synchronized
        fun get(context: Context): DeskSession? {
            current?.let { return it }
            val store = DeskPhoneStore(context.applicationContext)
            val profile = store.profile ?: return null
            return DeskSession(context.applicationContext, store, profile).also { current = it }
        }

        /**
         * Erases this phone's desk: its keys, inbox key, certificate, TLS key and shift. Called when the admin has
         * removed the phone, and on every sign-out and account wipe. A phone added again is a new desk.
         */
        @Synchronized
        fun forget(context: Context) {
            val app = context.applicationContext
            val session = current
            current = null
            session?.let { s ->
                s._erased.value = true
                runCatching { s.repo.stop() }
                runCatching { s.route.close() }
                s._onShift.value = false
            }
            runCatching { DeskShiftService.stop(app) }
            runCatching { DeskRinger.clear(app) }
            runCatching { app.getSharedPreferences(DeskPhoneRoute.CERT_PREFS, Context.MODE_PRIVATE).edit().clear().commit() }
            runCatching {
                val store = DeskPhoneStore(app)
                store.deskIfAny?.let { PhoneTlsKey.delete("desk-$it") }
                store.forget()
            }
        }
    }
}
