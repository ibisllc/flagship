// The app's wiring of the phone route (docs/architecture-v2/phone-route.md section 4): a
// foreground-only facility. Coming to the foreground, every device says hello to the phone holding
// the bare name; an admin device then makes the TLS key if there is none, orders a certificate only
// when one is due, and, while a valid one is held, opens the tunnel and claims (refused while
// another phone holds it: it waits as a standby). Leaving the foreground closes the tunnel and the
// relay makes the route vacant at once, unless a voi.ci call rings or runs here (callStarted): its
// media reaches the phone only through the bare name.

package com.flagshipserver.app.phoneroute

import android.content.Context
import com.flagshipserver.app.core.AccountReadTokens
import com.flagshipserver.app.core.AppState
import com.flagshipserver.app.core.Endpoints
import com.flagshipserver.app.keystore.Keystore
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.launch
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import okhttp3.OkHttpClient
import okhttp3.Request

object PhoneRouteController {
    @Volatile private var appState: AppState? = null
    @Volatile private var okHttp: OkHttpClient? = null
    @Volatile private var store: PhoneCertStore? = null
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var job: Job? = null
    @Volatile private var client: PhoneTunnelClient? = null
    @Volatile var endpoint: PhoneEndpoint? = null
        private set
    private val _state = MutableStateFlow<PhoneTunnelState?>(null)
    val state: StateFlow<PhoneTunnelState?> = _state
    private val _holderPresent = MutableStateFlow<Boolean?>(null)
    /** Whether a phone answered this device's hello on the last foreground (null: not asked yet). */
    val holderPresent: StateFlow<Boolean?> = _holderPresent

    /** Give the held route up so another admin phone can claim it (the trigger, an ask through `.com`, is a follow-up). */
    fun release(): Boolean = client?.release() == true

    /** The signed hello: `GET https://<account>.<apex>/` with the presence headers. True on a 2xx. */
    fun sayHello(http: OkHttpClient, account: String, apex: String, deviceKey: com.google.crypto.tink.subtle.Ed25519Sign, devicePub: String): Boolean {
        val host = PhoneRoute.hostname(account, apex)
        val at = System.currentTimeMillis()
        val sig = PhoneRoute.sign(PhoneRoute.canonicalPresence(account, devicePub, host, at), deviceKey)
        val quick = http.newBuilder().callTimeout(5, java.util.concurrent.TimeUnit.SECONDS).build()
        return runCatching {
            quick.newCall(
                Request.Builder().url("https://$host/").get()
                    .header("x-flagship-presence-device", devicePub)
                    .header("x-flagship-presence-at", at.toString())
                    .header("x-flagship-presence-sig", sig)
                    .build(),
            ).execute().use { it.isSuccessful }
        }.getOrDefault(false)
    }

    /** The route has its account and client (MainActivity, or a call push that woke the app: AppRuntime). */
    val installed: Boolean get() = appState != null

    fun install(context: Context, appState: AppState, okHttp: OkHttpClient) {
        this.appState = appState
        this.okHttp = okHttp
        store = PhoneCertStore(context.applicationContext.getSharedPreferences("flagship.phone-route", Context.MODE_PRIVATE))
    }

    private val lifecycle = PhoneRouteLifecycle()

    /** The account and device the route claims as (see PhoneRouteIdentity): the session's, else, during a call, the kept one. */
    private fun identity(app: AppState): PhoneRouteIdentity? = PhoneRouteIdentity.resolve(
        sessionAccount = app.currentUser.value,
        sessionDeviceId = app.activeProfile?.deviceId,
        callActive = lifecycle.calls > 0,
        keptAccount = runCatching { Keystore.activeProfile() }.getOrNull(),
        keptDeviceId = runCatching { Keystore.accountDeviceId() }.getOrNull(),
        hasKeptDeviceKey = { _, d -> runCatching { Keystore.keptAccountDeviceKey(d) != null }.getOrDefault(false) },
    )

    /**
     * A call answered with the locked call key can reach this device: either a session is open, or the device kept
     * what the route needs. False means the caller's media would have no path, so the call asks to unlock instead.
     */
    fun canRouteLockedCall(): Boolean {
        val app = appState ?: return false
        if (okHttp == null || store == null) return false
        return PhoneRouteIdentity.resolve(
            sessionAccount = app.currentUser.value,
            sessionDeviceId = app.activeProfile?.deviceId,
            callActive = true,
            keptAccount = runCatching { Keystore.activeProfile() }.getOrNull(),
            keptDeviceId = runCatching { Keystore.accountDeviceId() }.getOrNull(),
            hasKeptDeviceKey = { _, d -> runCatching { Keystore.keptAccountDeviceKey(d) != null }.getOrDefault(false) },
        ) != null && runCatching { Keystore.hasUmkSeed() }.getOrDefault(false)
    }

    @Synchronized
    fun appForeground() {
        lifecycle.enterForeground()
        open()
    }

    @Synchronized
    fun appBackground() {
        if (!lifecycle.enterBackground()) close()
    }

    /** A voi.ci call rings on this device: hold the bare name until it ends, foreground or not. Balanced by [callEnded]. */
    @Synchronized
    fun callStarted() {
        lifecycle.callStarted()
        open()
    }

    @Synchronized
    fun callEnded() {
        if (!lifecycle.callEnded()) close()
    }

    /** Waits until this device holds its bare name, or [ms] pass. True when it holds it. */
    suspend fun awaitHolding(ms: Long): Boolean {
        val until = System.currentTimeMillis() + ms
        while (System.currentTimeMillis() < until) {
            when (_state.value) {
                is PhoneTunnelState.Holding -> return true
                is PhoneTunnelState.Lost, is PhoneTunnelState.Closed -> synchronized(this) { close(); open() }
                else -> synchronized(this) { if (job?.isActive != true && client == null) open() }
            }
            // Nothing to wait for: no account here, or a device that holds no bare name.
            if (synchronized(this) { job?.isActive != true && client == null }) return false
            kotlinx.coroutines.delay(100)
        }
        return _state.value is PhoneTunnelState.Holding
    }

    @Synchronized
    private fun open() {
        if (job?.isActive == true || client != null) return
        val app = appState ?: return
        val http = okHttp ?: return
        val store = store ?: return
        val id = identity(app) ?: return
        val user = id.account
        val deviceId = id.deviceId
        val locked = app.currentUser.value.isNullOrEmpty()
        if (app.isDemoAccountNow() || !Keystore.hasUmkSeed()) return
        val admin = Keystore.hasAdminRoot()
        job = scope.launch {
            // The account device key kept on the device after the first unlock (as iOS does), never the UMK: a call
            // answered from the lock screen (the call key) must still claim the bare name, or its media has no path.
            val kept = runCatching {
                if (locked) Keystore.keptAccountDeviceKey(deviceId) else Keystore.sessionAccountDeviceKey(user, deviceId)
            }.getOrNull() ?: return@launch
            val deviceKey = kept.signer
            val devicePub = kept.pubHex
            val apex = Endpoints.dataApex
            // "I'm here" to the phone holding the bare name (every device of the account). A 2xx means a holder
            // exists: an admin phone's claim will then be refused and it waits as a standby; no answer: it claims.
            _holderPresent.value = sayHello(http, user, apex, deviceKey, devicePub)
            if (!admin) return@launch
            val key = PhoneTlsKey.loadOrCreate(user) ?: return@launch
            val certs = PhoneCertManager(store, ComPhoneCertIssuer(http, Endpoints.controlBaseUrl))
            certs.ensure(user, apex, key, deviceKey, devicePub)
            val chain = certs.current(user) ?: return@launch
            val hub = tunnelHub(http) ?: return@launch
            val (grants, devices) = beginGrants(http, user, devicePub)
            val ep = PhoneEndpoint(
                user, PhoneRoute.hostname(user, apex), devicePub,
                web = VoiciPhoneWebHandler,
                origins = if (Endpoints.voiciOrigin == "https://voi.ci") com.flagshipserver.app.core.voici.VoiciPhoneWeb.PHONE_WEB_ORIGINS
                else com.flagshipserver.app.core.voici.VoiciPhoneWeb.PHONE_WEB_ORIGINS_GYM,
            )
            ep.setAccountDevices(devices)
            val c = PhoneTunnelClient(
                okHttp = http,
                url = PhoneTunnelClient.phoneTunnelUrl(hub),
                account = user,
                apex = apex,
                deviceKey = deviceKey,
                deviceKeyPub = devicePub,
                tls = PhoneKeyManager.sslContext(key.privateKey, chain),
                endpoint = ep,
                grants = grants,
                onState = { _state.value = it },
            )
            synchronized(this@PhoneRouteController) {
                if (job?.isCancelled == true) return@launch
                endpoint = ep
                client = c
            }
            c.start()
        }
    }

    @Synchronized
    private fun close() {
        job?.cancel()
        job = null
        client?.stop()
        client = null
        endpoint = null
        _state.value = null
    }

    /**
     * This device's admin grants from `.com` (`/api/users/:u/device-grants`, read token), for the tunnel's `begin`.
     * Empty when they can't be read: a relay without the mesh doesn't need them, a mesh relay then refuses the claim.
     */
    private suspend fun beginGrants(http: OkHttpClient, account: String, devicePub: String): Pair<List<kotlinx.serialization.json.JsonObject>, Set<String>> = runCatching {
        val url = "${Endpoints.controlBaseUrl.trimEnd('/')}/api/users/${java.net.URLEncoder.encode(account.lowercase(), "UTF-8")}/device-grants"
        AccountReadTokens.authorize(account) { auth ->
            val req = Request.Builder().url(url).get().apply { auth.forEach { (k, v) -> header(k, v) } }.build()
            http.newCall(req).execute().use { res ->
                if (!res.isSuccessful) return@use Pair(emptyList<kotlinx.serialization.json.JsonObject>(), emptySet<String>())
                val body = Json.parseToJsonElement(res.body?.string().orEmpty())
                val now = System.currentTimeMillis()
                Pair(PhoneRoute.beginGrants(body, account, devicePub, now), PhoneRoute.accountDeviceKeys(body, account, now))
            }
        }
    }.getOrDefault(Pair(emptyList(), emptySet()))

    private fun tunnelHub(http: OkHttpClient): String? = runCatching {
        http.newCall(Request.Builder().url("${Endpoints.controlBaseUrl}/api/services/endpoints").get().build()).execute().use { res ->
            if (!res.isSuccessful) return null
            Json.parseToJsonElement(res.body?.string().orEmpty()).jsonObject["tunnelHub"]?.jsonPrimitive?.content
        }
    }.getOrNull()?.takeIf { it.startsWith("wss://") }
}

/** The phone endpoint's voi.ci operations, answered by the app's VoiciCenter (none yet: `live` is a 404). */
object VoiciPhoneWebHandler : PhoneWebHandler {
    override fun live() = com.flagshipserver.app.core.voici.VoiciCenter.shared?.phoneLive()
    override fun deliver(body: ByteArray, phoneRoutePub: String): Pair<Int, String> =
        com.flagshipserver.app.core.voici.VoiciCenter.shared?.phoneDeliver(body, phoneRoutePub)
            ?: (404 to """{"error":"not found","code":"not-found"}""")
    override fun phonePiece(sha256: String) = com.flagshipserver.app.core.voici.VoiciCenter.shared?.phonePiece(sha256)
}
