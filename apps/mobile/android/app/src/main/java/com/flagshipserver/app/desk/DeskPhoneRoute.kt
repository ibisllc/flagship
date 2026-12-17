package com.flagshipserver.app.desk

import android.content.Context
import com.flagshipserver.app.core.Endpoints
import com.flagshipserver.app.core.HexUtil
import com.flagshipserver.app.phoneroute.ComPhoneCertIssuer
import com.flagshipserver.app.phoneroute.PhoneCertManager
import com.flagshipserver.app.phoneroute.PhoneCertStore
import com.flagshipserver.app.phoneroute.PhoneEndpoint
import com.flagshipserver.app.phoneroute.PhoneKeyManager
import com.flagshipserver.app.phoneroute.PhoneRoute
import com.flagshipserver.app.phoneroute.PhoneTlsKey
import com.flagshipserver.app.phoneroute.PhoneTunnelClient
import com.flagshipserver.app.phoneroute.PhoneTunnelState
import com.google.crypto.tink.subtle.Ed25519Sign
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import okhttp3.OkHttpClient
import okhttp3.Request

/**
 * The desk phone's own name, `<desk>.desk.<org>.<apex>`: its certificate and tunnel, so a caller's media reaches this
 * phone and no server in between. Held while clocked in and the app is running; there is no background service yet.
 */
class DeskPhoneRoute(private val context: Context, private val http: OkHttpClient, private val profile: DeskProfile) {
    companion object {
        const val CERT_PREFS = "flagship.desk-route"
    }

    private var client: PhoneTunnelClient? = null
    private val _state = MutableStateFlow<PhoneTunnelState?>(null)
    val state: StateFlow<PhoneTunnelState?> = _state

    /** False when there is no certificate or relay to open with. A first certificate can take minutes. */
    suspend fun open(): Boolean = withContext(Dispatchers.IO) {
        if (client != null) return@withContext true
        val pair = Ed25519Sign.KeyPair.newKeyPairFromSeed(profile.signSeed)
        val signer = Ed25519Sign(profile.signSeed)
        val pub = HexUtil.encode(pair.publicKey)
        val apex = Endpoints.dataApex
        val key = PhoneTlsKey.loadOrCreate("desk-${profile.desk}") ?: return@withContext false
        val store = PhoneCertStore(context.getSharedPreferences(CERT_PREFS, Context.MODE_PRIVATE))
        val certs = PhoneCertManager(store, ComPhoneCertIssuer(http, Endpoints.controlBaseUrl))
        certs.ensure(profile.account, apex, key, signer, pub, desk = profile.desk)
        val chain = certs.current("desk-${profile.desk}") ?: return@withContext false
        val hub = hub() ?: return@withContext false
        val host = PhoneRoute.deskHostname(profile.desk, profile.account, apex)
        val c = PhoneTunnelClient(
            okHttp = http,
            url = PhoneTunnelClient.phoneTunnelUrl(hub),
            account = profile.account,
            apex = apex,
            deviceKey = signer,
            deviceKeyPub = pub,
            tls = PhoneKeyManager.sslContext(key.privateKey, chain),
            endpoint = PhoneEndpoint(profile.account, host, pub),
            onState = { _state.value = it },
            desk = profile.desk,
        )
        client = c
        c.start()
        true
    }

    fun close() {
        client?.stop()
        client = null
        _state.value = null
    }

    private fun hub(): String? = runCatching {
        http.newCall(Request.Builder().url("${Endpoints.controlBaseUrl}/api/services/endpoints").get().build()).execute().use { res ->
            if (!res.isSuccessful) return null
            Json.parseToJsonElement(res.body?.string().orEmpty()).jsonObject["tunnelHub"]?.jsonPrimitive?.content
        }
    }.getOrNull()?.takeIf { it.startsWith("wss://") }
}
