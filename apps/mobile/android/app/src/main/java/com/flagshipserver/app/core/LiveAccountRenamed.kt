// The live wiring of AccountRenamed.kt: the Keystore, AppState and `.com` over the app's pinned HTTP client.

package com.flagshipserver.app.core

import com.flagshipserver.app.keystore.Keystore
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.OkHttpClient
import okhttp3.Request

object LiveAccountRenamed {
    /** While true the "This account was removed" screen waits: the account may only have been renamed. */
    val checking = kotlinx.coroutines.flow.MutableStateFlow(false)

    private class Ops(private val app: AppState, private val sessions: com.flagshipserver.app.api.SessionStoring?) : AccountRenamed.Ops {
        override val dataApex: String get() = Endpoints.dataApex
        override fun serverRecords(): List<AccountRenamed.ServerRecords> = listOfNotNull(
            // The key pins: a re-homed box's request under its new name is judged against the same pin.
            object : AccountRenamed.ServerRecords {
                override fun domains() = ServerKeyPins.shared.domains()
                override fun carry(from: String, to: String) { ServerKeyPins.shared.carry(from, to) }
            },
            // A server this device stopped trusting stays untrusted under its new name.
            object : AccountRenamed.ServerRecords {
                override fun domains() = UntrustedServers.shared.all().toList()
                override fun carry(from: String, to: String) = UntrustedServers.shared.mark(to)
            },
            // This device's session with each box (`pod-<name>`) moves to the new name.
            sessions?.let { store ->
                object : AccountRenamed.ServerRecords {
                    override fun domains() = store.podTokenIds().filter { it.startsWith("pod-") }.map { it.removePrefix("pod-") }
                    override fun carry(from: String, to: String) {
                        val token = store.sessionToken(forPodId = "pod-$from") ?: return
                        if (store.sessionToken(forPodId = "pod-$to") == null) store.setSessionToken(token, forPodId = "pod-$to")
                        store.setSessionToken(null, forPodId = "pod-$from")
                    }
                }
            },
        )
        override fun moveProfile(old: String, new: String) {
            Keystore.moveProfile(old, new)
            Keystore.setActiveProfile(new)
        }
        override fun keptSeed(deviceId: String) = Keystore.storedAccountDeviceSeed(deviceId)
        override fun derivedSeed(old: String, deviceId: String): ByteArray? = runCatching {
            val umk = Keystore.currentUmkSeed()
            try { AccountMetadata.deriveAccountDeviceSeed(umk, old, deviceId) } finally { umk.fill(0) }
        }.getOrNull()
        override fun storeSeed(deviceId: String, seed: ByteArray) = Keystore.storeAccountDeviceSeed(deviceId, seed)
        override fun storeDeviceId(deviceId: String) = Keystore.storeAccountDeviceId(deviceId)
        override fun movePqState(old: String, new: String) {
            runCatching { com.flagshipserver.app.keystore.QuantumSafetyService.pqKeys?.moveAccount(old, new) }
            runCatching { com.flagshipserver.app.keystore.QuantumSafetyService.store?.moveAccount(old, new) }
        }
        override fun renamed(old: String, new: String) {
            val display = app.activeProfile?.accountDisplayName ?: new
            app.renameAccount(old, new, display)
            // The account key's (and an admin root's) binding names the account: sign it again for the new name now.
            com.flagshipserver.app.keystore.PqIdentityUpgrade.trigger()
        }
    }

    /** This phone renamed the account from Settings: its copy moves exactly as when another device renamed it. */
    fun adopt(old: String, new: String, deviceId: String, app: AppState, sessions: com.flagshipserver.app.api.SessionStoring?) =
        AccountRenamed.adopt(old, new, deviceId, Ops(app, sessions))

    /** For the account [old] that `.com` just called gone. True when the app now holds it under its new name. */
    suspend fun follow(old: String, app: AppState, http: OkHttpClient, sessions: com.flagshipserver.app.api.SessionStoring? = null): Boolean = withContext(Dispatchers.IO) {
        val deviceId = app.activeProfile?.deviceId?.takeIf { it.isNotEmpty() } ?: return@withContext false
        val seed = Keystore.storedAccountDeviceSeed(deviceId)
            ?: runCatching {
                val umk = Keystore.currentUmkSeed()
                try { AccountMetadata.deriveAccountDeviceSeed(umk, old, deviceId) } finally { umk.fill(0) }
            }.getOrNull()
            ?: return@withContext false
        try {
            AccountRenamed.follow(old, deviceId, seed, Ops(app, sessions)) { path, headers ->
                val req = Request.Builder().url("${Endpoints.controlBaseUrl.trimEnd('/')}$path").get()
                    .apply { headers.forEach { (k, v) -> header(k, v) } }.build()
                http.newCall(req).execute().use { it.code to (it.body?.string().orEmpty()) }
            }
        } finally {
            seed.fill(0)
        }
    }
}
