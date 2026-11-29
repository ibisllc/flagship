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

    private class Ops(private val app: AppState) : AccountRenamed.Ops {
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
        override fun renamed(old: String, new: String) {
            val display = app.activeProfile?.accountDisplayName ?: new
            app.renameAccount(old, new, display)
        }
    }

    /** For the account [old] that `.com` just called gone. True when the app now holds it under its new name. */
    suspend fun follow(old: String, app: AppState, http: OkHttpClient): Boolean = withContext(Dispatchers.IO) {
        val deviceId = app.activeProfile?.deviceId?.takeIf { it.isNotEmpty() } ?: return@withContext false
        val seed = Keystore.storedAccountDeviceSeed(deviceId)
            ?: runCatching {
                val umk = Keystore.currentUmkSeed()
                try { AccountMetadata.deriveAccountDeviceSeed(umk, old, deviceId) } finally { umk.fill(0) }
            }.getOrNull()
            ?: return@withContext false
        try {
            AccountRenamed.follow(old, deviceId, seed, Ops(app)) { path, headers ->
                val req = Request.Builder().url("${Endpoints.controlBaseUrl.trimEnd('/')}$path").get()
                    .apply { headers.forEach { (k, v) -> header(k, v) } }.build()
                http.newCall(req).execute().use { it.code to (it.body?.string().orEmpty()) }
            }
        } finally {
            seed.fill(0)
        }
    }
}
