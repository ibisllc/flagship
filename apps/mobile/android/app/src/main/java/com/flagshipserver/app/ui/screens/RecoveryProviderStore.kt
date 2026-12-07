package com.flagshipserver.app.ui.screens

import android.content.Context

/** The passkey provider name reported during recovery setup. */
internal object RecoveryProviderStore {
    private const val FILE = "flagship.recovery"
    private const val KEY_PROVIDER = "passkeyProvider"

    private fun prefs(ctx: Context) = ctx.getSharedPreferences(FILE, Context.MODE_PRIVATE)

    fun read(ctx: Context): String? = runCatching { prefs(ctx).getString(KEY_PROVIDER, null) }.getOrNull()

    /** Set-up finished; [provider] is the passkey app's name or null. */
    fun write(ctx: Context, provider: String?) {
        runCatching {
            prefs(ctx).edit().apply {
                if (provider == null) remove(KEY_PROVIDER) else putString(KEY_PROVIDER, provider)
            }.apply()
        }
    }
}
