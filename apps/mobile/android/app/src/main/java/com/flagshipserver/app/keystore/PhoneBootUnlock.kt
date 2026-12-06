package com.flagshipserver.app.keystore

import android.content.Context
import com.flagshipserver.app.api.SecretMailboxClient
import com.flagshipserver.app.core.BootUnlockV3Flow
import com.flagshipserver.app.core.pq.AuthStateClient

/** What the leases this phone deposited were made for (the head and share generation), kept so it deposits again only when they move. */
class PrefsLeaseMarks(context: Context) : BootUnlockV3Flow.LeaseMarks {
    private val prefs = context.applicationContext.getSharedPreferences("flagship-lease-v4", Context.MODE_PRIVATE)

    override fun get(serverId: String): BootUnlockV3Flow.LeaseMark? {
        val v = prefs.getString(serverId, null)?.split(":") ?: return null
        if (v.size != 3) return null
        return BootUnlockV3Flow.LeaseMark(v[0].toLongOrNull() ?: return null, v[1].toLongOrNull() ?: return null, v[2].toLongOrNull() ?: return null)
    }

    override fun put(serverId: String, mark: BootUnlockV3Flow.LeaseMark) {
        prefs.edit().putString(serverId, "${mark.authVersion}:${mark.shareGen}:${mark.expiresAt}").apply()
    }
}

/** The start-up approval of this phone's own credential (Q01 P20): its chain, its signer, its unlock wrap, its lease marks. */
object PhoneBootUnlock {
    fun live(
        mailbox: SecretMailboxClient,
        context: Context,
        client: AuthStateClient = AuthStateClient(),
        store: PhoneCredentialStore = PhoneCredentialStore.shared,
    ): BootUnlockV3Flow = BootUnlockV3Flow(
        mailbox = mailbox,
        session = { store.session() },
        signer = { reason -> store.signer(reason) },
        unlockSeed = { reason -> store.kemUnlockSeed(reason) },
        client = client,
        persist = { chain -> runCatching { store.saveChain(chain) } },
        marks = PrefsLeaseMarks(context),
        isOpen = { store.isOpen() },
    )
}
