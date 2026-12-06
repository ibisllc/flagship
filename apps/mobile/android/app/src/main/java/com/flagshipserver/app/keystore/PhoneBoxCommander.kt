package com.flagshipserver.app.keystore

import com.flagshipserver.app.core.BoxCommander
import com.flagshipserver.app.core.LiveBoxCommandTransport
import com.flagshipserver.app.core.pq.AuthStateClient
import okhttp3.OkHttpClient

/**
 * The commander of this phone's own credential (Q01 P07, P32): the active profile's chain, signed with the credential's
 * seeds (one biometric prompt unless the session is open), its chain kept after a refresh. [client] is the app-wide
 * pinned client, so a rogue `.com` certificate cannot intercept an order to a box in flight.
 */
object PhoneBoxCommander {
    fun live(client: OkHttpClient, store: PhoneCredentialStore = PhoneCredentialStore.shared): BoxCommander = BoxCommander(
        session = { store.session() },
        signer = { reason -> store.signer(reason) },
        client = AuthStateClient(transport = AuthStateClient.okHttpTransport(client)),
        transport = LiveBoxCommandTransport(client),
        persist = { chain -> runCatching { store.saveChain(chain) } },
    )
}
