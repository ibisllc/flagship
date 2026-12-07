// Pairs this phone's push token (FCM, or a UnifiedPush endpoint; see
// PushTransport.kt) with the user's IRK + a per-device X-Wing push key
// and POSTs the result to .com so the Worker has somewhere to relay
// encrypted push payloads.
//
// MIRRORS: apps/mobile/ios/Sources/FlagshipUI/Push/PushRegistrar.swift
// Canonical-bytes layout is identical to the verifier in
// packages/protocol/src/push.ts ("flagship/push-token-register/v2|...")
// so the Worker's verifyPushTokenRegister accepts both clients.

package com.flagshipserver.app.push

import com.flagshipserver.app.core.FSStrings
import com.flagshipserver.app.core.pq.PushSeal
import com.flagshipserver.app.R
import com.flagshipserver.app.api.FlagshipServerClient
import com.flagshipserver.app.api.PushTokenRegisterRequest
import com.flagshipserver.app.api.PushTokenRevokeRequest
import com.flagshipserver.app.core.AppState
import com.flagshipserver.app.core.HexUtil
import com.flagshipserver.app.core.PushTokenRegister
import com.flagshipserver.app.core.PushTokenRevoke
import com.flagshipserver.app.core.pq.AuthStateClient
import com.flagshipserver.app.core.pq.CredentialDirectory
import com.flagshipserver.app.keystore.Keystore
import com.flagshipserver.app.keystore.PhoneCredentialStore
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.tasks.await

class PushRegistrar(
    private val appState: AppState,
    private val client: FlagshipServerClient,
    private val scope: CoroutineScope = CoroutineScope(SupervisorJob() + Dispatchers.IO),
    /** Settings → Push notifications. Off: token rotations are ignored, so
     *  .com never learns a token for this device. */
    private val isEnabled: () -> Boolean = { true },
    private val fetchToken: suspend () -> String? = {
        com.google.firebase.messaging.FirebaseMessaging.getInstance().token.await()
    },
    private val deleteToken: suspend () -> Unit = {
        com.google.firebase.messaging.FirebaseMessaging.getInstance().deleteToken().await()
    },
    /** This phone's transport and UnifiedPush state; null keeps the FCM-only behaviour. */
    private val transports: PushTransportStore? = null,
    /** Ask the UnifiedPush distributor for an endpoint (answered via [syncUnifiedPush]). */
    private val requestUnifiedPushEndpoint: suspend () -> Unit = {},
    /** Drop this phone's UnifiedPush registration with its distributor. */
    private val dropUnifiedPush: () -> Unit = {},
    private val authStateClient: AuthStateClient = AuthStateClient(),
) {
    private val _lastRegisteredTokenId = MutableStateFlow<String?>(Keystore.pushTokenId())
    val lastRegisteredTokenId: StateFlow<String?> = _lastRegisteredTokenId.asStateFlow()

    private val _lastError = MutableStateFlow<Throwable?>(null)
    val lastError: StateFlow<Throwable?> = _lastError.asStateFlow()

    /** Called from FlagshipFcmService.onNewToken. The actual network
     *  call happens on the IO dispatcher; failures are swallowed and
     *  reported via lastError so the OS callback never blocks. */
    fun onNewToken(fcmToken: String?): Job = scope.launch {
        if (!isEnabled()) return@launch
        if (transport() != PushTransport.FCM) return@launch
        register("fcm", fcmToken)
    }

    private fun transport(): PushTransport = transports?.transport ?: PushTransport.FCM

    /** Settings → Push notifications turned on (or the transport changed):
     *  register this device's current token. For UnifiedPush that is the
     *  endpoint held, after asking the distributor for a fresh one. False
     *  when nothing was registered. */
    suspend fun registerCurrentToken(): Boolean = when (transport()) {
        PushTransport.FCM -> register("fcm", runCatching { fetchToken() }.getOrNull())
        PushTransport.UNIFIEDPUSH -> {
            runCatching { requestUnifiedPushEndpoint() }
            val token = transports?.unifiedPushToken
            if (token != null && transports.lastRegistered == "unifiedpush|$token" && Keystore.isPushSealRegistered()) {
                true
            } else {
                register("unifiedpush", token)
            }
        }
        PushTransport.NONE -> false
    }

    fun registerCurrentTokenAsync(): Job = scope.launch {
        if (isEnabled()) registerCurrentToken()
    }

    /** A UnifiedPush endpoint arrived (or the app started): register it unless `.com` already has it. */
    fun syncUnifiedPush(): Job = scope.launch {
        if (!isEnabled() || transport() != PushTransport.UNIFIEDPUSH) return@launch
        val token = transports?.unifiedPushToken ?: return@launch
        if (transports.lastRegistered == "unifiedpush|$token" && Keystore.isPushSealRegistered()) return@launch
        register("unifiedpush", token)
    }

    /** Q01 P15: a profile with its own credential registers by `com.push-token`; nothing then needs the IRK. */
    private fun credentialStore(profile: String?): PhoneCredentialStore? = PhoneCredentialStore.shared.forProfile(profile).takeIf { runCatching { it.hasCredential() }.getOrDefault(false) }

    private suspend fun registerByCredential(store: PhoneCredentialStore, profile: String?, platform: String, token: String): Boolean {
        return try {
            val session = requireNotNull(store.session()) { "no credential session" }
            val pushPub = PushSeal.publicKey(Keystore.loadOrCreatePushSealSeed(profile))
            val reason = FSStrings.get(R.string.register_push_token_with_flagship)
            val tokenId = CredentialDirectory(session, authStateClient, { store.signer(reason) })
                .setPushToken("register", platform, token, HexUtil.encode(pushPub))
            if (Keystore.currentProfileSlot != profile) return false
            store.pushRegistration = "$platform|$token"
            Keystore.setPushTokenId(tokenId, sealed = true, profile = profile)
            transports?.lastRegistered = "$platform|$token"
            _lastRegisteredTokenId.value = tokenId
            _lastError.value = null
            true
        } catch (e: kotlinx.coroutines.CancellationException) {
            throw e
        } catch (t: Throwable) {
            if (Keystore.currentProfileSlot == profile) _lastError.value = t
            false
        }
    }

    private suspend fun register(platform: String, token: String?): Boolean {
        if (token.isNullOrEmpty()) return false  // OS revoked — leave the prior tokenId
        val profile = Keystore.currentProfileSlot
        credentialStore(profile)?.let { return registerByCredential(it, profile, platform, token) }
        val username = appState.currentUser.value
        if (username.isNullOrEmpty()) return false  // pre-pairing
        val deviceId = appState.activeProfile?.deviceId?.takeIf { it.isNotEmpty() } ?: return false
        return try {
            if (Keystore.currentProfileSlot != profile) return false
            val irk = Keystore.deriveIRK(reason = FSStrings.get(R.string.register_push_token_with_flagship))
            if (Keystore.currentProfileSlot != profile) return false
            val pushPub = PushSeal.publicKey(Keystore.loadOrCreatePushSealSeed(profile))
            val pushPubHex = HexUtil.encode(pushPub)
            val issuedAt = System.currentTimeMillis()
            val canonical = PushTokenRegister.canonicalBytes(
                username = username,
                deviceId = deviceId,
                platform = platform,
                providerToken = token,
                pushX25519PubHex = pushPubHex,
                issuedAt = issuedAt,
            )
            val signature = HexUtil.encode(irk.sign(canonical))
            val req = PushTokenRegisterRequest(
                request = PushTokenRegisterRequest.Inner(
                    username = username,
                    deviceId = deviceId,
                    platform = platform,
                    providerToken = token,
                    pushX25519Pub = pushPubHex,
                    issuedAt = issuedAt,
                ),
                signature = signature,
            )
            val resp = client.registerPushToken(req)
            if (Keystore.currentProfileSlot != profile) return false
            Keystore.setPushTokenId(resp.tokenId, sealed = true, profile = profile)
            transports?.lastRegistered = "$platform|$token"
            _lastRegisteredTokenId.value = resp.tokenId
            _lastError.value = null
            true
        } catch (e: kotlinx.coroutines.CancellationException) {
            throw e
        } catch (t: Throwable) {
            if (Keystore.currentProfileSlot == profile) _lastError.value = t
            false
        }
    }

    /** Settings → Push notifications turned off: delete this device's FCM
     *  token with Google, so nothing can be delivered even while the .com
     *  registration lingers. [registerCurrentToken] fetches a fresh one. */
    suspend fun deleteProviderToken() {
        dropUnifiedPush()
        transports?.unifiedPushToken = null
        if (transport() == PushTransport.FCM) deleteToken() else runCatching { deleteToken() }
    }

    /** Drop the last-registered push token on .com + wipe the persisted
     *  tokenId. By default tolerates network failure (sign-out shouldn't
     *  depend on the device being online); Settings → Push notifications
     *  passes `forgetOnFailure = false` so a failed revoke keeps the tokenId
     *  and is retried. True when no registration remains. */
    suspend fun revoke(forgetOnFailure: Boolean = true): Boolean {
        val profile = Keystore.currentProfileSlot
        val store = credentialStore(profile)
        val registered = store?.pushRegistration
        if (store != null && registered != null) {
            val (platform, token) = registered.substringBefore('|') to registered.substringAfter('|')
            try {
                val session = requireNotNull(store.session()) { "no credential session" }
                val reason = FSStrings.get(R.string.revoke_push_token_from_flagship)
                CredentialDirectory(session, authStateClient, { store.signer(reason) }).setPushToken("revoke", platform, token, null)
            } catch (e: kotlinx.coroutines.CancellationException) {
                throw e
            } catch (t: Throwable) {
                if (Keystore.currentProfileSlot == profile) _lastError.value = t
                if (!forgetOnFailure) return false
            }
            if (Keystore.currentProfileSlot != profile) return false
            store.pushRegistration = null
            Keystore.setPushTokenId(null, profile = profile)
            transports?.lastRegistered = null
            _lastRegisteredTokenId.value = null
            return true
        }
        val tokenId = Keystore.pushTokenId(profile) ?: return true
        try {
            // Revoke is now IRK-signed (SEC): .com verifies the envelope
            // against the token owner's registered IRK before deleting the
            // tether. Sign behind the biometric, exactly like register.
            val irk = Keystore.deriveIRK(reason = FSStrings.get(R.string.revoke_push_token_from_flagship))
            if (Keystore.currentProfileSlot != profile) return false
            val issuedAt = System.currentTimeMillis()
            val canonical = PushTokenRevoke.canonicalBytes(tokenId = tokenId, issuedAt = issuedAt)
            val signature = HexUtil.encode(irk.sign(canonical))
            client.revokePushToken(
                PushTokenRevokeRequest(
                    request = PushTokenRevokeRequest.Inner(tokenId = tokenId, issuedAt = issuedAt),
                    signature = signature,
                ),
            )
        } catch (e: kotlinx.coroutines.CancellationException) {
            throw e
        } catch (t: Throwable) {
            if (Keystore.currentProfileSlot == profile) _lastError.value = t
            if (!forgetOnFailure) return false
        }
        if (Keystore.currentProfileSlot != profile) return false
        Keystore.setPushTokenId(null, profile = profile)
        transports?.lastRegistered = null
        _lastRegisteredTokenId.value = null
        return true
    }
}
