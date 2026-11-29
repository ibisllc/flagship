// The server page's "Direct paths for strangers" (docs/overlay-network.md §10): the owner's opt-in
// for offering people outside the account a direct path, which shows them the server's network
// address. An admin device signs each change behind a fresh biometric after the warning; other
// devices see the state. Mirrors the webapp's views/overlay-stranger.js and iOS
// OverlayStrangerViewModel.swift.

package com.flagshipserver.app.viewmodels

import androidx.lifecycle.ViewModel
import com.flagshipserver.app.R
import com.flagshipserver.app.api.ScreensClient
import com.flagshipserver.app.api.ScreensError
import com.flagshipserver.app.api.boxError
import com.flagshipserver.app.core.FSStrings
import com.flagshipserver.app.core.overlay.OverlayStranger
import com.flagshipserver.app.keystore.BiometricAuthority
import com.flagshipserver.app.keystore.BiometricCancelled
import com.flagshipserver.app.keystore.Keystore
import com.google.crypto.tink.subtle.Ed25519Sign
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

class OverlayStrangerViewModel(
    serverDomain: String,
    private val box: ScreensClient,
    /** Only an admin device signs (AdminOrderGate); others see the state. */
    val canManage: Boolean,
    /** A fresh biometric for every change, then the admin root (the IRK on an account that pins none). */
    private val signer: suspend (reason: String) -> Ed25519Sign = { r ->
        BiometricAuthority.confirmNow(r)
        runCatching { Keystore.adminRootSeed() }.getOrNull()?.let { Ed25519Sign(it) } ?: Keystore.adminSigningKey(r)
    },
    private val now: () -> Long = { System.currentTimeMillis() },
) : ViewModel() {
    val serverDomain: String = serverDomain.lowercase()

    data class State(
        val supported: Boolean = true,
        val loaded: Boolean = false,
        val view: OverlayStranger.View? = null,
        val busy: Boolean = false,
        val error: String? = null,
        val notice: String? = null,
    )

    private val _state = MutableStateFlow(State())
    val state: StateFlow<State> = _state.asStateFlow()
    private fun update(f: (State) -> State) { _state.value = f(_state.value) }

    val isOn: Boolean get() = _state.value.view?.on == true

    suspend fun load() {
        try {
            val v = box.strangerDirect()
            update { it.copy(view = v, loaded = true) }
        } catch (e: kotlinx.coroutines.CancellationException) {
            throw e
        } catch (e: ScreensError.NotImplemented) {
            update { it.copy(supported = false) }
        } catch (e: ScreensError.Http) {
            update { if (e.status == 404) it.copy(supported = false) else it.copy(loaded = true) }
        } catch (_: Throwable) {
            update { it.copy(loaded = true) }
        }
    }

    /** Turn on or off: sign once behind the biometric, send to the box. */
    suspend fun set(enabled: Boolean): Boolean {
        if (!canManage || _state.value.busy) return false
        update { it.copy(busy = true, error = null, notice = null) }
        return try {
            val key = signer(FSStrings.get(if (enabled) R.string.ov_stranger_confirm_on_title else R.string.ov_stranger_confirm_off_title))
            val order = OverlayStranger.Order(serverDomain, enabled, now())
            val change = box.setStrangerDirect(OverlayStranger.SignedOrder(order, OverlayStranger.sign(order, key)))
            update {
                it.copy(
                    view = change.strangerDirect,
                    busy = false,
                    notice = FSStrings.get(if (change.strangerDirect.on) R.string.ov_stranger_on_notice else R.string.ov_stranger_off_notice),
                )
            }
            true
        } catch (e: kotlinx.coroutines.CancellationException) {
            update { it.copy(busy = false) }
            throw e
        } catch (t: Throwable) {
            val message = when (t) {
                is BiometricCancelled -> FSStrings.get(R.string.ov_stranger_not_changed)
                else -> t.boxError() ?: FSStrings.get(R.string.ov_stranger_failed)
            }
            update { it.copy(busy = false, error = message) }
            false
        }
    }
}
