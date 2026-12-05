package com.flagshipserver.app.viewmodels

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.flagshipserver.app.R
import com.flagshipserver.app.core.Endpoints
import com.flagshipserver.app.core.FSStrings
import com.flagshipserver.app.core.pq.AuthStateClient
import com.flagshipserver.app.core.pq.CredentialChainRecord
import com.flagshipserver.app.core.pq.CredentialSession
import com.flagshipserver.app.core.pq.CredentialSessionException
import com.flagshipserver.app.core.pq.CredentialSigner
import com.flagshipserver.app.core.pq.EnrolApproveV3
import com.flagshipserver.app.core.pq.EnrolmentV3
import com.flagshipserver.app.core.pq.LiveQrRelayV3
import com.flagshipserver.app.core.pq.QrPipeV3
import com.flagshipserver.app.core.pq.QrRelayV3Opener
import com.flagshipserver.app.keystore.PhoneCredentialStore
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/** Anti-double-tap window (ms) before Approve un-gates (parity with iOS). */
const val SAS_CONFIRM_GATE_MS: Long = 600

sealed interface AddDevicePhase {
    data object Preparing : AddDevicePhase

    /** The code is showing; waiting for the new device to scan it and ask. */
    data class WaitingForDevice(val qrUrl: String) : AddDevicePhase

    /** The request and the code for the admin to check. [gateExpired] turns true after a short pause. */
    data class Review(val request: EnrolApproveV3.Request, val gateExpired: Boolean) : AddDevicePhase

    data object Approving : AddDevicePhase
    data class Added(val name: String) : AddDevicePhase
    data class Failed(val message: String) : AddDevicePhase
    data class Invalidated(val message: String) : AddDevicePhase

    /** This phone cannot add devices (no admin credential). */
    data class Unavailable(val message: String) : AddDevicePhase
}

/**
 * Add a device from this admin phone (Q01 P08; pq-suites.md §34.4). This phone is the displayer D: it shows a QR pipe
 * v3 code, the new device scans it and both screens show the same six digits. The new device sends its credential's
 * public record, the permissions it asks for and its name; this phone challenges it, checks its proof and shows the
 * admin the request (name, kind, key fingerprint, custody, a plain line and a switch per permission) beside the code.
 * A new phone is a member phone unless the admin turns on "Make this an admin phone" (orchestrator decision 2026-12-05:
 * least privilege). Only when the admin confirms that the codes match and approves does this phone, holding a fresh
 * receipt for its head, sign a `change` adding the credential with the permissions kept, publish it, and seal exactly the
 * secrets §34.5 allows (the UMK and SRK only to an admin phone). Port of iOS `AddDeviceViewModel.swift`.
 */
class AddDeviceViewModel(
    private val open: QrRelayV3Opener = LIVE_OPENER,
    private val client: AuthStateClient = AuthStateClient(),
    private val session: () -> CredentialSession? = { PhoneCredentialStore.shared.session() },
    private val signer: suspend () -> CredentialSigner = { PhoneCredentialStore.shared.signer(FSStrings.get(R.string.approve_the_new_device)) },
    private val secretsFor: suspend (CredentialSession, String, List<String>) -> Map<String, ByteArray> = { s, k, p -> secretsOnThisPhone(s, k, p) },
    private val persist: (CredentialChainRecord) -> Unit = { PhoneCredentialStore.shared.saveChain(it) },
    private val confirmGateMs: Long = SAS_CONFIRM_GATE_MS,
    private val now: () -> Long = QrPipeV3::nowMs,
) : ViewModel() {
    private val _phase = MutableStateFlow<AddDevicePhase>(AddDevicePhase.Preparing)
    val phase: StateFlow<AddDevicePhase> = _phase.asStateFlow()

    /** The member-level permissions the admin keeps switched on. */
    private val _kept = MutableStateFlow<Set<String>>(emptySet())
    val kept: StateFlow<Set<String>> = _kept.asStateFlow()

    /** "Make this an admin phone": adds the admin-level permissions the request named. Off by default. */
    private val _makeAdmin = MutableStateFlow(false)
    val makeAdmin: StateFlow<Boolean> = _makeAdmin.asStateFlow()

    /** "The other screen shows the same code". */
    private val _codesMatch = MutableStateFlow(false)
    val codesMatch: StateFlow<Boolean> = _codesMatch.asStateFlow()

    private var decision: CompletableDeferred<List<String>?>? = null
    private var running: Job? = null
    private var lastRequest: EnrolApproveV3.Request? = null

    companion object {
        val LIVE_OPENER: QrRelayV3Opener = { sid, role ->
            LiveQrRelayV3.open(sid, role, Endpoints.controlHost, secure = Endpoints.controlBaseUrl.startsWith("https"))
        }

        /**
         * This admin phone's stored enrolment secrets, re-verified against its chain and opened with its kemBackup seed;
         * sub-roots from the SRK, the wallet key as delivered or from the UMK.
         */
        suspend fun secretsOnThisPhone(s: CredentialSession, kind: String, permissions: List<String>): Map<String, ByteArray> {
            val allowed = EnrolmentV3.secretsAllowed(kind, permissions)
            if (allowed.isEmpty()) return emptyMap()
            val seed = PhoneCredentialStore.shared.kemBackupSeed(FSStrings.get(R.string.approve_the_new_device))
            val mine = try {
                s.openEnrolSecrets(seed, QrPipeV3.nowMs())
            } finally {
                seed.fill(0)
            }
            val umk = mine["umk"] ?: throw CredentialSessionException("needs-admin-device")
            val srk = mine["srk"] ?: throw CredentialSessionException("needs-admin-device")
            val sub = EnrolmentV3.deriveSubRoots(srk)
            return allowed.associateWith { name ->
                when (name) {
                    "umk" -> umk
                    "srk" -> srk
                    "wallet" -> mine["wallet"] ?: walletKey(umk)
                    else -> sub[name] ?: throw CredentialSessionException("enrol-mismatch")
                }
            }
        }

        /** The voucher wallet key (O-9): HKDF-SHA256(UMK, empty salt, "flagship/voucher-wallet/v1"), as the recovery window. */
        fun walletKey(umk: ByteArray): ByteArray {
            val mac = Mac.getInstance("HmacSHA256")
            mac.init(SecretKeySpec(ByteArray(32), "HmacSHA256"))
            val prk = mac.doFinal(umk)
            mac.init(SecretKeySpec(prk, "HmacSHA256"))
            return mac.doFinal("flagship/voucher-wallet/v1".toByteArray(Charsets.UTF_8) + byteArrayOf(1))
        }
    }

    /** Shows a new code and waits for a device (also "Try again"). */
    fun start() {
        running?.cancel()
        decision?.complete(null)
        decision = null
        _kept.value = emptySet()
        _makeAdmin.value = false
        _codesMatch.value = false
        _phase.value = AddDevicePhase.Preparing
        val s = try {
            session()
        } catch (e: Exception) {
            _phase.value = AddDevicePhase.Unavailable(EnrolText.refusal(e))
            return
        }
        if (s == null || !s.isAdmin || s.kind != "phone") {
            _phase.value = AddDevicePhase.Unavailable(EnrolText.refusal(CredentialSessionException("needs-admin-device")))
            return
        }
        running = viewModelScope.launch { run(s) }
    }

    private suspend fun run(s: CredentialSession) {
        try {
            EnrolApproveV3.run(
                s, signer, client, open, Endpoints.controlHost,
                showQr = { _phase.value = AddDevicePhase.WaitingForDevice(it) },
                confirm = { review(it) },
                secretsFor = { kind, perms -> secretsFor(s, kind, perms) },
                persist = { persist(it) },
                now = now,
            )
            _phase.value = AddDevicePhase.Added(lastRequest?.label.orEmpty())
        } catch (e: kotlinx.coroutines.CancellationException) {
            throw e
        } catch (e: Exception) {
            if (_phase.value !is AddDevicePhase.Invalidated) _phase.value = AddDevicePhase.Failed(EnrolText.refusal(e))
        }
    }

    private suspend fun review(req: EnrolApproveV3.Request): List<String>? {
        lastRequest = req
        _kept.value = req.defaultKept
        _makeAdmin.value = false
        _codesMatch.value = false
        _phase.value = AddDevicePhase.Review(req, gateExpired = false)
        viewModelScope.launch {
            delay(confirmGateMs)
            val p = _phase.value
            if (p is AddDevicePhase.Review && !p.gateExpired) _phase.value = p.copy(gateExpired = true)
        }
        val d = CompletableDeferred<List<String>?>()
        decision = d
        return d.await()
    }

    fun setKept(permission: String, on: Boolean) {
        _kept.value = if (on) _kept.value + permission else _kept.value - permission
    }

    fun setMakeAdmin(on: Boolean) {
        _makeAdmin.value = on
    }

    fun setCodesMatch(on: Boolean) {
        _codesMatch.value = on
    }

    /** What Approve would grant now. */
    fun granted(req: EnrolApproveV3.Request): List<String> =
        req.requested.filter { if (it in EnrolApproveV3.ADMIN_LEVEL) _makeAdmin.value else it in _kept.value }

    /** The admin approves with the permissions still on (the codes must have been confirmed). */
    fun approve() {
        val p = _phase.value as? AddDevicePhase.Review ?: return
        if (!p.gateExpired || !_codesMatch.value) return
        val perms = granted(p.request)
        if (perms.isEmpty()) return
        _phase.value = AddDevicePhase.Approving
        decision?.complete(perms)
        decision = null
    }

    /** "No": the session ends on both devices. */
    fun deny() {
        decision?.complete(null)
        decision = null
    }

    /** Ends the session (the screen left): the other device sees it end too. */
    fun invalidate(reason: String) {
        if (_phase.value is AddDevicePhase.Added) return
        _phase.value = AddDevicePhase.Invalidated(reason)
        decision?.complete(null)
        decision = null
    }

    fun cancel() {
        decision?.complete(null)
        decision = null
        running?.cancel()
    }

    override fun onCleared() {
        cancel()
    }
}
