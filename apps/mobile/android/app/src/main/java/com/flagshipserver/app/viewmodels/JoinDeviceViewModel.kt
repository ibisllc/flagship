package com.flagshipserver.app.viewmodels

import com.flagshipserver.app.core.pq.CredentialDirectory
import com.flagshipserver.app.core.pq.SubRoots
import androidx.lifecycle.ViewModel
import com.flagshipserver.app.R
import com.flagshipserver.app.core.AppState
import com.flagshipserver.app.core.FSStrings
import com.flagshipserver.app.core.Profile
import com.flagshipserver.app.core.pq.AuthStateClient
import com.flagshipserver.app.core.pq.CredentialException
import com.flagshipserver.app.core.pq.CredentialSession
import com.flagshipserver.app.core.pq.CredentialSessionException
import com.flagshipserver.app.core.pq.EnrolJoinV3
import com.flagshipserver.app.core.pq.HeadReceipt
import com.flagshipserver.app.core.pq.HeadReceiptStore
import com.flagshipserver.app.core.pq.QrPipeException
import com.flagshipserver.app.core.pq.QrPipeV3
import com.flagshipserver.app.core.pq.QrRelayV3Opener
import com.flagshipserver.app.keystore.Keystore
import com.flagshipserver.app.keystore.PhoneCredentialStore
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

sealed interface JoinDevicePhase {
    data object Idle : JoinDevicePhase
    data object Connecting : JoinDevicePhase

    /** The six digits to compare with the other screen; the person gives this phone's name with the answer. */
    data class ConfirmCode(val code: String) : JoinDevicePhase

    /** The request went out; the admin is approving on the other device. */
    data object WaitingForApproval : JoinDevicePhase

    /** Verifying what arrived and keeping it on this phone. */
    data object Finishing : JoinDevicePhase
    data class Joined(val account: String, val admin: Boolean) : JoinDevicePhase
    data class Failed(val message: String) : JoinDevicePhase
    data class Invalidated(val message: String) : JoinDevicePhase
}

/**
 * Join an account from this phone (Q01 P08; pq-suites.md §34). This phone is the scanner S: an admin device (an admin
 * phone, or the account's recovery window in a browser) shows a QR pipe v3 code; this phone makes its own credential
 * ([PhoneCredentialStore]), checks the other device's key against the code, and both screens show the same six digits.
 * Only after the person confirms the digits here, together with this phone's name, does the phone send its request.
 * The admin confirms on the other device; this phone then receives the account's chain, a receipt and exactly the
 * secrets its permissions allow (the UMK and SRK only as an admin phone), verifies and keeps them. One attempt per
 * code: a "No" or a dropped connection ends it for both devices. Port of iOS `JoinAccountViewModel.swift`.
 *
 * After the join (Q01 P15) a phone holding `use:directory` keeps its own sealed name at `.com` (`com.device-label`), and
 * the phone registers its push token by `com.push-token` (the v2 admit used to carry it). Both are best effort.
 */
class JoinDeviceViewModel(
    private val app: AppState?,
    private val open: QrRelayV3Opener = AddDeviceViewModel.LIVE_OPENER,
    private val client: AuthStateClient = AuthStateClient(),
    private val receiptKeys: suspend () -> List<HeadReceipt.ReceiptKey> = {
        HeadReceiptStore.keys(runCatching { client.receiptKeyCerts() }.getOrDefault(emptyList()), QrPipeV3.nowMs())
    },
    private val makeCredential: () -> PhoneCredentialStore.Pending = { PhoneCredentialStore.generate() },
    private val keep: suspend (EnrolJoinV3.Joined, PhoneCredentialStore.Pending, String) -> String = { j, p, l -> keepOnThisPhone(j, p, client, app, l) },
    private val now: () -> Long = QrPipeV3::nowMs,
) : ViewModel() {
    private val _phase = MutableStateFlow<JoinDevicePhase>(JoinDevicePhase.Idle)
    val phase: StateFlow<JoinDevicePhase> = _phase.asStateFlow()

    private var codeAnswer: CompletableDeferred<Boolean>? = null
    private var label = ""
    private var cancelled = false

    companion object {
        /**
         * What a new phone of the owner asks for (§34.5: every `use:*`, plus the orders and unlocks). It is the ceiling
         * the approver may grant (§34.4: granted ⊆ requested); the approver's review starts at member level and adds the
         * admin-level ones only with "Make this an admin phone".
         */
        val PHONE_REQUESTED = listOf(
            "admin", "order:apps", "order:debug", "order:lifecycle", "order:members", "restore-unlock", "unlock:*",
            "use:apps", "use:calls", "use:directory", "use:household", "use:vault", "wallet",
        )

        fun isJoinLink(raw: String): Boolean = EnrolJoinV3.parseLink(raw) != null

        /** P15: the phone's own sealed name (from the directory key it was just delivered) and its push token. */
        private suspend fun afterJoin(joined: EnrolJoinV3.Joined, pending: PhoneCredentialStore.Pending, session: CredentialSession, client: AuthStateClient, label: String) {
            val held = runCatching { SubRoots.heldSubRoots(joined.secrets) }.getOrDefault(emptyMap())
            try {
                val dir = held[SubRoots.DIRECTORY]
                if (dir != null && label.isNotEmpty()) {
                    runCatching { CredentialDirectory(session, client, { pending.signer }).writeOwnLabel(dir, label) }
                }
            } finally {
                held.values.forEach { it.fill(0) }
            }
            runCatching { com.flagshipserver.app.push.PushHolder.registrar?.registerCurrentTokenAsync() }
        }

        /**
         * The default keep: the account's name from `.com` (a read token minted with the new credential), then the
         * profile switches to it, the UMK goes into its slot only on an admin phone, and the credential and chain are kept.
         */
        suspend fun keepOnThisPhone(joined: EnrolJoinV3.Joined, pending: PhoneCredentialStore.Pending, client: AuthStateClient, app: AppState?, label: String = ""): String {
            val session = CredentialSession(joined.chain, QrPipeV3.nowMs())
            session.readToken(client, { pending.signer }, QrPipeV3::nowMs)
            val account = session.chain.username?.takeIf { it.isNotEmpty() } ?: throw CredentialSessionException("auth-state-unknown")
            Keystore.setActiveProfile(account)
            joined.secrets["umk"]?.let { Keystore.installUmk(it) }
            PhoneCredentialStore.shared.save(pending, joined.accountId)
            PhoneCredentialStore.shared.saveChain(session.chain)
            app?.addProfile(Profile(cloudName = account, accountId = account, deviceId = joined.chain.credId), setActive = true)
            afterJoin(joined, pending, session, client, label)
            return account
        }
    }

    /** Starts the join for [joinUrl] (a `/join#v=3…` link or its fragment). */
    suspend fun connect(joinUrl: String) {
        if (!isJoinLink(joinUrl)) {
            _phase.value = JoinDevicePhase.Failed(EnrolText.refusal(QrPipeException("bad-encoding")))
            return
        }
        cancelled = false
        _phase.value = JoinDevicePhase.Connecting
        val pending = try {
            makeCredential()
        } catch (e: Exception) {
            _phase.value = JoinDevicePhase.Failed(EnrolText.refusal(e))
            return
        }
        try {
            val joined = EnrolJoinV3.join(
                joinUrl, "", PHONE_REQUESTED, pending.enrolCredential, open, receiptKeys(),
                labelFor = { label },
                onSas = { askCode(it) },
                onStep = { if (it == EnrolJoinV3.Step.APPROVAL) _phase.value = JoinDevicePhase.WaitingForApproval },
                now = now,
            )
            _phase.value = JoinDevicePhase.Finishing
            val account = keep(joined, pending, label)
            _phase.value = JoinDevicePhase.Joined(account, "admin" in joined.permissions)
        } catch (e: kotlinx.coroutines.CancellationException) {
            pending.discard()
            throw e
        } catch (e: Exception) {
            pending.discard()
            if (cancelled || _phase.value is JoinDevicePhase.Invalidated) return
            _phase.value = JoinDevicePhase.Failed(EnrolText.refusal(e))
        }
    }

    private suspend fun askCode(code: String): Boolean {
        if (cancelled) return false
        _phase.value = JoinDevicePhase.ConfirmCode(code)
        val d = CompletableDeferred<Boolean>()
        codeAnswer = d
        return d.await()
    }

    /** The person compared the digits: [matches] with this phone's name (1-64 bytes), or a "No". */
    fun answerCode(matches: Boolean, name: String = "") {
        if (matches) {
            val n = name.trim()
            if (n.isEmpty() || n.toByteArray(Charsets.UTF_8).size > 64) throw CredentialException("bad-encoding")
            label = n
        }
        codeAnswer?.complete(matches)
        codeAnswer = null
    }

    /** Ends the session (the screen left): the other device sees it end too. */
    fun invalidate(reason: String = FSStrings.get(R.string.for_your_security_this_pairing_was_cancelled_join)) {
        if (_phase.value is JoinDevicePhase.Joined) return
        _phase.value = JoinDevicePhase.Invalidated(reason)
        codeAnswer?.complete(false)
        codeAnswer = null
    }

    fun cancel() {
        cancelled = true
        codeAnswer?.complete(false)
        codeAnswer = null
    }

    override fun onCleared() {
        cancel()
    }
}
