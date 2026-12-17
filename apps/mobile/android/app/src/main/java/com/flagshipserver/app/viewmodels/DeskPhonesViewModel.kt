package com.flagshipserver.app.viewmodels

import com.flagshipserver.app.core.OrgClientException
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.flagshipserver.app.core.pq.DeskDevice
import com.flagshipserver.app.core.pq.DeskOrders
import com.flagshipserver.app.core.pq.OrgApproval
import com.flagshipserver.app.core.pq.PqHex
import com.flagshipserver.app.core.pq.PqHybrid
import com.flagshipserver.app.desk.DeskEntry
import com.flagshipserver.app.desk.DeskOrgClient
import com.flagshipserver.app.desk.DeskProtocol
import com.flagshipserver.app.desk.DeskRoster
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import java.security.SecureRandom
import java.util.Base64

/** Signs as this phone's admin seat, under the org's current authority version. */
fun interface DeskApprover {
    suspend fun approve(order: ByteArray, oarVersion: Long, issuedAt: Long): OrgApproval
}

data class DeskPhonesUi(
    val roster: DeskRoster? = null,
    val busy: Boolean = false,
    val failed: Boolean = false,
    /** The org's Enterprise plan ended. */
    val needsEnterprise: Boolean = false,
    /** A phone was added from here without the page's key, so it can't read callers' notes. */
    val withoutNotes: Boolean = false,
)

/**
 * An admin's rep phones: add one that asked, remove one. One admin is enough for both.
 *
 * [authority] is the org's current authority version, from the chain this phone verified. [inboxSeed] is the page's
 * inbox key if this phone holds it (the one that published the page does).
 */
class DeskPhonesViewModel(
    private val orgId: String,
    private val account: String,
    private val client: DeskOrgClient,
    private val authority: suspend () -> Long,
    private val approver: DeskApprover,
    private val inboxSeed: () -> ByteArray?,
    private val now: () -> Long = System::currentTimeMillis,
    private val random: SecureRandom = SecureRandom(),
) : ViewModel() {
    private val _ui = MutableStateFlow(DeskPhonesUi())
    val ui: StateFlow<DeskPhonesUi> = _ui

    fun refresh() {
        viewModelScope.launch {
            runCatching { client.roster(orgId) }
                .onSuccess { r -> _ui.update { it.copy(roster = r, failed = false) } }
                .onFailure { _ui.update { it.copy(failed = true) } }
        }
    }

    private fun act(block: suspend () -> Unit) {
        if (_ui.value.busy) return
        _ui.update { it.copy(busy = true, failed = false, needsEnterprise = false) }
        viewModelScope.launch {
            val error = runCatching { block() }.exceptionOrNull()
            val lapsed = (error as? OrgClientException)?.code == "org-enterprise-required"
            val roster = runCatching { client.roster(orgId) }.getOrNull()
            _ui.update { it.copy(roster = roster ?: it.roster, busy = false, failed = error != null && !lapsed, needsEnterprise = lapsed) }
        }
    }

    fun add(phone: DeskEntry) = act {
        val version = authority()
        val at = now()
        val repId = PqHex.encode(ByteArray(16).also(random::nextBytes))
        val record = DeskDevice(orgId, account, phone.desk, repId, phone.deskPub, phone.kemPub, phone.name, listOf("main"), version, at, at + RECORD_MS)
        client.add(record, approver.approve(DeskOrders.device(record), version, at))
        val seed = inboxSeed()
        if (seed == null) {
            _ui.update { it.copy(withoutNotes = true) }
            return@act
        }
        try {
            val sealed = Base64.getUrlEncoder().withoutPadding().encodeToString(
                PqHybrid.hybridSeal(
                    PqHex.decode(phone.kemPub)!!,
                    PqHybrid.HybridSealOptions(purpose = DeskProtocol.INBOX_KEY_PURPOSE, senderKeyId = ByteArray(32), issuedAt = at),
                    listOf(orgId.toByteArray(), phone.desk.toByteArray()),
                    seed,
                ),
            )
            client.sendInboxKey(orgId, phone.desk, sealed, version, at, approver.approve(DeskOrders.inboxKey(orgId, phone.desk, sealed, version, at), version, at))
        } finally {
            seed.fill(0)
        }
    }

    fun remove(desk: String) = act {
        val version = authority()
        val at = now()
        client.remove(orgId, desk, version, at, approver.approve(DeskOrders.revocation(orgId, desk, version, at), version, at))
    }

    private companion object {
        const val RECORD_MS = 365L * 24 * 60 * 60_000
    }
}
