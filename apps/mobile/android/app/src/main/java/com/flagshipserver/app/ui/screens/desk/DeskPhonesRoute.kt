package com.flagshipserver.app.ui.screens.desk

import android.content.Context
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.ui.platform.LocalContext
import com.flagshipserver.app.core.LiveOrgHttp
import com.flagshipserver.app.core.OkHttpJsonTransport
import com.flagshipserver.app.core.pq.OrgAuthority
import com.flagshipserver.app.core.pq.OrgAuthorityException
import com.flagshipserver.app.desk.DeskInviteCode
import com.flagshipserver.app.desk.DeskOrgClient
import com.flagshipserver.app.keystore.DeskInboxKeys
import com.flagshipserver.app.keystore.OrgSeatRecord
import com.flagshipserver.app.viewmodels.DeskPhonesViewModel
import com.flagshipserver.app.viewmodels.LocalOrgs
import kotlinx.coroutines.delay

/** Settings → Organizations → an org → Rep phones, over this phone's admin seat. */
@Composable
fun DeskPhonesRoute(seat: OrgSeatRecord, onBack: () -> Unit) {
    val rt = LocalOrgs.current ?: return
    val context = LocalContext.current.applicationContext
    val vm = remember(seat.id) {
        DeskPhonesViewModel(
            seat.orgId, seat.orgName,
            DeskOrgClient(LiveOrgHttp(OkHttpJsonTransport())),
            authority = { rt.client.snapshot(seat.orgId, seat.genesisHash, System.currentTimeMillis()).state.current.version },
            approver = { order, version, at ->
                OrgAuthority.signApproval(seat.orgId, version, order, seat.seatId, seat.keyId, at, at + 24 * 3_600_000L) { p, m ->
                    rt.keys.sign(seat, p, m) ?: throw OrgAuthorityException("locked")
                }
            },
            inboxSeed = { inboxSeed(context, seat.orgId) },
        )
    }
    val ui by vm.ui.collectAsState()
    LaunchedEffect(seat.id) {
        while (true) {
            vm.refresh()
            delay(4_000)
        }
    }
    DeskPhonesScreen(ui, DeskInviteCode.make(seat.orgId, seat.orgName), vm::add, vm::remove, onBack)
}

/** Which of [orgIds] may use calls; company pages and rep phones are offered only for those. */
@Composable
fun rememberCallsOrgs(orgIds: List<String>): Set<String> {
    val client = LocalOrgs.current?.client
    val on by produceState(emptySet<String>(), client, orgIds) {
        value = orgIds.filter { client?.callsOn(it) == true }.toSet()
    }
    return on
}

/** Only a key this phone already holds: making one here would not open notes sealed to the published page. */
private fun inboxSeed(context: Context, orgId: String): ByteArray? {
    if (!context.getSharedPreferences("flagship.deskinbox.v1", Context.MODE_PRIVATE).contains("desk-inbox.$orgId")) return null
    return runCatching { DeskInboxKeys(context).seed(orgId) }.getOrNull()
}
