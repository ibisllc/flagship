// The signed feature rights in words (docs/payments-privacy-and-rails.md "Client contract for the rights UI"): one label
// per capability, its value as the plan cards say it, the plan's dates and the states that aren't a plan. The same
// sentences as the webapp (lib/rightsText.js) and iOS (RightsText.swift).

package com.flagshipserver.app.ui.screens

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import com.flagshipserver.app.R
import com.flagshipserver.app.core.FSStrings
import com.flagshipserver.app.core.FeatureRights
import com.flagshipserver.app.core.RightsStatus
import com.flagshipserver.app.core.payments.PaymentsCenter
import com.flagshipserver.app.ui.theme.FS
import java.text.DateFormat
import java.text.NumberFormat
import java.util.Date

object RightsText {
    /** The order rights are listed in, per subject; ids this build doesn't list are never shown. */
    val ACCOUNT_ORDER = listOf(
        "egress.monthly-bytes", "sync.apps", "cluster-backup.servers", "custom-domains.count", "co-manager.shares",
        "vault.included-blocks", "access-lists.per-server", "outbound-proxy", "voici.names", "ai.monthly-tokens",
    )
    val ORG_ORDER = listOf("org.seats", "egress.monthly-bytes-per-seat", "sync.apps", "cluster-backup.servers", "org.directory-connectors")

    fun label(id: String): String = when (id) {
        "egress.monthly-bytes" -> FSStrings.get(R.string.rights_label_egress)
        "egress.monthly-bytes-per-seat" -> FSStrings.get(R.string.rights_label_egress_seat)
        "sync.apps" -> FSStrings.get(R.string.rights_label_sync)
        "cluster-backup.servers" -> FSStrings.get(R.string.rights_label_cluster)
        "custom-domains.count" -> FSStrings.get(R.string.rights_label_domains)
        "co-manager.shares" -> FSStrings.get(R.string.rights_label_shares)
        "vault.included-blocks" -> FSStrings.get(R.string.rights_label_vault)
        "access-lists.per-server" -> FSStrings.get(R.string.rights_label_lists)
        "outbound-proxy" -> FSStrings.get(R.string.rights_label_proxy)
        "voici.names" -> FSStrings.get(R.string.rights_label_voici_names)
        "voici.name-claims" -> FSStrings.get(R.string.rights_label_voici_claims)
        "ai.monthly-tokens" -> FSStrings.get(R.string.rights_label_ai)
        "org.seats" -> FSStrings.get(R.string.rights_label_seats)
        "org.directory-connectors" -> FSStrings.get(R.string.rights_label_connectors)
        else -> id
    }

    private fun num(n: Long): String = NumberFormat.getNumberInstance().format(n)

    /** A value as the plan cards say it; [vaultBlockGb] is one vault block's size. */
    fun value(id: String, v: FeatureRights.Value?, vaultBlockGb: Long = 50): String = when (v) {
        null, FeatureRights.Value.Flag(false) -> FSStrings.get(R.string.rights_value_not_included)
        FeatureRights.Value.Flag(true) -> FSStrings.get(R.string.rights_value_included)
        FeatureRights.Value.Unlimited -> when (id) {
            "sync.apps" -> FSStrings.get(R.string.rights_value_every_app)
            "cluster-backup.servers" -> FSStrings.get(R.string.rights_value_every_server)
            else -> FSStrings.get(R.string.rights_value_unlimited)
        }
        is FeatureRights.Value.Limit -> when (id) {
            "egress.monthly-bytes", "egress.monthly-bytes-per-seat" -> FSStrings.get(R.string.rights_value_gb_month, num(Math.round(v.n / 1_073_741_824.0)))
            "vault.included-blocks" -> if (v.n == 0L) FSStrings.get(R.string.rights_value_not_included) else FSStrings.get(R.string.rights_value_gb, num(v.n * vaultBlockGb))
            else -> num(v.n)
        }
        else -> FSStrings.get(R.string.rights_value_not_included)
    }

    fun line(id: String, v: FeatureRights.Value?, vaultBlockGb: Long = 50): String = FSStrings.get(R.string.rights_line, label(id), value(id, v, vaultBlockGb))

    private fun date(ms: Long): String = DateFormat.getDateInstance(DateFormat.MEDIUM).format(Date(ms))

    /** "Paid until …", "Plan kept until …" in the grace after it; null for Free or a state that isn't a plan. */
    fun paidLine(status: RightsStatus, now: Long): String? {
        val d = status.document ?: return null
        if (d.paidThrough <= 0) return null
        return if (status.inGrace(now)) FSStrings.get(R.string.rights_kept_until, date(d.graceUntil)) else FSStrings.get(R.string.rights_paid_until, date(d.paidThrough))
    }

    /** The line for a state that isn't a known plan, null for a known one. */
    fun stateLine(status: RightsStatus): String? = when (status) {
        RightsStatus.Checking -> FSStrings.get(R.string.rights_checking)
        RightsStatus.Update -> FSStrings.get(R.string.rights_update)
        RightsStatus.Unknown -> FSStrings.get(R.string.rights_unknown)
        is RightsStatus.Known -> null
    }

    /** The notice of a reduction: a heading with the date, one line per lowered right. */
    fun reduction(p: FeatureRights.PendingChange, vaultBlockGb: Long = 50): Pair<String, List<String>> =
        FSStrings.get(R.string.rights_reduction_title, date(p.activatesAt)) to
            p.rights.map { FSStrings.get(R.string.rights_reduction_line, label(it.id), value(it.id, it.from, vaultBlockGb), value(it.id, it.to, vaultBlockGb)) }

    /** A feature screen's line for its right from the account's held document: the value on the plan, or the state. */
    fun planLine(id: String, status: RightsStatus?, vaultBlockGb: Long = 50): String? {
        status ?: return null
        status.document?.let { return FSStrings.get(R.string.rights_on_your_plan, line(id, it.rights[id], vaultBlockGb)) }
        return if (status == RightsStatus.Checking) null else stateLine(status)
    }
}

/** A feature screen's plan line for the right [id], from what this phone holds for the account (no network). */
@Composable
fun PlanRightCaption(id: String, modifier: Modifier = Modifier) {
    val center = PaymentsCenter.shared ?: return
    val s by center.state.collectAsState()
    val text = RightsText.planLine(id, s.rightsStatus(System.currentTimeMillis())) ?: return
    Text(text, style = MaterialTheme.typography.bodySmall, color = FS.colors.textMuted, modifier = modifier.testTag("rights-line-$id"))
}
