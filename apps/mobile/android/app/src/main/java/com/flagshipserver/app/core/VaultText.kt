// The wording for cluster backup and Flagship Vault (docs/plans-and-backup-offer.md §10), the same as the webapp's
// lib/backupPolicy.js clusterLines / vaultLines and views/plan.js vaultStatusLines.

package com.flagshipserver.app.core

import com.flagshipserver.app.R
import com.flagshipserver.app.core.vault.VaultView
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull
import java.text.DateFormat
import java.util.Date

object VaultText {
    val CLUSTER_TITLE get() = FSStrings.get(R.string.my_servers_back_each_other_up)
    val CLUSTER_BODY get() = FSStrings.get(R.string.cluster_backup_body)
    val CLUSTER_NEEDS_PRO get() = FSStrings.get(R.string.cluster_needs_pro)
    val VAULT_OPTION get() = FSStrings.get(R.string.vault_option)
    val VAULT_OPTION_BODY get() = FSStrings.get(R.string.vault_option_body)

    private fun str(o: JsonObject, k: String) = (o[k] as? JsonPrimitive)?.takeIf { it.isString }?.contentOrNull
    private fun num(o: JsonObject, k: String) = (o[k] as? JsonPrimitive)?.takeIf { !it.isString }?.contentOrNull?.toDoubleOrNull()?.toLong()

    fun clusterState(state: String?): String? = when (state) {
        "needs-pro" -> CLUSTER_NEEDS_PRO
        "outside-plan" -> FSStrings.get(R.string.cluster_outside_plan)
        "needs-another-server" -> FSStrings.get(R.string.cluster_needs_another_server)
        "waiting-for-backup" -> FSStrings.get(R.string.cluster_waiting_for_backup)
        "sending" -> FSStrings.get(R.string.cluster_sending)
        "ok" -> FSStrings.get(R.string.cluster_ok)
        "failing" -> FSStrings.get(R.string.cluster_failing)
        else -> null
    }

    /** Cluster backup's status from the box (`cluster` in `GET /api/screens/backup-policy`). */
    fun clusterLines(c: JsonObject?, formatTime: (Long) -> String = BackupsText::whenText): List<String> {
        c ?: return emptyList()
        return buildList {
            val state = str(c, "state")
            clusterState(state)?.let { s ->
                val err = str(c, "lastError")?.trim()?.trimEnd('.')
                add(if (state == "failing" && !err.isNullOrEmpty()) FSStrings.get(R.string.cluster_failing_why, s, err) else s)
            }
            str(c, "holder")?.let { add(FSStrings.get(R.string.cluster_copy_kept_on, it.substringBefore('.'))) }
            num(c, "lastOkAt")?.takeIf { it > 0 }?.let { add(FSStrings.get(R.string.vault_last_copy, formatTime(it))) }
            val held = (c["held"] as? JsonArray).orEmpty().mapNotNull { it as? JsonObject }
            if (held.isNotEmpty()) {
                val bytes = held.sumOf { num(it, "bytes") ?: 0 }
                add(FSStrings.plural(R.plurals.cluster_keeps_copies, held.size, held.size, BackupsText.gb(bytes)))
            }
        }
    }

    fun vaultState(state: String?): String? = when (state) {
        "not-set-up" -> FSStrings.get(R.string.vault_setting_up)
        "waiting-for-backup" -> FSStrings.get(R.string.cluster_waiting_for_backup)
        "uploading" -> FSStrings.get(R.string.vault_uploading)
        "ok" -> FSStrings.get(R.string.vault_ok)
        "full" -> FSStrings.get(R.string.vault_error_full)
        "read-only" -> FSStrings.get(R.string.vault_error_read_only)
        "failing" -> FSStrings.get(R.string.vault_failing)
        "vault-off" -> FSStrings.get(R.string.vault_error_off)
        else -> null
    }

    /** The vault's status from the box (`vault` in `GET /api/screens/backup-policy`, or `GET /api/screens/vault`). */
    fun vaultLines(v: JsonObject?, formatTime: (Long) -> String = BackupsText::whenText): List<String> {
        v ?: return emptyList()
        return buildList {
            vaultState(str(v, "state"))?.let(::add)
            (v["remote"] as? JsonObject)?.let { r ->
                num(r, "capacityBytes")?.let { cap -> add(FSStrings.get(R.string.vault_box_used, BackupsText.gb(num(r, "usedBytes") ?: 0), BackupsText.gb(cap))) }
                val rs = str(r, "state")
                if (rs == "read-only") num(r, "restoreUntil")?.let { add(FSStrings.get(R.string.vault_restore_until, formatTime(it))) }
                if (rs != null && rs != "active") num(r, "deleteAt")?.let { add(FSStrings.get(R.string.vault_deleted_on_unless_paid, formatTime(it))) }
            }
            (v["lastUpload"] as? JsonObject)?.let { num(it, "at") }?.let { add(FSStrings.get(R.string.vault_last_copy, formatTime(it))) }
        }
    }

    private fun date(ms: Long): String = DateFormat.getDateInstance(DateFormat.MEDIUM).format(Date(ms))

    /** The Plan page's lines for the vault (`.com`'s view): space, then the paid and included time, or the lapse. */
    fun planLines(v: VaultView, blockGb: Long, now: Long, formatDate: (Long) -> String = ::date): List<String> = buildList {
        add(FSStrings.get(R.string.vault_used_of, BackupsText.gb(v.usedBytes), BackupsText.gb(v.capacityBytes)))
        when (v.state) {
            "read-only" -> add(FSStrings.get(R.string.vault_not_paid_read_only, formatDate(v.restoreUntil ?: 0), formatDate(v.deleteAt ?: 0)))
            "held" -> add(FSStrings.get(R.string.vault_not_paid_held, formatDate(v.deleteAt ?: 0)))
            else -> {
                if (v.paidBlocks > 0 && v.paidUntil > now) add(FSStrings.get(R.string.vault_paid_until, v.paidBlocks * blockGb, formatDate(v.paidUntil)))
                if (v.includedBlocks > 0 && v.includedUntil > now) add(FSStrings.get(R.string.vault_included_until, v.includedBlocks * blockGb, formatDate(v.includedUntil)))
                if (v.capacityBytes == 0L) add(FSStrings.get(R.string.vault_no_space_yet))
            }
        }
    }
}
