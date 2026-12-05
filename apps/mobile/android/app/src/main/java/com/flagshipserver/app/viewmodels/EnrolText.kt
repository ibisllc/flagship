package com.flagshipserver.app.viewmodels

import com.flagshipserver.app.R
import com.flagshipserver.app.core.FSStrings
import com.flagshipserver.app.core.UserErrorText
import com.flagshipserver.app.core.pq.enrolRefusalCode

/**
 * The words Join and Add a device show for QR pipe v3 and enrolment v3 (Q01 P08): one plain line per permission
 * (pq-suites.md §28.4, §34.5; the same lines as iOS and the recovery window), the device kind and custody, and a
 * sentence per refusal. Port of iOS `EnrolText.swift`.
 */
object EnrolText {
    fun permission(p: String): String {
        val id = when (p) {
            "admin" -> R.string.enrol_perm_admin
            "order:apps" -> R.string.enrol_perm_order_apps
            "order:lifecycle" -> R.string.enrol_perm_order_lifecycle
            "order:members" -> R.string.enrol_perm_order_members
            "order:debug" -> R.string.enrol_perm_order_debug
            "restore-unlock" -> R.string.enrol_perm_restore_unlock
            "unlock:*" -> R.string.enrol_perm_unlock_all
            "use:apps" -> R.string.enrol_perm_use_apps
            "use:directory" -> R.string.enrol_perm_use_directory
            "use:household" -> R.string.enrol_perm_use_household
            "use:calls" -> R.string.enrol_perm_use_calls
            "use:vault" -> R.string.enrol_perm_use_vault
            "wallet" -> R.string.enrol_perm_wallet
            else -> when {
                p.startsWith("unlock:") -> R.string.enrol_perm_unlock_one
                p.startsWith("lease:") -> R.string.enrol_perm_lease_one
                p.startsWith("backup-open:") -> R.string.enrol_perm_backup_open
                p.startsWith("restore-to:") -> R.string.enrol_perm_restore_to
                else -> return p
            }
        }
        return FSStrings.get(id)
    }

    fun kind(k: String): String = when (k) {
        "phone" -> FSStrings.get(R.string.enrol_kind_phone)
        "browser" -> FSStrings.get(R.string.enrol_kind_browser)
        "watch" -> FSStrings.get(R.string.enrol_kind_watch)
        "key-surface" -> FSStrings.get(R.string.enrol_kind_key_surface)
        else -> k
    }

    fun custody(c: String): String = FSStrings.get(
        when (c) {
            "hardware" -> R.string.enrol_custody_hardware
            "hardware-wrapped" -> R.string.enrol_custody_hardware_wrapped
            else -> R.string.enrol_custody_software
        },
    )

    /** The sentence for a failed Join or Add a device. */
    fun refusal(e: Throwable): String {
        val code = enrolRefusalCode(e) ?: return UserErrorText.of(e, FSStrings.get(R.string.enrol_refusal_default))
        return FSStrings.get(
            when (code) {
                "session-closed" -> R.string.enrol_refusal_session_closed
                "expired" -> R.string.enrol_refusal_expired
                "qr-commit-mismatch", "decrypt-failed", "bad-public-key", "pop-bad-signature", "kem-confirm-failed", "replayed" ->
                    R.string.enrol_refusal_checks
                "enrol-mismatch", "receipt-bad", "auth-state-chain", "auth-state-fork", "auth-state-rollback", "auth-state-unknown", "signer-unknown" ->
                    R.string.enrol_refusal_records
                "permission-denied" -> R.string.enrol_refusal_no_permissions
                "needs-admin-device" -> R.string.enrol_refusal_needs_admin
                "auth-state-stale", "auth-state-conflict" -> R.string.enrol_refusal_stale
                "bad-encoding", "unsupported-version" -> R.string.enrol_refusal_bad_code
                "credential-revoked" -> R.string.enrol_refusal_revoked
                else -> R.string.enrol_refusal_default
            },
        )
    }
}
