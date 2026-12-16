// The signed order behind a server's backup policy (docs/server-backup-and-clone.md, "Backup policy"), the Kotlin
// port of packages/protocol/src/backupPolicy.ts. Must pass packages/protocol/test-vectors/backup-policy. Signed with
// the sensitive-order key (admin root, else IRK), like the archive-download approval.

package com.flagshipserver.app.core

import kotlinx.serialization.Serializable
import java.security.MessageDigest

private fun canonicalField(s: String): Boolean = s.isNotEmpty() && s.none { it == '|' || it.code <= 0x1f || it.code == 0x7f }

/**
 * `flagship/backup-policy/v1|<serverDomain>|<phone|peer|none>|<phoneReserveBytes>|<issuedAt>`, or v2
 * (docs/plans-and-backup-offer.md §10.2) `…/v2|<serverDomain>|<phone|peer|cluster|none>|<phoneReserveBytes>|<vault 0|1>|<issuedAt>`.
 * v1 is signed whenever it can say the choice; v2 when the policy is cluster or the vault flag is on.
 */
@Serializable
data class BackupPolicyOrder(
    val serverDomain: String,
    /** `phone` | `peer` | `cluster` (v2) | `none` */
    val policy: String,
    /** > 0 exactly when the policy is `phone`, else 0. */
    val phoneReserveBytes: Long,
    val issuedAt: Long,
    /** 2 for a v2 order; null for v1. */
    val v: Int? = null,
    /** v2 only: an off-site copy goes to Flagship Vault too. */
    val vault: Boolean? = null,
) {
    private val isV2: Boolean get() = v == 2

    val isValid: Boolean
        get() = canonicalField(serverDomain) && (v == null || v == 1 || v == 2) &&
            (if (isV2) vault != null && policy in POLICIES_V2 else vault != true && policy in POLICIES) &&
            phoneReserveBytes in 0..MAX_SAFE && (if (policy == "phone") phoneReserveBytes > 0 else phoneReserveBytes == 0L) &&
            issuedAt in 0..MAX_SAFE

    fun canonicalBytes(): ByteArray {
        check(isValid) { "backup-policy: malformed order" }
        val fields = if (isV2) {
            listOf(TAG_V2, serverDomain, policy, phoneReserveBytes.toString(), if (vault == true) "1" else "0", issuedAt.toString())
        } else {
            listOf(TAG, serverDomain, policy, phoneReserveBytes.toString(), issuedAt.toString())
        }
        return fields.joinToString("|").toByteArray(Charsets.UTF_8)
    }

    companion object {
        const val TAG = "flagship/backup-policy/v1"
        const val TAG_V2 = "flagship/backup-policy/v2"
        val POLICIES = listOf("phone", "peer", "none")
        val POLICIES_V2 = listOf("phone", "peer", "cluster", "none")
        internal const val MAX_SAFE = 9_007_199_254_740_991L

        /**
         * The order for [policy] on [serverDomain] (lowercased; the reserve only rides a phone policy). [vault] keeps the
         * server's Flagship Vault flag (set from another app) when the policy changes here.
         */
        fun make(serverDomain: String, policy: String, phoneReserveBytes: Long, issuedAt: Long, vault: Boolean = false): BackupPolicyOrder {
            val v2 = policy == "cluster" || vault
            return BackupPolicyOrder(
                serverDomain = serverDomain.lowercase(),
                policy = policy,
                phoneReserveBytes = if (policy == "phone") phoneReserveBytes else 0,
                issuedAt = issuedAt,
                v = if (v2) 2 else null,
                vault = if (v2) vault else null,
            )
        }
    }
}
