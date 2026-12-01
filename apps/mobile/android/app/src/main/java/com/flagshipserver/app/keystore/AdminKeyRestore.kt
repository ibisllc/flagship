package com.flagshipserver.app.keystore

import com.flagshipserver.app.R
import com.flagshipserver.app.api.FlagshipServerClient
import com.flagshipserver.app.core.FSStrings
import com.flagshipserver.app.core.HexUtil
import com.google.crypto.tink.subtle.Ed25519Sign

/**
 * Takes the admin key back from cloud recovery onto this device: the recovery passphrase, the existing passkey (the
 * gated fetch), then the key store. Never registers a new passkey. The key must be the account's current admin key
 * (`.com` names it), or nothing is stored. Mirror of iOS `AdminRootRestore`.
 */
object AdminKeyRestore {
    suspend fun run(
        server: FlagshipServerClient,
        passkeys: CloudRecoveryEnrollment.PasskeyCeremony,
        username: String,
        passphrase: String,
        importRoot: (ByteArray) -> Unit = { Keystore.importAdminRoot(it) },
    ) {
        val u = username.lowercase()
        val r = CloudRecoveryEnrollment.restore(server, passkeys, u, passphrase, System.currentTimeMillis())
        try {
            val seed = r.adminRootSeed ?: throw CloudRecoveryEnrollment.ValidationError(
                FSStrings.get(if (r.adminRootWrapKey != null) R.string.admin_key_comes_back_after_wait else R.string.cloud_recovery_holds_no_admin_key),
            )
            val pub = HexUtil.encode(Ed25519Sign.KeyPair.newKeyPairFromSeed(seed).publicKey)
            val pinned = runCatching { server.accountKeyState(u).adminRootPubHex }.getOrNull()?.lowercase()
            if (!pinned.isNullOrEmpty() && pinned != "none" && pinned != pub) {
                throw CloudRecoveryEnrollment.ValidationError(FSStrings.get(R.string.cloud_recovery_holds_older_admin_key))
            }
            importRoot(seed)
        } finally {
            r.umkSeed.fill(0)
            r.adminRootSeed?.fill(0)
        }
    }
}
