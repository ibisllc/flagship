package com.flagshipserver.app.core

import com.flagshipserver.app.api.PendingRePair
import com.flagshipserver.app.keystore.IrkLineage
import com.google.crypto.tink.subtle.Ed25519Sign

/**
 * Signing in with a key file (docs/multi-device.md "A recovered device"; webapp `lib/keyfileImportTakeover.js`).
 * A file that holds the account's current key signs this phone in at once; it never starts a takeover. What is
 * left of the takeover is one an older build started: this phone may cancel it (the re-pair objection, signed by
 * the key the request would install) or finish it.
 */
object KeyfileSignIn {
    /** Must match packages/protocol/src/recovery.ts TAG_RE_PAIR_OBJECT. */
    const val TAG_RE_PAIR_OBJECT = "flagship/re-pair-object/v1"

    private val HEX64 = Regex("^[0-9a-f]{64}$")

    /** `flagship/re-pair-object/v1|username|newIrkPub|issuedAt`, as the webapp's `objectRePair` signs it. */
    fun objectBytes(username: String, newIrkPubHex: String, issuedAt: Long): ByteArray =
        listOf(TAG_RE_PAIR_OBJECT, username, newIrkPubHex.lowercase(), issuedAt.toString())
            .joinToString("|").toByteArray(Charsets.UTF_8)

    class AdminRoot(val seed: ByteArray, val pubHex: String)

    /**
     * The key file's admin root, only when it is the account's: its public key must equal the admin root `.com`
     * serves for the account and, if this phone already pinned one, that pin too. Anything else (an older root,
     * another account's, none served) yields null and nothing is installed.
     */
    fun matchingAdminRoot(adminRootSeed: ByteArray?, accountAdminRootPub: String?, localPin: String?): AdminRoot? {
        if (adminRootSeed == null || adminRootSeed.size != 32) return null
        val want = accountAdminRootPub?.lowercase() ?: return null
        if (!HEX64.matches(want)) return null
        if (localPin != null && localPin.lowercase() != want) return null
        val pub = HexUtil.encode(Ed25519Sign.KeyPair.newKeyPairFromSeed(adminRootSeed).publicKey).lowercase()
        return if (pub == want) AdminRoot(adminRootSeed, pub) else null
    }

    /** A takeover `.com` holds that this phone's account key started (this app's derivation). */
    data class OwnTakeover(val username: String, val version: Int, val newIrkPubHex: String, val completesAt: Long)

    /**
     * The pending re-pair is a key-file takeover this phone can cancel or finish: it is not objected, its new key
     * is this app's derivation of [umk] at some version, and it is not a Replace this phone runs itself (that one
     * keeps its own banner and finalize screen, [localPendingVersion]).
     */
    fun ownTakeover(username: String, umk: ByteArray, pending: PendingRePair?, localPendingVersion: Int?): OwnTakeover? {
        if (pending == null || pending.objectedAt != null) return null
        val want = pending.newIrkPub.lowercase()
        if (!HEX64.matches(want) || umk.size != 32) return null
        for (v in 1..IrkLineage.MAX_VERSION) {
            if (IrkLineage.key(umk, IrkLineage.OWN, v).pubHex == want) {
                return if (v == localPendingVersion) null else OwnTakeover(username, v, want, pending.completesAt)
            }
        }
        return null
    }
}
