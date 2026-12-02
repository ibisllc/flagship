// Mirrors apps/web/tests/keyfile.test.ts "a key file's admin root is installed only when it is the account's" and
// keyfileImportTakeover.test.ts "a key-file takeover can be cancelled by the key it would install".

package com.flagshipserver.app.core

import com.flagshipserver.app.api.PendingRePair
import com.flagshipserver.app.keystore.IrkLineage
import com.google.crypto.tink.subtle.Ed25519Sign
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test

class KeyfileSignInTest {
    private val root = ByteArray(32) { (0x40 + it).toByte() }
    private val pub = HexUtil.encode(Ed25519Sign.KeyPair.newKeyPairFromSeed(root).publicKey)
    private val umk = ByteArray(32) { (it + 1).toByte() }

    @Test fun objectBytesAreTheProtocolsCanonicalForm() {
        // packages/protocol/src/recovery.ts canonicalRePairObject: tag|username|hex(newIrkPub)|issuedAt.
        assertEquals(
            "flagship/re-pair-object/v1|kestrel|${"ab".repeat(32)}|1700000000000",
            String(KeyfileSignIn.objectBytes("kestrel", "AB".repeat(32), 1_700_000_000_000L), Charsets.UTF_8),
        )
    }

    @Test fun matchesTheAccountsServedRoot_andThePinWhenThereIsOne_refusesAnythingElse() {
        val m = KeyfileSignIn.matchingAdminRoot(root, pub.uppercase(), null)
        assertNotNull(m)
        assertEquals(pub, m!!.pubHex)
        assertNotNull(KeyfileSignIn.matchingAdminRoot(root, pub, pub))
        assertNull(KeyfileSignIn.matchingAdminRoot(root, "ab".repeat(32), null))
        assertNull(KeyfileSignIn.matchingAdminRoot(root, null, null))
        assertNull(KeyfileSignIn.matchingAdminRoot(root, "none", null))
        assertNull(KeyfileSignIn.matchingAdminRoot(root, pub, "cd".repeat(32)))
        assertNull(KeyfileSignIn.matchingAdminRoot(null, pub, null))
        assertNull(KeyfileSignIn.matchingAdminRoot(ByteArray(16), pub, null))
    }

    private fun row(newPub: String, objectedAt: Long? = null) =
        PendingRePair(newIrkPub = newPub, oldIrkPub = "00".repeat(32), initiatedAt = 1L, completesAt = 2L, objectedAt = objectedAt)

    @Test fun aPendingRowThisAccountKeyWouldInstall_isOwn() {
        val v2 = IrkLineage.key(umk, IrkLineage.OWN, 2).pubHex
        assertEquals(
            KeyfileSignIn.OwnTakeover("kestrel", 2, v2, 2L),
            KeyfileSignIn.ownTakeover("kestrel", umk, row(v2.uppercase()), null),
        )
    }

    @Test fun objected_otherKeys_otherSchemes_andThisPhonesOwnReplace_areNotOwn() {
        val v2 = IrkLineage.key(umk, IrkLineage.OWN, 2).pubHex
        assertNull(KeyfileSignIn.ownTakeover("kestrel", umk, row(v2, objectedAt = 5L), null))
        assertNull(KeyfileSignIn.ownTakeover("kestrel", umk, null, null))
        assertNull(KeyfileSignIn.ownTakeover("kestrel", ByteArray(32) { 9 }, row(v2), null))
        assertNull(KeyfileSignIn.ownTakeover("kestrel", umk, row(IrkLineage.key(umk, IrkLineage.Scheme.WEB, 2).pubHex), null))
        assertNull("a Replace this phone runs keeps its own banner", KeyfileSignIn.ownTakeover("kestrel", umk, row(v2), 2))
    }
}
