// KNOWN-ANSWER tests that LOCK Android's passphrase derivation to the
// canonical webapp sub-origin (apps/web/public/recovery/recovery.js). If
// any of these drift, a passphrase enrolled on one surface stops
// recovering on another — so these are load-bearing.
//
// Vectors were generated from recovery.js's derivePassphraseSecrets and
// independently reproduced against BouncyCastle's Argon2id + JCE HKDF.
// Pure JVM (BouncyCastle + javax.crypto) — no Robolectric needed.
//
// Argon2id at 46 MiB / t=3 takes ~1-2s per call; that's expected.

package com.flagshipserver.app.keystore

import com.flagshipserver.app.core.HexUtil
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Test

class RecoveryDerivationTest {

    private companion object {
        const val PASSPHRASE = "correct horse battery staple"
        const val USERNAME = "demo1234"

        const val PRF_SALT_HEX =
            "989187b759f0532849837ced25036b2d8b6fec7e3fd2b8980ad94063ad4d46f2"
    }

    @Test
    fun knownAnswer_prfSalt_matchesWebapp() {
        val secrets = RecoveryDerivation.derivePassphraseSecrets(PASSPHRASE, USERNAME)
        assertEquals(PRF_SALT_HEX, HexUtil.encode(secrets.prfSalt))
    }

    @Test
    fun sha256Hex_emptyInput_isWellKnownDigest() {
        assertEquals(
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            RecoveryDerivation.sha256Hex(ByteArray(0)),
        )
    }

    @Test
    fun prfSalt_isStableAcrossCalls_and32Bytes() {
        val a = RecoveryDerivation.derivePassphraseSecrets(PASSPHRASE, USERNAME)
        val b = RecoveryDerivation.derivePassphraseSecrets(PASSPHRASE, USERNAME)
        assertEquals(HexUtil.encode(a.prfSalt), HexUtil.encode(b.prfSalt))
        assertEquals(32, a.prfSalt.size)
    }

    @Test
    fun username_isCaseFolded() {
        val lower = RecoveryDerivation.derivePassphraseSecrets(PASSPHRASE, "demo1234")
        val upper = RecoveryDerivation.derivePassphraseSecrets(PASSPHRASE, "DEMO1234")
        assertEquals(HexUtil.encode(lower.prfSalt), HexUtil.encode(upper.prfSalt))
    }

    @Test
    fun differentPassphrase_yieldsDifferentSecrets() {
        val a = RecoveryDerivation.derivePassphraseSecrets(PASSPHRASE, USERNAME)
        val b = RecoveryDerivation.derivePassphraseSecrets("a different passphrase", USERNAME)
        assertNotEquals(HexUtil.encode(a.prfSalt), HexUtil.encode(b.prfSalt))
    }
}
