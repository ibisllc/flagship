package com.flagshipserver.app.keystore

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import com.flagshipserver.app.core.pq.Credential
import com.flagshipserver.app.core.pq.CredentialChainRecord
import com.flagshipserver.app.core.pq.CredentialCustody
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/** Q01 P08: the phone's own credential is kept wrapped, opens after one prompt once the window passed, and its chain round-trips. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33])
class PhoneCredentialStoreTest {
    private class FakeWrapper : PqSeedWrapper {
        override val label = PqCustodyLabel.HARDWARE_WRAPPED
        var locked = false
        override fun wrap(seed: ByteArray) = seed.map { (it.toInt() xor 0x5a).toByte() }.toByteArray()
        override fun unwrap(blob: ByteArray): ByteArray {
            if (locked) throw IllegalStateException("not authenticated")
            return blob.map { (it.toInt() xor 0x5a).toByte() }.toByteArray()
        }
    }

    @Test
    fun keepsTheCredentialWrappedAndOpensItAfterOnePrompt() = runBlocking {
        val prefs = ApplicationProvider.getApplicationContext<Context>().getSharedPreferences("cred-test", Context.MODE_PRIVATE)
        prefs.edit().clear().commit()
        val wrapper = FakeWrapper()
        var prompts = 0
        val store = PhoneCredentialStore({ prefs }, { "pq.mldsa.v1.harbour.credential." }, wrapper, { prompts++; wrapper.locked = false })
        val pending = PhoneCredentialStore.generate(now = 1L) { CredentialCustody.HARDWARE_WRAPPED }
        assertEquals("hardware-wrapped", pending.record.custody.wire)
        assertFalse(store.hasCredential())

        store.save(pending, "00".repeat(16))
        assertTrue(store.hasCredential())
        assertFalse(prefs.all.values.any { it is String && it.contains(com.flagshipserver.app.core.pq.PqHex.encode(pending.seeds.edSeed)) })

        wrapper.locked = true
        val signer = store.signer("test")
        assertEquals(1, prompts)
        assertArrayEquals(pending.record.edPub, signer.edPub)
        assertEquals(pending.record.credIdHex, Credential.sign(signer, "flagship/test/v1", byteArrayOf(1)).cred)
        assertArrayEquals(pending.seeds.kemBackupSeed, store.kemBackupSeed("test"))
        assertEquals(1, prompts)

        assertNull(store.chain())
        val chain = CredentialChainRecord(accountId = "00".repeat(16), credId = pending.record.credIdHex, record = pending.record.canonicalJson, genesisHash = "11".repeat(32), hops = listOf("{}"))
        store.saveChain(chain)
        assertEquals(chain, store.chain())
        assertTrue(prefs.all.keys.all { it.startsWith("pq.mldsa.v1.harbour.credential.") })
    }
    @Test
    fun capturedCredentialStaysBoundWhenAuthenticationSwitchesProfile() = runBlocking {
        val prefs = ApplicationProvider.getApplicationContext<Context>().getSharedPreferences("cred-profile-test", Context.MODE_PRIVATE)
        prefs.edit().clear().commit()
        val wrapper = FakeWrapper()
        Keystore.setActiveProfile("alice")
        val dynamic = PhoneCredentialStore({ prefs }, { Keystore.credentialKeyPrefix() }, wrapper, {
            Keystore.setActiveProfile("bob")
            wrapper.locked = false
        })
        val alice = dynamic.forProfile("alice")
        val a = PhoneCredentialStore.generate(now = 1L) { CredentialCustody.HARDWARE_WRAPPED }
        val b = PhoneCredentialStore.generate(now = 1L) { CredentialCustody.HARDWARE_WRAPPED }
        try {
            alice.save(a, "11".repeat(16))
            dynamic.forProfile("bob").save(b, "22".repeat(16))
            wrapper.locked = true
            val signer = alice.signer("test")
            assertEquals("bob", Keystore.currentProfileSlot)
            assertArrayEquals(a.record.edPub, signer.edPub)
            alice.pushRegistration = "fcm|alice-token"
            assertNull(dynamic.pushRegistration)
            assertEquals("fcm|alice-token", alice.pushRegistration)
        } finally {
            a.discard()
            b.discard()
            Keystore.setActiveProfile(null)
        }
    }

}
