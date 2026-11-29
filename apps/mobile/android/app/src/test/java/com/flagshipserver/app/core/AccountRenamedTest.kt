package com.flagshipserver.app.core

import com.google.crypto.tink.subtle.Ed25519Sign
import com.google.crypto.tink.subtle.Ed25519Verify
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** "My account was renamed" (AccountRenamed.kt): the question signed for the old name, the answer, and the move. */
class AccountRenamedTest {
    private val device = "0123456789abcdef0123456789abcdef"
    private val seed = ByteArray(32) { 7 }

    private class Recorder(private val kept: ByteArray? = null) : AccountRenamed.Ops {
        val log = mutableListOf<String>()
        override fun moveProfile(old: String, new: String) { log += "move $old $new" }
        override fun keptSeed(deviceId: String) = kept
        override fun derivedSeed(old: String, deviceId: String): ByteArray { log += "derive $old"; return ByteArray(32) { 9 } }
        override fun storeSeed(deviceId: String, seed: ByteArray) { log += "keep ${seed[0]}" }
        override fun storeDeviceId(deviceId: String) { log += "id" }
        override fun movePqState(old: String, new: String) { log += "pq $old $new" }
        override fun renamed(old: String, new: String) { log += "renamed $old $new" }
    }

    @Test fun theQuestionIsTheDirectoryRequestSignedForTheOldName() {
        val h = AccountRenamed.headers("Brave-Otter", device, seed, now = 1_790_000_000_000, requestId = "ab".repeat(16))
        val pub = Ed25519Sign.KeyPair.newKeyPairFromSeed(seed).publicKey
        assertEquals(HexUtil.encode(pub), h["x-flagship-device-pub"])
        val bytes = AccountMetadata.canonicalDirectoryRequest(
            "brave-otter", device, HexUtil.encode(pub), "GET", "/api/accounts/brave-otter/renamed", "ab".repeat(16), 1_790_000_000_000,
        )
        Ed25519Verify(pub).verify(HexUtil.decode(h["x-flagship-signature"]!!), bytes)
    }

    @Test fun aRenamedAccountMovesToItsNewName() = runBlocking {
        val ops = Recorder()
        var asked: String? = null
        val moved = AccountRenamed.follow("brave-otter", device, seed, ops) { path, _ ->
            asked = path
            200 to """{"renamed":true,"oldUsername":"brave-otter","username":"alice","names":["brave-otter","alice"]}"""
        }
        assertTrue(moved)
        assertEquals("/api/accounts/brave-otter/renamed", asked)
        // The key `.com` knows was derived from the old name: kept under the new profile.
        assertEquals(listOf("move brave-otter alice", "derive brave-otter", "keep 9", "id", "pq brave-otter alice", "renamed brave-otter alice"), ops.log)
    }

    @Test fun aStoredDeviceKeyMovesWithTheProfile() {
        val ops = Recorder(kept = ByteArray(32) { 1 })
        AccountRenamed.adopt("brave-otter", "alice", device, ops)
        assertEquals(listOf("move brave-otter alice", "id", "pq brave-otter alice", "renamed brave-otter alice"), ops.log)
    }

    @Test fun aDeletedAccountStaysGone() = runBlocking {
        for ((status, body) in listOf(
            404 to """{"error":"account-not-found","code":"account-not-found"}""",
            200 to """{"renamed":true,"username":"brave-otter"}""",
            200 to """{"renamed":true,"username":"Not A Name"}""",
            200 to "not json",
        )) {
            val ops = Recorder()
            assertFalse(AccountRenamed.follow("brave-otter", device, seed, ops) { _, _ -> status to body })
            assertEquals(emptyList<String>(), ops.log)
        }
        val ops = Recorder()
        assertFalse(AccountRenamed.follow("brave-otter", device, seed, ops) { _, _ -> throw java.io.IOException("offline") })
        assertEquals(emptyList<String>(), ops.log)
    }

    @Test fun theQuestionIsNeverAnsweredLocallyAsGone() {
        assertNull(AccountGone.accountNameInPath("/api/accounts/brave-otter/renamed"))
        assertEquals("brave-otter", AccountGone.accountNameInPath("/api/accounts/brave-otter/read-token"))
    }

    @Test fun theServersKeyPinsAndSessionsFollowToTheNewNames() {
        val pinStore = InMemoryServerKeyPinStore()
        val pins = ServerKeyPins(pinStore, UntrustedServers(InMemoryUntrustedServerStore()))
        pins.recordFirstSeen("home.brave-otter.flagship.services", "aa".repeat(32))
        pins.recordFirstSeen("home.bob.flagship.services", "bb".repeat(32))
        // A pin the new name already holds is never overwritten.
        pins.recordFirstSeen("cabin.brave-otter.flagship.services", "cc".repeat(32))
        pins.recordFirstSeen("cabin.alice.flagship.services", "dd".repeat(32))
        val sessions = mutableMapOf("home.brave-otter.flagship.services" to "tok")
        val ops = object : AccountRenamed.Ops by Recorder() {
            override fun serverRecords() = listOf(
                object : AccountRenamed.ServerRecords {
                    override fun domains() = pins.domains()
                    override fun carry(from: String, to: String) { pins.carry(from, to) }
                },
                object : AccountRenamed.ServerRecords {
                    override fun domains() = sessions.keys.toList()
                    override fun carry(from: String, to: String) { sessions.remove(from)?.let { sessions[to] = it } }
                },
            )
        }
        AccountRenamed.adopt("brave-otter", "alice", device, ops)
        assertEquals("aa".repeat(32), pins.pinnedHex("home.alice.flagship.services"))
        // The old name keeps it for a start-up request sent before the box moved.
        assertEquals("aa".repeat(32), pins.pinnedHex("home.brave-otter.flagship.services"))
        assertEquals("dd".repeat(32), pins.pinnedHex("cabin.alice.flagship.services"))
        assertNull(pins.pinnedHex("home.alice.flagship.services".replace("home", "bob")))
        assertEquals(mapOf("home.alice.flagship.services" to "tok"), sessions)
        // The box's request under its new name now finds the pin: no first-contact prompt.
        assertEquals(ServerKeyPins.Check.Matches, pins.check("home.alice.flagship.services", "aa".repeat(32)))
    }
}
