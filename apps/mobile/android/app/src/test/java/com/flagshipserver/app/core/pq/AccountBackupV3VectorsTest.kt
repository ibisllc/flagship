package com.flagshipserver.app.core.pq

import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.long
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Test

/**
 * The Kotlin half of packages/protocol/test-vectors/account-backup-v3/vectors.json (pq-suites.md §31.1-§31.2): the
 * account backup recipient from the UMK, the disk-key backup sealed byte for byte with the given eseed, and every
 * open outcome. The TS, webapp, Swift and Rust readers check the same file.
 */
class AccountBackupV3VectorsTest {
    private val v = PqVectors.load("packages/protocol/test-vectors/account-backup-v3/vectors.json")
    private fun JsonObject.s(k: String) = this[k]!!.jsonPrimitive.content
    private fun JsonObject.o(k: String) = this[k]!!.jsonObject
    private fun JsonObject.b(k: String) = PqVectors.h(s(k))
    private fun JsonObject.l(k: String) = this[k]!!.jsonPrimitive.long

    private fun code(f: () -> Unit): String = try {
        f(); "ok"
    } catch (e: AccountBackupRecipient.DiskBackupException) {
        e.code
    }

    private fun recipientOf(o: JsonObject) = AccountBackupRecipient.Recipient(o.s("keyId"), o.s("xwingPub"))

    @Test
    fun everyCase() {
        val cases = v["cases"]!!.jsonArray.map { it.jsonObject }
        assertEquals(setOf("recipient", "seal", "open"), cases.map { it.s("kind") }.toSet())
        for (c in cases) {
            val name = "${c.s("kind")}: ${c.s("name")}"
            val input = c.o("input")
            val expect = c.s("expect")
            when (c.s("kind")) {
                "recipient" -> {
                    val out = c.o("output")
                    val umk = input.b("umk")
                    assertEquals(name, out.s("seed"), PqHex.encode(AccountBackupRecipient.deriveSeed(umk)))
                    assertEquals(name, recipientOf(out), AccountBackupRecipient.recipient(umk))
                    assertEquals(name, out.s("xwingPub"), PqHex.encode(AccountBackupRecipient.checkRecipient(recipientOf(out))))
                }
                "seal" -> {
                    var wire: AccountBackupRecipient.DiskBackupWire? = null
                    val got = code {
                        wire = AccountBackupRecipient.sealDiskBackup(
                            recipient = recipientOf(input.o("recipient")),
                            accountId = input.s("accountId"),
                            serverId = input.s("serverId"),
                            umkEpoch = input.l("umkEpoch"),
                            issuedAt = input.l("issuedAt"),
                            passphrase = input.b("passphrase"),
                            eseed = input.b("eseed"),
                        )
                    }
                    assertEquals(name, expect, got)
                    if (expect == "ok") {
                        val want = c.o("output").o("wire")
                        assertEquals(name, want, wire!!.toJson())
                        assertEquals(name, wire, AccountBackupRecipient.parseDiskBackup(want))
                    }
                }
                "open" -> {
                    val ex = input.o("expect")
                    var opened: ByteArray? = null
                    val got = code {
                        opened = AccountBackupRecipient.openDiskBackup(input.b("umk"), input["wire"]!!, ex.s("accountId"), ex.s("serverId"))
                    }
                    assertEquals(name, expect, got)
                    if (expect == "ok") assertEquals(name, c.o("output").s("passphrase"), PqHex.encode(opened!!))
                }
                else -> throw AssertionError("unknown kind $name")
            }
        }
    }

    @Test
    fun freshRandomnessStillOpensAndNeverRepeats() {
        val f = v.o("fixtures")
        val umk = f.b("umk")
        val home = f.o("servers").s("home")
        val seal = {
            AccountBackupRecipient.sealDiskBackup(AccountBackupRecipient.recipient(umk), f.s("accountId"), home, 1, v.l("now"), f.b("passphrase"))
        }
        val a = seal()
        val b = seal()
        assertNotEquals(a.sealed, b.sealed)
        assertEquals(f.s("passphrase"), PqHex.encode(AccountBackupRecipient.openDiskBackup(umk, b.toJson(), f.s("accountId"), home)))
    }
}
