package com.flagshipserver.app.core.pq

import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.long
import kotlinx.serialization.json.longOrNull
import org.junit.Assert.assertEquals
import org.junit.Test

/**
 * The Kotlin half of packages/protocol/test-vectors/disk-backup-manifest/vectors.json (pq-suites.md §31.2 R2):
 * pCommit, the statement, the vector signature under the STK from its seeds, and every verify/open outcome. The TS,
 * webapp, Swift and Rust readers check the same file.
 */
class DiskBackupManifestVectorsTest {
    private val v = PqVectors.load("packages/protocol/test-vectors/disk-backup-manifest/vectors.json")
    private fun JsonObject.s(k: String) = this[k]!!.jsonPrimitive.content
    private fun JsonObject.o(k: String) = this[k]!!.jsonObject
    private fun JsonObject.b(k: String) = PqVectors.h(s(k))

    private fun code(f: () -> Unit): String = try {
        f(); "ok"
    } catch (e: AccountBackupRecipient.DiskBackupException) {
        e.code
    }

    @Test
    fun everyCase() {
        val cases = v["cases"]!!.jsonArray.map { it.jsonObject }
        assertEquals(setOf("pcommit", "sign", "verify", "open"), cases.map { it.s("kind") }.toSet())
        for (c in cases) {
            val name = "${c.s("kind")}: ${c.s("name")}"
            val input = c.o("input")
            when (c.s("kind")) {
                "pcommit" -> assertEquals(
                    name,
                    c.o("output").s("pCommit"),
                    DiskBackupManifest.pCommit(input.s("serverId"), input["keyslotGen"]!!.jsonPrimitive.long, input.b("passphrase")),
                )
                "sign" -> {
                    val out = c.o("output")
                    val m = DiskBackupManifest.parse(out["manifest"]!!)
                    assertEquals(name, out.s("statement"), String(DiskBackupManifest.statement(m)))
                    val pub = PqHybrid.hybridSigKeygen(input.b("stkEdSeed"), input.b("stkMldsaXi")).publicKey
                    PqHybrid.hybridVerify(pub, DiskBackupManifest.PURPOSE, DiskBackupManifest.statement(m), PqVectors.h(m.sig))
                    // Ed25519 and deterministic ML-DSA: the bytes match too.
                    val sk = input.b("stkEdSeed") + input.b("stkMldsaXi")
                    assertEquals(name, m.sig, PqHex.encode(PqHybrid.hybridSign(sk, DiskBackupManifest.PURPOSE, DiskBackupManifest.statement(m), deterministic = true)))
                }
                "verify", "open" -> {
                    val ex = input.o("expect")
                    val minGen = ex["minKeyslotGen"]?.jsonPrimitive?.longOrNull
                    var passphrase: ByteArray? = null
                    val got = code {
                        if (c.s("kind") == "open") {
                            passphrase = DiskBackupManifest.openVerified(
                                input.b("umk"), input.o("head"), input["backup"]!!, input["manifest"]!!, ex.s("accountId"), ex.s("serverId"), minGen,
                            ).first
                        } else {
                            DiskBackupManifest.verifyCopy(input.o("head"), input["backup"]!!, input["manifest"]!!, ex.s("accountId"), ex.s("serverId"), minGen)
                        }
                    }
                    assertEquals(name, c.s("expect"), got)
                    passphrase?.let { assertEquals(name, c.o("output").s("passphrase"), PqHex.encode(it)) }
                }
            }
        }
    }
}
