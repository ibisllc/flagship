package com.flagshipserver.app.core.pq

import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.boolean
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.long
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

/**
 * The Kotlin signer of `flagship/command/v1` against packages/protocol/test-vectors/command-v1/vectors.json
 * (pq-suites.md §29): canonical bytes, payload hash, the deterministic signature and the replay identity byte for byte.
 */
class CommandV1VectorsTest {
    private val v = PqVectors.load("packages/protocol/test-vectors/command-v1/vectors.json")
    private fun JsonObject.s(k: String) = this[k]!!.jsonPrimitive.content
    private fun JsonObject.o(k: String) = this[k]!!.jsonObject
    private val creds get() = v.o("fixtures").o("credentials")

    private fun unsigned(w: JsonObject) = CommandV1.Unsigned(
        op = w.s("op"), accountId = w.s("accountId"), serverId = w.s("serverId"), signer = w.s("signer"),
        authVersion = w["authVersion"]!!.jsonPrimitive.long, stateHash = w.s("stateHash"), payload = w.o("payload"),
        nonce = w.s("nonce"), issuedAt = w["issuedAt"]!!.jsonPrimitive.long, expiresAt = w["expiresAt"]!!.jsonPrimitive.long,
    )

    private fun sign(cmd: CommandV1.Unsigned, name: String): CommandV1.Signed {
        val c = creds.o(name)
        return CommandV1.sign(cmd, PqVectors.h(c.s("edSeed")), PqVectors.h(c.s("mldsaXi")), deterministic = true)
    }

    private fun cases(kind: String) = v["cases"]!!.jsonArray.map { it.jsonObject }.filter { it.s("kind") == kind }

    @Test
    fun canonicalCases() {
        val list = cases("canonical")
        assertTrue(list.size >= 3)
        for (c in list) {
            val cmd = unsigned(c.o("input").o("command"))
            val out = c.o("output")
            assertEquals(c.s("name"), out.s("canonical"), CommandV1.canonical(cmd))
            assertEquals(c.s("name"), out.s("payloadHash"), CommandV1.payloadHash(cmd.payload))
            assertEquals(c.s("name"), out.s("opBinding"), CommandV1.opBinding(cmd))
            val s = sign(cmd, c.o("input").s("signAs"))
            val want = out.o("sig")
            assertEquals(CommandV1.Sig(want.s("cred"), want.s("ed"), want.s("mldsa")), s.sig)
            assertEquals(out.s("commandHash"), CommandV1.commandHash(s))
        }
    }

    @Test
    fun reSignsEveryVerifyingCommand() {
        for (c in cases("verify").filter { it.s("expect") == "ok" }) {
            val w = c.o("input").o("command")
            val name = creds.keys.first { creds.o(it).s("id") == w.s("signer") }
            val want = w.o("sig")
            assertEquals(c.s("name"), CommandV1.Sig(want.s("cred"), want.s("ed"), want.s("mldsa")), sign(unsigned(w), name).sig)
        }
    }

    @Test
    fun freshClassSensitivityAndOpBindingOfEveryVerifiedCommand() {
        val list = cases("verify").filter { it.s("expect") == "ok" }
        assertTrue(list.size >= 20)
        for (c in list) {
            val cmd = unsigned(c.o("input").o("command"))
            val out = c.o("output")
            assertEquals(c.s("name"), out.s("fresh"), CommandV1.freshClass(cmd.op, cmd.payload))
            assertEquals(c.s("name"), out["sensitive"]!!.jsonPrimitive.boolean, CommandV1.isSensitive(cmd.op, cmd.payload))
            assertEquals(c.s("name"), out.s("opBinding"), CommandV1.opBinding(cmd))
        }
    }

    @Test
    fun opIdCarriesTheIntentTime() {
        val id = CommandV1.opId(1_790_000_000_000L, ByteArray(8) { 0xab.toByte() })
        assertEquals(1_790_000_000_000L.toString(16).padStart(16, '0') + "ab".repeat(8), id)
    }

    @Test
    fun refusesAnOpOutsideTheTable() {
        val c = cases("canonical").first { it.s("name") == "canonical-com-read-token" }
        val cmd = unsigned(c.o("input").o("command")).copy(op = "server.reboot")
        try {
            sign(cmd, "browser")
            fail("signed an unknown op")
        } catch (e: PqHybridException) {
            assertEquals("unsupported-version", e.code)
        }
    }
}
