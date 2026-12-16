// Pins ServerBackupFormat to packages/protocol/test-vectors/server-backup (passcodes)
// and server-backup-v3 (opening a file), read from disk so a drift fails here. Mirrors the iOS
// ServerBackupFormatTests and ServerBackupPasscodeTests.

package com.flagshipserver.app.core

import com.flagshipserver.app.api.ServerBackupKdf
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.int
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.File
import java.security.MessageDigest

class ServerBackupFormatTest {
    private fun vectors(rel: String): JsonObject {
        val candidates = ArrayList<File>()
        System.getProperty("user.dir")?.let { candidates.add(File(it)) }
        runCatching { javaClass.protectionDomain?.codeSource?.location?.toURI()?.let { candidates.add(File(it)) } }
        for (start in candidates) {
            var dir: File? = start.absoluteFile
            var hops = 0
            while (dir != null && hops < 14) {
                val f = File(dir, rel)
                if (f.isFile) return Json.parseToJsonElement(f.readText()).jsonObject
                dir = dir.parentFile
                hops += 1
            }
        }
        fail("could not locate $rel")
        error("unreachable")
    }

    private val b: JsonObject by lazy { vectors("packages/protocol/test-vectors/server-backup/vectors.json") }
    private val v3: JsonObject by lazy { vectors("packages/protocol/test-vectors/server-backup-v3/vectors.json") }
    private fun JsonObject.s(k: String): String = this[k]!!.jsonPrimitive.content
    private fun JsonObject.hex(k: String): ByteArray = HexUtil.decode(s(k))!!
    private fun kdf(e: JsonElement?): ServerBackupKdf {
        val k = e!!.jsonObject
        return ServerBackupKdf(m = k["m"]!!.jsonPrimitive.int, t = k["t"]!!.jsonPrimitive.int, p = k["p"]!!.jsonPrimitive.int, saltHex = k.s("saltHex"))
    }
    private fun kindOf(block: () -> Unit): ServerBackupFormat.FormatException.Kind? = try {
        block()
        null
    } catch (e: ServerBackupFormat.FormatException) {
        e.kind
    }

    private fun case(name: String): JsonObject =
        v3["cases"]!!.jsonArray.map { it.jsonObject }.first { it.s("name") == name }
    private val fixtures get() = v3["fixtures"]!!.jsonObject
    private val input get() = case("open-umk")["input"]!!.jsonObject
    private fun file() = ServerBackupFormat.parse(input.s("file").toByteArray())
    private fun keys() = ServerBackupFormat.AccountKeys(listOf(input.hex("umk")), accountId = fixtures.s("accountId"))

    @Test fun opensWithTheAccountKeyARetiredOneOrThePasscode() {
        val f = file()
        val viaAccount = ServerBackupFormat.openWithAccountKeys(f, keys())!!
        assertEquals("account", viaAccount.via)
        assertEquals(fixtures.s("contentKey"), HexUtil.encode(viaAccount.contentKey))
        val retired = ServerBackupFormat.AccountKeys(listOf(ByteArray(32) { 9 }, input.hex("umk")))
        assertEquals("account", ServerBackupFormat.openWithAccountKeys(f, retired)!!.via)
        assertNull(ServerBackupFormat.openWithAccountKeys(f, ServerBackupFormat.AccountKeys(listOf(ByteArray(32) { 9 }))))
        assertNull(ServerBackupFormat.openWithAccountKeys(f, ServerBackupFormat.AccountKeys(listOf(input.hex("umk")), accountId = "00".repeat(16))))

        val pass = case("open-passcode")["input"]!!.jsonObject.s("passcode")
        val viaPass = ServerBackupFormat.openWithPasscode(f, pass)
        assertEquals("passcode", viaPass.via)
        assertArrayEquals(viaAccount.contentKey, viaPass.contentKey)
        assertEquals(viaAccount.body, viaPass.body)
        assertEquals(
            ServerBackupFormat.FormatException.Kind.WRONG_PASSCODE,
            kindOf { ServerBackupFormat.openWithPasscode(f, case("open-passcode-wrong")["input"]!!.jsonObject.s("passcode")) },
        )
        val noPass = f.copy(slots = f.slots.filter { it.kind != "passcode" })
        assertEquals(ServerBackupFormat.FormatException.Kind.NO_PASSCODE, kindOf { ServerBackupFormat.openWithPasscode(noPass, pass) })
    }

    @Test fun opensWithTheAccountSlotAndSaysWhyNot() = runBlocking {
        val f = file()
        var calls = 0
        val flaky = ServerBackupFormat.openWithAccountSlot(f, { calls += 1; if (calls == 1) throw IllegalStateException("prompt failed") else keys() }, retryDelayMs = 0)
        assertTrue(flaky is ServerBackupFormat.AccountOpen.Opened)
        assertEquals(2, calls)
        calls = 0
        assertEquals(
            ServerBackupFormat.AccountOpen.KeyUnavailable,
            ServerBackupFormat.openWithAccountSlot(f, { calls += 1; throw IllegalStateException("cancelled") }, retryDelayMs = 0),
        )
        assertEquals(2, calls)
        val other = ServerBackupFormat.AccountKeys(listOf(ByteArray(32) { 9 }))
        assertEquals(ServerBackupFormat.AccountOpen.NotThisAccount, ServerBackupFormat.openWithAccountSlot(f, { other }, retryDelayMs = 0))
        val passcodeOnly = f.copy(slots = f.slots.filter { it.kind == "passcode" })
        assertEquals(ServerBackupFormat.AccountOpen.NoAccountSlot, ServerBackupFormat.openWithAccountSlot(passcodeOnly, { keys() }, retryDelayMs = 0))
    }

    @Test fun passcodeRulesGeneratorAndNormalization() {
        val rules = b["passcodeRules"]!!.jsonObject
        for (p in rules["ok"]!!.jsonArray.map { it.jsonPrimitive.content }) assertNull(p, ServerBackupFormat.passcodeProblem(p))
        for (p in rules["weak"]!!.jsonArray.map { it.jsonPrimitive.content }) assertNotNull(p, ServerBackupFormat.passcodeProblem(p))
        assertEquals(b.s("alphabet"), ServerBackupFormat.PASSCODE_ALPHABET)
        val g = b["generatedPasscode"]!!.jsonObject
        var bytes = g.hex("rngBytesHex")
        val made = ServerBackupFormat.generatePasscode { n ->
            val out = bytes.copyOfRange(0, n)
            bytes = bytes.copyOfRange(n, bytes.size)
            out
        }
        assertEquals(g.s("passcode"), made)
        val random = ServerBackupFormat.generatePasscode()
        assertTrue(random, Regex("^[${ServerBackupFormat.PASSCODE_ALPHABET}]{4}(-[${ServerBackupFormat.PASSCODE_ALPHABET}]{4}){4}$").matches(random))
        assertEquals("Café", ServerBackupFormat.normalizePasscode("  Café \n"))

        val small = kdf(b["passcodeKdf"])
        assertEquals(b.s("passcodeKekHex"), HexUtil.encode(ServerBackupFormat.passcodeKek(b.s("passcode"), small)))
        for (n in b["normalize"]!!.jsonArray.map { it.jsonObject }) {
            assertEquals(n.s("kekHex"), HexUtil.encode(ServerBackupFormat.passcodeKek(n.s("input"), small)))
        }
        assertEquals(
            ServerBackupFormat.FormatException.Kind.DAMAGED,
            kindOf { ServerBackupFormat.passcodeKek("x", small.copy(m = 4)) },
        )
    }

    @Test fun theDefaultCostKekMatches() {
        val d = b["defaultParamsKdf"]!!.jsonObject
        val k = kdf(d["kdf"])
        assertEquals(ServerBackupFormat.DEFAULT_ARGON_M, k.m)
        assertEquals(ServerBackupFormat.DEFAULT_ARGON_T, k.t)
        assertEquals(ServerBackupFormat.DEFAULT_ARGON_P, k.p)
        assertEquals(d.s("kekHex"), HexUtil.encode(ServerBackupFormat.passcodeKek(d.s("passcode"), k)))
    }

    @Test fun checksTheDataFileBySizeAndHash() = runBlocking {
        val raw = ServerBackupFormat.DATA_MAGIC.toByteArray() + ByteArray(5_000) { 3 }
        val sha = HexUtil.encode(MessageDigest.getInstance("SHA-256").digest(raw))
        val info = ServerBackupFormat.DataInfo("home.flagship-data", raw.size.toLong(), sha, 1 shl 20)
        val open = { ByteArrayInputStream(raw) }
        val seen = mutableListOf<Long>()
        ServerBackupFormat.checkDataFile(raw.size.toLong(), open, info, sliceBytes = 1_000) { seen += it }
        assertEquals(raw.size.toLong(), seen.last())
        assertEquals(6, seen.size)

        assertEquals(ServerBackupFormat.PickedKind.DATA, ServerBackupFormat.classify(raw.copyOf(64), raw.size.toLong()))
        assertEquals(ServerBackupFormat.PickedKind.BACKUP, ServerBackupFormat.classify("{\"magic\"".toByteArray(), 100))
        assertNull(ServerBackupFormat.classify("{\"magic\"".toByteArray(), ServerBackupFormat.BACKUP_FILE_MAX_BYTES + 1L))
        assertNull(ServerBackupFormat.classify("hello".toByteArray(), 5))

        suspend fun failure(size: Long, info: ServerBackupFormat.DataInfo, bytes: ByteArray = raw): ServerBackupFormat.DataCheckException? = try {
            ServerBackupFormat.checkDataFile(size, { ByteArrayInputStream(bytes) }, info, sliceBytes = 1_000)
            null
        } catch (e: ServerBackupFormat.DataCheckException) {
            e
        }
        val mismatch = failure(raw.size.toLong(), info.copy(sha256 = "00".repeat(32)))!!
        assertEquals(ServerBackupFormat.DataCheckException.Kind.MISMATCH, mismatch.kind)
        assertEquals("The data file doesn't match the backup file: it was changed or is damaged.", mismatch.message)
        val wrongSize = failure(raw.size.toLong(), info.copy(bytes = raw.size + 1L))!!
        assertEquals(ServerBackupFormat.DataCheckException.Kind.WRONG_SIZE, wrongSize.kind)
        assertEquals("That data file isn't this backup's (it should be home.flagship-data).", wrongSize.message)
        val notData = ByteArray(raw.size) { 1 }
        assertEquals(ServerBackupFormat.DataCheckException.Kind.NOT_DATA, failure(raw.size.toLong(), info, notData)!!.kind)
        val cut = raw.copyOf(raw.size - 10)
        assertEquals(ServerBackupFormat.DataCheckException.Kind.UNREADABLE, failure(raw.size.toLong(), info, cut)!!.kind)
    }
}
