// Flagship Vault on Android against packages/protocol/test-vectors/vault (ids, owner key, slots, the signed bytes and
// the block prices), and the owner calls against a fake `.com`. Mirrors the iOS FlagshipVaultTests.

package com.flagshipserver.app.core.vault

import com.flagshipserver.app.core.HexUtil
import com.flagshipserver.app.core.payments.PaymentsConfig
import com.flagshipserver.app.core.voici.VoiciVectorsTest.Companion.vectorsFile
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.long
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class FlagshipVaultTest {
    private val V = Json.parseToJsonElement(vectorsFile("packages/protocol/test-vectors/vault/vectors.json").readText()).jsonObject
    private fun JsonObject.s(k: String) = this[k]!!.jsonPrimitive.content
    private val umk = HexUtil.decode(V.s("umkSeedHex"))!!

    @Test fun derivesTheVaultIdOwnerKeyAndSlots() {
        val k = FlagshipVault.keys(umk)
        assertEquals(V.s("vaultId"), k.vaultId)
        assertEquals(V.s("ownerPub"), k.ownerPub)
        for (e in V["slots"]!!.jsonArray) {
            val o = e.jsonObject
            assertEquals(o.s("slot"), FlagshipVault.slot(umk, o.s("serverDomain")))
        }
        assertEquals(V["slots"]!!.jsonArray[0].jsonObject.s("slot"), FlagshipVault.keys(umk, "home.harry.flagship.services").slot)
    }

    @Test fun buildsAndSignsTheBytes() {
        val k = FlagshipVault.keys(umk)
        val open = V["open"]!!.jsonObject
        val ob = FlagshipVault.openCanonical(open.s("vaultId"), open.s("ownerPub"), open["issuedAt"]!!.jsonPrimitive.long)
        assertEquals(open.s("canonical"), ob.decodeToString())
        assertEquals(open.s("signature"), FlagshipVault.sign(k.seed, ob))
        val w = V["writer"]!!.jsonObject
        val wb = FlagshipVault.writerCanonical(w.s("vaultId"), w.s("slot"), w.s("writerPub"), w["issuedAt"]!!.jsonPrimitive.long)
        assertEquals(w.s("canonical"), wb.decodeToString())
        assertEquals(w.s("signature"), FlagshipVault.sign(k.seed, wb))
        val writerSeed = HexUtil.decode(V.s("writerSeedHex"))!!
        for (e in V["requests"]!!.jsonArray) {
            val r = e.jsonObject
            val req = VaultRequest(r.s("vaultId"), r.s("signerPub"), r.s("op"), r.s("slot"), r.s("object"), r.s("arg"), r["issuedAt"]!!.jsonPrimitive.long)
            val bytes = FlagshipVault.requestCanonical(req)
            assertEquals(r.s("canonical"), bytes.decodeToString())
            assertEquals(r.s("signature"), FlagshipVault.sign(if (r.s("by") == "owner") k.seed else writerSeed, bytes))
        }
    }

    @Test fun pricesBlocksLikeTheProtocol() {
        for (e in V["pricing"]!!.jsonArray) {
            val p = e.jsonObject
            assertEquals(p["unitsPerMonth"]!!.jsonPrimitive.long, PaymentsConfig.DEFAULT.vault.unitsPerMonth(p["blocks"]!!.jsonPrimitive.long))
        }
    }

    /** A `.com` that answers the vault routes as control-plane vault.ts does, for the calls the phone makes. */
    class FakeVaultCom : VaultTransport {
        val posts = mutableListOf<Pair<String, JsonObject>>()
        var objects = listOf<JsonObject>()
        var refuse: String? = null
        override suspend fun post(path: String, body: JsonObject): JsonObject {
            posts += path to body
            refuse?.let { throw VaultError(it, 409) }
            if (path != "/api/vault/request") return JsonObject(mapOf("ok" to JsonPrimitive(true)))
            return when (body["request"]!!.jsonObject["op"]!!.jsonPrimitive.content) {
                "status" -> JsonObject(mapOf("state" to JsonPrimitive("active"), "capacityBytes" to JsonPrimitive(50L * 1024 * 1024 * 1024), "usedBytes" to JsonPrimitive(0), "paidBlocks" to JsonPrimitive(1), "paidUntil" to JsonPrimitive(2_000_000_000_000L)))
                "list" -> JsonObject(mapOf("objects" to JsonArray(objects)))
                "download" -> JsonObject(mapOf("url" to JsonPrimitive("https://bucket.example/x?sig=1"), "bytes" to JsonPrimitive(64L * 1024 * 1024)))
                else -> JsonObject(emptyMap())
            }
        }
        override suspend fun included(username: String, body: JsonObject): JsonObject = throw VaultError("no-included-space", 409)
    }

    @Test fun ownerCallsAreSignedAndNameNoAccount() = runBlocking {
        val com = FakeVaultCom()
        val s = VaultService(com) { 1_800_000_000_000L }
        val keys = FlagshipVault.keys(umk, "home.harry.flagship.services")
        s.openFor(keys, keys.slot!!, "EA".repeat(32))
        assertEquals(listOf("/api/vault/open", "/api/vault/writers"), com.posts.map { it.first })
        assertEquals("ea".repeat(32), com.posts[1].second.s("writerPub"))
        assertEquals(1, s.status(umk).paidBlocks)
        val req = com.posts.last().second["request"]!!.jsonObject
        assertEquals(keys.ownerPub, req.s("signerPub"))
        assertTrue(com.posts.none { it.second.toString().contains("harry") })
        com.objects = listOf(
            JsonObject(mapOf("slot" to JsonPrimitive(keys.slot!!), "object" to JsonPrimitive("aa".repeat(16)), "bytes" to JsonPrimitive(1), "createdAt" to JsonPrimitive(5))),
            JsonObject(mapOf("slot" to JsonPrimitive("ff".repeat(16)), "object" to JsonPrimitive("bb".repeat(16)), "bytes" to JsonPrimitive(2), "createdAt" to JsonPrimitive(9))),
        )
        val list = s.list(umk, listOf("Home.harry.flagship.services"))
        assertEquals(listOf("bb".repeat(16), "aa".repeat(16)), list.map { it.obj })
        assertNull(list[0].server)
        assertEquals("Home.harry.flagship.services", list[1].server)
        assertEquals("https://bucket.example/x?sig=1" to 64L * 1024 * 1024, s.download(umk, keys.slot!!, "aa".repeat(16)))
    }
}
