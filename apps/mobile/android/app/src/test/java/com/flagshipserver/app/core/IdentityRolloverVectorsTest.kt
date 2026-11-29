package com.flagshipserver.app.core

import com.flagshipserver.app.core.pq.PqVectors
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.long
import kotlinx.serialization.json.put
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

// The Kotlin half of packages/protocol/test-vectors/identity-rollover/vectors.json, and the run after an account-key
// change: "Shared with me" moves to the new key's list, each share and joined app gets its move once, a server that
// knew an older key is asked with it, and an unreachable one waits for the next pass.
class IdentityRolloverVectorsTest {
    private val v = PqVectors.load("packages/protocol/test-vectors/identity-rollover/vectors.json")
    private fun JsonObject.s(k: String) = this[k]!!.jsonPrimitive.content
    private fun JsonObject.o(k: String) = this[k]!!.jsonObject
    private val oldUmk = PqVectors.h(v.o("umk").s("oldSeedHex"))
    private val newUmk = PqVectors.h(v.o("umk").s("newSeedHex"))

    private fun shareOf(f: JsonObject) = IdentityRollover.ShareMove(f.s("serverDomain"), f.s("shareId"), f.s("oldMemberPubHex"), f.s("newMemberPubHex"), f.s("rolloverKeyPubHex"), f["issuedAt"]!!.jsonPrimitive.long)
    private fun appOf(f: JsonObject) = IdentityRollover.AppMove(f.s("accountZone"), f.s("appRef"), f.s("oldAidPubHex"), f.s("newAidPubHex"), f.s("rolloverKeyPubHex"), f["issuedAt"]!!.jsonPrimitive.long)

    @Test
    fun keysAndSignaturesByteForByte() {
        val s = v.o("share")
        val sf = s.o("fields")
        assertEquals(sf.s("oldMemberPubHex"), IdentityRollover.pubHex(ServerShare.deriveShareMemberKeySeed(oldUmk, sf.s("shareId"))))
        assertEquals(sf.s("newMemberPubHex"), IdentityRollover.pubHex(ServerShare.deriveShareMemberKeySeed(newUmk, sf.s("shareId"))))
        assertEquals(sf.s("rolloverKeyPubHex"), IdentityRollover.pubHex(IdentityRollover.shareRolloverSeed(newUmk, sf.s("serverDomain"), sf.s("shareId"))))
        assertEquals(s.s("canonical"), String(IdentityRollover.canonical(shareOf(sf)), Charsets.UTF_8))
        val k = s.o("keys")
        val signed = IdentityRollover.sign(shareOf(sf), PqVectors.h(k.s("oldMemberSeedHex")), PqVectors.h(k.s("newMemberSeedHex")), PqVectors.h(k.s("rolloverSeedHex")), buildJsonObject { })
        assertEquals(s.s("oldSignature"), signed.s("oldSignature"))
        assertEquals(s.s("newSignature"), signed.s("newSignature"))
        assertEquals(s.s("rolloverSignature"), signed.s("rolloverSignature"))

        val a = v.o("app")
        val af = a.o("fields")
        assertEquals(af.s("oldAidPubHex"), IdentityRollover.pubHex(ServerKeys.deriveAppAccountIdSeed(oldUmk, af.s("accountZone"), af.s("appRef"))))
        assertEquals(af.s("newAidPubHex"), IdentityRollover.pubHex(ServerKeys.deriveAppAccountIdSeed(newUmk, af.s("accountZone"), af.s("appRef"))))
        assertEquals(af.s("rolloverKeyPubHex"), IdentityRollover.pubHex(IdentityRollover.appRolloverSeed(newUmk, af.s("accountZone"), af.s("appRef"))))
        assertEquals(a.s("canonical"), String(IdentityRollover.canonical(appOf(af)), Charsets.UTF_8))
        val ak = a.o("keys")
        val app = IdentityRollover.sign(appOf(af), PqVectors.h(ak.s("oldAidSeedHex")), PqVectors.h(ak.s("newAidSeedHex")), PqVectors.h(ak.s("rolloverSeedHex")), buildJsonObject { })
        assertEquals(a.s("oldSignature"), app.s("oldSignature"))
        assertEquals(a.s("newSignature"), app.s("newSignature"))
        assertEquals(a.s("rolloverSignature"), app.s("rolloverSignature"))

        val r = v.o("request")
        val rf = r.o("fields")
        assertEquals(r.s("canonical"), String(IdentityRollover.canonicalAttestationRequest(rf.s("username"), rf.s("deviceId"), rf.s("keyPubHex"), rf["issuedAt"]!!.jsonPrimitive.long), Charsets.UTF_8))
    }

    @Test
    fun refusesEveryRefuseCase() {
        val cases = v["refuse"]!!.jsonArray.map { it.jsonObject }
        assertTrue(cases.size > 5)
        for (c in cases) {
            val f = c.o("fields")
            try {
                if (c.s("kind") == "share") IdentityRollover.canonical(shareOf(f)) else IdentityRollover.canonical(appOf(f))
                fail("accepted: ${c.s("name")}")
            } catch (_: IllegalArgumentException) { }
        }
    }

    private class FakeIo(val share: SharedEntry, val answer: (String, JsonObject) -> Pair<Int, String?>) : IdentityRollover.Io {
        val inboxes = mutableMapOf<String, MutableList<SharedEntry>>()
        val posted = mutableListOf<Pair<String, JsonObject>>()
        val attested = mutableListOf<String>()
        override suspend fun inbox(umk: ByteArray) = inboxes[HexUtil.encode(umk)].orEmpty().toList()
        override suspend fun saveInbox(umk: ByteArray, entry: SharedEntry) { inboxes.getOrPut(HexUtil.encode(umk)) { mutableListOf() } += entry.copy(entryId = "n1") }
        override suspend fun deleteInbox(umk: ByteArray, entryId: String) { inboxes[HexUtil.encode(umk)]?.removeAll { it.entryId == entryId } }
        override suspend fun attest(keyPubHex: String): JsonObject { attested += keyPubHex; return buildJsonObject { put("keyKind", "rollover") } }
        override suspend fun post(host: String, path: String, body: JsonObject): Pair<Int, String?> { posted += "https://$host$path" to body; return answer(path, body) }
        override fun joinedApps() = listOf("home.alice.flagship.services" to "alice--chess")
        override fun dataApex() = "flagship.services"
        override fun now() = 1_795_000_000_000L
    }

    private class MemStore : IdentityRollover.DoneStore {
        val m = mutableMapOf<Long, Set<String>>()
        override fun done(toEpoch: Long) = m[toEpoch].orEmpty()
        override fun save(toEpoch: Long, done: Set<String>, total: Int) { m[toEpoch] = done }
    }

    private val sf get() = v.o("share").o("fields")
    private val entry get() = SharedEntry("e1", sf.s("shareId"), "aa".repeat(32), sf.s("serverDomain"), "Home", 1)

    @Test
    fun movesSharedWithMeAndEachRelationshipOnce() = runBlocking {
        val io = FakeIo(entry) { _, _ -> 200 to null }
        io.inboxes[HexUtil.encode(oldUmk)] = mutableListOf(entry)
        val store = MemStore()
        val p = IdentityRollover.run(newUmk, listOf(oldUmk), 1L, io, store)
        assertEquals(IdentityRollover.Progress(2, 2), p)
        assertEquals(listOf(sf.s("shareId")), io.inboxes[HexUtil.encode(newUmk)]!!.map { it.shareId })
        assertTrue(io.inboxes[HexUtil.encode(oldUmk)]!!.isEmpty())
        assertEquals(listOf("https://${sf.s("serverDomain")}/api/shares/rollover", "https://home.alice.flagship.services/api/service-access/aid-rollover"), io.posted.map { it.first })
        val share = io.posted[0].second.o("rollover").o("rollover")
        assertEquals(sf.s("oldMemberPubHex"), share.s("oldMemberPubHex"))
        assertEquals(sf.s("newMemberPubHex"), share.s("newMemberPubHex"))
        // Each move asks `.com` about its own rollover key only.
        assertEquals(sf.s("rolloverKeyPubHex"), io.attested[0])
        assertEquals(2, io.attested.toSet().size)
        IdentityRollover.run(newUmk, listOf(oldUmk), 1L, io, store)
        assertEquals(2, io.posted.size)
    }

    @Test
    fun asksWithAnOlderKeyAndKeepsAnOfflineServerForLater() = runBlocking {
        val third = ByteArray(32) { 0x53 }
        val io = FakeIo(entry) { path, body ->
            if (path.contains("aid-rollover")) 0 to null
            else if (body.o("rollover").o("rollover").s("oldMemberPubHex") == sf.s("oldMemberPubHex")) 200 to null
            else 403 to "not-this-share"
        }
        io.inboxes[HexUtil.encode(oldUmk)] = mutableListOf(entry)
        val p = IdentityRollover.run(third, listOf(newUmk, oldUmk), 2L, io, MemStore())
        assertEquals(IdentityRollover.Progress(1, 2), p)
        assertEquals(2, io.posted.count { it.first.contains("/api/shares/") })
    }
}
