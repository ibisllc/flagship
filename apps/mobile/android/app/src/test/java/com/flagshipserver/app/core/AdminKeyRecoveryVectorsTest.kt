package com.flagshipserver.app.core

import com.flagshipserver.app.core.pq.PqVectors
import com.google.crypto.tink.subtle.Ed25519Sign
import com.google.crypto.tink.subtle.Ed25519Verify
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.long
import kotlinx.serialization.json.put
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

// The Kotlin half of packages/protocol/test-vectors/admin-root-recovery/vectors.json, and the phone's ask → release
// against a stand-in `.com` that keeps the wait: the escrow comes back only to the request key, only after the wait,
// only as the root the account pins.
class AdminKeyRecoveryVectorsTest {
    private val v = PqVectors.load("packages/protocol/test-vectors/admin-root-recovery/vectors.json")
    private fun JsonObject.s(k: String) = this[k]!!.jsonPrimitive.content
    private fun JsonObject.l(k: String) = this[k]!!.jsonPrimitive.long

    private fun canonical(kind: String, f: JsonObject): ByteArray = when (kind) {
        "request" -> AdminKeyRecovery.canonicalRequest(f.s("username"), f.s("requestPubHex"), f.s("adminRootPubHex"), f.l("issuedAt"))
        "veto" -> AdminKeyRecovery.canonicalVeto(f.s("username"), f.s("requestPubHex"), f.l("initiatedAt"), f.l("completesAt"), f.s("vetoerPubHex"), f.l("issuedAt"))
        "cancel" -> AdminKeyRecovery.canonicalCancel(f.s("username"), f.s("requestPubHex"), f.l("issuedAt"))
        "release" -> AdminKeyRecovery.canonicalRelease(f.s("username"), f.s("requestPubHex"), f.l("initiatedAt"), f.l("issuedAt"))
        else -> error(kind)
    }

    @Test fun statementsMatchTheVectors() {
        for (s in v["statements"]!!.jsonArray.map { it.jsonObject }) {
            val bytes = canonical(s.s("name"), s["fields"]!!.jsonObject)
            assertEquals(s.s("canonical"), String(bytes, Charsets.UTF_8))
            val seed = PqVectors.h(s.s("signerSeedHex"))
            Ed25519Verify(Ed25519Sign.KeyPair.newKeyPairFromSeed(seed).publicKey).verify(PqVectors.h(s.s("signature")), bytes)
        }
    }

    @Test fun refusesWhatEveryBuilderRefuses() {
        for (r in v["refuse"]!!.jsonArray.map { it.jsonObject }) {
            val f = r["fields"]!!.jsonObject
            try {
                // A fractional time can't become a Long: that is the refusal for this port.
                val ok = runCatching { canonical(r.s("kind"), f) }.isSuccess
                if (ok) fail("${r.s("name")} must be refused")
            } catch (_: IllegalArgumentException) {
            }
        }
    }

    @Test fun wrapKeyOpensTheEscrow() {
        val e = v["escrow"]!!.jsonObject
        val key = AdminRootEscrow.wrapKey(PqVectors.h(e.s("prfSecretHex")))
        assertEquals(e.s("wrapKeyHex"), HexUtil.encode(key))
        assertArrayEquals(PqVectors.h(e.s("adminRootSeedHex")), AdminRootEscrow.unwrapWithKey(e.s("wrappedAdminRoot"), key))
    }

    private class MemStore : AdminKeyRecovery.Store {
        var p: AdminKeyRecovery.Pending? = null
        override fun load(username: String) = p
        override fun save(username: String, p: AdminKeyRecovery.Pending) { this.p = p }
        override fun forget(username: String) { p = null }
    }

    /** `.com` as far as the phone sees it: the wait, the request key, the pinned root. */
    private inner class FakeCom(var clock: Long) : AdminKeyRecovery.Com {
        val e = v["escrow"]!!.jsonObject
        var req: JsonObject? = null
        var initiatedAt = 0L
        var vetoed = false
        override suspend fun call(method: String, path: String, body: JsonObject?): Pair<Int, JsonObject?> {
            fun rec(state: String) = buildJsonObject {
                put("recovery", buildJsonObject {
                    put("requestPubHex", req!!.s("requestPubHex")); put("adminRootPubHex", e.s("adminRootPubHex"))
                    put("initiatedAt", initiatedAt); put("completesAt", initiatedAt + 1000); put("state", state)
                })
            }
            return when {
                path.endsWith("/admin-root-recovery") && method == "POST" -> {
                    val r = body!!["request"]!!.jsonObject
                    assertEquals("tok", body["recoveryProof"]!!.jsonObject.s("token"))
                    val bytes = AdminKeyRecovery.canonicalRequest(r.s("username"), r.s("requestPubHex"), r.s("adminRootPubHex"), r.l("issuedAt"))
                    Ed25519Verify(PqVectors.h(r.s("requestPubHex"))).verify(PqVectors.h(body.s("signature")), bytes)
                    req = r; initiatedAt = clock
                    200 to rec("waiting")
                }
                path.endsWith("/release") -> {
                    val r = body!!["release"]!!.jsonObject
                    if (r.s("requestPubHex") != req!!.s("requestPubHex")) return 404 to null
                    if (vetoed) return 403 to buildJsonObject { put("code", "admin-key-recovery-vetoed") }
                    if (clock < initiatedAt + 1000) return 425 to buildJsonObject { put("code", "admin-key-recovery-waiting") }
                    200 to buildJsonObject { put("wrappedAdminRoot", e.s("wrappedAdminRoot")); put("adminRootPubHex", e.s("adminRootPubHex")) }
                }
                path.endsWith("/veto") -> { vetoed = true; 200 to buildJsonObject { put("vetoed", true) } }
                else -> 404 to null
            }
        }
    }

    @Test fun asksWaitsAndGetsTheRootBack() = runBlocking {
        val e = v["escrow"]!!.jsonObject
        val com = FakeCom(1_800_000_000_000)
        val store = MemStore()
        val st = AdminKeyRecovery.begin("alice", e.s("adminRootPubHex"), PqVectors.h(e.s("wrapKeyHex")), "tok", null, com, store, { com.clock })
        assertEquals("waiting", st.state)
        assertEquals(st.requestPubHex, store.p!!.requestPubHex)
        try {
            AdminKeyRecovery.release("alice", com, store, { com.clock }); fail("released before the wait")
        } catch (r: AdminKeyRecovery.Refused) {
            assertEquals("admin-key-recovery-waiting", r.code)
        }
        com.clock += 1000
        assertArrayEquals(PqVectors.h(e.s("adminRootSeedHex")), AdminKeyRecovery.release("alice", com, store, { com.clock }))
        assertNull(store.p)
    }

    @Test fun refusesAnEscrowTheRecordDoesNotName() = runBlocking {
        val e = v["escrow"]!!.jsonObject
        val com = FakeCom(1)
        val store = MemStore()
        AdminKeyRecovery.begin("alice", e.s("adminRootPubHex"), PqVectors.h(e.s("wrapKeyHex")), "tok", "00".repeat(32), com, store, { com.clock })
        com.clock += 1000
        try {
            AdminKeyRecovery.release("alice", com, store, { com.clock }); fail("took an escrow the record does not name")
        } catch (r: AdminKeyRecovery.Refused) {
            assertEquals("escrow-mismatch", r.code)
        }
        assertTrue(store.p != null)
    }

    @Test fun aVetoSignsTheExactRequest() = runBlocking {
        val veto = v["statements"]!!.jsonArray.map { it.jsonObject }.first { it.s("name") == "veto" }
        val f = veto["fields"]!!.jsonObject
        val seed = PqVectors.h(veto.s("signerSeedHex"))
        val com = FakeCom(f.l("issuedAt"))
        com.req = buildJsonObject { put("requestPubHex", f.s("requestPubHex")) }
        var signed: ByteArray? = null
        AdminKeyRecovery.veto(
            "alice", AdminKeyRecovery.Status(f.s("requestPubHex"), "00".repeat(32), f.l("initiatedAt"), f.l("completesAt"), "waiting"),
            f.s("vetoerPubHex"), { b -> signed = b; Ed25519Sign(seed).sign(b) }, com, { f.l("issuedAt") },
        )
        assertEquals(veto.s("canonical"), String(signed!!, Charsets.UTF_8))
        assertTrue(com.vetoed)
    }
}
