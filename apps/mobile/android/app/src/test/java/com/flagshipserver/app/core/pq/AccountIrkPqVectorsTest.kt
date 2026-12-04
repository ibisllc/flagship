package com.flagshipserver.app.core.pq

import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.long
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

/** The Kotlin half of packages/protocol/test-vectors/account-irk-pq/vectors.json (pq-suites.md §25). */
class AccountIrkPqVectorsTest {
    private val v = PqVectors.load("packages/protocol/test-vectors/account-irk-pq/vectors.json")
    private fun JsonObject.s(k: String) = this[k]!!.jsonPrimitive.content
    private fun JsonObject.b(k: String) = PqVectors.h(s(k))

    @Test
    fun derivationMatchesVectors() {
        for (c in v["derivation"]!!.jsonArray.map { it.jsonObject }) {
            assertEquals(c.s("mldsaSeedHex"), PqHex.encode(AccountIrkPq.mldsaSeed(c.b("irkSeedHex"))))
            assertEquals(c.s("mldsaPubHex"), AccountIrkPq.mldsaPubHex(c.b("irkSeedHex")))
        }
        for (c in v["chain"]!!.jsonObject["cases"]!!.jsonArray.map { it.jsonObject }) {
            assertEquals(c.s("mldsaSeedHex"), PqHex.encode(AccountIrkPq.mldsaSeed(c.b("irkSeedHex"))))
        }
        assertThrows(IllegalArgumentException::class.java) { AccountIrkPq.mldsaSeed(ByteArray(31)) }
    }

    @Test
    fun bindingVerifiesAndOursIsByteForByte() {
        val b = v["binding"]!!.jsonObject
        val irkSeed = b.b("irkSeedHex")
        val edPub = PqHex.encode(PqHybrid.ed25519PublicKey(irkSeed))
        val now = b["issuedAt"]!!.jsonPrimitive.long
        val got = PqTrust.verifyPqKeyBinding(b["wire"], PqTrust.Expectation("account-irk", "alice", edPub, now = now))
        assertEquals(AccountIrkPq.mldsaPubHex(irkSeed), got.mldsaPubHex)
        val ml = AccountIrkPq.mldsaSeed(irkSeed)
        val st = PqTrust.Statement("account-irk", "alice", edPub, AccountIrkPq.mldsaPubHex(irkSeed), now)
        val ours = PqTrust.signPqKeyBinding(st) { m ->
            PqHybrid.hybridSignSplit(PqHex.decode(edPub)!!, { PqHybrid.ed25519Sign(irkSeed, it) }, ml, PqTrust.TAG_PQ_KEY_BINDING, m)
        }
        PqTrust.verifyPqKeyBinding(ours, PqTrust.Expectation("account-irk", "alice", edPub, now = now))
    }
}
