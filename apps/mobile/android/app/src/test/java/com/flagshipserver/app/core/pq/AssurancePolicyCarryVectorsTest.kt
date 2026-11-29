package com.flagshipserver.app.core.pq

import com.flagshipserver.app.core.CheckedEd25519Verify
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.boolean
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.long
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

// test-vectors/assurance-policy/carry.json: the carry that continues a policy chain under an account's new name.
class AssurancePolicyCarryVectorsTest {
    private val v = PqVectors.load("packages/protocol/test-vectors/assurance-policy/carry.json")
    private val yes = AssurancePolicyCarry.CarryCheck { _, _ -> AssurancePolicy.SignatureVerdict(suiteVerified = true, signerActive = true) }

    private fun state(o: JsonObject): AssurancePolicy.PolicyState {
        val sc = o["scope"]!!.jsonObject
        return AssurancePolicy.PolicyState(
            AssurancePolicy.Scope(sc["kind"]!!.jsonPrimitive.content, sc["id"]!!.jsonPrimitive.content),
            o["profile"]!!.jsonPrimitive.content, o["rollout"]!!.jsonPrimitive.content, o["generation"]!!.jsonPrimitive.long,
            o["headDigest"]!!.jsonPrimitive.content, o["enforcedEver"]!!.jsonPrimitive.boolean,
        )
    }

    @Test
    fun canonicalBytesAndDigests() {
        val c = v["carry"]!!.jsonObject
        val carry = AssurancePolicyCarry.carryFromJson(c["carry"]!!.jsonObject)
        assertEquals(c["canonical"]!!.jsonPrimitive.content, String(AssurancePolicyCarry.canonical(carry), Charsets.UTF_8))
        assertEquals(c["digest"]!!.jsonPrimitive.content, AssurancePolicyCarry.digest(carry))
        val order = AssurancePolicyCarry.renameOrderFromJson(v["cases"]!!.jsonArray[0].jsonObject["renameOrder"]!!.jsonObject)!!
        assertEquals(v["renameOrderDigest"]!!.jsonPrimitive.content, AssurancePolicyCarry.renameOrderDigest(order))
    }

    @Test
    fun scopeIdsUnderTheNewName() {
        for (e in v["renamedScopeIds"]!!.jsonArray) {
            val o = e.jsonObject
            val want = o["expected"].let { if (it == null || it is JsonNull) null else it.jsonPrimitive.content }
            assertEquals(want, AssurancePolicyCarry.renamedScopeId(o["kind"]!!.jsonPrimitive.content, o["id"]!!.jsonPrimitive.content, o["oldName"]!!.jsonPrimitive.content, o["newName"]!!.jsonPrimitive.content))
        }
    }

    @Test
    fun everyCaseDecidesAsTheVectorsSay() {
        val authority = PqVectors.h(v["authorityPubHex"]!!.jsonPrimitive.content)
        for (e in v["cases"]!!.jsonArray) {
            val c = e.jsonObject
            val name = c["name"]!!.jsonPrimitive.content
            val order = (c["renameOrder"] as? JsonObject)?.let { AssurancePolicyCarry.renameOrderFromJson(it)!! }
            if (order != null) CheckedEd25519Verify(authority).verify(PqVectors.h(order.signatureHex), order.canonical())
            val expect = c["expect"]!!.jsonObject
            val carry = AssurancePolicyCarry.carryFromJson(c["carry"]!!.jsonObject)
            try {
                val got = AssurancePolicyCarry.apply(state(c["state"]!!.jsonObject), carry, c["account"]!!.jsonPrimitive.content, order, yes)
                assertTrue(name, expect["ok"]!!.jsonPrimitive.boolean)
                assertEquals(name, state(expect["state"]!!.jsonObject), got)
            } catch (x: PolicyException) {
                assertEquals(name, expect["error"]?.jsonPrimitive?.content, x.code)
            }
        }
    }

    @Test
    fun aReplayFollowsACarriedChainOnlyWithAVerifiedRenameOrder() {
        val c0 = v["cases"]!!.jsonArray[0].jsonObject
        val order = AssurancePolicyCarry.renameOrderFromJson(c0["renameOrder"]!!.jsonObject)!!
        val oldScope = AssurancePolicy.Scope("installation", "home.brave-otter.flagship.services")
        val head = AssurancePolicy.Change("brave-otter", oldScope, "compatibility", "strict", 1, AssurancePolicy.GENESIS_DIGEST, "a".repeat(64), emptyList(), null, "admin-root", "ab".repeat(32), PqTrust.SUITE_HYBRID, 1)
        val held = AssurancePolicy.PolicyState(oldScope, "strict", "enforced", 1, AssurancePolicy.digest(head), true)
        val carry = AssurancePolicyCarry.Carry("alice", AssurancePolicy.Scope("installation", "home.alice.flagship.services"), "brave-otter", oldScope.id, 1, held.headDigest,
            AssurancePolicyCarry.renameOrderDigest(order), "strict", 2, "admin-root", "ab".repeat(32), PqTrust.SUITE_HYBRID, 2)
        val env = PqTrust.SignatureEnvelope(PqTrust.SUITE_HYBRID, "00")
        val entries = listOf(AssurancePolicyCarry.Entry.Change(AssurancePolicy.SignedChange(head, env)), AssurancePolicyCarry.Entry.Carried(carry, order, env))
        val ok = AssurancePolicy.SignatureVerdict(true, true)
        val prepare: (AssurancePolicy.PolicyState, AssurancePolicy.Change) -> AssurancePolicy.PolicyState = { s, _ -> s.copy(rollout = "prepared") }
        fun replay(accept: Boolean) = AssurancePolicyCarry.replay(carry.scope, "alice", entries, prepare, { _, _ -> ok }, { _, _ -> ok }) { accept }
        val (s, _) = replay(true)
        assertEquals(2L, s.generation)
        assertTrue(AssurancePolicy.strictInForce(s))
        try {
            replay(false)
            org.junit.Assert.fail("a carry without a verified rename order was followed")
        } catch (x: PolicyException) {
            assertEquals("no-rename-order", x.code)
        }
    }
}
