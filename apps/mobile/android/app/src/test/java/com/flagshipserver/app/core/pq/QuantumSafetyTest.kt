package com.flagshipserver.app.core.pq

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class QuantumSafetyTest {
    private val account = "alice"
    private val server = "home.alice.flagship.services"
    private val edSeed = ByteArray(32) { 0x31 }
    private val mlSeed = ByteArray(32) { 0x32 }
    private val sk = edSeed + mlSeed
    private val edPub = PqHybrid.ed25519PublicKey(edSeed)
    private val root = PqHex.encode(edPub)

    private fun binding(): PqTrust.VerifiedBinding {
        val st = PqTrust.Statement("admin-root", account, root, PqHex.encode(PqHybrid.mldsa65PublicKey(mlSeed)), 1)
        val w = PqTrust.signPqKeyBinding(st) { m -> PqHybrid.hybridSign(sk, PqTrust.TAG_PQ_KEY_BINDING, m) }
        return PqTrust.verifyPqKeyBinding(w, PqTrust.Expectation("admin-root", account, root, now = 10))
    }

    private fun signed(c: AssurancePolicy.Change): AssurancePolicy.SignedChange {
        val m = AssurancePolicy.canonical(c)
        return AssurancePolicy.SignedChange(c, PqTrust.SignatureEnvelope(PqTrust.SUITE_HYBRID, PqHex.encode(PqHybrid.hybridSign(sk, AssurancePolicy.TAG_ASSURANCE_POLICY, m))))
    }

    private class Mem : QuantumSafety.Persistence {
        val m = HashMap<String, String>()
        override fun load(key: String) = m[key]
        override fun save(key: String, value: String) { m[key] = value }
        override fun keys() = m.keys.toSet()
        override fun remove(key: String) { m.remove(key) }
    }

    @Test
    fun aRenameMovesTheHeldStatesToTheNewNames() {
        val mem = Mem()
        var profile = "brave-otter"
        val store = QuantumSafety.Store(mem) { profile }
        val scope = AssurancePolicy.Scope("installation", "home.brave-otter.flagship.services")
        store.adopt("brave-otter", QuantumSafety.Replayed(AssurancePolicy.PolicyState(scope, "strict", "enforced", 1, "c".repeat(64), true), emptyList()))
        org.junit.Assert.assertEquals(1, store.moveAccount("brave-otter", "alice"))
        profile = "alice"
        val moved = store.replayed("alice", AssurancePolicy.Scope("installation", "home.alice.flagship.services"))!!
        org.junit.Assert.assertTrue(moved.strict)
        org.junit.Assert.assertEquals(1L, moved.state.generation)
    }

    @Test
    fun strictWithTheBrowserAnswerLeavingItAndAntiRollback() {
        val b = binding()
        val scope = AssurancePolicy.Scope("installation", server)
        val trust: (AssurancePolicy.Change) -> Pair<String, PqTrust.VerifiedBinding?>? = { c -> if (c.signerKeyId == root) root to b else null }
        val on = signed(QuantumSafety.strictChange(account, scope, AssurancePolicy.legacyState(scope), true, listOf(server), "admin-root", root, 100))
        val r1 = QuantumSafety.replay(scope, account, listOf(on), null, trust)
        assertTrue(r1.strict)
        assertTrue(r1.browsersAllowed)
        val off = signed(QuantumSafety.compatibilityChange(account, scope, r1.state, QuantumSafety.LEAVING_STRICT_LOSS, listOf(server), "admin-root", root, 200))
        val r2 = QuantumSafety.replay(scope, account, listOf(on, off), r1.state, trust)
        // A pre-0.5 leave is history: the chain is at compatibility, the server stays strict from genesis (B-1).
        assertEquals("compatibility", r2.state.profile)
        assertTrue(r2.strict)
        val store = QuantumSafety.Store(Mem())
        store.adopt(account, r2)
        assertThrows(PolicyException::class.java) { store.adopt(account, r1) }
        assertEquals(r2.state, store.replayed(account, scope)?.state)
        assertTrue(store.anyStrict(account))
        store.forget(account)
        assertNull(store.replayed(account, scope))
        // Without the trusted binding the change does not verify: no strict state from a forged chain.
        assertThrows(PolicyException::class.java) { QuantumSafety.replay(scope, account, listOf(on), null) { null } }
    }

    @Test
    fun readinessAndConnectors() {
        val r = QuantumSafety.Readiness(1, 2, true, true, false, true)
        assertFalse(r.ready)
        assertEquals(2, r.missing.size)
        assertEquals(listOf("ai-flagship-inference", "ai-openai"), QuantumSafety.connectors(listOf("openai")).filter { it.needsChoice }.map { it.id })
        assertEquals(QuantumSafety.affectedPeersDigest(listOf("B", "a")), QuantumSafety.affectedPeersDigest(listOf("a", "b", "b")))
    }

    @Test
    fun strictByDefaultOnlyForNeverChangedScopesWithTheBrowserException() {
        val b = binding()
        val scope = AssurancePolicy.Scope("installation", server)
        val legacy = AssurancePolicy.legacyState(scope)
        assertTrue(QuantumSafety.defaultStrictEligible(legacy))
        val c = QuantumSafety.defaultStrictChange(account, scope, legacy, listOf(server), "admin-root", root, 100)!!
        assertEquals(listOf(QuantumSafety.BROWSER_LOSS), c.acknowledgedLoss)
        assertEquals(1, c.generation)
        val trust: (AssurancePolicy.Change) -> Pair<String, PqTrust.VerifiedBinding?>? = { x -> if (x.signerKeyId == root) root to b else null }
        val on = QuantumSafety.replay(scope, account, listOf(signed(c)), null, trust)
        assertTrue(on.strict && on.browsersAllowed)
        assertFalse(QuantumSafety.defaultStrictEligible(on.state))
        assertNull(QuantumSafety.defaultStrictChange(account, scope, on.state, listOf(server), "admin-root", root, 200))
        // The owner left strict: the default never puts it back.
        val off = QuantumSafety.replay(scope, account, listOf(signed(c), signed(QuantumSafety.compatibilityChange(account, scope, on.state, QuantumSafety.LEAVING_STRICT_LOSS, listOf(server), "admin-root", root, 300))), on.state, trust)
        assertTrue(off.strict)
        assertFalse(QuantumSafety.defaultStrictEligible(off.state))
    }

    @Test
    fun strictFromGenesisEveryScopeButAConnectors() {
        for (kind in listOf("installation", "service", "data", "device")) {
            val legacy = AssurancePolicy.legacyState(AssurancePolicy.Scope(kind, server))
            assertTrue(AssurancePolicy.strictInForce(AssurancePolicy.effectivePolicy(legacy)))
            val r = QuantumSafety.Replayed(legacy, emptyList())
            assertTrue(r.strict)
            assertTrue(r.browsersAllowed)
        }
        val connector = AssurancePolicy.legacyState(AssurancePolicy.Scope("connector", "$server:ai-openai"))
        assertFalse(AssurancePolicy.strictInForce(AssurancePolicy.effectivePolicy(connector)))
        assertFalse(QuantumSafety.Replayed(connector, emptyList()).strict)
    }

    @Test
    fun readinessWaitsForEveryDevicesRecord() {
        val r = QuantumSafety.Readiness(2, 2, true, true, true, true, devicesWithoutRecord = 1)
        assertFalse(r.ready)
        assertEquals(1, r.missing.size)
        assertTrue(r.copy(devicesWithoutRecord = 0).ready)
    }
}
