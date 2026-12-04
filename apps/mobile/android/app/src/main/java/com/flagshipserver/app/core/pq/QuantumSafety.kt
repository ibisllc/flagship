package com.flagshipserver.app.core.pq

import com.flagshipserver.app.core.FSStrings
import com.flagshipserver.app.R
import java.security.MessageDigest

/**
 * Architecture v2 milestone 4 on Android, the port in spirit of iOS's QuantumSafety
 * (docs/architecture-v2/pq-suites.md §13.6): served-chain replay with anti-rollback, the
 * owner's strict and leave-strict changes (the browser answer signed into the change), the
 * readiness check and the connector list.
 */
object QuantumSafety {
    const val BROWSER_LOSS = "browser-without-pq-authentication"
    const val CONNECTOR_LOSS = "connector-classical-last-leg"
    val LEAVING_STRICT_LOSS = listOf("classical-signatures-accepted", "classical-key-exchange-accepted", BROWSER_LOSS)

    fun lossText(code: String): String = when (code) {
        "classical-signatures-accepted" -> FSStrings.get(R.string.orders_signed_only_with_todays_classical)
        "classical-key-exchange-accepted" -> FSStrings.get(R.string.connections_that_use_only_classical_key)
        BROWSER_LOSS -> FSStrings.get(R.string.browsers_can_reach_it_a_browsers)
        CONNECTOR_LOSS -> FSStrings.get(R.string.this_services_own_connection_is_classical)
        else -> code
    }

    /** SHA-256 of the sorted, distinct, lower-case peers joined by `|` (as every port computes it). */
    fun affectedPeersDigest(peers: List<String>): String =
        PqHex.encode(MessageDigest.getInstance("SHA-256").digest(peers.map { it.lowercase() }.distinct().sorted().joinToString("|").toByteArray()))

    data class Replayed(val state: AssurancePolicy.PolicyState, val headLoss: List<String>) {
        /** Strict from genesis (B-1): every scope but a connector's is strict whatever its chain says. */
        val strict: Boolean get() = AssurancePolicy.strictInForce(AssurancePolicy.effectivePolicy(state))
        /** The head's own answer when the chain reached strict; else the genesis exception (browsers, until B-5). */
        val browsersAllowed: Boolean get() = when {
            !strict -> true
            AssurancePolicy.strictInForce(state) -> BROWSER_LOSS in headLoss
            else -> BROWSER_LOSS in AssurancePolicy.GENESIS_ACKNOWLEDGED_LOSS
        }
    }

    /**
     * Replays a served chain from legacy under the keys this phone trusts (`trustedSigner` returns
     * the signer's Ed25519 key and verified binding, or null), and adopts it over `current`.
     */
    fun replay(
        scope: AssurancePolicy.Scope,
        account: String,
        chain: List<AssurancePolicy.SignedChange>,
        current: AssurancePolicy.PolicyState?,
        trustedSigner: (AssurancePolicy.Change) -> Pair<String, PqTrust.VerifiedBinding?>?,
    ): Replayed {
        var s = AssurancePolicy.legacyState(scope)
        var loss = emptyList<String>()
        val ready = AssurancePolicy.RolloutEvidence(capabilityAdvertised = true, boundPublicKeys = true, recipientsVerified = true, recoveryChecked = true)
        for (link in chain) {
            if (link.change.account != account.lowercase() || link.change.scope != scope) throw PolicyException("wrong-scope", "the change is for another scope")
            if (link.change.next == "strict") {
                if (s.rollout == "legacy") s = AssurancePolicy.advanceRollout(s, "capable", ready)
                if (s.rollout == "capable") s = AssurancePolicy.advanceRollout(s, "prepared", ready)
            }
            val before = s
            s = AssurancePolicy.applyChange(before, link.change) { _, _ -> AssurancePolicy.gateCheck(link, before, trustedSigner) }
            loss = link.change.acknowledgedLoss
        }
        return Replayed(AssurancePolicy.adoptStoredState(current, s), loss)
    }

    /**
     * [replay] for a served chain that may carry it from an earlier name of the account (AssurancePolicyCarry): the
     * part under the old name is replayed under it, each carry counts only with a rename order [verifyRenameOrder]
     * accepts. [signer] gives the trusted Ed25519 key and verified binding for a signer kind and key id, or null.
     */
    fun replayEntries(
        scope: AssurancePolicy.Scope,
        account: String,
        entries: List<AssurancePolicyCarry.Entry>,
        current: AssurancePolicy.PolicyState?,
        signer: (kind: String, keyId: String) -> Pair<String, PqTrust.VerifiedBinding?>?,
        verifyRenameOrder: (AssurancePolicyCarry.RenameOrder) -> Boolean,
    ): Replayed {
        val ready = AssurancePolicy.RolloutEvidence(capabilityAdvertised = true, boundPublicKeys = true, recipientsVerified = true, recoveryChecked = true)
        val (s, loss) = AssurancePolicyCarry.replay(
            scope, account, entries,
            prepare = { st, _ ->
                var x = st
                if (x.rollout == "legacy") x = AssurancePolicy.advanceRollout(x, "capable", ready)
                if (x.rollout == "capable") x = AssurancePolicy.advanceRollout(x, "prepared", ready)
                x
            },
            verifyChange = { e, before -> AssurancePolicy.gateCheck(e, before) { c -> signer(c.signerKind, c.signerKeyId) } },
            verifyCarry = { e, before ->
                val who = signer(e.carry.signerKind, e.carry.signerKeyId)
                when {
                    who == null -> AssurancePolicy.SignatureVerdict(suiteVerified = false, signerActive = false)
                    e.signature.suite != e.carry.suite -> AssurancePolicy.SignatureVerdict(false, true)
                    else -> try {
                        PqTrust.verifyCriticalSignature(AssurancePolicyCarry.canonical(e.carry), AssurancePolicyCarry.TAG, e.signature, who.first, who.second, before)
                        AssurancePolicy.SignatureVerdict(suiteVerified = true, signerActive = true)
                    } catch (_: PqTrustException) {
                        AssurancePolicy.SignatureVerdict(suiteVerified = false, signerActive = true)
                    }
                }
            },
            verifyRenameOrder = verifyRenameOrder,
        )
        return Replayed(AssurancePolicy.adoptStoredState(current, s), loss)
    }

    /** Key-value persistence (SharedPreferences "flagship.assurance.v1" in the app). */
    interface Persistence {
        fun load(key: String): String?
        fun save(key: String, value: String)
        fun keys(): Set<String>
        fun remove(key: String)
    }

    /** What this phone holds per scope; never replaced by an older state. */
    class Store(private val p: Persistence, private val profile: () -> String? = { null }) {
        private fun prefix(account: String) = "assurance.v1.${profile() ?: "-"}|${account.lowercase()}|"
        private fun key(account: String, s: AssurancePolicy.Scope) = "${prefix(account)}${s.kind}|${s.id}"

        private fun encode(r: Replayed): String = listOf(r.state.profile, r.state.rollout, r.state.generation.toString(), r.state.headDigest,
            r.state.enforcedEver.toString(), r.headLoss.joinToString(",")).joinToString(";")

        private fun decode(scope: AssurancePolicy.Scope, v: String): Replayed? {
            val f = v.split(";")
            if (f.size != 6) return null
            val g = f[2].toLongOrNull() ?: return null
            return Replayed(AssurancePolicy.PolicyState(scope, f[0], f[1], g, f[3], f[4] == "true"), if (f[5].isEmpty()) emptyList() else f[5].split(","))
        }

        @Synchronized
        fun replayed(account: String, scope: AssurancePolicy.Scope): Replayed? = p.load(key(account, scope))?.let { decode(scope, it) }

        @Synchronized
        fun adopt(account: String, r: Replayed) {
            replayed(account, r.state.scope)?.let { AssurancePolicy.adoptStoredState(it.state, r.state) }
            p.save(key(account, r.state.scope), encode(r))
        }

        /**
         * After a rename: what this phone held for [old]'s scopes now belongs to [new], each server's scope under its
         * new name, so anti-rollback goes on across the rename. Never overwrites a state already held under [new].
         */
        @Synchronized
        fun moveAccount(old: String, new: String): Int {
            val o = old.lowercase()
            val n = new.lowercase()
            var moved = 0
            for (k in p.keys().filter { it.startsWith("assurance.v1.") }) {
                val parts = k.removePrefix("assurance.v1.").split("|", limit = 4)
                if (parts.size != 4 || parts[1] != o) continue
                val id = AssurancePolicyCarry.renamedScopeId(parts[2], parts[3], o, n) ?: continue
                val prof = if (parts[0] == o) n else parts[0]
                val to = "assurance.v1.$prof|$n|${parts[2]}|$id"
                val v = p.load(k) ?: continue
                if (p.load(to) == null) p.save(to, v)
                p.remove(k)
                moved++
            }
            return moved
        }

        @Synchronized
        fun forget(account: String) {
            val pre = prefix(account)
            for (k in p.keys()) if (k.startsWith(pre)) p.remove(k)
        }

        @Synchronized
        fun anyStrict(account: String): Boolean {
            val pre = prefix(account)
            return p.keys().filter { it.startsWith(pre) }.any { k ->
                val parts = k.removePrefix(pre).split("|", limit = 2)
                parts.size == 2 && p.load(k)?.let { decode(AssurancePolicy.Scope(parts[0], parts[1]), it)?.strict } == true
            }
        }
    }

    fun strictChange(
        account: String, scope: AssurancePolicy.Scope, from: AssurancePolicy.PolicyState, browsersAllowed: Boolean,
        peers: List<String>, signerKind: String, signerKeyId: String, now: Long,
        reentry: AssurancePolicy.StrictReentryEvidence? = null,
    ) = AssurancePolicy.Change(account.lowercase(), scope, from.profile, "strict", from.generation + 1, from.headDigest, affectedPeersDigest(peers),
        if (browsersAllowed) listOf(BROWSER_LOSS) else emptyList(), reentry, signerKind, signerKeyId.lowercase(), PqTrust.SUITE_HYBRID, now)

    /**
     * Strict by default (pq-suites.md §21): a scope no owner has ever changed (generation 0) is
     * moved to strict by an admin device on its own, with the browser exception signed in; AI
     * connectors stay allowed by never being signed strict. Null for any scope an owner changed.
     */
    fun defaultStrictEligible(s: AssurancePolicy.PolicyState): Boolean = s.generation == 0L && s.profile == "compatibility" && !s.enforcedEver

    fun defaultStrictChange(
        account: String, scope: AssurancePolicy.Scope, from: AssurancePolicy.PolicyState,
        peers: List<String>, signerKind: String, signerKeyId: String, now: Long,
    ): AssurancePolicy.Change? = if (!defaultStrictEligible(from)) null else strictChange(account, scope, from, true, peers, signerKind, signerKeyId, now)

    fun compatibilityChange(
        account: String, scope: AssurancePolicy.Scope, from: AssurancePolicy.PolicyState, loss: List<String>,
        peers: List<String>, signerKind: String, signerKeyId: String, now: Long,
    ) = AssurancePolicy.Change(account.lowercase(), scope, from.profile, "compatibility", from.generation + 1, from.headDigest, affectedPeersDigest(peers),
        loss.distinct().sorted(), null, signerKind, signerKeyId.lowercase(), PqTrust.SUITE_HYBRID, now)

    data class Readiness(
        val devicesBound: Int,
        val devices: Int,
        val thisDeviceBound: Boolean,
        val thisDeviceIsAdmin: Boolean,
        val recoveryChecked: Boolean,
        val serverBound: Boolean,
        /** Devices whose grant carries no hybrid companion yet: a strict server would not count them (pq-suites.md §20.2). */
        val devicesWithoutRecord: Int = 0,
    ) {
        val ready: Boolean get() = thisDeviceIsAdmin && thisDeviceBound && devices > 0 && devicesBound == devices && devicesWithoutRecord == 0 && recoveryChecked && serverBound
        val missing: List<String> get() = buildList {
            if (!thisDeviceIsAdmin) add(FSStrings.get(R.string.only_an_admin_device_of_this_3))
            if (!thisDeviceBound) add(FSStrings.get(R.string.this_devices_post_quantum_key_isnt))
            if (devicesBound < devices) add(FSStrings.get(R.string.of_your_devices_have_no_post, devices - devicesBound))
            if (devicesWithoutRecord > 0) add(FSStrings.get(R.string.qs_devices_need_record, devicesWithoutRecord))
            if (!recoveryChecked) add(FSStrings.get(R.string.save_and_test_your_account_recovery))
            if (!serverBound) add(FSStrings.get(R.string.this_server_hasnt_registered_its_post))
        }
    }

    enum class Protection(val label: String) { PQ_END_TO_END("Quantum-safe"), CLASSICAL("Classical connection"), CONTENT_FREE("Content-free") }

    data class Connector(val id: String, val name: String, val detail: String, val protection: Protection) {
        val needsChoice: Boolean get() = protection == Protection.CLASSICAL
    }

    fun connectors(aiProviders: List<String>): List<Connector> = buildList {
        add(Connector("ai-flagship-inference", FSStrings.get(R.string.flagship_inference), FSStrings.get(R.string.builds_your_apps_with_a_hosted), Protection.CLASSICAL))
        for (p in aiProviders.map { it.lowercase() }.distinct().sorted()) if (p != "flagship-inference") {
            add(Connector("ai-$p", p.replaceFirstChar { it.uppercase() }, FSStrings.get(R.string.your_own_ai_key_prompts_and), Protection.CLASSICAL))
        }
        add(Connector("push-fcm", FSStrings.get(R.string.google_push), FSStrings.get(R.string.wakes_the_app_carries_no_content), Protection.CONTENT_FREE))
    }

    fun connectorScope(server: String, connector: String) = AssurancePolicy.Scope("connector", "${server.lowercase()}:$connector")

    /** An app's scope: `<serverDomain>:<service id>`. Strict there means only the Flagship app reaches it. */
    fun serviceScope(server: String, service: String) = AssurancePolicy.Scope("service", "${server.lowercase()}:$service")
}
