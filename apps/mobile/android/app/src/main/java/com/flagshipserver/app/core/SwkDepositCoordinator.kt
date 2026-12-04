// Secret-free-recipe SWK delivery, phone side
// (docs/recipe-delivery-and-remote-install.md). Kotlin mirror of the iOS
// FlagshipUI/ViewModels/SwkDepositCoordinator.swift.
//
// When a server is created WITHOUT embedding the SWK in the recipe (the
// default), the recipe is secret-free of the SWK; the box boots platform-less
// and registers. This coordinator, fired when the box appears registered in
// `/pods` (with its identity pub), derives the box's deterministic SWK
// (ServerKeys.deriveSwk — the same DOTS box key as create) under ONE biometric,
// seals it to the box's REGISTERED identity, IRK-signs the wrapper, and deposits
// the sealed carrier on `.com`'s blind swk-deposit lane. The server claims it on
// boot and turns on its service/build platform.
//
// Best-effort + idempotent: it no-ops unless a deposit is owed
// (PendingSwkDepositStore.isPending), and marks `deposited` only after a 200 so
// a later reconcile never double-deposits. A failure leaves the `pending` marker
// in place so the next reconcile retries — the box just stays platform-less
// meanwhile, never bricked. Mirrors the entitlement-deposit pattern (one
// biometric at deposit time is acceptable).

package com.flagshipserver.app.core

import com.flagshipserver.app.R
import com.flagshipserver.app.api.SecretMailboxClient
import com.flagshipserver.app.keystore.BiometricAuthority
import com.flagshipserver.app.keystore.Keystore
import com.google.crypto.tink.subtle.Ed25519Sign

class SwkDepositCoordinator(
    private val username: String,
    private val mailbox: SecretMailboxClient,
    private val store: PendingSwkDepositStore,
    /** Stash of the create-time pairing order owed per server (secret-free
     *  pairing). Deposited on the SAME pass as the SWK (one biometric → both). */
    private val pairingStore: PendingPairingDepositStore,
    /** Stash of the CGK deposit owed per server (per-service leadership). The CGK
     *  is the per-CLOUD gossip key, delivered post-boot exactly like the SWK and
     *  on the SAME biometric pass. */
    private val cgkStore: PendingCgkDepositStore,
    /** Derives (IRK signer, IRK pub hex, box SWK hex) for the given serverId
     *  under one biometric ([reason] names the pod even when the migration seam
     *  swaps the derivation serverId). Injectable so tests don't hit the
     *  Keystore. */
    private val deriveIrkAndSwk: suspend (serverId: String, reason: String) -> Triple<Ed25519Sign, String, String>,
    /** Derives the per-cloud CGK hex (no serverId). Injectable so tests don't hit
     *  the Keystore. The IRK from [deriveIrkAndSwk] is reused for the CGK deposit's
     *  owner signature, so this returns only the CGK material. */
    private val deriveCgkHex: suspend () -> String,
    /** Server-migration seam (docs/server-migration.md invariant 4): which
     *  serverId the SWK for a pod derives from. Injectable so tests don't hit
     *  the network; [live] wires the persisted migration holds and only touches
     *  `.com` when one is live. */
    private val resolveMigrationSwk: suspend (podDomain: String) -> MigrationSwkResolution =
        { MigrationSwkResolution.Normal },
    /** True iff the app already holds an authenticated biometric session, so the
     *  derive this pass is silent (no prompt). The automatic (reconcile-driven)
     *  deposit path DEFERS when the session is cold, so a background refresh never
     *  *initiates* a biometric — it rides an already-unlocked session or waits for
     *  the next one. Injectable so tests run without a live BiometricAuthority
     *  (default: the real session latch). Mirror of iOS `hasSessionKey`. */
    private val hasSessionKey: () -> Boolean =
        { BiometricAuthority.current()?.isFresh() ?: false },
    /** The server key this device pinned at the first blessing (docs/first-contact.md). Every
     *  deposit is sealed to it, never to the key `.com` lists. */
    private val pinnedStk: (serverDomain: String) -> ByteArray? = { ServerKeyPins.shared.pinnedStk(it) },
) {
    /** Deposit what's OWED for a box that has registered (carrying
     *  `identityPubKeyHex`): the SWK (turns on the service platform) AND/OR the
     *  secret-free PAIRING order (pairs the creating device with no manual tap).
     *  Both ride ONE biometric (the IRK derived once) and are sealed to the box
     *  identity. No-op when nothing is owed. */
    suspend fun depositIfNeeded(serverDomain: String, identityPubKeyHex: String) {
        var swkOwed = store.isPending(serverDomain)
        val pairingOrderJson = pairingStore.pendingOrder(serverDomain)
        val cgkOwed = cgkStore.isPending(serverDomain)
        if (!swkOwed && pairingOrderJson == null && !cgkOwed) return
        // Never let this automatic (reconcile-driven) deposit INITIATE a biometric
        // prompt: proceed only when the session is already authenticated, so the
        // derive below is silent. A cold session defers — the pending markers stay
        // and the deposit rides the next pass after the user next authenticates.
        // This is what stops the "random Face ID on the Home screen" the periodic
        // reconcile used to cause when a box left a deposit owed. Mirror of iOS.
        if (!hasSessionKey()) return
        // Sealed only to the pinned key. Not pinned yet (the first blessing hasn't happened) or a
        // listing that names another key: the markers stay and a later pass deposits.
        val boxIdentityPub = pinnedStk(serverDomain) ?: return
        if (!HexUtil.encode(boxIdentityPub).equals(identityPubKeyHex, ignoreCase = true)) return

        // Server-migration (docs/server-migration.md invariant 4): when this pod
        // is the attached NEW box of a live migration, its SWK MUST derive from
        // the MIGRATING serverDomain (`ServerKeys.deriveSwk` DOTS — so the old
        // box's peer-backup shards decrypt); while a live migration hasn't
        // attached its new box yet, the SWK deposit is DEFERRED (the pending
        // marker stays; a wrong-name SWK would poison the restore). Pairing/CGK
        // are unaffected (per-cloud / not serverId-derived).
        var swkServerId = serverDomain
        if (swkOwed) {
            when (val r = resolveMigrationSwk(serverDomain)) {
                is MigrationSwkResolution.MigratingDomain -> swkServerId = r.domain
                is MigrationSwkResolution.DeferDeposit -> swkOwed = false
                is MigrationSwkResolution.Normal -> {}
            }
            if (!swkOwed && pairingOrderJson == null && !cgkOwed) return
        }
        try {
            val (irk, irkPubHex, swkHex) =
                deriveIrkAndSwk(swkServerId, FSStrings.get(R.string.authorize_to_run_apps, serverDomain))
            // The SWK and the CGK go only to the box's receive key, verified under its STK binding (pq-suites.md §23).
            // Without it (an older box, `.com` lacking it) nothing is sealed and the markers stay for the next pass.
            val boxKemPub: ByteArray? = if (swkOwed || cgkOwed) {
                runCatching {
                    com.flagshipserver.app.core.pq.BoxKem.fetchVerified(
                        serverDomain, HexUtil.encode(boxIdentityPub),
                        mailbox.fetchPqKeyBinding(serverDomain), mailbox.fetchBoxKem(serverDomain),
                    )
                }.getOrNull()
            } else {
                null
            }

            if (swkOwed && boxKemPub != null) {
                val swk = HexUtil.decode(swkHex)
                if (swk != null && swk.size == 32) {
                    val body = SwkDelivery.buildDeposit(
                        username = username,
                        serverDomain = serverDomain,
                        swk = swk,
                        boxIdentityPub = boxIdentityPub,
                        boxKemPub = boxKemPub,
                        irk = irk,
                        irkPubHex = irkPubHex,
                    )
                    mailbox.depositSwk(serverDomain, body)
                    // Only flip to `deposited` AFTER `.com` accepted it.
                    store.markDeposited(serverDomain)
                }
            }

            if (pairingOrderJson != null) {
                val body = PairingOrderDeposit.buildDeposit(
                    username = username,
                    serverDomain = serverDomain,
                    pairingOrderJson = pairingOrderJson,
                    boxIdentityPub = boxIdentityPub,
                    irk = irk,
                    irkPubHex = irkPubHex,
                )
                mailbox.depositPairing(serverDomain, body)
                pairingStore.markDeposited(serverDomain)
            }

            // CGK delivery — the EXACT twin of the SWK deposit, on the same
            // biometric (the IRK is already in hand). The CGK is per-CLOUD (no
            // serverId), sealed to THIS box's registered identity. Best-effort:
            // a box without a CGK just doesn't gossip yet (never bricked).
            if (cgkOwed && boxKemPub != null) {
                val cgkHex = deriveCgkHex()
                val cgk = HexUtil.decode(cgkHex)
                if (cgk != null && cgk.size == 32) {
                    val body = CgkDelivery.buildDeposit(
                        username = username,
                        serverDomain = serverDomain,
                        cgk = cgk,
                        boxIdentityPub = boxIdentityPub,
                        boxKemPub = boxKemPub,
                        irk = irk,
                        irkPubHex = irkPubHex,
                    )
                    mailbox.depositCgk(serverDomain, body)
                    cgkStore.markDeposited(serverDomain)
                }
            }
        } catch (_: Throwable) {
            // Leave the `pending` marker(s) so the next reconcile retries.
        }
    }

    companion object {
        /** Production factory: derive via the Keystore IRK (the owner IRK a
         *  mobile-created box pins) + ServerKeys.deriveSwk (the box SWK). */
        fun live(
            username: String,
            mailbox: SecretMailboxClient,
            store: PendingSwkDepositStore,
            pairingStore: PendingPairingDepositStore,
            cgkStore: PendingCgkDepositStore,
            holdStore: MigrationHoldStore,
        ): SwkDepositCoordinator = SwkDepositCoordinator(
            username = username,
            mailbox = mailbox,
            store = store,
            pairingStore = pairingStore,
            cgkStore = cgkStore,
            deriveIrkAndSwk = { serverId, reason ->
                val irk = Keystore.deriveIRK(reason)
                val irkPubHex = Keystore.irkPubHex()
                val swkHex = HexUtil.encode(ServerKeys.deriveSwk(Keystore.currentUmkSeed(), serverId))
                Triple(irk, irkPubHex, swkHex)
            },
            // The CGK is per CLOUD (no serverId) — CloudGossip.deriveCGK(umk.seed).
            // The in-hand UMK seed is reused (no extra biometric).
            deriveCgkHex = {
                HexUtil.encode(CloudGossip.deriveCGK(Keystore.currentUmkSeed()))
            },
            // Short-circuit to Normal when no hold is live so the common path
            // never touches the network.
            resolveMigrationSwk = { podDomain ->
                val holds = holdStore.holds()
                if (holds.isEmpty()) {
                    MigrationSwkResolution.Normal
                } else {
                    MigrationSwkResolver.resolve(
                        podDomain = podDomain,
                        holds = holds,
                        fetchSession = { mailbox.fetchMigration(it) },
                        clearHold = { holdStore.clearHold(it) },
                    )
                }
            },
        )
    }
}
