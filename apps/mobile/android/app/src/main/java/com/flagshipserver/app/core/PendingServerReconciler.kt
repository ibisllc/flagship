// #56 — reconcile the phone's server list against SERVER TRUTH from ONE
// unauthenticated `/pods` fetch. Kotlin mirror of the iOS
// FlagshipUI/ViewModels/PendingServerReconciler.swift.
//
// Android historically built its server list purely imperatively: a pod was
// appended (as ONLINE) only when the in-app install-progress flow finished on
// THIS device. An order minted server-side whose in-app callback never fired
// (the box installs + registers but the app never shows it — the "home2" bug)
// was invisible; a stale pending pod whose order was wiped/expired/cancelled
// lingered forever (the "home1" ghost). The iOS pending-reconciliation work
// was never ported — so Android never surfaced in-flight orders at all.
//
// The merged `/pods` response now carries BOTH `pods` (registered, online) and
// `pending` (active orders). This reconciler folds the single fetch into
// AppState in one pass:
//   - Upsert every registered entry as ONLINE (identity unified on the
//     normalized fqdn, so a pending pod for the same box flips online in place
//     — no stuck-pending duplicate, registered SUPERSEDES pending).
//   - Surface every pending order that has no local pod yet (by orderRef or
//     fqdn) as a PENDING pod, carrying its phase.
//   - Drop any LOCAL pending pod whose orderRef/fqdn is in NEITHER array
//     (age-out dead orders — the home1 ghost).
//
// HARDENING — the unauthenticated `pending[]` carries an opaque `orderRef`
// (`hex(sha256("flagship/order-ref/v1|" + serial))`, see core.OrderRef),
// NEVER the raw auth-code serial: the serial is a write capability for fake
// provision phases. A pod created on THIS device keeps its raw serial
// locally (deep-progress poll + cancel revoke) and reconciles by hashing it;
// a pod surfaced from the directory on another device reconciles by fqdn and
// carries no serial.
//
// The fetch is UNAUTHENTICATED (no IRK signer, no biometric). A list refresh
// therefore triggers NO biometric prompt; biometric stays ONLY on mutations
// (create-server / release / revoke).

package com.flagshipserver.app.core

import com.flagshipserver.app.api.PodsDirectoryResponse
import com.flagshipserver.app.api.SecretMailboxClient

class PendingServerReconciler(
    private val app: AppState,
    private val mailbox: SecretMailboxClient,
    /** Fired ONCE per registered (non-revoked) box surfaced this pass, with its
     *  FQDN + REGISTERED identity pubkey (hex). The secret-free-recipe SWK
     *  deposit hangs off this — a box that registered without an embedded SWK now
     *  has a directory identity to seal it to. Best-effort + idempotent in the
     *  handler (it no-ops unless a deposit is owed). Default no-op. */
    private val onRegistered: suspend (fqdn: String, identityPubKeyHex: String) -> Unit = { _, _ -> },
    /** Fired ONCE per reconcile with the raw `/pods` entries, BEFORE any
     *  per-pod mapping — the seam the per-cert relay-trust aggregation hangs off
     *  (it needs each box's STK-signed `trustStatus` + `identityPubKey`, which
     *  the mapped PodInfo doesn't carry). Default no-op. Mirror of iOS. */
    private val onDirectory: (pods: List<com.flagshipserver.app.api.PodDirectoryEntry>) -> Unit = { },
    /** The server keys of the ids in an order, from the account's verified state (empty without a credential or for
     *  another account). */
    private val orderStks: (accountId: String, ids: List<String>) -> List<String> = ::stksFromPhoneState,
) {
    companion object {
        /** The default: this phone's own verified head names the servers. */
        fun stksFromPhoneState(accountId: String, ids: List<String>): List<String> {
            val session = runCatching { com.flagshipserver.app.keystore.PhoneCredentialStore.shared.session() }.getOrNull()
            if (session == null || session.accountId != accountId) return emptyList()
            val by = AccountServerEntry.list(session).associate { it.serverId to it.stkEd.lowercase() }
            return ids.mapNotNull { by[it] }
        }
    }

    /** Run the full reconcile from the single merged `/pods` fetch.
     *  Best-effort: a network failure (or no signed-in user) leaves the
     *  existing local state untouched. NO biometric prompt — a pure read. */
    suspend fun reconcile() {
        val username = app.currentUser.value
        if (username.isNullOrEmpty()) return
        // ONE unauthenticated fetch — registered servers AND active orders.
        // A throw (couldn't reach the directory) leaves all state untouched.
        val directory: PodsDirectoryResponse =
            runCatching { mailbox.fetchPods(username) }.getOrNull() ?: return
        reconcile(directory)
    }

    /** Reconcile from a directory the caller ALREADY fetched — the LiveSync
     *  path hands the `/stream` snapshot here so the same projection runs with
     *  no second round-trip. Identical logic to [reconcile]; only the data
     *  source differs. No-ops on no signed-in user. */
    suspend fun reconcile(directory: PodsDirectoryResponse) {
        val username = app.currentUser.value
        if (username.isNullOrEmpty()) return

        // Per-cert relay-trust aggregation (maintainer-trust Layer 3): hand the
        // raw entries to the aggregation seam BEFORE mapping, since it verifies
        // each box's STK-signed `trustStatus` under `identityPubKey`.
        onDirectory(directory.pods)
        app.applyDirectoryServerOrder(directory.serverOrder, orderStks)

        // Surface every registered server as ONLINE — REGARDLESS of any
        // heartbeat/cert side-channel. A registered fqdn matching a pending pod
        // flips it online in place (identity unified on the fqdn); a new fqdn
        // is added fresh. Registered SUPERSEDES pending.
        // A server the owner revoked (lost / stolen / decommissioned) stays
        // listed so it can be un-revoked or deleted; any other revocation means
        // it was deleted or transferred, so a local copy is dropped instead.
        val liveDirectoryFqdns = directory.pods
            .filter { it.revokedAt == null }
            .map { it.serverDomain.lowercase() }
            .toSet()
        val goneFqdns = directory.pods
            .filter {
                it.revokedAt != null && !PodInfo.isListedRevocation(it.revocationReason) &&
                    it.serverDomain.lowercase() !in liveDirectoryFqdns
            }
            .map { it.serverDomain.lowercase() }
            .toSet()
        for (pod in app.pods.value) {
            if (pod.status != PodInfo.Status.PENDING && pod.fqdn.lowercase() in goneFqdns) {
                app.removePod(pod.podId)
            }
        }
        val registeredEntries = directory.pods.filter { entry ->
            entry.serverDomain.isNotEmpty() && (
                entry.revokedAt == null || (
                    PodInfo.isListedRevocation(entry.revocationReason) &&
                        entry.serverDomain.lowercase() !in liveDirectoryFqdns
                    )
                )
        }
        val acks = HashMap<String, Long>()
        for (entry in registeredEntries) {
            val fqdn = entry.serverDomain
            val pendingName = app.pods.value.firstOrNull {
                it.fqdn.lowercase() == fqdn.lowercase() && it.status == PodInfo.Status.PENDING
            }?.name
            // `cameOnline` — a registered box with no daemon check-in + no cert
            // is "registered but never came online"; the UI marks it + offers
            // the decommission/free-the-name delete instead of the revoke.
            val podId = app.upsertRegisteredPod(
                fqdn = fqdn,
                name = pendingName ?: serverNameFromFqdn(fqdn),
                cameOnline = entry.cameOnline,
                registeredAt = entry.registeredAt ?: 0,
                // Derived from the Box Request Inbox digest (the `awaitingUnlock`
                // boolean was dropped from /pods): this per-pod flag is the "from
                // the last full reconcile" unlock signal, OR'd at read-time with
                // the live watcher inbox in AppState.liveness.
                awaitingUnlock = entry.pendingRequests.any { it.type == SecretPurpose.UNLOCK_KEY.wire },
                // HONEST LIVENESS (Fix A) — the server-authoritative reachability;
                // null on a pre-field Worker so upsertRegisteredPod falls back to
                // the legacy registration-is-online path.
                liveness = PodInfo.Liveness.fromWire(entry.liveness),
                lastSeenMsAgo = entry.lastSeenMsAgo,
                lastReported = entry.lastReported,
                // Thread the registered STK so the "Set as preferred server" vote
                // can name THIS box without a second directory fetch.
                identityPubKeyHex = entry.identityPubKey,
                // Per-service leadership (Phase 6) — the services this box leads
                // (additive; empty when absent).
                leadsServices = entry.leadsServices,
                health = entry.health,
                revokedAt = entry.revokedAt,
                revocationReason = entry.revocationReason,
            )
            entry.orderIssuedAt?.let { acks[podId] = it }
            // Secret-free recipe: a registered box now has a directory identity
            // to seal the SWK to. The handler no-ops unless a deposit is owed for
            // this fqdn (idempotent via PendingSwkDepositStore).
            if (entry.revokedAt == null && entry.identityPubKey.isNotEmpty()) {
                onRegistered(fqdn, entry.identityPubKey)
            }
        }

        app.recordServerOrderAcks(acks)
        // Per listed server: a box that stops reporting it has its backup.
        val waiting = app.podsAwaitingBackup.value.toMutableMap()
        for (entry in directory.pods) {
            val key = entry.serverDomain.lowercase()
            val w = entry.awaitingBackup.takeIf { entry.revokedAt == null }
            if (w != null) waiting[key] = w else waiting.remove(key)
        }
        app.setPodsAwaitingBackup(waiting)
        app.setPodsUpdateRequired(updatesRequired(directory.pods))
        // Per listed server, like awaitingBackup: a server `.com` no longer lists keeps nothing stale either way.
        val alerts = app.podsProxyAlert.value.toMutableMap()
        for (entry in directory.pods) {
            val key = entry.serverDomain.lowercase()
            val a = entry.proxyAlert.takeIf { entry.revokedAt == null }
            if (a != null) alerts[key] = a else alerts.remove(key)
        }
        app.setPodsProxyAlert(alerts)

        // The non-pending pods are the live ones now (including the ones we
        // just flipped online).
        val liveFqdns = app.pods.value
            .filter { it.status != PodInfo.Status.PENDING }
            .map { it.fqdn.lowercase() }
            .toSet()
        // The directory carries OPAQUE order refs (sha256 of the canonical-
        // tagged serial), never the raw serial — the serial is a provision-
        // status write capability. Pods this device created hold the raw
        // serial locally; we hash it to test membership. Directory-surfaced
        // (serial-less) pods match by fqdn instead.
        val outstandingRefs = directory.pending.map { it.orderRef }.toSet()
        val outstandingFqdns = directory.pending.map { it.fqdn.lowercase() }.toSet()

        // Drop ghosts: local pending pods whose box has since registered, OR
        // whose orderRef/fqdn is in NEITHER array (a dead order).
        //
        // A demo pod (Plan A, DemoAccount.samplePodFromDemoServer) is NEVER
        // backed by a phone-minted auth-code order — it's provisioned via
        // `/api/dev/sample-user/{u}/connect`, a path this directory knows
        // nothing about. Without this exemption, a demo pod sitting PENDING
        // (lifecycle none/provisioning) reads as a dead ghost on the very
        // next reconcile and gets deleted — permanently, since nothing
        // re-adds it once removed — even while the real Hetzner box is still
        // provisioning or already up. Its own connect/cancel flow
        // (DemoConnectClient, DemoInstallProgressScreen) owns its lifecycle;
        // once it registers for real, upsertRegisteredPod above already
        // flips it out of PENDING before this loop runs.
        for (pod in app.pods.value) {
            if (pod.status != PodInfo.Status.PENDING) continue
            if (pod.demoServer != null) continue
            // A pending row that names no `<server>.<user>` (an older build
            // guessed "server.<apex>" and gave it another order's number)
            // cannot be a real order: it can't be cancelled and never goes
            // away while that other order is outstanding.
            if (pod.fqdn.isNotEmpty() && !InstallFinishTarget.isWellFormed(pod.fqdn)) {
                app.removePod(pod.podId)
                continue
            }
            val registered = liveFqdns.contains(pod.fqdn.lowercase())
            val serial = pod.pendingAuthCodeSerial
            val stillOutstanding = if (serial != null) {
                outstandingRefs.contains(OrderRef.compute(serial))
            } else {
                outstandingFqdns.contains(pod.fqdn.lowercase())
            }
            if (registered || !stillOutstanding) {
                app.removePod(pod.podId)
            }
        }

        // Surface every outstanding order that has no pod yet (by orderRef or
        // fqdn). Identity unified on the fqdn so this pending pod and a later
        // registered `/pods` pod for the same box key on ONE id. The new pod
        // carries NO auth-code serial (this device didn't mint the order, so
        // it has no right to the deep-progress/cancel-revoke capability) — it
        // shows list-level state and flips online via the next reconcile.
        val knownRefs = app.pods.value
            .mapNotNull { it.pendingAuthCodeSerial }
            .map { OrderRef.compute(it) }
            .toSet()
        val knownFqdns = app.pods.value.map { it.fqdn.lowercase() }.toSet()
        for (order in directory.pending) {
            if (order.orderRef.isNotEmpty() && knownRefs.contains(order.orderRef)) continue
            if (order.fqdn.isNotEmpty() && knownFqdns.contains(order.fqdn.lowercase())) continue
            val podId = if (order.fqdn.isEmpty()) {
                "pod-" + order.orderRef.take(10).lowercase()
            } else {
                PodInfo.podId(order.fqdn)
            }
            app.addPod(
                PodInfo(
                    podId = podId,
                    name = order.serverName,
                    description = null,
                    fqdn = order.fqdn,
                    status = PodInfo.Status.PENDING,
                    pendingAuthCodeSerial = null,
                ),
            )
        }
    }

    /** Best-effort display name from a `<server>.<user>.flagship.services`
     *  fqdn — the leftmost label, used only when we have no pending record
     *  (which carries the user's typed name) for a registered server we're
     *  surfacing for the first time. */
    private fun serverNameFromFqdn(fqdn: String): String {
        val label = fqdn.substringBefore('.')
        return label.ifEmpty { fqdn }
    }
}

/** The `/pods` `updateRequired` of each registered (not revoked) server, per
 *  lowercased fqdn (Home's "Needs an update" and the server page's banner). */
internal fun updatesRequired(
    pods: List<com.flagshipserver.app.api.PodDirectoryEntry>,
): Map<String, com.flagshipserver.app.api.UpdateRequiredWire> =
    pods.filter { it.revokedAt == null && it.updateRequired != null }
        .associate { it.serverDomain.lowercase() to it.updateRequired!! }
