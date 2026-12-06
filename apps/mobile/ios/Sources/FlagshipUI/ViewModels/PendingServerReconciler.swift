import Foundation
import Flagship
import FlagshipAPI
import FlagshipCore

/// #43 + #56 — reconcile the phone's pod list against SERVER TRUTH.
///
/// The phone reconstructs "pending servers" from a local UserDefaults cache
/// (PendingServerStore). That cache drifts from what `.com` actually knows:
///
///   (a) an order minted server-side whose in-app `onDelivered` callback
///       never fired is INVISIBLE on the phone — the box installs +
///       registers but the app never shows it (the live "home2" bug);
///   (b) a stale local record whose order was wiped / expired / cancelled
///       lingers as a pending pod that spins forever at "booting" (the live
///       "home1" ghost).
///
/// #56 — CONSOLIDATION. The server list used to ride TWO endpoints with
/// different auth: registered servers via the UNAUTHENTICATED `/pods`, and
/// in-flight orders via the biometric-IRK-signed `outstanding-orders`. A
/// just-created, not-yet-registered server rode ONLY the fragile biometric
/// path; when its per-order `provision_status` lookup silently failed, the old
/// reconciler swallowed the whole fetch (`catch { return }`) — the server went
/// invisible AND the user ate a pointless Face ID prompt. The biometric
/// protected nothing (the endpoint 404s on an unknown username BEFORE checking
/// the signature, and `/pods` is unauthenticated anyway).
///
/// Now there is ONE unauthenticated source: the merged `/pods` response
/// carries `pods` (registered, tagged online) AND `pending` (active orders,
/// tagged pending). A list refresh triggers NO biometric prompt. Biometric
/// stays ONLY on mutations (create-server / release / revoke), never on a read.
///
/// HARDENING — the unauthenticated `pending[]` carries an opaque `orderRef`
/// (`hex(sha256("flagship/order-ref/v1|" + serial))`), NEVER the raw
/// auth-code serial: the serial is a write capability for fake provision
/// phases. A pod created on THIS device keeps its raw serial locally (for
/// the deep-progress poll + cancel revoke) and reconciles by hashing it;
/// a pod surfaced from the directory on another device reconciles by fqdn
/// and carries no serial.
///
/// Rules, applied in one pass over the single fetch:
///   - Upsert every registered entry as `.online` (identity unified on the
///     normalized fqdn, so a pending pod for the same box flips online in
///     place — no stuck-pending duplicate).
///   - Surface every pending order that has no local pod yet (by orderRef or
///     fqdn) as a `.pending` pod.
///   - Drop any LOCAL pending record whose fqdn/orderRef is in NEITHER array
///     (age-out dead orders — the home1 ghost).
@MainActor
public struct PendingServerReconciler {
    /// Fetches the merged `/pods` directory (registered + pending) for the
    /// account. UNAUTHENTICATED — no signer, no biometric. A throw / nil ⇒
    /// couldn't reach the directory this pass; leave existing state as-is.
    public typealias PodsFetcher = @MainActor (_ username: String) async -> PodsDirectoryResponse?

    /// Fired ONCE per registered (non-revoked) box surfaced this pass, with its
    /// FQDN + REGISTERED identity pubkey (hex). The secret-free-recipe SWK
    /// deposit hangs off this: a box that registered without an embedded SWK now
    /// has a directory identity to seal the SWK to. Best-effort + idempotent in
    /// the handler (it no-ops unless a deposit is owed). Default no-op.
    public typealias RegisteredHandler = @MainActor (_ fqdn: String, _ identityPubKeyHex: String) async -> Void

    /// Fired ONCE per reconcile with the raw `/pods` entries, BEFORE any
    /// per-pod mapping — the seam the per-cert relay-trust aggregation hangs off
    /// (it needs each box's STK-signed `trustStatus` + `identityPubKey`, which
    /// the mapped `PodInfo` doesn't carry). Default no-op.
    public typealias DirectoryHandler = @MainActor (_ pods: [PodDirectoryEntry]) -> Void

    private let app: AppState
    private let store: PendingServerStore
    private let fetchPods: PodsFetcher
    private let onRegistered: RegisteredHandler
    private let onDirectory: DirectoryHandler
    private let now: () -> Int64
    /// The server keys of the ids in an order, from the account's verified state (empty without a credential or for
    /// another account).
    private let orderStks: @MainActor (_ accountId: String, _ ids: [String]) -> [String]

    public init(
        app: AppState,
        store: PendingServerStore = PendingServerStore(),
        now: @escaping () -> Int64 = { Int64(Date().timeIntervalSince1970 * 1000) },
        fetchPods: @escaping PodsFetcher,
        onRegistered: @escaping RegisteredHandler = { _, _ in },
        onDirectory: @escaping DirectoryHandler = { _ in },
        orderStks: @escaping @MainActor (_ accountId: String, _ ids: [String]) -> [String] = PendingServerReconciler.stksFromPhoneState
    ) {
        self.orderStks = orderStks
        self.app = app
        self.store = store
        self.now = now
        self.fetchPods = fetchPods
        self.onRegistered = onRegistered
        self.onDirectory = onDirectory
    }

    /// The default: this phone's own verified head names the servers.
    public static let stksFromPhoneState: @MainActor (String, [String]) -> [String] = { accountId, ids in
        guard let session = try? PhoneCredentialStore.shared.session(), session.accountId == accountId else { return [] }
        let by = Dictionary(AccountServerEntry.list(of: session).map { ($0.serverId, $0.stkEd.lowercased()) }, uniquingKeysWith: { a, _ in a })
        return ids.compactMap { by[$0] }
    }

    /// Run the full reconcile from the single merged `/pods` fetch. Best-effort:
    /// a network failure leaves the existing local state untouched (the cheap
    /// appearance-time `restorePendingServers` still keeps the UI sane). NO
    /// biometric prompt — this is a pure read. Returns silently on no signed-in
    /// user or an unreachable directory.
    public func reconcile() async {
        guard let username = app.currentUser, !username.isEmpty else { return }

        // ONE unauthenticated fetch — registered servers AND active orders.
        // A nil (couldn't reach the directory) leaves all state untouched.
        guard let directory = await fetchPods(username) else { return }

        // Per-cert relay-trust aggregation (maintainer-trust Layer 3): hand the
        // raw entries to the aggregation seam BEFORE mapping, since it verifies
        // each box's STK-signed `trustStatus` under `identityPubKey`.
        onDirectory(directory.pods)

        // HONEST LIVENESS (Fix A) — surface every registered server with its
        // server-authoritative `liveness` (`live`/`unreachable`/`never`), NOT a
        // blanket `.online`. The phone STOPS trusting mere registration: a box
        // that registered its STK but never heartbeats reads "still coming up",
        // a previously-live box that's now stale reads "offline — last seen <…>",
        // and only a `live` box anchors a session / qualifies as a live leader.
        // A registered fqdn matching a pending pod flips it in place (identity
        // unified on the fqdn); a new fqdn is added fresh.
        let registeredEntries = directory.pods.filter { $0.revokedAt == nil }
        let listedEntries = Self.listedEntries(directory.pods)
        let listedFqdns = Set(listedEntries.map { $0.serverDomain.lowercased() })
        var health: [String: BoxHealth] = [:]
        for entry in registeredEntries { if let h = entry.health { health[entry.serverDomain.lowercased()] = h } }
        if app.podHealth != health { app.podHealth = health }
        // Per listed server: a box that stops reporting it has its backup.
        var waiting = app.podsAwaitingBackup
        for entry in directory.pods { waiting[entry.serverDomain.lowercased()] = entry.revokedAt == nil ? entry.awaitingBackup : nil }
        if app.podsAwaitingBackup != waiting { app.podsAwaitingBackup = waiting }
        var outdated: [String: UpdateRequiredWire] = [:]
        for entry in registeredEntries { if let u = entry.updateRequired { outdated[entry.serverDomain.lowercased()] = u } }
        if app.podsUpdateRequired != outdated { app.podsUpdateRequired = outdated }
        var proxyAlerts: [String: ProxyAlertWire] = [:]
        for entry in registeredEntries { if let a = entry.proxyAlert { proxyAlerts[entry.serverDomain.lowercased()] = a } }
        if app.podsProxyAlert != proxyAlerts { app.podsProxyAlert = proxyAlerts }
        // A server revoked for any reason the owner can't undo was deleted,
        // transferred or retired: drop it if an earlier pass listed it.
        for entry in directory.pods where entry.revokedAt != nil {
            let fqdn = entry.serverDomain.lowercased()
            guard !listedFqdns.contains(fqdn) else { continue }
            for pod in app.pods where pod.fqdn.lowercased() == fqdn && pod.status != .pending {
                app.removePod(pod.podId)
            }
        }
        for entry in listedEntries where !entry.serverDomain.isEmpty {
            let revoked = entry.revokedAt != nil
            let fqdn = entry.serverDomain
            let pendingName = app.pods.first(where: {
                $0.fqdn.lowercased() == fqdn.lowercased() && $0.status == .pending
            })?.name
            // `cameOnline` — the box has reported daemon status or holds a
            // cert. A registered box with neither is "registered but never
            // came online"; the UI marks it + offers the decommission/free-
            // the-name delete instead of the lost/stolen revoke.
            let podId = app.upsertRegisteredPod(
                fqdn: fqdn,
                name: pendingName ?? Self.serverNameFromFqdn(fqdn),
                cameOnline: entry.cameOnline,
                registeredAt: entry.registeredAt ?? 0,
                // Derived from the Box Request Inbox digest (the `awaitingUnlock`
                // boolean was dropped from /pods): this per-pod flag is the
                // "from the last full reconcile" unlock signal, OR'd at read-time
                // with the live watcher inbox in `AppState.isAwaitingUnlock`.
                awaitingUnlock: !revoked && entry.pendingRequests.contains { $0.type == SecretPurpose.unlockKey.rawValue },
                liveness: PodInfo.Liveness(rawValue: entry.liveness ?? ""),
                lastSeenMsAgo: entry.lastSeenMsAgo,
                lastReported: entry.lastReported,
                identityPubKeyHex: entry.identityPubKey,
                leadsServices: entry.leadsServices,
                revokedAt: entry.revokedAt,
                revocationReason: entry.revocationReason
            )
            if let ack = entry.orderIssuedAt {
                app.recordServerOrderAck(podId: podId, issuedAt: ack)
            }
            // Secret-free recipe: a registered box now has a directory identity
            // to seal the SWK to. The handler no-ops unless a deposit is owed
            // for this fqdn (idempotent via PendingSwkDepositStore).
            if !revoked && !entry.identityPubKey.isEmpty {
                // The box is up: the name's routing key is settled, so the
                // pending order's remembered key is no longer needed.
                PendingRckStore().clear(for: fqdn)
                await onRegistered(fqdn, entry.identityPubKey)
            }
        }

        // The registered servers are the non-pending pods now (including the
        // ones we just flipped online).
        let liveFqdns = Set(app.pods.filter { $0.status != .pending }.map { $0.fqdn })
        // The unauthenticated directory carries OPAQUE order refs
        // (sha256 of the canonical-tagged serial), never the raw serial —
        // the serial is a provision-status write capability. A pod this
        // device created holds the raw serial locally; we hash it to test
        // membership. A pod surfaced from the directory on a non-creating
        // device matches by fqdn instead.
        let outstandingRefs = Set(directory.pending.map(\.orderRef))
        let outstandingFqdns = Set(directory.pending.map { $0.fqdn.lowercased() })

        // Publish the authoritative ref set so the PendingPodWatcher can
        // tell "unknown serial" (drop) from "no checkpoint yet" (keep waiting)
        // WITHOUT a biometric prompt.
        app.lastKnownOutstandingOrderRefs = outstandingRefs

        // Drop any pending record whose box has since registered.
        store.reconcile(username: username, liveFqdns: liveFqdns)

        // Drop ghosts: local pending records whose order is in neither array.
        let droppedPodIds = store.dropGhosts(
            username: username,
            outstandingOrderRefs: outstandingRefs,
            outstandingFqdns: outstandingFqdns,
            liveFqdns: liveFqdns
        )
        for podId in droppedPodIds {
            app.removePod(podId)
        }
        // An in-memory-only pending pod (never persisted) whose order is dead
        // is dropped too. Pods with a locally-stored serial match by hashed
        // ref; serial-less pods (surfaced from the directory) match by fqdn.
        for pod in app.pods where pod.status == .pending {
            // A demo pod is provisioned by the operator, never by a phone-
            // minted order, so the directory can't vouch for it until its box
            // registers. Its lifecycle is owned by the demo flow, not here.
            if pod.demoServer != nil { continue }
            // A pending row that names no `<server>.<user>` (an older build
            // guessed "server.<apex>") can't be a real order: it can't be
            // cancelled and would never go away while another order is open.
            if !pod.fqdn.isEmpty && !Endpoints.isWellFormedServerFqdn(pod.fqdn) {
                app.removePod(pod.podId)
                continue
            }
            let stillOutstanding: Bool
            if let serial = pod.pendingAuthCodeSerial, !serial.isEmpty {
                stillOutstanding = outstandingRefs.contains(OrderRef.compute(serial: serial))
            } else {
                stillOutstanding = outstandingFqdns.contains(pod.fqdn.lowercased())
            }
            if !stillOutstanding && !liveFqdns.contains(pod.fqdn) {
                app.removePod(pod.podId)
            }
        }

        // Surface every outstanding order that has no pod yet. The new pod
        // carries NO auth-code serial (this device didn't mint the order, so
        // it has no right to the deep-progress/cancel-revoke capability) —
        // it shows list-level state and flips online via the next reconcile.
        let knownRefs = Set(
            app.pods
                .compactMap { $0.pendingAuthCodeSerial }
                .filter { !$0.isEmpty }
                .map { OrderRef.compute(serial: $0) }
        )
        let knownFqdns = Set(app.pods.map { $0.fqdn.lowercased() })
        for order in directory.pending {
            if !order.orderRef.isEmpty && knownRefs.contains(order.orderRef) { continue }
            if !order.fqdn.isEmpty && knownFqdns.contains(order.fqdn.lowercased()) { continue }
            // Identity unified on the fqdn so this pending pod and a later
            // registered `/pods` pod for the same box key on ONE id. A
            // ref-keyed fallback only for the degenerate empty-fqdn order.
            let podId = order.fqdn.isEmpty
                ? "pod-\(order.orderRef.prefix(10).lowercased())"
                : PodInfo.podId(forFqdn: order.fqdn)
            app.addPod(PodInfo(
                podId: podId,
                name: order.serverName,
                description: nil,
                fqdn: order.fqdn,
                status: .pending,
                pendingAuthCodeSerial: nil
            ))
            store.add(username: username, .init(
                podId: podId,
                name: order.serverName,
                description: "",
                fqdn: order.fqdn,
                authCodeSerial: "",
                createdAt: Double(order.createdAt) / 1000.0
            ))
        }
        // The owner's order ranks the list and picks the leader
        // (docs/server-order.md). Boxes verify its signature; here it only
        // decides what Home shows first.
        // The order is a `server.order` command naming servers by their ids in the account's state: read only when it is
        // newer than the one shown (the head is verified from the chain each time), and only for this account.
        if let order = directory.serverOrder?.command, order.op == "server.order", order.issuedAt >= app.serverOrderIssuedAt {
            let stks = orderStks(order.accountId, order.payload.order)
            app.applyRemoteServerOrder(stks: stks, issuedAt: order.issuedAt)
        }
    }

    /// The directory entries the server list shows, in directory order: every
    /// live registration, plus a server revoked as lost / stolen /
    /// decommissioned (so its owner can un-revoke or delete it) when no live
    /// registration shares its name. Of several revoked rows for one name the
    /// latest revoke wins.
    nonisolated static func listedEntries(_ pods: [PodDirectoryEntry]) -> [PodDirectoryEntry] {
        let activeFqdns = Set(pods.filter { $0.revokedAt == nil }.map { $0.serverDomain.lowercased() })
        var revokedByFqdn: [String: PodDirectoryEntry] = [:]
        for entry in pods where entry.isRestorableRevoke {
            let fqdn = entry.serverDomain.lowercased()
            if activeFqdns.contains(fqdn) { continue }
            if let prev = revokedByFqdn[fqdn], (prev.revokedAt ?? 0) >= (entry.revokedAt ?? 0) { continue }
            revokedByFqdn[fqdn] = entry
        }
        return pods.filter { entry in
            entry.revokedAt == nil || revokedByFqdn[entry.serverDomain.lowercased()] == entry
        }
    }

    /// Best-effort display name from a `<server>.<user>.flagship.services`
    /// fqdn — the leftmost label, used only when we have no pending record
    /// (which carries the user's typed name) for a registered server we're
    /// surfacing for the first time.
    static func serverNameFromFqdn(_ fqdn: String) -> String {
        let label = fqdn.split(separator: ".").first.map(String.init) ?? fqdn
        return label.isEmpty ? fqdn : label
    }
}
