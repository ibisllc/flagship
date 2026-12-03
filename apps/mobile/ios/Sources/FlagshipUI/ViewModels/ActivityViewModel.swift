import Foundation
import Observation
import FlagshipAPI

public struct ActivityFeed: Sendable {
    public let recentInstalls: [RecentInstallEvent]
    /// What this server did (its own log: updates, migration, backups,
    /// imports, app changes, shares), newest first.
    public let boxEvents: [BoxActivityEntry]
    public let pairedSessions: [PairedSessionSummary]
    /// Non-nil when the daemon reports a J.3/J.4 reissuance snapshot
    /// (post-recovery walk). Surfaces as a card on Activity that
    /// links into the Settings → Cloud recovery → Re-attach progress
    /// screen. Mirrors webapp activity.js fan-out.
    public let postRecovery: PostRecoverySnapshot?
    /// Account-level audit events from flagshipserver.com — device
    /// disconnects, IRK rotations, wipe-restart, recovery setup. Pulled
    /// alongside the daemon-side install events so the user sees their
    /// account history in one place. Sorted descending by seq.
    public let auditEvents: [AuditEvent]
    /// True when the last fetch filled its page, so older entries may exist.
    public var moreAudit: Bool = false
    public var moreBoxEvents: Bool = false
}

@Observable
@MainActor
public final class ActivityViewModel {
    public private(set) var state: LoadingState<ActivityFeed> = .idle

    private let client: any ScreensClient
    /// Optional — only wired in production. When nil (older callers /
    /// tests that don't care about audit events), the audit section
    /// stays empty and the rest of the feed still loads.
    private let server: (any FlagshipServerClient)?
    private let currentUsername: @MainActor () -> String?
    private static let pageSize = 30
    private var auditLimit = ActivityViewModel.pageSize
    private var boxLimit = ActivityViewModel.pageSize

    /// Asks for the next page of account events (the list grows in place).
    public func loadMoreAudit() async { auditLimit += Self.pageSize; await load(quiet: true) }
    public func loadMoreBoxEvents() async { boxLimit += Self.pageSize; await load(quiet: true) }

    public init(
        client: any ScreensClient,
        server: (any FlagshipServerClient)? = nil,
        username: @MainActor @escaping () -> String? = { nil }
    ) {
        self.client = client
        self.server = server
        self.currentUsername = username
    }

    public func load() async { await load(quiet: false) }

    private func load(quiet: Bool) async {
        if !quiet { state = .loading }
        do {
            async let detail = client.serverDetail()
            async let sessions = client.pairedSessionsList()
            let limit = boxLimit
            async let boxEvents: [BoxActivityEntry] = {
                (try? await client.boxActivity(limit: limit, before: nil)) ?? []
            }()
            // Post-recovery is tolerated as missing — a daemon that
            // hasn't shipped P1.23 returns a non-2xx, and we render
            // the rest of the feed regardless. Mirrors the
            // try/catch in apps/web/public/webapp/views/activity.js.
            async let recovery: PostRecoverySnapshot? = {
                do { return try await client.postRecoveryStatus().report }
                catch { return nil }
            }()
            // Audit events live on flagshipserver.com (.com control
            // plane), not on the daemon. Tolerated as missing too —
            // a fresh install or a misconfigured Worker shouldn't
            // break the rest of the feed.
            // Capture deps before the async let — `currentUsername`
            // is MainActor-isolated so it has to be read on the
            // outer task, not inside the unstructured child.
            let username = currentUsername()
            let serverRef = server
            let auditN = auditLimit
            async let audit: [AuditEvent] = ActivityViewModel.fetchAuditOrEmpty(
                server: serverRef,
                username: username,
                limit: auditN
            )
            var feed = try await ActivityFeed(
                recentInstalls: detail.recentInstallEvents,
                boxEvents: boxEvents,
                pairedSessions: sessions.sessions,
                postRecovery: recovery,
                auditEvents: audit
            )
            feed.moreAudit = feed.auditEvents.count >= auditN
            feed.moreBoxEvents = feed.boxEvents.count >= limit
            state = .loaded(feed)
        } catch {
            state = .failed(UserErrorText.of(error))
        }
    }

    /// Helper for the audit-events async let. Static + nonisolated so
    /// it can be called from an unstructured child task without
    /// crossing actor isolation. Returns [] on any error — audit is
    /// non-essential, never breaks the main feed.
    private static func fetchAuditOrEmpty(
        server: (any FlagshipServerClient)?,
        username: String?,
        limit: Int
    ) async -> [AuditEvent] {
        guard let server, let username, !username.isEmpty else { return [] }
        do {
            return try await server.listAuditEvents(username: username, sinceSeq: 0, limit: limit).events
        } catch {
            return []
        }
    }
}

/// What the Activity list says for each kind of box event. The same table lives
/// in apps/web/public/webapp/lib/activityFeed.js and Android's BoxEventLabels
/// (parity/features.json: activity-feed); unknown kinds are shown humanized.
public enum BoxEventLabels {
    private static let labels: [String: String] = [
        "server.update.applied": String(localized: "Server updated"),
        "server.update.rolled-back": String(localized: "Update rolled back"),
        "server.update.refused": String(localized: "Update refused"),
        "server.debug-access.granted": String(localized: "Debug access turned on"),
        "server.debug-access.renewed": String(localized: "Debug access renewed"),
        "server.debug-access.expired": String(localized: "Debug access ended"),
        "server.debug-access.revoked": String(localized: "Debug access turned off"),
        "server.migration.taken-over": String(localized: "Took over from the old server"),
        "server.decommission.released": String(localized: "Stopped serving"),
        "server.decommission.awaiting-handoff": String(localized: "Waiting to be wiped"),
        "server.decommission.wiped": String(localized: "Old server wiped"),
        "server.decommission.wipe-failed": String(localized: "Wipe failed"),
        "server.decommission.stood-down": String(localized: "Hand-off cancelled"),
        "server.decommission.closed": String(localized: "Server retired"),
        "server.backup.started": String(localized: "Backup started"),
        "server.backup.created": String(localized: "Backup ready"),
        "server.backup.scheduled": String(localized: "Scheduled backup finished"),
        "server.backup.downloaded": String(localized: "Backup downloaded"),
        "server.backup.failed": String(localized: "Backup failed"),
        "server.restore.started": String(localized: "Import started"),
        "server.restore.finished": String(localized: "Import finished"),
        "server.restore.failed": String(localized: "Import failed"),
        "app.installed": String(localized: "App installed"),
        "app.access.edit": String(localized: "Changed an app's internet access"),
        "app.access.dismiss": String(localized: "Dismissed an app's access request"),
        "app.invite.create": String(localized: "Invited someone to an app"),
        "app.invite.withdraw": String(localized: "Withdrew an invite"),
        "app.update.accept": String(localized: "Accepted an app update"),
        "app.storage.full": String(localized: "An app ran out of space"),
        "app.storage.room": String(localized: "An app has room again"),
        "gpu.approval.pending": String(localized: "An app asked to use a GPU"),
        "gpu.approval.granted": String(localized: "Approved an app's GPU use"),
        "gpu.approval.withdrawn": String(localized: "Withdrew an app's GPU use"),
        "server.stack.switch-started": String(localized: "Started a stack move"),
        "server.stack.switched": String(localized: "Finished a stack move"),
        "server.stack.switch-reverted": String(localized: "The stack move was undone"),
        "server.backup.download-approved": String(localized: "Approved a backup download"),
        "server.backup.policy": String(localized: "Changed the backup policy"),
        "server.backup.schedule": String(localized: "Changed the backup schedule"),
        "server.backup.removed": String(localized: "Removed a backup"),
        "server.backup.over-limit": String(localized: "Backups are over their limit"),
        "server.backup.under-limit": String(localized: "Backups are back under their limit"),
        "server.disk.full": String(localized: "The disk is nearly full"),
        "server.disk.room": String(localized: "The disk has room again"),
        "server.migration.paused": String(localized: "Paused apps for the move"),
        "server.migration.resumed": String(localized: "Apps running again after the move"),
        "server.restore.pulled": String(localized: "Fetched the backup data"),
        "server.restore.waiting": String(localized: "Waiting for its backup"),
        "app.updated": String(localized: "App redeployed"),
        "app.removed": String(localized: "App removed"),
        "app.member.joined": String(localized: "Someone joined an app through an invite"),
        "share.granted": String(localized: "Shared this server"),
        "share.changed": String(localized: "Changed a share"),
        "share.revoked": String(localized: "Ended a share"),
        "share.left": String(localized: "A person left a share"),
        "share.signed-in": String(localized: "A shared person signed in"),
        "server.update": String(localized: "Server updated by a co-manager"),
        "server.state.corrupt": String(localized: "This server found a damaged settings file and locked it down"),
        "server.bootchain.refreshed": String(localized: "Updated how this server unlocks at start-up"),
        "server.bootchain.rolled-back": String(localized: "Kept the previous start-up unlock"),
        "server.sandbox.removed": String(localized: "Turned off this server's extra sandbox after it kept failing to start"),
        "server.retail.reset-window-opened": String(localized: "Someone pressed the reset button on this server"),
        "server.retail.reset-window-closed": String(localized: "The reset window closed. Nothing changed."),
        "server.retail.wipe-started": String(localized: "This server is being wiped for a new owner"),
        // The relay mesh (relay-mesh.md §9.3, §9.4): the detail is the box's own sentence.
        "server.relay.moved": String(localized: "Moved to another Flagship relay"),
        "server.relay.move-refused": String(localized: "Stayed on its current relay"),
        // The outbound proxy (docs/outbound-proxy.md "Failure UX"); the detail is the box's line.
        "server.proxy.failing": String(localized: "The outbound proxy isn't working"),
        "server.boot.private-relay-down": String(localized: "Started without the private relay"),
        "server.proxy.fallback": String(localized: "Connecting directly: the outbound proxy isn't working"),
        "server.proxy.ok": String(localized: "The outbound proxy works again"),
        "access.lists.merged": String(localized: "Back to one access list"),
    ]

    /// The row's title, or nil when the entry isn't worth a row (the log also
    /// records every owner write as a generic `post /api/screens/...` line).
    public static func title(_ e: BoxActivityEntry) -> String? {
        if e.kind == nil, e.action.range(of: "^(get|post|put|patch|delete) /", options: [.regularExpression, .caseInsensitive]) != nil {
            return nil
        }
        let key = e.kind ?? e.action
        let words = key.replacingOccurrences(of: "[._-]+", with: " ", options: .regularExpression).trimmingCharacters(in: .whitespaces)
        let human = words.isEmpty ? String(localized: "Event") : words.prefix(1).uppercased() + words.dropFirst()
        var by = ""
        if e.actor?.kind == "share", let label = e.actor?.label, !label.isEmpty { by = " by \(label)" }
        return (labels[key] ?? human) + by
    }

    public static func detail(_ entry: BoxActivityEntry) -> String? {
        if (entry.kind ?? entry.action) == "server.boot.private-relay-down" {
            return String(localized: "At its last start-up, this server could not use the private relay. It asked Flagship to unlock it directly, revealing its address to Flagship. It started normally. If this keeps happening, check the private relay or change the server’s proxy.")
        }
        return entry.detail
    }

    /// Kinds shown in the warning style even when the box logged them as ok.
    static let warningKinds: Set<String> = ["server.proxy.failing", "server.proxy.fallback", "server.boot.private-relay-down"]

    /// The row is a warning: a refusal or failure, or a kind that needs the owner.
    public static func isWarning(_ e: BoxActivityEntry) -> Bool {
        !e.ok || warningKinds.contains(e.kind ?? e.action)
    }

    public static func symbol(_ e: BoxActivityEntry) -> String {
        let key = e.kind ?? e.action
        if isWarning(e) { return "exclamationmark.triangle.fill" }
        if key.hasPrefix("server.proxy") { return "network" }
        if key.hasPrefix("server.backup") || key.hasPrefix("server.restore") { return "externaldrive.fill" }
        if key.hasPrefix("server.decommission") || key.hasPrefix("server.migration") { return "shippingbox.fill" }
        if key.hasPrefix("server.update") { return "arrow.up.circle.fill" }
        if key.hasPrefix("server.debug-access") { return "terminal.fill" }
        if key.hasPrefix("server.disk") { return "internaldrive.fill" }
        if key.hasPrefix("server.bootchain") { return "lock.shield.fill" }
        if key.hasPrefix("server.relay") { return "antenna.radiowaves.left.and.right" }
        if key.hasPrefix("app.") { return "app.badge.fill" }
        if key.hasPrefix("share.") { return "person.2.fill" }
        if key.hasPrefix("access.") { return "person.badge.key.fill" }
        return "circle.fill"
    }
}
