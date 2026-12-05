import Foundation
import Observation
import FlagshipAPI
import FlagshipCore

/// Backs the dedicated full-page audit-log viewer (P5). Mirrors the
/// canonical webapp `views/audit-log.js`: a paginated, time-sorted list
/// of every account-level audit event from flagshipserver.com
/// (`GET /api/users/:u/audit?since=&limit=`).
///
/// Pagination note: the `.com` endpoint returns rows DESC by `seq`,
/// `since` is an EXCLUSIVE LOWER bound, and `limit` is server-capped at
/// 50. We page by growing the request window (`limit += pageSize`) and
/// re-reading from `since: 0`, then merging by `seq`. "Load more" stops
/// once the server returns fewer rows than the requested window (no more
/// history) or the 50-row cap is reached. Events are always presented
/// newest-first.
@MainActor
@Observable
public final class AuditLogViewModel {
    public enum Status: Equatable {
        case idle
        case loading
        case loaded
        case failed(String)
    }

    /// Server-side per-request cap (mirrors MAX_LIMIT in
    /// packages/control-plane/src/auditEvents.ts).
    public static let maxLimit = 50

    public private(set) var status: Status = .idle
    /// Events newest-first (descending `seq`).
    public private(set) var events: [AuditEvent] = []
    /// Whether another "load more" page is available.
    public private(set) var canLoadMore: Bool = false
    public private(set) var loadingMore: Bool = false

    private let server: any FlagshipServerClient
    private let username: String
    private let pageSize: Int
    /// The window we last requested (`limit`). Grows on each load-more.
    private var requestedLimit: Int

    public init(
        server: any FlagshipServerClient,
        username: String,
        pageSize: Int = 30
    ) {
        self.server = server
        self.username = username
        self.pageSize = max(1, pageSize)
        self.requestedLimit = max(1, pageSize)
    }

    /// Fresh load (also the pull-to-refresh path). Resets the window.
    public func load() async {
        status = .loading
        requestedLimit = pageSize
        await fetch(limit: requestedLimit, replacing: true)
    }

    /// Grow the window by one page and re-read. No-op while a load is in
    /// flight, when there's nothing more to fetch, or once the server cap
    /// is hit.
    public func loadMore() async {
        guard canLoadMore, !loadingMore, status == .loaded else { return }
        loadingMore = true
        defer { loadingMore = false }
        requestedLimit = min(Self.maxLimit, requestedLimit + pageSize)
        await fetch(limit: requestedLimit, replacing: true)
    }

    private func fetch(limit: Int, replacing: Bool) async {
        guard !username.isEmpty else {
            events = []
            canLoadMore = false
            status = .loaded
            return
        }
        do {
            let resp = try await server.listAuditEvents(
                username: username, sinceSeq: 0, limit: limit
            )
            // Defensive: the Mock + Worker both return DESC, but sort
            // here so the screen never depends on transport ordering.
            let sorted = resp.events.sorted { $0.seq > $1.seq }
            events = sorted
            // More history is available iff the server filled the window
            // AND we haven't hit its hard cap.
            canLoadMore = sorted.count >= limit && limit < Self.maxLimit
            status = .loaded
            // Mirror the freshly-loaded events onto the watch's
            // security-alerts surface (the bridge is a no-op when
            // unwired — previews/tests stay side-effect-free).
            WatchSecurityAlertsBridge.shared.publishEvents(
                sorted.map(WatchProtocol.SecurityAlert.init(audit:))
            )
        } catch {
            // Keep any already-shown events on a load-more failure so the
            // list doesn't blank out; only a fresh load surfaces .failed.
            if replacing && events.isEmpty {
                status = .failed(UserErrorText.of(error))
            } else {
                status = .loaded
            }
        }
    }

    // MARK: - Event kind → label / icon mapping (docs/revocation-ui.md)

    /// Human label for an event kind. Mirrors the inline Activity feed +
    /// docs/revocation-ui.md. Unknown kinds are humanized rather than shown raw.
    public static func label(for kind: String) -> String {
        switch kind {
        case "device-disconnected": return String(localized: "Disconnected device")
        case "device-replaced":     return String(localized: "Replaced device")
        case "device-added":        return String(localized: "Added device")
        case "device-signed-in":    return String(localized: "A new device was added with your key file or recovery")
        case "wipe-restart":        return String(localized: "Wiped & restarted account")
        case "account-key-rotated": return String(localized: "Changed the account key")
        case "admin-key-recovery-started": return String(localized: "A device asked to recover the admin key")
        case "admin-key-recovery-vetoed": return String(localized: "An admin rejected a recovery of the admin key")
        case "admin-key-recovery-cancelled": return String(localized: "A recovery of the admin key was stopped")
        case "admin-key-recovery-released": return String(localized: "The admin key went to the device that recovered it")
        case "recovery-set-up":     return String(localized: "Set up recovery")
        case "recovery-rotated":    return String(localized: "Rotated recovery passkey")
        case "recovery-totp-on":    return String(localized: "Turned on the code check for cloud recovery")
        case "recovery-totp-off":   return String(localized: "Turned off the code check for cloud recovery")
        case "recovery-code-consumed": return String(localized: "Used a recovery code")
        case "app-renamed":         return String(localized: "Renamed app URL")
        case "voici-name-set":      return String(localized: "Changed an app's link")
        case "voici-name-cleared":  return String(localized: "Went back to an app's default link")
        case "voici-name-released": return String(localized: "Released an app's link")
        case "voici-name-warning":  return String(localized: "An app's link will be released soon")
        case "invite-created":      return String(localized: "Someone was invited to an app")
        case "server-created":      return String(localized: "Created server")
        case "server-online":       return String(localized: "Server came online")
        case "server-migration-started":     return String(localized: "Started moving a server")
        case "server-migration-taken-over":  return String(localized: "Moved a server to a new server")
        case "server-migration-aborted":     return String(localized: "Cancelled a server move")
        case "server-revoked":      return String(localized: "Revoked server")
        case "server-unrevoked":    return String(localized: "Restored server")
        case "server-transfer-offered": return String(localized: "Offered a server transfer")
        case "server-transfer-claimed": return String(localized: "Server transfer claimed")
        case "servers-self-delete-issued": return String(localized: "Requested server deletion")
        case "demo-vps-provisioned": return String(localized: "Demo server provisioned")
        case "demo-vps-destroyed":  return String(localized: "Demo server removed")
        case "demo-vps-idle-reaped": return String(localized: "Demo server stopped after inactivity")
        case "demo-vps-stuck":      return String(localized: "Demo server failed to start")
        case "demo-user-created":   return String(localized: "Demo account created")
        case "demo-user-deleted":   return String(localized: "Demo account deleted")
        case "demo-user-cancelled": return String(localized: "Demo setup cancelled")
        case "demo-connect-attempt-rate-limited": return String(localized: "Demo connection rate-limited")
        case "totp-enrolled":       return String(localized: "Turned on authenticator codes")
        case "totp-disabled":       return String(localized: "Turned off authenticator codes")
        case "totp-failed-rate":    return String(localized: "Repeated authenticator code failures")
        case "re-pair-initiated":   return String(localized: "Started device replacement")
        case "re-pair-expired":     return String(localized: "Device replacement expired")
        case "re-pair-vetoed":      return String(localized: "Recovery rejected by an admin")
        case "re-pair-refused-no-credential": return String(localized: "Refused a device replacement")
        case "re-pair-initiated-no-credential": return String(localized: "Started device replacement without a credential")
        case "quarantine-blocked-revoke": return String(localized: "Blocked a quarantined device's action")
        case "account-deleted":     return String(localized: "Deleted account")
        case "username-reclaimed":  return String(localized: "Username reclaimed")
        case "account-renamed":     return String(localized: "Changed account name")
        case "account-type-changed-single-to-multi": return String(localized: "Switched to multi-device")
        case "account-type-changed-multi-to-single": return String(localized: "Switched to single-device")
        case "ct-unexpected-cert":  return String(localized: "Unexpected certificate observed")
        default:
            let words = kind.replacingOccurrences(of: "[._-]+", with: " ", options: .regularExpression).trimmingCharacters(in: .whitespaces)
            if words.isEmpty { return String(localized: "Account event") }
            return words.prefix(1).uppercased() + words.dropFirst()
        }
    }

    /// The detail line to show under an event, or nil. Some kinds record
    /// machine-oriented `key=value` detail that means nothing to a person.
    public static func displayDetail(for event: AuditEvent) -> String? {
        let detail = event.detail.trimmingCharacters(in: .whitespaces)
        if detail.isEmpty { return nil }
        if event.eventKind == "demo-vps-provisioned" { return nil }
        return detail
    }

    /// SF Symbol for an event kind (per docs/revocation-ui.md).
    public static func icon(for kind: String) -> String {
        switch kind {
        case "device-disconnected": return "lock.open.trianglebadge.exclamationmark"
        case "device-replaced":     return "arrow.triangle.2.circlepath.circle"
        case "device-added":        return "plus.circle"
        case "device-signed-in":    return "key.fill"
        case "server-migration-started", "server-migration-taken-over": return "shippingbox"
        case "server-migration-aborted": return "arrow.uturn.backward.circle"
        case "wipe-restart":        return "trash.fill"
        case "recovery-set-up":     return "key.horizontal.fill"
        case "recovery-rotated":    return "arrow.triangle.2.circlepath"
        case "recovery-totp-on", "recovery-totp-off": return "key.horizontal.fill"
        case "app-renamed":         return "link.circle"
        case "voici-name-set", "voici-name-cleared", "voici-name-released": return "link.circle"
        case "voici-name-warning":  return "exclamationmark.triangle"
        case "invite-created":      return "person.badge.plus"
        case "server-created", "demo-vps-provisioned": return "server.rack"
        case "server-online":       return "checkmark.seal.fill"
        case "server-revoked":      return "xmark.circle"
        case "server-unrevoked":    return "arrow.uturn.backward.circle"
        case "totp-enrolled", "totp-disabled", "totp-failed-rate": return "number.circle"
        case "ct-unexpected-cert":  return "exclamationmark.shield"
        default:                    return "circle.fill"
        }
    }
}
