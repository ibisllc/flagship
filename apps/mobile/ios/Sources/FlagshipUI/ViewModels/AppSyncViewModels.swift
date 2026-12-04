import Foundation
import Observation
import CryptoKit
import Flagship
import FlagshipAPI
import FlagshipCore

// Live app sync on an app's page (docs/app-sync-and-failover.md §2, §3 and
// §7): one switch, "Keep this app's data on every server". The order names no
// server: the server that runs the app (its leader) is the master and every
// other server with the app keeps a copy. The phone signs flagship/app-sync/v1
// with the sensitive-order key like the app-copy order and sends it to every
// server that has the app (they also pass it to each other). Each server then
// reports its own role.

public enum AppSyncCopy {
    public static let title = String(localized: "Live sync")
    public static let rule = String(localized: "The server that runs the app copies its data to every other server that has it. If that server goes down, another one takes over with the data.")
    public static let switchLabel = String(localized: "Keep this app's data on every server")
    public static let fromDefinition = String(localized: "Turned on by the app's definition")
    public static let needsTwo = String(localized: "Put this app on at least two servers first: tick them under Runs on.")
    public static let adminOnly = String(localized: "Only an admin device can change this.")
    public static let needsUpdate = String(localized: "This server needs an update for live sync.")
    public static let notPaired = String(localized: "This device isn't paired with that server.")
    public static let mirrorNote = String(localized: "A live copy mirrors every change, mistakes included. Backups are what protect you from a bad change.")
    public static let clock = String(localized: "Your phone's clock is too far off from the server's. Check the date and time, then try again.")
    public static let checking = String(localized: "Checking your servers…")
    public static let sending = String(localized: "Sending…")
    public static let master = String(localized: "Master")
    public static let copy = String(localized: "Live copy")
    public static let copying = String(localized: "Copying…")
    public static let off = String(localized: "Off")

    public static let planRefused = String(localized: "Live sync for another app isn't part of this account's plan.")
    public static let planUnknown = String(localized: "This server can't check this account's plan right now. Live sync for this app starts once it can.")
    public static let ownDatabase = String(localized: "This app keeps its data in the server's shared database. Give it its own database first.")
    /// A master waiting for `.com`'s crown (docs/app-sync-and-failover.md §10).
    public static let waitingCrown = String(localized: "Waiting for flagshipserver.com to confirm this server as the one that writes this app's data.")

    /// The box's own English sentences for `blocked` (packages/server-daemon appSync), matched exactly and shown in
    /// the owner's language (webapp `BOX_BLOCKED`); anything else as the box wrote it.
    static let boxPlanRefused = "Live sync for another app isn't part of this account's plan."
    static let boxPlanUnknown = "This server can't check this account's plan right now. Live sync for this app starts once it can."
    static let boxOwnDatabase = "This app keeps its data in the server's shared database: give it its own database first."
    static let boxWaitingCrown = "Waiting for flagshipserver.com to confirm this server as the one that writes this app's data."
    /// `.com`'s refusals of a crown that a box passes on (`sync-plan-limit`, `crown-issuer-unavailable`).
    static let comPlanLimit = "Live sync for another app isn't part of this plan."
    static let comCrownUnavailable = "Live sync can't be granted right now. Try again later."
    public static let crownUnavailable = String(localized: "Live sync can't be granted right now. Try again later.")

    public static func blockedMessage(_ blocked: String) -> String {
        switch blocked {
        case boxPlanRefused: return planRefused
        case boxPlanUnknown: return planUnknown
        case boxOwnDatabase: return ownDatabase
        case boxWaitingCrown: return waitingCrown
        case comPlanLimit: return planRefused
        case comCrownUnavailable: return crownUnavailable
        default: return blocked
        }
    }

    /// What the account's plan says about live sync (`hobby` = Pro, `maker` = Pro Max).
    public static func planLine(_ tier: String?) -> String {
        switch tier {
        case "hobby": return String(localized: "Your Pro plan covers live sync for one app.")
        case "maker", "business": return String(localized: "Your plan covers live sync for every app.")
        case "free": return String(localized: "Live sync is part of Pro (one app) and Pro Max (every app). Your plan doesn't include it.")
        default: return String(localized: "Part of Pro (one app) and Pro Max (every app).")
        }
    }

    public static func accepted(_ names: [String]) -> String {
        String(localized: "Accepted by \(names.joined(separator: ", ")).")
    }

    public static func refusedBy(_ name: String, _ why: String) -> String {
        String(localized: "\(name): \(why)")
    }

    public static func lastProblem(_ error: String) -> String {
        String(localized: "Last problem: \(error)")
    }

    public static func signReason(_ app: String, on: Bool) -> String {
        on ? String(localized: "Keep \(app)'s data on every server")
           : String(localized: "Stop keeping \(app)'s data on every server")
    }

    /// One server's refusal of the order, in plain words.
    public static func refusal(_ error: Error) -> String {
        if let e = error as? AppSyncOrderFailure { return e.message }
        switch error {
        case ScreensClientError.notImplemented: return needsUpdate
        case ScreensClientError.notPaired, ScreensClientError.noSessionToken: return notPaired
        default: break
        }
        guard case let ScreensClientError.http(status, _) = error else { return ScreensClientError.userFacing(error) }
        let reason = ScreensClientError.boxReason(error)
        switch status {
        case 404: return needsUpdate
        case 403 where reason?.contains("stale") == true: return clock
        default:
            if let reason { return blockedMessage(reason) }
            return ScreensClientError.plainLanguage(forStatus: status)
        }
    }
}

public struct AppSyncOrderFailure: Error, Equatable {
    public let message: String
}

/// Sign `flagship/app-sync/v1` with the sensitive-order key.
public enum AppSyncOrderSigner {
    public static func signed(serviceId: String, enabled: Bool,
                              key: Curve25519.Signing.PrivateKey, issuedAt: Int64) throws -> AppSyncOrderRequest {
        let order = AppSyncOrder(serviceId: serviceId, enabled: enabled, issuedAt: issuedAt)
        let bytes: Data
        do {
            bytes = try order.canonicalBytes()
        } catch {
            throw AppSyncOrderFailure(message: String(localized: "Couldn't make the order for this app."))
        }
        let signature: Data
        do {
            signature = try key.signature(for: bytes)
        } catch {
            throw AppSyncOrderFailure(message: String(localized: "Couldn't sign the order: \(UserErrorText.of(error))"))
        }
        return AppSyncOrderRequest(order: order, signature: HexUtil.encode(signature))
    }
}

/// The hybrid half of an admin order when the account has a strict server; nil otherwise.
public typealias AppSyncPqSigner = @MainActor (_ canonical: Data, _ key: Curve25519.Signing.PrivateKey) async -> PqSignatureWire?

@Observable
@MainActor
public final class AppSyncController {
    /// What one server says about the app.
    public enum ServerState: Equatable, Sendable {
        case checking
        /// No session here, offline, an error.
        case unknown
        /// The server has no sync route yet.
        case needsUpdate
        /// "Not synced": sync is off there.
        case off
        case synced(AppSyncView)
    }

    public struct Row: Identifiable, Equatable, Sendable {
        public let fqdn: String
        public let name: String
        public var state: ServerState
        public var id: String { fqdn }
        public var view: AppSyncView? {
            if case .synced(let v) = state { return v }
            return nil
        }
    }

    public enum Tone: Equatable, Sendable { case plain, ok, busy, warn }

    public let serviceId: String
    public private(set) var appName: String
    /// The app's definition turns sync on (`data.sync`); used until a server answers.
    public private(set) var requested: Bool
    /// The servers the app is installed on: the order goes to each.
    public private(set) var candidates: [PodInfo]
    public private(set) var rows: [Row] = []
    public private(set) var loaded = false
    public private(set) var busy = false
    public private(set) var message: String?
    public private(set) var errors: [String] = []
    /// `free`, `hobby` (Pro), `maker` (Pro Max), `business`; nil when unknown.
    public private(set) var planTier: String?
    public let canChange: Bool

    private let clients: PodScreensClientFactory
    private let signer: AppAccessSigner
    private let pqSigner: AppSyncPqSigner
    private let now: () -> Date
    private var clientCache: [String: any ScreensClient] = [:]
    private var lastIssuedAt: Int64 = 0

    public init(serviceId: String, appName: String, requested: Bool, candidates: [PodInfo],
                clients: PodScreensClientFactory, canChange: Bool = true, planTier: String? = nil,
                signer: AppAccessSigner? = nil, pqSigner: AppSyncPqSigner? = nil,
                now: @escaping () -> Date = Date.init) {
        self.serviceId = serviceId
        self.appName = appName
        self.requested = requested
        self.candidates = Self.distinct(candidates)
        self.clients = clients
        self.canChange = canChange
        self.planTier = planTier
        self.signer = signer ?? AppAccessOrder.defaultSigner
        self.pqSigner = pqSigner ?? { _, _ in nil }
        self.now = now
        self.rows = self.candidates.map { Row(fqdn: $0.fqdn.lowercased(), name: AppPlacementCopy.serverName($0), state: .checking) }
    }

    // MARK: Derived

    public var candidateFqdns: [String] { candidates.map { $0.fqdn.lowercased() } }
    public var enoughServers: Bool { candidates.count >= 2 }

    /// The newest word any server holds: the newest owner order, else any answer.
    public var current: AppSyncView? {
        rows.compactMap(\.view).max { a, b in
            a.orderIssuedAt != b.orderIssuedAt ? a.orderIssuedAt < b.orderIssuedAt : (!a.wanted && b.wanted)
        }
    }

    /// The switch: what the newest word asks for; before any server answers, the app's definition.
    public var isOn: Bool {
        if let v = current { return v.wanted }
        return loaded ? false : requested
    }

    /// "Turned on by the app's definition".
    public var turnedOnByApp: Bool { isOn && (current?.source ?? (requested ? .app : .none)) == .app }

    /// Why the switch is held back: the box's known sentences in the owner's language, anything else as it wrote it.
    public var blocked: String? { (isOn ? current?.blocked : nil).map(AppSyncCopy.blockedMessage) }

    /// The plan line, unless the switch is held back for the plan: that sentence is said once, as `blocked`.
    public var showsPlanLine: Bool { current?.blocked != AppSyncCopy.boxPlanRefused || !isOn }

    public var switchEnabled: Bool { canChange && !busy && loaded && (enoughServers || isOn) }

    /// The signed rights' line when this device holds them, else what the tier says.
    public var planLine: String { RightsText.planLine("sync.apps", status: PaymentsCenter.shared.rightsStatus) ?? AppSyncCopy.planLine(planTier) }

    public func row(_ fqdn: String) -> Row? { rows.first { $0.fqdn == fqdn.lowercased() } }

    /// The pill for one server: what it does for the app now.
    public static func roleLabel(_ state: ServerState) -> (label: String, tone: Tone) {
        switch state {
        case .checking: return (AppPlacementCopy.checking, .plain)
        case .unknown: return (String(localized: "Can't reach"), .plain)
        case .needsUpdate: return (String(localized: "Needs an update"), .warn)
        case .off: return (AppSyncCopy.off, .plain)
        case .synced(let v):
            guard v.on else { return (AppSyncCopy.off, .plain) }
            switch v.role {
            case .off: return (AppSyncCopy.off, .plain)
            case .primary: return (AppSyncCopy.master, .ok)
            case .standby: return v.cloned ? (AppSyncCopy.copy, .ok) : (AppSyncCopy.copying, .busy)
            case .cloning, .demoting: return (AppSyncCopy.copying, .busy)
            }
        }
    }

    public func roleLabel(for fqdn: String) -> (label: String, tone: Tone)? {
        row(fqdn).map { Self.roleLabel($0.state) }
    }

    public func lastProblem(for fqdn: String) -> String? {
        row(fqdn)?.view?.lastError.map { AppSyncCopy.lastProblem(AppSyncCopy.blockedMessage($0)) }
    }

    // MARK: Input

    /// The servers the app is on changed (Runs on), or the app's page reloaded.
    public func update(candidates: [PodInfo], appName: String? = nil, requested: Bool? = nil, planTier: String?? = nil) {
        if let appName { self.appName = appName }
        if let requested { self.requested = requested }
        if let planTier { self.planTier = planTier }
        let next = Self.distinct(candidates)
        guard next.map({ $0.fqdn.lowercased() }) != candidateFqdns else { return }
        self.candidates = next
        let old = Dictionary(uniqueKeysWithValues: rows.map { ($0.fqdn, $0) })
        rows = next.map { p in
            let f = p.fqdn.lowercased()
            return old[f] ?? Row(fqdn: f, name: AppPlacementCopy.serverName(p), state: .checking)
        }
    }

    // MARK: Load

    /// Ask each server the app is on for its own state of the sync, all at once.
    public func load() async {
        var targets: [(String, any ScreensClient)] = []
        for row in rows { targets.append((row.fqdn, await client(row.fqdn))) }
        let serviceId = self.serviceId
        let answers = await withTaskGroup(of: (String, ServerState).self) { group in
            for (fqdn, c) in targets {
                group.addTask { (fqdn, await Self.probe(serviceId, on: c)) }
            }
            var out: [String: ServerState] = [:]
            for await (f, s) in group { out[f] = s }
            return out
        }
        for i in rows.indices { if let s = answers[rows[i].fqdn] { rows[i].state = s } }
        loaded = true
    }

    nonisolated static func probe(_ serviceId: String, on client: any ScreensClient) async -> ServerState {
        do {
            return .synced(try await client.appSyncStatus(serviceId: serviceId))
        } catch ScreensClientError.http(404, let body) {
            return body.contains("not synced") ? .off : .needsUpdate
        } catch ScreensClientError.notImplemented {
            return .needsUpdate
        } catch {
            return .unknown
        }
    }

    // MARK: Switch

    /// Flip the switch: sign the order once and send it to every server that has the app.
    @discardableResult
    public func setOn(_ on: Bool) async -> Bool {
        guard switchEnabled, on != isOn else { return false }
        busy = true
        defer { busy = false }
        message = nil
        errors = []
        let key: Curve25519.Signing.PrivateKey
        do {
            key = try await signer(AppSyncCopy.signReason(appName, on: on))
        } catch {
            errors = [String(localized: "Couldn't access your account key: \(UserErrorText.of(error))")]
            return false
        }
        var req: AppSyncOrderRequest
        do {
            req = try AppSyncOrderSigner.signed(serviceId: serviceId, enabled: on, key: key, issuedAt: nextIssuedAt())
        } catch {
            errors = [AppSyncCopy.refusal(error)]
            return false
        }
        if let bytes = try? req.order.canonicalBytes() { req.pqSignature = await pqSigner(bytes, key) }
        let servers = candidateFqdns
        var targets: [(String, any ScreensClient)] = []
        for f in servers { targets.append((f, await client(f))) }
        let body = req
        let results = await withTaskGroup(of: (String, Result<AppSyncView, AppSyncOrderFailure>).self) { group in
            for (fqdn, c) in targets {
                group.addTask {
                    do { return (fqdn, .success(try await c.appSyncOrder(body))) }
                    catch { return (fqdn, .failure(AppSyncOrderFailure(message: AppSyncCopy.refusal(error)))) }
                }
            }
            var out: [String: Result<AppSyncView, AppSyncOrderFailure>] = [:]
            for await (f, r) in group { out[f] = r }
            return out
        }
        var okNames: [String] = []
        for f in servers {
            let name = row(f)?.name ?? Self.shortName(f)
            switch results[f] {
            case .success(let v)?:
                okNames.append(name)
                if let i = rows.firstIndex(where: { $0.fqdn == f }) { rows[i].state = .synced(v) }
            case .failure(let e)?:
                errors.append(AppSyncCopy.refusedBy(name, e.message))
            case nil:
                break
            }
        }
        if !okNames.isEmpty { message = AppSyncCopy.accepted(okNames) }
        return errors.isEmpty
    }

    // MARK: Helpers

    private nonisolated static func shortName(_ fqdn: String) -> String {
        fqdn.split(separator: ".").first.map(String.init) ?? fqdn
    }

    private static func distinct(_ pods: [PodInfo]) -> [PodInfo] {
        var seen = Set<String>()
        return pods.filter { !$0.fqdn.isEmpty && seen.insert($0.fqdn.lowercased()).inserted }
    }

    private func client(_ fqdn: String) async -> any ScreensClient {
        if let c = clientCache[fqdn] { return c }
        let c = await clients.client(forFqdn: fqdn)
        clientCache[fqdn] = c
        return c
    }

    private func nextIssuedAt() -> Int64 {
        let t = max(Int64(now().timeIntervalSince1970 * 1000), lastIssuedAt + 1)
        lastIssuedAt = t
        return t
    }
}
