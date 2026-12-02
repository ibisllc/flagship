import Foundation
import Observation
import CryptoKit
import Flagship
import FlagshipAPI
import FlagshipCore

// Live app sync on an app's page (docs/app-sync-and-failover.md §3 and §7):
// "Keep running if a server goes down". The owner picks the servers the app is
// on (at least two, the main one first), signs flagship/app-sync/v1 with the
// sensitive-order key like the app-copy order, and the phone sends it to every
// server it names. Each server then reports its own role.

public enum AppSyncCopy {
    public static let title = String(localized: "Keep running if a server goes down")
    public static let note = String(localized: "Your other servers keep a live copy of this app's data. If the server it runs on goes down, another one takes over and the app's address follows it.")
    public static let switchLabel = String(localized: "Keep a live copy on my other servers")
    public static let requestTitle = String(localized: "This app asks to keep running if a server goes down")
    public static let requestNote = String(localized: "Its builder asked for a live copy of its data on your other servers. Nothing is copied until you turn it on.")
    public static let requestGo = String(localized: "Set it up")
    public static let needsTwo = String(localized: "Put this app on at least two servers first: tick them under Runs on.")
    public static let adminOnly = String(localized: "Only an admin device can change this.")
    public static let mainServer = String(localized: "Main server")
    public static let planRefused = String(localized: "Live sync is part of Pro (one app) and Pro Max (every app).")
    public static let ownDatabase = String(localized: "This app keeps its data in the server's shared database. Give it its own database first.")
    public static let needsUpdate = String(localized: "This server needs an update for live sync.")
    public static let notPaired = String(localized: "This device isn't paired with that server.")
    public static let mirrorNote = String(localized: "A live copy mirrors every change, mistakes included. Backups are what protect you from a bad change.")
    public static let clock = String(localized: "Your phone's clock is too far off from the server's. Check the date and time, then try again.")
    public static let newerOrder = String(localized: "A newer change is already in place. Reload the page and try again.")
    public static let checking = String(localized: "Checking your servers…")
    public static let turnOn = String(localized: "Turn on")
    public static let turnOff = String(localized: "Turn off")
    public static let save = String(localized: "Save")
    public static let sending = String(localized: "Sending…")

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
        on ? String(localized: "Keep \(app) running if a server goes down")
           : String(localized: "Stop the live copies of \(app)")
    }

    /// The `code` of a box's JSON refusal.
    static func boxCode(_ error: Error) -> String? {
        guard case let ScreensClientError.http(_, body) = error,
              let o = try? JSONSerialization.jsonObject(with: Data(body.utf8)) as? [String: Any] else { return nil }
        return o["code"] as? String
    }

    /// One server's refusal of the order, in plain words.
    public static func refusal(_ error: Error) -> String {
        if let e = error as? AppSyncOrderFailure { return e.message }
        switch error {
        case ScreensClientError.notImplemented: return needsUpdate
        case ScreensClientError.notPaired, ScreensClientError.noSessionToken: return notPaired
        default: break
        }
        let code = boxCode(error)
        if code == "sync-plan" { return planRefused }
        if code == "sync-needs-own-database" { return ownDatabase }
        guard case let ScreensClientError.http(status, _) = error else { return ScreensClientError.userFacing(error) }
        let reason = ScreensClientError.boxReason(error)
        switch status {
        case 402: return planRefused
        case 404: return needsUpdate
        case 403 where reason?.contains("stale") == true: return clock
        case 409 where reason?.contains("newer order") == true: return newerOrder
        default:
            if let reason { return reason }
            return ScreensClientError.plainLanguage(forStatus: status)
        }
    }
}

public struct AppSyncOrderFailure: Error, Equatable {
    public let message: String
}

/// Sign `flagship/app-sync/v1` with the sensitive-order key.
public enum AppSyncOrderSigner {
    public static func signed(serviceId: String, enabled: Bool, servers: [String],
                              key: Curve25519.Signing.PrivateKey, issuedAt: Int64) throws -> AppSyncOrderRequest {
        let order = AppSyncOrder(serviceId: serviceId, enabled: enabled, servers: servers.map { $0.lowercased() }, issuedAt: issuedAt)
        let bytes: Data
        do {
            bytes = try order.canonicalBytes()
        } catch {
            throw AppSyncOrderFailure(message: String(localized: "Couldn't make the order: pick between 2 and 8 servers."))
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
        /// The server holds no order for the app.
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

    /// The owner's edit: on/off, the servers ticked, the main one.
    public struct Draft: Equatable, Sendable {
        public var on: Bool
        public var servers: [String]
        public var primary: String
    }

    public let serviceId: String
    public private(set) var appName: String
    /// The manifest asks for sync; shown as a request until the owner signs.
    public private(set) var requested: Bool
    /// The servers the app is installed on (only these can be named).
    public private(set) var candidates: [PodInfo]
    public private(set) var rows: [Row] = []
    public private(set) var draft: Draft
    public private(set) var loaded = false
    public private(set) var busy = false
    public private(set) var message: String?
    public private(set) var errors: [String] = []
    /// `free`, `hobby` (Pro), `maker` (Pro Max), `business`; nil when unknown.
    public private(set) var planTier: String?
    public let canChange: Bool

    private var served: String?
    private let clients: PodScreensClientFactory
    private let signer: AppAccessSigner
    private let pqSigner: AppSyncPqSigner
    private let now: () -> Date
    private var clientCache: [String: any ScreensClient] = [:]
    private var lastIssuedAt: Int64 = 0
    private var touched = false

    public init(serviceId: String, appName: String, requested: Bool, candidates: [PodInfo], served: String?,
                clients: PodScreensClientFactory, canChange: Bool = true, planTier: String? = nil,
                signer: AppAccessSigner? = nil, pqSigner: AppSyncPqSigner? = nil,
                now: @escaping () -> Date = Date.init) {
        self.serviceId = serviceId
        self.appName = appName
        self.requested = requested
        self.candidates = Self.distinct(candidates)
        self.served = served?.lowercased()
        self.clients = clients
        self.canChange = canChange
        self.planTier = planTier
        self.signer = signer ?? AppAccessOrder.defaultSigner
        self.pqSigner = pqSigner ?? { _, _ in nil }
        self.now = now
        self.draft = Draft(on: false, servers: [], primary: "")
        self.rows = self.candidates.map { Row(fqdn: $0.fqdn.lowercased(), name: AppPlacementCopy.serverName($0), state: .checking) }
        self.draft = Self.initialDraft(order: currentOrder, candidates: candidateFqdns, served: self.served)
    }

    // MARK: Derived

    public var candidateFqdns: [String] { candidates.map { $0.fqdn.lowercased() } }
    public var enoughServers: Bool { candidates.count >= 2 }

    /// The order in force: the newest any server holds.
    public var currentOrder: (enabled: Bool, servers: [String], issuedAt: Int64) {
        let best = rows.compactMap(\.view).max(by: { $0.orderIssuedAt < $1.orderIssuedAt })
        guard let best else { return (false, [], 0) }
        return (best.enabled, best.servers, best.orderIssuedAt)
    }

    /// Shown above the card: the manifest asked, and sync isn't on or being set up.
    public var showsRequest: Bool { requested && !currentOrder.enabled && !draft.on }

    public var switchEnabled: Bool { canChange && !busy && (enoughServers || currentOrder.enabled) }

    /// What Apply would send, or nil when the draft says nothing new or can't be sent.
    public var pendingOrder: (enabled: Bool, servers: [String])? { Self.draftOrder(draft, order: currentOrder) }

    public var applyLabel: String? {
        guard canChange, let next = pendingOrder else { return nil }
        if busy { return AppSyncCopy.sending }
        if !next.enabled { return AppSyncCopy.turnOff }
        return currentOrder.enabled ? AppSyncCopy.save : AppSyncCopy.turnOn
    }

    public var planLine: String { AppSyncCopy.planLine(planTier) }

    public func row(_ fqdn: String) -> Row? { rows.first { $0.fqdn == fqdn.lowercased() } }

    /// A server can be unticked only while more than two are ticked.
    public func canToggle(_ fqdn: String) -> Bool {
        guard canChange, !busy, draft.on else { return false }
        let f = fqdn.lowercased()
        return !(draft.servers.contains(f) && draft.servers.count <= 2)
    }

    /// The pill for one server: what it does for the app now.
    public static func roleLabel(_ state: ServerState) -> (label: String, tone: Tone) {
        switch state {
        case .checking: return (AppPlacementCopy.checking, .plain)
        case .unknown: return (String(localized: "Can't reach"), .plain)
        case .needsUpdate: return (String(localized: "Needs an update"), .warn)
        case .off: return (String(localized: "Off"), .plain)
        case .synced(let v):
            guard v.enabled else { return (String(localized: "Off"), .plain) }
            switch v.role {
            case .off: return (String(localized: "Off"), .plain)
            case .primary: return (String(localized: "Serving"), .ok)
            case .standby: return v.cloned ? (String(localized: "Live copy"), .ok) : (String(localized: "Copying…"), .busy)
            case .cloning: return (String(localized: "Copying…"), .busy)
            case .demoting: return (String(localized: "Handing over…"), .busy)
            }
        }
    }

    /// The pill only for servers the order in force names.
    public func roleLabel(for fqdn: String) -> (label: String, tone: Tone)? {
        let order = currentOrder
        guard order.enabled, order.servers.contains(fqdn.lowercased()), let row = row(fqdn) else { return nil }
        return Self.roleLabel(row.state)
    }

    public func lastProblem(for fqdn: String) -> String? {
        let order = currentOrder
        guard order.enabled, order.servers.contains(fqdn.lowercased()), let err = row(fqdn)?.view?.lastError else { return nil }
        return AppSyncCopy.lastProblem(err)
    }

    // MARK: Input

    /// The servers the app is on changed (Runs on), or the page learnt which server serves it.
    public func update(candidates: [PodInfo], served: String?, appName: String? = nil, requested: Bool? = nil, planTier: String?? = nil) {
        if let appName { self.appName = appName }
        if let requested { self.requested = requested }
        if let planTier { self.planTier = planTier }
        if let served { self.served = served.lowercased() }
        let next = Self.distinct(candidates)
        guard next.map({ $0.fqdn.lowercased() }) != candidateFqdns else { return }
        self.candidates = next
        let old = Dictionary(uniqueKeysWithValues: rows.map { ($0.fqdn, $0) })
        rows = next.map { p in
            let f = p.fqdn.lowercased()
            return old[f] ?? Row(fqdn: f, name: AppPlacementCopy.serverName(p), state: .checking)
        }
        if !touched { draft = Self.initialDraft(order: currentOrder, candidates: candidateFqdns, served: self.served) }
    }

    public func setOn(_ on: Bool) {
        guard switchEnabled else { return }
        touched = true
        if on {
            var d = Self.initialDraft(order: currentOrder, candidates: candidateFqdns, served: served)
            d.on = true
            draft = d
        } else {
            draft.on = false
        }
        message = nil
        errors = []
    }

    /// "Set it up" on the manifest's request.
    public func startFromRequest() { setOn(true) }

    public func toggle(_ fqdn: String) {
        let f = fqdn.lowercased()
        guard canToggle(f), candidateFqdns.contains(f) else { return }
        touched = true
        if let i = draft.servers.firstIndex(of: f) {
            draft.servers.remove(at: i)
            if draft.primary == f { draft.primary = draft.servers.first ?? "" }
        } else if draft.servers.count < AppSyncOrder.maxServers {
            draft.servers.append(f)
        }
    }

    public func setPrimary(_ fqdn: String) {
        let f = fqdn.lowercased()
        guard canChange, !busy, draft.servers.contains(f) else { return }
        touched = true
        draft.primary = f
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
        if !touched { draft = Self.initialDraft(order: currentOrder, candidates: candidateFqdns, served: served) }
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

    // MARK: Apply

    /// Sign the pending order once and send it to every server it names.
    @discardableResult
    public func apply() async -> Bool {
        guard canChange, !busy, let next = pendingOrder else { return false }
        busy = true
        defer { busy = false }
        message = nil
        errors = []
        let key: Curve25519.Signing.PrivateKey
        do {
            key = try await signer(AppSyncCopy.signReason(appName, on: next.enabled))
        } catch {
            errors = [String(localized: "Couldn't access your account key: \(UserErrorText.of(error))")]
            return false
        }
        var req: AppSyncOrderRequest
        do {
            req = try AppSyncOrderSigner.signed(serviceId: serviceId, enabled: next.enabled, servers: next.servers,
                                                key: key, issuedAt: nextIssuedAt())
        } catch {
            errors = [AppSyncCopy.refusal(error)]
            return false
        }
        if let bytes = try? req.order.canonicalBytes() { req.pqSignature = await pqSigner(bytes, key) }
        var targets: [(String, any ScreensClient)] = []
        for f in req.order.servers { targets.append((f, await client(f))) }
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
        for f in req.order.servers {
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
        touched = false
        draft = Self.initialDraft(order: currentOrder, candidates: candidateFqdns, served: served)
        if !next.enabled { draft.on = false }
        return errors.isEmpty
    }

    // MARK: Pure parts (mirror webapp/lib/appSync.js)

    /// `servers` with `primary` moved to the front.
    public nonisolated static func primaryFirst(_ servers: [String], _ primary: String) -> [String] {
        guard !primary.isEmpty, servers.contains(primary) else { return servers }
        return [primary] + servers.filter { $0 != primary }
    }

    /// The draft from what's in force: the order's servers (main first) when sync is on, else every server the app
    /// is on, the one serving it first.
    public nonisolated static func initialDraft(order: (enabled: Bool, servers: [String], issuedAt: Int64),
                                                candidates: [String], served: String?) -> Draft {
        if order.enabled, order.servers.count >= 2 {
            return Draft(on: true, servers: order.servers, primary: order.servers[0])
        }
        let picked = Array(candidates.prefix(AppSyncOrder.maxServers))
        let main = served.flatMap { picked.contains($0) ? $0 : nil } ?? picked.first ?? ""
        return Draft(on: false, servers: primaryFirst(picked, main), primary: main)
    }

    /// What Apply would send, or nil when the draft says nothing new or can't be sent.
    public nonisolated static func draftOrder(_ draft: Draft, order: (enabled: Bool, servers: [String], issuedAt: Int64)) -> (enabled: Bool, servers: [String])? {
        if !draft.on {
            return order.enabled && order.servers.count >= 2 ? (false, order.servers) : nil
        }
        let servers = primaryFirst(draft.servers, draft.primary)
        guard (2...AppSyncOrder.maxServers).contains(servers.count) else { return nil }
        if order.enabled && servers == order.servers { return nil }
        return (true, servers)
    }

    /// The server the app is served from: the host of its canonical address (`<label>.<server>`) when it is a
    /// candidate, else `fallback` when it is one.
    public nonisolated static func servedFrom(canonicalUrl: String?, candidates: [String], fallback: String?) -> String? {
        if let s = canonicalUrl, let host = URL(string: s)?.host?.lowercased(), let dot = host.firstIndex(of: ".") {
            let server = String(host[host.index(after: dot)...])
            if candidates.contains(server) { return server }
        }
        if let f = fallback?.lowercased(), candidates.contains(f) { return f }
        return candidates.first
    }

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
