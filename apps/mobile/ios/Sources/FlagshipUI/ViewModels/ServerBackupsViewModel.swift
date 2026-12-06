import Foundation
import Observation
import CryptoKit
import Flagship
import FlagshipAPI
import FlagshipCore

/// The server page's Backups section (docs/server-backup-and-clone.md,
/// "Backup policy" and "Scheduled backups"): the policy and the size limit it
/// sets, the schedule, the saved backups (download, delete), Back up now into
/// the list, and the copy this phone keeps. Changes are admin-only; reading
/// and downloading aren't.
@Observable
@MainActor
public final class ServerBackupsViewModel {
    public enum Load: Equatable {
        case loading
        case loaded
        /// The box has no saved backups (an older release): nothing to show.
        case unavailable
        case failed(String)
    }

    public enum DownloadState: Equatable {
        case downloading(Double)
        case done(URL)
        case failed(String)
    }

    public let serverFqdn: String
    public let isAdminDevice: Bool
    public private(set) var load: Load = .loading
    public private(set) var saved: SavedBackupsView?
    public private(set) var policy: BackupPolicyView?
    /// Notes about full apps and the disk brake from the box's server-detail `storage` (docs/app-runtimes.md 5.3).
    public private(set) var storageNotes: [String] = []
    /// The box's sentence for the last refused action.
    public private(set) var actionError: String?
    public private(set) var policyError: String?
    public private(set) var scheduleError: String?
    public private(set) var approving = false
    public private(set) var startingRun = false
    public private(set) var savingSchedule = false
    public private(set) var savingPolicy = false
    public private(set) var downloads: [String: DownloadState] = [:]
    /// This phone's copy (phone-side policy).
    public private(set) var phoneCopy: PhoneBackupStore.Copy?
    public private(set) var phoneCopyURL: URL?
    public var keepCopyOnPhone: Bool {
        didSet {
            guard keepCopyOnPhone != oldValue else { return }
            phoneStore.setKeepsCopy(keepCopyOnPhone, for: serverFqdn)
            refreshPhoneCopy()
        }
    }

    private let clients: PodScreensClientFactory
    private let mintKeys: @Sendable (Int, String) async throws -> ([ArchiveKey], Curve25519.Signing.PrivateKey)
    private let canMintSilently: @Sendable () -> Bool
    private let commander: any BoxCommanding
    private let now: () -> Int64
    /// The account's plan and whether `.com` has Flagship Vault open: `(pro, vaultOpen)`, nil when it can't be read.
    private let planInfo: @Sendable () async -> (pro: Bool, vaultOpen: Bool)?
    /// Opens the vault at `.com` for this server's slot and lets the box's writer key write it: the vault id and slot.
    private let openVault: (@Sendable (_ writerPub: String) async throws -> (vaultId: String, slot: String))?
    /// Cluster backup is Pro: false while the account reads Free ("Part of Pro", the choice stays off).
    public private(set) var isPro = true
    /// `.com` has Flagship Vault open (else the vault choice is hidden, unless this server already has it on).
    public private(set) var vaultOpen = false
    private let pollNs: UInt64
    private let directory: URL
    private let phoneStore: PhoneBackupStore
    private var pollTask: Task<Void, Never>?
    /// One silent deposit attempt per page open.
    private var triedSilentDeposit = false

    public static let adminOnly = AdminOrderGate.server
    public static let oneFileNote =
        String(localized: "Each backup is one .flagship file. Import a backup on Home restores it. It opens on your own devices without a passcode.")

    public init(
        serverFqdn: String,
        isAdminDevice: Bool,
        clients: PodScreensClientFactory,
        commander: any BoxCommanding,
        mintKeys: (@Sendable (Int, String) async throws -> ([ArchiveKey], Curve25519.Signing.PrivateKey))? = nil,
        canMintSilently: (@Sendable () -> Bool)? = nil,
        now: @escaping () -> Int64 = { Int64(Date().timeIntervalSince1970 * 1000) },
        planInfo: (@Sendable () async -> (pro: Bool, vaultOpen: Bool)?)? = nil,
        openVault: (@Sendable (_ writerPub: String) async throws -> (vaultId: String, slot: String))? = nil,
        pollNs: UInt64 = 2_000_000_000,
        directory: URL = FileManager.default.urls(for: .cachesDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("saved-backups", isDirectory: true),
        phoneStore: PhoneBackupStore = .shared
    ) {
        self.serverFqdn = serverFqdn.lowercased()
        self.isAdminDevice = isAdminDevice
        self.clients = clients
        self.mintKeys = mintKeys ?? { count, reason in
            let r = try await Keystore.mintServerArchiveKeys(count: count, reason: reason)
            return (r.keys, r.signer)
        }
        self.canMintSilently = canMintSilently ?? { Keystore.canMintServerArchiveKeysSilently }
        self.commander = commander
        self.now = now
        self.planInfo = planInfo ?? { nil }
        self.openVault = openVault
        self.pollNs = pollNs
        self.directory = directory
        self.phoneStore = phoneStore
        self.keepCopyOnPhone = phoneStore.keepsCopy(serverFqdn)
    }

    // MARK: Loading

    public func start() async {
        await reload()
        if isAdminDevice, !triedSilentDeposit, let s = saved, ArchiveKeys.shouldDeposit(isAdminDevice: true, keysWanted: s.keysWanted),
           canMintSilently() {
            triedSilentDeposit = true
            await depositKeys()
        }
    }

    public func stop() {
        pollTask?.cancel()
        pollTask = nil
    }

    public func reload() async {
        let c = await clients.client(forFqdn: serverFqdn)
        do {
            saved = try await c.savedBackups()
            load = .loaded
        } catch {
            if case ScreensClientError.http(404, _) = error {
                load = .unavailable
            } else if case ScreensClientError.notImplemented = error {
                load = .unavailable
            } else if saved == nil {
                load = .failed(BoxSentence.of(error))
            }
        }
        if let d = try? await c.serverDetail() {
            storageNotes = AppStorageText.serverNotes(d.storage) { id in AppDisplayName.fromServiceId(id) }
        }
        // An older box has no policy route: the section shows "Not chosen yet".
        if let p = try? await c.backupPolicy() { policy = p }
        if let info = await planInfo() {
            isPro = info.pro
            vaultOpen = info.vaultOpen
        }
        await setUpVault()
        rememberForPhone()
        refreshPhoneCopy()
        followRun()
    }

    private func followRun() {
        guard saved?.running != nil else { return }
        guard pollTask == nil else { return }
        pollTask = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(nanoseconds: self?.pollNs ?? 2_000_000_000)
                guard let self, !Task.isCancelled else { return }
                let c = await self.clients.client(forFqdn: self.serverFqdn)
                if let v = try? await c.savedBackups() { self.saved = v }
                if self.saved?.running == nil {
                    self.pollTask = nil
                    return
                }
            }
        }
    }

    // MARK: Keys

    /// The box wants keys and this device must ask for Face ID first: show the button.
    public var needsApproval: Bool {
        guard isAdminDevice, let s = saved else { return false }
        return ArchiveKeys.shouldDeposit(isAdminDevice: true, keysWanted: s.keysWanted)
    }

    /// Top the box's pool up: one approval for the whole batch.
    public func depositKeys() async {
        guard isAdminDevice, let s = saved, s.keysWanted > 0, !approving else { return }
        approving = true
        defer { approving = false }
        actionError = nil
        do {
            let count = ArchiveKeys.count(wanted: s.keysWanted)
            let (keys, signer) = try await mintKeys(count, String(localized: "Approve backups for \(serverFqdn)"))
            let deposit = try ArchiveKeys.deposit(serverDomain: serverFqdn, keys: keys, issuedAt: now())
            let sig = try signer.signature(for: try deposit.canonicalBytes())
            let c = await clients.client(forFqdn: serverFqdn)
            saved = try await c.savedBackupsDepositKeys(ArchiveKeysDepositRequest(deposit: deposit, signature: HexUtil.encode(sig), keys: keys))
        } catch is CancellationError {
        } catch {
            actionError = message(error)
        }
    }

    // MARK: Back up now

    public var canRun: Bool { isAdminDevice && saved?.running == nil && !startingRun }

    public func backUpNow() async {
        guard canRun else { return }
        startingRun = true
        defer { startingRun = false }
        actionError = nil
        let c = await clients.client(forFqdn: serverFqdn)
        do {
            try await sendBackupNow()
        } catch let e where Self.refusalCode(e) == "no-keys" && isAdminDevice {
            await depositKeys()
            guard actionError == nil else { return }
            do { try await sendBackupNow() } catch {
                actionError = message(error)
                return
            }
        } catch {
            actionError = message(error)
            return
        }
        if let v = try? await c.savedBackups() { saved = v }
        followRun()
    }

    // MARK: Schedule

    public struct ScheduleDraft: Equatable {
        public var frequency: String
        /// Local minute of the day.
        public var minute: Int
        /// Local weekday, 0 = Sunday.
        public var weekday: Int
        public var keepDaily: Int
        public var keepWeekly: Int
    }

    public func scheduleDraft(timeZone: TimeZone = .current) -> ScheduleDraft {
        let s = saved?.schedule ?? .boxDefault
        let local = BackupScheduleClock.toLocal(minuteOfDayUtc: s.minuteOfDayUtc, weekdayUtc: s.weekdayUtc, timeZone: timeZone,
                                                reference: Date(timeIntervalSince1970: Double(now()) / 1000))
        return ScheduleDraft(frequency: s.frequency, minute: local.minute, weekday: local.weekday, keepDaily: s.keepDaily, keepWeekly: s.keepWeekly)
    }

    /// What the box is sent for a draft made in local time.
    public func schedule(for d: ScheduleDraft, timeZone: TimeZone = .current) -> BackupSchedule {
        let u = BackupScheduleClock.toUtc(localMinute: d.minute, localWeekday: d.weekday, timeZone: timeZone,
                                          reference: Date(timeIntervalSince1970: Double(now()) / 1000))
        return BackupSchedule(frequency: d.frequency, minuteOfDayUtc: u.minuteOfDayUtc,
                              weekdayUtc: d.frequency == "weekly" ? u.weekdayUtc : (saved?.schedule.weekdayUtc ?? 0),
                              keepDaily: d.keepDaily, keepWeekly: d.keepWeekly)
    }

    @discardableResult
    public func saveSchedule(_ d: ScheduleDraft, timeZone: TimeZone = .current) async -> Bool {
        guard isAdminDevice else { return false }
        savingSchedule = true
        defer { savingSchedule = false }
        scheduleError = nil
        do {
            let c = await clients.client(forFqdn: serverFqdn)
            saved = try await c.savedBackupsSetSchedule(schedule(for: d, timeZone: timeZone))
            return true
        } catch {
            scheduleError = message(error)
            return false
        }
    }

    // MARK: Delete

    public func delete(_ b: SavedBackup) async {
        guard isAdminDevice else { return }
        actionError = nil
        do {
            let c = await clients.client(forFqdn: serverFqdn)
            saved = try await c.savedBackupDelete(archiveId: b.archiveId)
            downloads[b.archiveId] = nil
        } catch {
            actionError = message(error)
        }
    }

    // MARK: Download (any device of the owner)

    public func download(_ b: SavedBackup) async {
        if case .downloading = downloads[b.archiveId] { return }
        downloads[b.archiveId] = .downloading(0)
        let total = b.fileBytes
        do {
            let c = await clients.client(forFqdn: serverFqdn)
            let url = try await ArchiveDownloader.downloadBundle(
                client: c, route: .saved(archiveId: b.archiveId), bytes: total, sha256: b.bundleSha256,
                fileName: b.fileName, into: directory.appendingPathComponent(b.archiveId, isDirectory: true),
                progress: { [weak self] received in
                    await MainActor.run {
                        guard let self, case .downloading = self.downloads[b.archiveId] else { return }
                        self.downloads[b.archiveId] = .downloading(total > 0 ? Double(received) / Double(total) : 1)
                    }
                })
            // The server keeps its copy: saved backups go by the schedule's retention.
            downloads[b.archiveId] = .done(url)
        } catch is CancellationError {
            downloads[b.archiveId] = nil
        } catch {
            downloads[b.archiveId] = .failed(message(error))
        }
    }

    // MARK: Policy

    public var policyKind: String { policy?.policy.policy ?? "unset" }

    /// The draft value the shared picker uses.
    public var policyDraft: CreateServerDraftStore.BackupPolicy {
        switch policyKind {
        case "peer": return .peer
        case "none": return .none
        default: return .phoneOnly
        }
    }

    @discardableResult
    public func changePolicy(to draft: CreateServerDraftStore.BackupPolicy, reserveBytes: Int64) async -> Bool {
        let kind: String
        switch draft {
        case .phoneOnly: kind = "phone"
        case .peer: kind = "peer"
        case .none: kind = "none"
        }
        // The vault flag set from another app rides along unchanged.
        return await changePolicy(kind: kind, reserveBytes: reserveBytes, vault: policy?.policy.vault == true)
    }

    /// The choice shows while `.com` has the vault open or this server already has it on.
    public var showVault: Bool { vaultOpen || policy?.policy.vault == true }

    /// With the vault flag on, an admin device sets the server up to write its slot (once; the box remembers it).
    public func setUpVault() async {
        guard isAdminDevice, let open = openVault, let p = policy, p.policy.vault == true, p.vault?.state == "not-set-up" else { return }
        let c = await clients.client(forFqdn: serverFqdn)
        do {
            guard let writer = try await c.boxVault().writerPub else { return }
            let (vaultId, slot) = try await open(writer)
            var next = p
            next.vault = try await c.setBoxVault(VaultBoxConfigRequest(vaultId: vaultId, slot: slot))
            policy = next
        } catch let e as VaultError {
            policyError = VaultText.error(e.code)
        } catch is CancellationError {
        } catch {
            policyError = message(error)
        }
    }

    public var clusterLines: [String] { VaultText.clusterLines(policy?.cluster) }
    public var vaultLines: [String] { VaultText.vaultLines(policy?.vault) }

    /// Sign and send `kind` (`phone` | `peer` | `cluster` | `none`) with the vault flag.
    public func changePolicy(kind: String, reserveBytes: Int64, vault: Bool) async -> Bool {
        guard isAdminDevice else { return false }
        savingPolicy = true
        defer { savingPolicy = false }
        policyError = nil
        do {
            // The limit is the phone's reserve on a phone policy and 0 for every other one (the box sets the rest).
            _ = try await commander.send(BoxCommandRequest(
                op: "server.backup-policy", serverDomain: serverFqdn,
                payload: ["policy": .string(kind), "limitBytes": .int(kind == "phone" ? reserveBytes : 0), "vault": .bool(vault)],
                delivery: .box, reason: String(localized: "Change the backup policy of \(serverFqdn)")))
            let c = await clients.client(forFqdn: serverFqdn)
            policy = try await c.backupPolicy()
            if let v = try? await c.savedBackups() { saved = v }
            rememberForPhone()
            await setUpVault()
            return true
        } catch is CancellationError {
            return false
        } catch {
            policyError = message(error)
            return false
        }
    }

    // MARK: Lines the section shows

    private func when(_ ms: Int64) -> String {
        Date(timeIntervalSince1970: Double(ms) / 1000).formatted(date: .abbreviated, time: .shortened)
    }

    public static func policyName(_ p: String) -> String {
        switch p {
        case "phone": return String(localized: "On my devices")
        case "peer": return String(localized: "On other servers")
        case "cluster": return String(localized: "My servers back each other up")
        case "none": return String(localized: "No backup")
        default: return String(localized: "Not chosen yet")
        }
    }

    /// "Backup policy: On my devices · up to 32 GB".
    public var policyLine: String {
        guard let p = policy else { return String(localized: "Backup policy: Not chosen yet") }
        let name = Self.policyName(p.policy.policy)
        if let limit = p.cap.limitBytes { return String(localized: "Backup policy: \(name) · up to \(ServerArchive.formatBytes(limit))") }
        return String(localized: "Backup policy: \(name)")
    }

    /// "Apps use 3.2 GB of 32 GB", or nil before the box has measured.
    public var usageLine: String? {
        guard let p = policy, let used = p.cap.usedBytes else { return nil }
        let u = ServerArchive.formatBytes(used)
        guard let limit = p.cap.limitBytes else { return String(localized: "Apps use \(u)") }
        let l = ServerArchive.formatBytes(limit)
        let third = p.policy.policy == "peer" || p.policy.policy == "cluster"
        return third ? String(localized: "Apps use \(u) of \(l) (a third of this server's disk)") : String(localized: "Apps use \(u) of \(l)")
    }

    public var usageFraction: Double? {
        guard let p = policy, let used = p.cap.usedBytes, let limit = p.cap.limitBytes, limit > 0 else { return nil }
        return min(1, Double(used) / Double(limit))
    }

    public var overLimitLine: String? {
        guard let p = policy, p.cap.overLimit else { return nil }
        return p.cap.overReason.map(BoxSentence.display)
    }

    public var peerLines: [String] {
        guard policyKind == "peer", let peer = policy?.peer else { return [] }
        var out = [String(localized: "Peer backups: \(Self.peerState(peer.state))") + (peer.reason.map { ". \(BoxSentence.display($0))" } ?? "")]
        if let healthy = peer.healthyBricks, let total = peer.totalBricks { out.append(String(localized: "\(healthy) of \(total) pieces safe")) }
        if let n = peer.holders { out.append((n == 1 ? String(localized: "Kept on \(n) other server") : String(localized: "Kept on \(n) other servers"))) }
        if let at = peer.lastPlacedAt { out.append(String(localized: "Last placed \(when(at))")) }
        if let hosting = peer.hostingBytes { out.append(String(localized: "Holds \(ServerArchive.formatBytes(hosting)) for other servers")) }
        return out
    }

    static func peerState(_ s: String) -> String {
        switch s {
        case "waiting-for-peers": return "waiting for other servers"
        case "filling": return "making room"
        case "placing": return "placing pieces"
        case "protected": return "protected"
        case "at-risk": return "at risk"
        case "leaving": return "leaving"
        default: return "off"
        }
    }

    /// The schedule runs (it doesn't while the policy is "none").
    public var scheduleShown: Bool { (saved?.scheduleActive ?? true) && policyKind != "none" }

    public var statusLine: String {
        guard let s = saved else { return "" }
        if let r = s.running {
            let p = r.progress
            if p.total > 0 { return String(localized: "Backing up… \(p.app.isEmpty ? "apps" : p.app) (\(p.done)/\(p.total))") }
            return String(localized: "Backing up…")
        }
        if let b = s.backups.first { return String(localized: "Last backup: \(when(b.createdAt)) · \(ServerArchive.formatBytes(b.fileBytes))") }
        return String(localized: "No backups yet.")
    }

    public var failedLine: String? {
        guard let r = saved?.lastRun, !r.ok, saved?.running == nil else { return nil }
        let why = (r.reason ?? "the backup couldn't be made").trimmingCharacters(in: CharacterSet(charactersIn: ". "))
        return String(localized: "The last backup failed: \(why).")
    }

    /// "Next backup: …", "Scheduled backups are off.", or the box's reason it can't run.
    public var nextLine: String? {
        guard let s = saved, scheduleShown else { return nil }
        if s.schedule.frequency == "off" { return String(localized: "Scheduled backups are off.") }
        if let at = s.nextRunAt { return String(localized: "Next backup: \(when(at))") }
        if s.keysLeft == 0, !isAdminDevice, let why = s.waitingReason { return BoxSentence.display(why) }
        return nil
    }

    public func scheduleLine(timeZone: TimeZone = .current) -> String {
        BackupScheduleClock.summary(saved?.schedule ?? .boxDefault, timeZone: timeZone,
                                    reference: Date(timeIntervalSince1970: Double(now()) / 1000))
    }

    public func rowLine(_ b: SavedBackup) -> String {
        [when(b.createdAt), ServerArchive.formatBytes(b.fileBytes),
         b.trigger == "now" ? String(localized: "Back up now") : String(localized: "Scheduled"),
         String(localized: "\(b.apps.count) apps")].joined(separator: " · ")
    }

    public func leftLine(_ b: SavedBackup) -> String? {
        b.left.isEmpty ? nil : String(localized: "Left out: \(b.left.map(\.name).joined(separator: ", "))")
    }

    // MARK: This phone's copy

    public var phoneCopyShown: Bool { policyKind == "phone" || policyKind == "unset" }

    public var phoneCopyLine: String? {
        guard let c = phoneCopy else { return phoneStore.skipSentence(serverFqdn) }
        return String(localized: "On this device: \(when(c.createdAt)) · \(ServerArchive.formatBytes(c.bytes))")
    }

    private func rememberForPhone() {
        guard let p = policy else {
            phoneStore.remember(.init(fqdn: serverFqdn, policy: "unset", reserveBytes: 0))
            return
        }
        phoneStore.remember(.init(fqdn: serverFqdn, policy: p.policy.policy, reserveBytes: p.policy.phoneReserveBytes))
    }

    private func refreshPhoneCopy() {
        let c = keepCopyOnPhone ? phoneStore.copies(serverFqdn).first : nil
        phoneCopy = c
        phoneCopyURL = c.map { phoneStore.url(of: $0, server: serverFqdn) }
    }

    /// "Back up now" is a `server.backup-now` command (Q01 P31): the box starts the run and answers at once.
    private func sendBackupNow() async throws {
        _ = try await commander.send(BoxCommandRequest(
            op: "server.backup-now", serverDomain: serverFqdn, delivery: .box,
            reason: String(localized: "Back up \(serverFqdn)")))
    }

    /// The `code` of a refusal of a command or of a request to the box (`no-keys`, `over-backup-limit`, ...).
    static func refusalCode(_ error: Error) -> String? {
        (error as? BoxCommandRefusal)?.code ?? BoxSentence.code(error)
    }

    private func message(_ error: Error) -> String {
        if let r = error as? BoxCommandRefusal {
            return r.code == "permission-denied" || r.code == "no-credential" ? Self.adminOnly : (r.errorDescription ?? BoxSentence.of(error))
        }
        if let e = error as? ArchiveDownloader.DownloadError { return e.errorDescription ?? String(localized: "The download didn't finish.") }
        if let e = error as? ServerBackupBundle.BundleError { return e.errorDescription ?? String(localized: "The backup file is damaged.") }
        return BoxSentence.of(error)
    }
}
