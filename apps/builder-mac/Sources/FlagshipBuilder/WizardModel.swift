import Foundation
import SwiftUI
import Combine
import Network
import FlagshipBuilderCore

/// Wizard controller — drives the CLI, tracks the user's selections,
/// publishes log lines to the view. Single source of truth for the
/// wizard's state machine.
@MainActor
final class WizardModel: ObservableObject {
    @Published var recipe: URL? = nil
    @Published var pastedRecipeStaging: URL? = nil
    @Published var iso: URL? = nil
    // LUKS-encrypted, phone-gated root is the locked DEFAULT (UserData.swift) —
    // not a user choice, so no model state / no toggle here.
    @Published var disks: [USBDisk] = []
    @Published var selectedDisk: USBDisk? = nil
    @Published var isRefreshingDisks = false
    @Published var isRunning = false
    @Published var logLines: [CLILogLine] = []
    @Published var recipeError: String? = nil
    /// User-visible failure for a burn/host operation. The log keeps the full
    /// transcript, but a collapsed log must never make a failed download look
    /// like the button simply reset itself.
    @Published var operationError: String? = nil
    @Published var verified: VerifyResult? = nil
    @Published var outIsoPath: URL? = nil
    @Published var isFinished: Bool = false
    /// 0…1 during the byte-write; nil means indeterminate (or idle).
    @Published var progress: Double? = nil
    /// Raw phase token from the CLI: "remaster" | "write".
    @Published var phase: String? = nil
    /// Optional Wi-Fi for a box with no Ethernet — a burn-time local input,
    /// never part of the signed recipe. Prefilled on launch from the persisted
    /// store (SSID in UserDefaults, password in the Keychain) and re-persisted
    /// whenever the user edits them, so they're not retyped every burn.
    @Published var wifiSSID = "" {
        didSet {
            guard !suppressWifiPersist, wifiSSID != oldValue else { return }
            WifiCredentialStore.saveSSID(wifiSSID)
        }
    }
    @Published var wifiPassword = "" {
        didSet {
            guard !suppressWifiPersist, wifiPassword != oldValue else { return }
            WifiCredentialStore.savePassword(wifiPassword)
        }
    }

    /// The one disk to erase on a computer with more than one (`TargetDisk`): a burn-time input for
    /// that computer only, so it is neither persisted nor ever given to a hosted VM (one disk).
    @Published var targetDisk = ""

    var targetDiskCheck: TargetDisk.Check { TargetDisk.check(targetDisk) }

    /// Set while we prefill the fields on launch so the loaded values don't
    /// immediately round-trip back through `didSet` into the store.
    private var suppressWifiPersist = false

    // MARK: - Pairing / session gate

    /// Top-level builder state. The one-shot phone deposit is the gate: `.locked`
    /// shows the QR + short code; `.pairing` shows the SAS to confirm on the
    /// phone; `.session` is the in-flight handoff and `.recipeReady` is the
    /// disconnected burn UI (Advanced available);
    /// `.recipeFile` is the out-of-band "I have a recipe" path (Simple only,
    /// no Advanced).
    enum BuilderUIStage: Equatable { case locked, pairing, session, recipeReady, recipeFile }

    @Published var builderStage: BuilderUIStage = .locked
    /// The QR payload + short code shown on the locked cover (from the engine).
    @Published var pairQrPayload: String? = nil
    @Published var pairCodeDisplay: String? = nil
    /// One-line status under the QR ("Waiting for your phone…", etc.).
    @Published var pairStatus: String = String(localized: "Waiting for your phone…")
    /// The relay refused this Studio (journal F12): the cover shows this sentence instead of a QR, and no new
    /// session opens until the owner asks (a fresh QR per refusal is what made 0.2 Studios loop).
    @Published var pairRefusal: String? = nil
    /// True when the refusal asks for a newer Studio: the cover offers the download.
    @Published var pairRefusalNeedsUpdate: Bool = false
    /// The 6-digit SAS to confirm on the phone (set in `.pairing`).
    @Published var pairMatchCode: String? = nil
    /// Network reachability. The locked cover swaps its whole pairing block for a
    /// "waiting for internet connection" placeholder while this is false, and no
    /// relay session is spun up until it flips back true — so the QR can't churn
    /// against a dead network.
    @Published var isOnline: Bool = true
    private let pathMonitor = NWPathMonitor()
    /// After a recipe has been consumed by a USB/VM operation, briefly confirm
    /// the handoff before returning the center pane to a fresh pairing QR.
    @Published private(set) var homeResetCountdown: Int? = nil

    /// Advanced features stay available for a phone-delivered recipe after its
    /// one-shot session ends; the out-of-band recipe path is Simple-only.
    var advancedAllowed: Bool { builderStage == .session || builderStage == .recipeReady }

    private var sessionClient: BuilderSessionClient? = nil
    private var homeResetTask: Task<Void, Never>? = nil
    /// A session that ended before the relay accepted it waits before the next one (PairingRetry, journal F15).
    private var pairRetry = PairingRetry()
    private var pairRetryTask: Task<Void, Never>? = nil
    private var sessionAccepted = false

    // MARK: - Destinations (Burn to USB / Host here)

    /// Where the delivered recipe goes. nil ⇒ the chooser is showing. Burn to
    /// USB is today's flow, unchanged; Host here creates a managed VM
    /// appliance on this Mac (docs/desktop-vm-appliance.md).
    @Published var destination: ServerDestination? = nil {
        didSet {
            if destination != oldValue { operationError = nil }
        }
    }

    /// Sidebar selection: when set, the main area shows that hosted server's
    /// detail instead of the wizard stage.
    @Published var selectedHostedServer: String? = nil

    /// One-shot request from a sidebar row action ("Open console" / double-click
    /// on a debug VM) to auto-open the detail pane's serial console for the named
    /// server. The detail view consumes it and clears it. Mirrors the Windows
    /// ServerRow_OpenConsole path (select the row, then flip the console toggle).
    @Published var consoleAutoOpenFor: String? = nil

    /// Hosted-VM orchestrator (inventory + lifecycles + VZ hosts).
    let vmManager = VMManager()
    private var cancellables = Set<AnyCancellable>()

    init() {
        suppressWifiPersist = true
        wifiSSID = WifiCredentialStore.loadSSID()
        wifiPassword = WifiCredentialStore.loadPassword()
        suppressWifiPersist = false
        // Nested ObservableObject: forward its changes so the sidebar/detail
        // views observing the WizardModel re-render on VM state changes.
        vmManager.objectWillChange
            .sink { [weak self] _ in self?.objectWillChange.send() }
            .store(in: &cancellables)
        vmManager.log = { [weak self] line in
            self?.appendLog(stream: .stdout, text: "+ \(line)")
        }
        startConnectivityMonitor()
        beginPairing()
    }

    // MARK: - Connectivity

    /// Watch network reachability. While offline we tear the pairing session
    /// down (so the QR stops churning against a dead relay) and the cover swaps
    /// to a "waiting for internet connection" placeholder; when connectivity
    /// returns we spin a fresh session back up.
    private func startConnectivityMonitor() {
        pathMonitor.pathUpdateHandler = { [weak self] path in
            let online = path.status == .satisfied
            Task { @MainActor in self?.handleConnectivityChange(online) }
        }
        pathMonitor.start(queue: DispatchQueue.global(qos: .utility))
    }

    private func handleConnectivityChange(_ online: Bool) {
        guard online != isOnline else { return }
        isOnline = online
        if online {
            pairRetry.reset()
            // Only auto-(re)start pairing from the locked/pairing cover — never
            // disturb a delivered recipe, the recipe-file path, or a live burn.
            if (builderStage == .locked || builderStage == .pairing) && pairRefusal == nil {
                beginPairing()
            }
        } else {
            // Offline — stop the connect/relock churn. The cover renders the
            // "waiting for internet connection" placeholder off `isOnline`.
            pairRetryTask?.cancel()
            pairRetryTask = nil
            sessionClient?.close()
            sessionClient = nil
        }
    }

    // MARK: - Pairing lifecycle

    /// Spin up a fresh pairing session: new ephemeral keypair, new QR + code,
    /// connect to the relay, and wait for a phone. Called on launch and after
    /// a session drops (so the cover always shows a live, joinable code).
    func beginPairing() {
        pairRetryTask?.cancel()
        pairRetryTask = nil
        sessionAccepted = false
        sessionClient?.close()
        sessionClient = nil
        pairMatchCode = nil
        builderStage = .locked
        // Held refusal: stay on it. Only "Try again" (retryAfterRefusal) clears it.
        guard pairRefusal == nil else {
            pairQrPayload = nil
            pairCodeDisplay = nil
            return
        }
        // No relay session without a network — the cover shows the "waiting for
        // internet connection" placeholder until connectivity returns, at which
        // point handleConnectivityChange calls back in. This is what stops the QR
        // from churning (fresh keypair per failed connect) while offline.
        guard isOnline else { return }
        let client = BuilderSessionClient()
        sessionClient = client
        pairQrPayload = client.qrPayload
        pairCodeDisplay = client.humanCodeDisplay
        pairStatus = String(localized: "Waiting for your phone…")
        client.onStage = { [weak self] stage in Task { @MainActor in self?.applyEngineStage(stage) } }
        client.onRecipe = { [weak self] data in Task { @MainActor in self?.handleSessionRecipe(data) } }
        client.onStudioConfirmKey = { [weak self] key in Task { @MainActor in self?.pendingStudioConfirmKey = key } }
        client.onRecipeReceiptQueued = { [weak self] in
            Task { @MainActor in
                self?.pairStatus = String(localized: "Recipe received — phone session finished.")
                self?.builderStage = .recipeReady
            }
        }
        client.onLog = { [weak self] msg in Task { @MainActor in self?.appendLog(stream: .stderr, text: msg) } }
        client.onRelayAccepted = { [weak self] in
            Task { @MainActor in
                self?.sessionAccepted = true
                self?.pairRetry.reset()
            }
        }
        client.connect()
    }

    private func applyEngineStage(_ stage: BuilderPairingEngine.Stage) {
        switch stage {
        case .waitingForPhone:
            // Phone left before pairing — keep the SAME QR live and wait again.
            pairMatchCode = nil
            pairStatus = String(localized: "Waiting for your phone…")
            builderStage = .locked
        case .awaitingConfirm(let code):
            pairMatchCode = code
            pairStatus = String(localized: "Phone connected — confirm the code matches.")
            builderStage = .pairing
        case .paired:
            pairStatus = String(localized: "Paired.")
            builderStage = .session
        case .reconnecting:
            pairStatus = String(localized: "Phone left before sending the recipe — waiting for it to reconnect…")
            builderStage = .session
        case .refused(let reason):
            sessionClient?.close()
            sessionClient = nil
            appendLog(stream: .stderr, text: String(localized: "Pairing session ended: \(reason)"))
            let outdated = BuilderPairingEngine.isOutdatedRefusal(reason)
            pairRefusalNeedsUpdate = outdated
            pairRefusal = outdated
                ? String(localized: "This version of Flagship Studio is out of date. Download the new one from flagshipserver.com/studio, then pair again.")
                : String(localized: "Flagship couldn't start pairing. The details are in the log.")
            pairMatchCode = nil
            pairQrPayload = nil
            pairCodeDisplay = nil
            if recipe != nil { builderStage = .recipeReady } else if !isRunning { builderStage = .locked }
        case .ended(let reason):
            // One-shot deposit: a DELIVERED recipe survives a phone disconnect.
            // The phone's job is done after delivery and it may lock/leave — keep
            // the recipe + burn UI. Only an undelivered session relocks.
            switch SessionEndPolicy.onSessionEnded(recipeDelivered: recipe != nil) {
            case .keepDeliveredRecipe:
                // Drop the now-dead socket but hold everything we're burning.
                sessionClient?.close()
                sessionClient = nil
                builderStage = .recipeReady
            case .relock:
                // Never accepted by the relay (no network yet, its rate limit, a restart): wait before the next.
                wipeAndRelock(reason, afterFailure: !sessionAccepted)
            }
        }
    }

    /// A recipe arrived over the live session. Stage it to a 0600 temp file
    /// (same as the paste path) and run the existing verify.
    /// The phone's key for confirming this recipe's server code (first contact). Kept in memory with the
    /// recipe and written beside the VM bundle once a hosted server is created from it; never into a file
    /// the recipe travels in.
    private var pendingStudioConfirmKey: Data?

    /// Keep the phone's key with the new hosted server, until Studio has reported the code it saw.
    private func keepStudioConfirmKey(for name: String) {
        guard let key = pendingStudioConfirmKey else { return }
        pendingStudioConfirmKey = nil
        try? StudioConfirmKeyFile.write(key, layout: vmManager.store.layout, name: name)
    }

    private func handleSessionRecipe(_ data: Data) {
        let tmpDir = URL(fileURLWithPath: NSTemporaryDirectory())
        let staging = tmpDir.appendingPathComponent("flagship-recipe-\(UUID().uuidString).json")
        do {
            try data.write(to: staging, options: [.atomic])
            try FileManager.default.setAttributes(
                [.posixPermissions: NSNumber(value: 0o600)], ofItemAtPath: staging.path)
        } catch {
            appendLog(stream: .stderr, text: String(localized: "Couldn't stage the received recipe: \(error.localizedDescription)"))
            return
        }
        pastedRecipeStaging = staging
        recipe = staging
        Task {
            await runVerify()
            if verified != nil { sessionClient?.acknowledgeRecipe() }
        }
    }

    /// Discard the staged recipe and start over with a fresh pairing code.
    /// There is no phone connection to disconnect after the one-shot receipt.
    func startOver() {
        wipeAndRelock(nil)
    }

    /// Keep the completed handoff visible just long enough to be legible, then
    /// prepare a fresh pairing session. VM installation continues independently
    /// in VMManager and remains visible/actionable in the persistent sidebar.
    func scheduleHomeReset(after seconds: Int = 5) {
        homeResetTask?.cancel()
        let duration = max(1, seconds)
        homeResetCountdown = duration
        homeResetTask = Task { [weak self] in
            for remaining in stride(from: duration - 1, through: 0, by: -1) {
                do { try await Task.sleep(nanoseconds: 1_000_000_000) }
                catch { return }
                guard let self, !Task.isCancelled else { return }
                self.homeResetCountdown = remaining
            }
            guard let self, !Task.isCancelled else { return }
            self.wipeAndRelock(nil)
        }
    }

    /// After handing a recipe to a new hosted server, open that server's view
    /// (its install progress is what the user is waiting on) and retire the
    /// spent pairing session behind it, so New Server starts from a fresh QR.
    func showHostedServer(_ name: String) {
        selectedHostedServer = name
        scheduleHomeReset(after: 1)
    }

    /// Complete wipe of the in-progress burn + session, then return to the
    /// locked cover with a FRESH QR (so the old code is retired). Triggered by
    /// Start over, or by a session that ended BEFORE a
    /// recipe was delivered (a delivered recipe is kept instead — see
    /// `applyEngineStage(.ended)`).
    func wipeAndRelock(_ reason: String?, afterFailure: Bool = false) {
        // Don't yank a burn that's mid-write out from under the user.
        guard !isRunning else { return }
        homeResetTask?.cancel()
        homeResetTask = nil
        homeResetCountdown = nil
        // The old yellow "session ended" cover notice is gone; keep the reason in
        // the log for diagnostics instead of surfacing a sticky banner.
        if let reason { appendLog(stream: .stderr, text: String(localized: "Pairing session ended: \(reason)")) }
        // Sensitive session/recipe material.
        pendingStudioConfirmKey = nil
        recipe = nil
        verified = nil
        recipeError = nil
        operationError = nil
        pairMatchCode = nil
        destination = nil
        // Reset Advanced selections so a fresh pairing starts clean.
        mode = .simple
        useSystemISO = false
        iso = nil
        // Drop any staged recipe temp file from the live-session path.
        if let staging = pastedRecipeStaging {
            try? FileManager.default.removeItem(at: staging)
            pastedRecipeStaging = nil
        }
        if afterFailure { schedulePairingRetry() } else { beginPairing() }
    }

    /// The relay never accepted the last session: no QR (it could not work), the existing "lost the connection"
    /// line, and the next session after PairingRetry's delay. Online again, Start over or a refusal's Try again
    /// start one at once.
    private func schedulePairingRetry() {
        sessionClient?.close()
        sessionClient = nil
        pairMatchCode = nil
        pairQrPayload = nil
        pairCodeDisplay = nil
        builderStage = .locked
        pairStatus = String(localized: "Lost the connection to the relay.")
        let delay = pairRetry.nextDelay()
        pairRetryTask?.cancel()
        pairRetryTask = Task { [weak self] in
            try? await Task.sleep(nanoseconds: UInt64(delay * 1_000_000_000))
            guard !Task.isCancelled, let self else { return }
            self.pairRetryTask = nil
            if self.builderStage == .locked && self.pairRefusal == nil && self.isOnline { self.beginPairing() }
        }
    }

    /// "Try again" on a refusal: one fresh session, on the owner's word.
    func retryAfterRefusal() {
        pairRefusal = nil
        pairRefusalNeedsUpdate = false
        beginPairing()
    }

    /// "I have a recipe" — the out-of-band path. No live session; Simple-only.
    func enterRecipeFileMode() {
        sessionClient?.close()
        sessionClient = nil
        mode = .simple
        useSystemISO = false
        builderStage = .recipeFile
    }

    /// Back from the recipe-file path to the pairing cover.
    func returnToCover() {
        recipe = nil
        verified = nil
        recipeError = nil
        destination = nil
        beginPairing()
    }
    /// Simple = fetch a server-named Debian base ISO + remaster it with the
    /// recipe (default). Advanced = remaster a stock Debian ISO the user
    /// supplies. Both end in the same remaster+flash path. Quick (Alpine, parked)
    /// = cache the Alpine base once + append the recipe trailer, no remaster.
    @Published var mode: BuilderMode = .simple

    /// Advanced-mode only: use the server-named base ISO (fetched/cached) like
    /// Simple does, instead of bringing your own ISO file. Default OFF.
    @Published var useSystemISO: Bool = false

    /// Whether the user must supply an ISO file: Advanced needs one UNLESS they
    /// opted into the system-provided ISO (then it's fetched like Simple).
    var effectiveRequiresUserISO: Bool { mode.requiresUserISO && !useSystemISO }

    /// True when the builder fetches the base ISO itself (Simple, or Advanced
    /// with "Use system-provided ISO").
    var fetchesBaseISO: Bool { mode == .simple || useSystemISO }

    /// The base-ISO URL currently being downloaded in Simple mode — surfaced
    /// under the download progress bar so the user can see exactly what's being
    /// fetched. nil when not downloading.
    @Published var baseDownloadURL: String? = nil

    /// Test seam: set inside `runWrite()` only on the branch that actually
    /// runs the remaster step. The model-level unit tests can assert against
    /// it without having to stub the privileged helper.
    var didRemasterForTest = false

    var phaseLabel: String? {
        switch phase {
        case "download": return "Downloading base image…"
        case "personalize": return "Personalizing…"
        case "verify": return "Verifying base image…"
        case "verify appliance": return "Verifying prebuilt server image…"
        case "clone appliance": return "Cloning prebuilt server…"
        case "specialize": return "Securing this server…"
        case "remaster": return "Building image…"
        case "write": return "Writing to USB…"
        default: return nil
        }
    }

    /// Parse a machine-readable control line emitted by the CLI. Returns
    /// true if the line was consumed (so it's not shown in the log).
    func handleControlLine(_ line: String) -> Bool {
        if line.hasPrefix("FLAGSHIP_PROGRESS:") {
            progress = Double(line.dropFirst("FLAGSHIP_PROGRESS:".count))
            DockProgress.set(progress)
            return true
        }
        if line.hasPrefix("FLAGSHIP_PHASE:") {
            let p = String(line.dropFirst("FLAGSHIP_PHASE:".count))
            phase = p
            if p == "remaster" || p == "verify" {
                progress = nil
                DockProgress.set(nil)
            } else if p == "write" || p == "download" {
                progress = 0
                DockProgress.set(0)
            }
            return true
        }
        return false
    }

    private func endProgress() {
        progress = nil
        phase = nil
        baseDownloadURL = nil
        DockProgress.set(nil)
    }

    var canFlash: Bool {
        guard selectedDisk != nil else { return false }
        if effectiveRequiresUserISO && iso == nil { return false }
        if mode.requiresRecipe && recipe == nil { return false }
        if targetDiskCheck == .invalid { return false }
        return true
    }

    var readinessSummary: String {
        var missing: [String] = []
        if mode.requiresRecipe && recipe == nil { missing.append("Certificate") }
        if effectiveRequiresUserISO && iso == nil { missing.append("ISO") }
        if selectedDisk == nil { missing.append(String(localized: "USB drive")) }
        if missing.isEmpty {
            let what = effectiveRequiresUserISO ? (iso?.lastPathComponent ?? "") : (verified?.serverDomain ?? "your server")
            return "Ready: \(what) → \(selectedDisk?.deviceNode ?? "")"
        }
        return "Need: \(missing.joined(separator: ", "))."
    }

    // MARK: - Step 1

    func acceptRecipeFile(url: URL) {
        recipeError = nil
        recipe = url
        // Auto-verify so the user gets immediate feedback.
        Task { await runVerify() }
    }

    func acceptRecipeText(_ text: String) {
        recipeError = nil
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            recipeError = String(localized: "Pasted recipe was empty.")
            return
        }
        // Stage to a temp file the CLI can read. Marked 0o600 so it isn't
        // world-readable in the user's temp dir.
        let tmpDir = URL(fileURLWithPath: NSTemporaryDirectory())
        let staging = tmpDir.appendingPathComponent("flagship-recipe-\(UUID().uuidString).json")
        do {
            try trimmed.data(using: .utf8)!
                .write(to: staging, options: [.atomic])
            try FileManager.default.setAttributes(
                [.posixPermissions: NSNumber(value: 0o600)],
                ofItemAtPath: staging.path
            )
        } catch {
            recipeError = String(localized: "Could not stage pasted recipe: \(error.localizedDescription)")
            return
        }
        pastedRecipeStaging = staging
        recipe = staging
        Task { await runVerify() }
    }

    // MARK: - Step 2

    func acceptISOFile(url: URL) {
        iso = url
    }

    // MARK: - Step 3

    func refreshDisks() async {
        guard !isRefreshingDisks else { return }
        isRefreshingDisks = true
        defer { isRefreshingDisks = false }
        let fetched = await Task.detached(priority: .userInitiated) { () -> [USBDisk] in
            (try? DiskEnumerator.enumerate()) ?? []
        }.value
        self.disks = fetched
        if let sel = selectedDisk, !fetched.contains(where: { $0.id == sel.id }) {
            selectedDisk = nil
        }
    }

    // MARK: - Step 4 (verify + prepare)

    func runVerify() async {
        guard let recipe = recipe else { return }
        do {
            let r = try RecipeLoader.load(contentsOf: recipe)
            if let refusal = OlderAppRecipe.refusal(for: r) {
                verified = nil
                recipeError = refusal
                return
            }
            verified = VerifyResult(recipe: r)
            recipeError = nil
        } catch {
            verified = nil
            recipeError = (error as? LocalizedError)?.errorDescription ?? error.localizedDescription
        }
    }

    /// Read + verify the recipe and build the Debian d-i preseed for it (pure
    /// string work; keeps the privilege-split flow simple).
    /// `hostedVM`: a hosted server has a NAT'd virtual NIC and no radio, so the
    /// remembered Wi-Fi never goes into its installer (Linux Studio does the same).
    private func installerPreseed(forRecipe recipe: URL, hostedVM: Bool = false) throws -> String {
        // The phone delivers the FULL recipe with its Advanced choices already
        // baked in — including the unsigned `debugGrant` sibling (consent-as-
        // crypto, verified box-side against the owner IRK). The builder passes the
        // recipe bytes through UNCHANGED; the preseed engine forwards whatever is
        // in `data` (debugGrant included). The builder makes no security choices.
        let data = try Data(contentsOf: recipe)
        let parsed = try RecipeLoader.load(data: data)
        // Disk encryption follows the phone-signed recipe: an explicit "none"
        // (the Wi-Fi-only fallback) leaves the root unencrypted; otherwise the
        // box LUKS-encrypts. The choice is in the signed canonical bytes, so a
        // tampered recipe can't downgrade it without failing verification.
        let encryptRoot = parsed.encryptsDisk
        let preseed = try UserData.debianPreseed(recipeJSON: data,
                                                 installerGitRef: parsed.installerGitRef,
                                                 encryptRoot: encryptRoot,
                                                 bootUnlockMode: parsed.effectiveBootUnlockMode,
                                                 wifiSSID: hostedVM || wifiSSID.isEmpty ? nil : wifiSSID,
                                                 wifiPassword: hostedVM || wifiPassword.isEmpty ? nil : wifiPassword,
                                                 targetDisk: try burnTargetDisk(hostedVM: hostedVM))
        return preseed
    }

    private func burnTargetDisk(hostedVM: Bool) throws -> String? {
        if hostedVM { return nil }
        switch targetDiskCheck {
        case .none: return nil
        case .valid(let v): return v
        case .invalid: throw TargetDiskError()
        }
    }

    private struct TargetDiskError: LocalizedError {
        var errorDescription: String? { TargetDisk.invalidMessage }
    }

    /// Simple mode: ask the server which Debian base ISO to hold, download +
    /// verify it if ordered (or reuse the cache), and return the local ISO. The
    /// download URL is surfaced under the progress bar via `baseDownloadURL`;
    /// the boot/after-download path+sha logging happens inside IsoBaseCache.
    /// The published prebuilt server image for this Mac's architecture, or nil
    /// when none fits (none published, or built for a different installer ref)
    /// so hosting falls back to the Debian installer. Integrity, network and
    /// disk-space failures are reported and stop the run.
    private func ensurePublishedAppliance(installerGitRef: String) async -> String? {
        let arch = HostArch.current()
        do {
            let cache = try ApplianceCache(arch: arch, log: { [weak self] line in
                Task { @MainActor in self?.appendLog(stream: .stdout, text: "+ \(line)") }
            })
            let base = try await cache.ensure(installerGitRef: installerGitRef) { [weak self] phase in
                Task { @MainActor in
                    guard let self else { return }
                    switch phase {
                    case .downloading(let part, let total):
                        self.phase = "download"
                        self.progress = Double(part - 1) / Double(total)
                        DockProgress.set(self.progress)
                    case .verifying:
                        self.phase = "verify"
                        self.progress = nil
                        DockProgress.set(nil)
                    case .expanding(let fraction):
                        self.phase = "verify"
                        self.progress = fraction
                        DockProgress.set(fraction)
                    case .ready:
                        self.progress = nil
                        DockProgress.set(nil)
                    }
                }
            }
            return base.path
        } catch let error as ApplianceCache.CacheError where error.fallsBackToInstaller {
            appendLog(stream: .stdout, text: String(localized: "+ \(error.localizedDescription) Using the Debian installer instead."))
            return nil
        } catch {
            reportOperationFailure(error)
            return nil
        }
    }

    private func ensureBaseISO(arch: IsoArch = .amd64) async throws -> URL {
        let cache = IsoBaseCache(arch: arch, log: { [weak self] line in
            Task { @MainActor in self?.appendLog(stream: .stdout, text: "+ \(line)") }
        })
        return try await cache.ensure(progress: { [weak self] phase in
            Task { @MainActor in
                guard let self = self else { return }
                switch phase {
                case .inspected:
                    break
                case .downloading(let url, _, let p):
                    self.phase = "download"
                    self.baseDownloadURL = url
                    self.progress = p
                    DockProgress.set(p)
                case .verifying:
                    self.phase = "verify"
                    self.baseDownloadURL = nil
                    self.progress = nil
                    DockProgress.set(nil)
                case .ready:
                    // Hand off to the verify→remaster phase.
                    self.phase = "verify"
                    self.baseDownloadURL = nil
                    self.progress = nil
                    DockProgress.set(nil)
                }
            }
        })
    }

    /// Save a remastered ISO to disk for flashing elsewhere.
    func runPrepare() async {
        guard let recipe = recipe, let iso = iso else { return }
        guard !isRunning else { return }
        isRunning = true
        operationError = nil
        phase = "remaster"
        defer { isRunning = false; endProgress() }
        let outURL = iso.deletingLastPathComponent()
            .appendingPathComponent(iso.deletingPathExtension().lastPathComponent + ".flagship.iso")
        outIsoPath = outURL
        guard await boxReleaseIsPublished(recipe: recipe, arch: .amd64) else { return }
        do {
            let preseed = try installerPreseed(forRecipe: recipe)
            appendLog(stream: .stdout, text: String(localized: "+ remaster \(iso.lastPathComponent) → \(outURL.lastPathComponent)"))
            let used = try await Task.detached(priority: .userInitiated) { () -> String in
                try Remaster.remasterInstaller(srcISO: iso, outISO: outURL,
                                               preseedCfg: preseed)
            }.value
            appendLog(stream: .stdout, text: String(localized: "+ installer family: \(used)"))
            isFinished = true
        } catch {
            reportOperationFailure(error)
        }
    }

    /// One-click "Bake".
    ///
    /// Simple: fetch the server-named Debian base ISO (cached), then remaster it
    /// with the recipe. Advanced: remaster the user-supplied stock ISO. Either
    /// way the remaster is unprivileged (the app holds the Downloads grant; the
    /// helper can't read user folders) and the prepared image is handed to the
    /// signed helper for the raw write.
    func runWrite() async {
        guard let disk = selectedDisk else { return }
        if effectiveRequiresUserISO && iso == nil { return }
        if mode.requiresRecipe && recipe == nil { return }
        guard !isRunning else { return }
        isRunning = true
        operationError = nil
        progress = nil
        phase = nil
        baseDownloadURL = nil
        didRemasterForTest = false
        defer { isRunning = false; endProgress() }

        // Give macOS a chance to grant the narrower Removable Volumes access
        // before the root helper attempts to open /dev/rdiskN. Some macOS 26
        // systems still require Full Disk Access for an SMAppService daemon;
        // that failure opens the exact settings pane below.
        HelperClient.requestRemovableVolumeAccess(for: disk.deviceNode)

        let imagePath: String
        var preparedToCleanup: URL? = nil
        defer { if let p = preparedToCleanup { try? FileManager.default.removeItem(at: p) } }

        guard let recipe = recipe else { return }

        // A USB box is amd64, the same arch ensureBaseISO() fetches.
        guard await boxReleaseIsPublished(recipe: recipe, arch: .amd64) else { return }

        if mode == .quick {
            guard let prepared = await prepareAlpineQuickImage(recipe: recipe) else { return }
            preparedToCleanup = prepared
            imagePath = prepared.path
        } else {
            // The ISO to remaster: fetch the server-named Debian base when we own the
            // ISO (Simple, or Advanced + "Use system-provided ISO"); otherwise use
            // the stock ISO the user supplied.
            let srcISO: URL
            if fetchesBaseISO {
                phase = "download"
                do {
                    srcISO = try await ensureBaseISO()
                } catch {
                    reportOperationFailure(error)
                    return
                }
            } else {
                guard let iso = iso else { return }
                srcISO = iso
            }

            // Shared remaster+flash path for both modes.
            phase = "remaster"
            baseDownloadURL = nil
            progress = nil
            DockProgress.set(nil)
            let preparedURL = URL(fileURLWithPath: NSTemporaryDirectory())
                .appendingPathComponent("flagship-prepared-\(UUID().uuidString).iso")
            do {
                let preseed = try installerPreseed(forRecipe: recipe)
                appendLog(stream: .stdout, text: String(localized: "+ remaster \(srcISO.lastPathComponent) → prepared image"))
                let used = try await Task.detached(priority: .userInitiated) { () -> String in
                    try Remaster.remasterInstaller(srcISO: srcISO, outISO: preparedURL,
                                                   preseedCfg: preseed)
                }.value
                didRemasterForTest = true
                appendLog(stream: .stdout, text: String(localized: "+ installer family: \(used)"))
            } catch {
                reportOperationFailure(error)
                try? FileManager.default.removeItem(at: preparedURL)
                return
            }
            preparedToCleanup = preparedURL
            imagePath = preparedURL.path
        }

        // PRIVILEGED: the signed launchd helper does the raw write.
        do {
            try HelperClient.ensureEnabled()
        } catch {
            reportOperationFailure(error)
            return
        }

        // The helper is told no path (SEC-MAC-002): the image goes over as an open descriptor, the disk as its
        // BSD name to be checked, and every later call uses the opaque ids the helper issues.
        let conn = HelperClient.makeConnection()
        defer { conn.invalidate() }
        let bsd = String(disk.deviceNode.dropFirst("/dev/".count))
        let staged = await HelperClient.stageImage(conn, imageURL: URL(fileURLWithPath: imagePath))
        guard !staged.imageID.isEmpty else {
            reportOperationFailure(staged.message.isEmpty ? String(localized: "The image could not be handed to the helper.") : staged.message)
            return
        }
        appendLog(stream: .stdout, text: String(localized: "+ staged the image for the helper (sha256 \(staged.sha256.prefix(16))…)"))
        let registered = await HelperClient.registerMedia(conn, bsdName: bsd)
        guard !registered.mediaID.isEmpty else {
            reportOperationFailure(registered.message.isEmpty ? String(localized: "The helper would not accept that disk.") : registered.message)
            return
        }
        // The write blocks its connection while it runs, so progress is read on a second one.
        let stopTail = Box(false)
        let progressConn = HelperClient.makeConnection()
        Task.detached { [imageID = staged.imageID] in
            var from = 0
            while !stopTail.value {
                try? await Task.sleep(nanoseconds: 250_000_000)
                let r = await HelperClient.readProgress(progressConn, imageID: imageID, from: from)
                from = r.next
                for text in r.lines where !text.isEmpty {
                    await MainActor.run { [weak self] in
                        guard let self = self else { return }
                        if self.handleControlLine(text) { return }
                        self.appendLog(stream: .stdout, text: text)
                    }
                }
            }
            progressConn.invalidate()
        }
        appendLog(stream: .stdout, text: String(localized: "+ helper write-image → \(disk.deviceNode)"))
        let result = await HelperClient.write(conn, imageID: staged.imageID, mediaID: registered.mediaID)
        stopTail.value = true
        if result.code == 0 {
            // Shred the single-use recipe file now that the burn succeeded.
            try? FileManager.default.removeItem(at: recipe)
            isFinished = true
            scheduleHomeReset()
        } else {
            if result.message.contains(String(localized: "Full Disk Access")) {
                HelperClient.openFullDiskAccessSettings()
            }
            reportOperationFailure(result.message.isEmpty
                ? String(localized: "Write failed (code \(result.code)).")
                : result.message)
        }
    }

    /// Quick (Alpine): download + cache the Alpine base ONCE, then append the
    /// recipe trailer locally. Returns the prepared image, or nil after
    /// reporting the failure.
    private func prepareAlpineQuickImage(recipe: URL) async -> URL? {
        let parsed: Recipe
        do { parsed = try RecipeLoader.load(contentsOf: recipe) }
        catch { reportOperationFailure(error); return nil }
        phase = "download"
        let baseURL: URL
        do {
            baseURL = try await BaseIsoCache.ensure(
                progress: { [weak self] p in
                    Task { @MainActor in self?.progress = p; DockProgress.set(p) }
                },
                onDownloadStart: { [weak self] in
                    Task { @MainActor in
                        self?.appendLog(stream: .stdout,
                                        text: "+ one-time download of the Alpine base image (≈240 MB — cached, won't repeat)")
                    }
                },
                notice: { [weak self] m in
                    Task { @MainActor in self?.appendLog(stream: .stdout, text: "+ \(m)") }
                })
        } catch {
            reportOperationFailure(error)
            return nil
        }
        phase = "personalize"
        progress = nil
        DockProgress.set(nil)
        let preparedURL = URL(fileURLWithPath: NSTemporaryDirectory())
            .appendingPathComponent("flagship-prepared-\(UUID().uuidString).iso")
        do {
            appendLog(stream: .stdout, text: "+ personalize \(parsed.serverDomain)")
            try await Task.detached(priority: .userInitiated) {
                try AlpinePersonalize.personalize(baseISO: baseURL, recipe: parsed, outURL: preparedURL)
            }.value
        } catch {
            reportOperationFailure(error)
            try? FileManager.default.removeItem(at: preparedURL)
            return nil
        }
        return preparedURL
    }

    // MARK: - Host here (VM appliance)

    /// "Host here" prefers a verified generalized appliance when a local test
    /// artifact is configured. It clones the already-installed disk, attaches
    /// a one-use raw seed carrying the unchanged recipe + canonical bootstrap,
    /// and lets the guest generate its identity, register, and replace the
    /// public factory key. Without an appliance artifact, the shipping ISO
    /// installer remains the fallback and comparison baseline.
    func runHostHere() async {
        guard let recipe = recipe else { return }
        if mode == .quick {
            reportOperationFailure("Quick (Alpine) builds USB installers only. Switch to Simple to host a server on this Mac.")
            return
        }
        if effectiveRequiresUserISO && iso == nil { return }
        guard !isRunning else { return }
        isRunning = true
        operationError = nil
        progress = nil
        phase = nil
        baseDownloadURL = nil
        defer { isRunning = false; endProgress() }

        let parsed: Recipe
        let recipeData: Data
        do {
            recipeData = try Data(contentsOf: recipe)
            parsed = try RecipeLoader.load(data: recipeData)
        } catch {
            reportOperationFailure(error)
            return
        }
        if let refusal = OlderAppRecipe.refusal(for: parsed) {
            reportOperationFailure(refusal)
            return
        }

        let host = HostResources.current()
        let cap = VMResourcePlan.maxVMCount(host: host)
        guard cap > 0 else {
            reportOperationFailure(String(localized: "This Mac doesn't have enough free memory to host a server (each server needs ~\(VMResourcePlan.minimumVMMemoryBytes / VMResourcePlan.gib) GiB)."))
            return
        }
        guard vmManager.servers.count < cap else {
            reportOperationFailure((cap == 1 ? String(localized: "This Mac is at its hosting limit (\(cap) server). Remove one first, or burn to USB.") : String(localized: "This Mac is at its hosting limit (\(cap) servers). Remove one first, or burn to USB.")))
            return
        }

        let environment = ProcessInfo.processInfo.environment
        var appliancePath = environment["FLAGSHIP_VM_FORCE_ISO"] == "1"
            ? nil
            : environment["FLAGSHIP_VM_APPLIANCE_BASE"]
        if mode == .simple, environment["FLAGSHIP_VM_FORCE_ISO"] != "1", appliancePath?.isEmpty != false {
            appliancePath = await ensurePublishedAppliance(installerGitRef: parsed.installerGitRef)
            if appliancePath == nil, operationError != nil { return }
        }
        let usesAppliance = mode == .simple && appliancePath?.isEmpty == false
        let config = VMConfig.plan(
            recipe: parsed, recipeJSON: recipeData, host: host,
            provisioningMode: usesAppliance ? .prebuiltAppliance : .installerISO)

        if usesAppliance, let appliancePath {
            phase = "verify appliance"
            do {
                try vmManager.createServer(config: config)
                keepStudioConfirmKey(for: config.name)
                let baseURL = URL(fileURLWithPath: appliancePath)
                let manifestPath = environment["FLAGSHIP_VM_APPLIANCE_MANIFEST"]
                let expectedArch = HostArch.current()
                let installerGitRef = parsed.installerGitRef
                let provisioner = try await Task.detached(priority: .userInitiated) {
                    try ApplianceProvisioner.load(
                        baseURL: baseURL,
                        manifestURL: manifestPath.map(URL.init(fileURLWithPath:)),
                        expectedArch: expectedArch,
                        installerGitRef: installerGitRef)
                }.value
                phase = "clone appliance"
                appendLog(stream: .stdout,
                          text: String(localized: "+ verified appliance \(baseURL.lastPathComponent) sha256=\(provisioner.manifest.sha256)"))
                let bootstrap = try UserData.applianceBootstrap(
                    recipeJSON: recipeData,
                    installerGitRef: parsed.installerGitRef,
                    encryptRoot: parsed.encryptsDisk)
                let installBlob = try UserData.applianceInstallBlob(recipeJSON: recipeData)
                let layout = vmManager.store.layout
                try await Task.detached(priority: .userInitiated) {
                    try provisioner.provision(
                        config: config,
                        layout: layout,
                        recipe: installBlob,
                        bootstrap: bootstrap)
                }.value
                appendLog(stream: .stdout,
                          text: String(localized: "+ cloned generalized disk and wrote one-use specialization seed"))
            } catch {
                reportOperationFailure(error)
                await vmManager.deleteServer(named: config.name)
                return
            }

            try? FileManager.default.removeItem(at: recipe)
            phase = "specialize"
            await vmManager.beginInstall(named: config.name)
            showHostedServer(config.name)
            return
        }

        // Same base-ISO selection as the USB path EXCEPT the arch: the guest
        // must match this Mac's silicon (Virtualization.framework boots
        // native-arch guests only), whereas a burn always targets amd64
        // boxes. Advanced BYO-ISO hosting uses the user's ISO unchanged —
        // that's the escape hatch while the server has no arm64 manifest.
        // The installer downloads the box release; a prebuilt appliance above already carries it.
        guard await boxReleaseIsPublished(recipe: recipe, arch: HostArch.current()) else { return }
        let srcISO: URL
        if fetchesBaseISO {
            phase = "download"
            do {
                srcISO = try await ensureBaseISO(arch: HostArch.current())
            } catch {
                reportOperationFailure(error)
                return
            }
        } else {
            guard let iso = iso else { return }
            srcISO = iso
        }

        // Create the bundle, then remaster the installer INTO it — identical
        // remaster to the USB path (same preseed engine, same recipe bytes).
        phase = "remaster"
        baseDownloadURL = nil
        progress = nil
        DockProgress.set(nil)
        do {
            try vmManager.createServer(config: config)
            keepStudioConfirmKey(for: config.name)
        } catch {
            reportOperationFailure(error)
            return
        }
        do {
            let preseed = try installerPreseed(forRecipe: recipe, hostedVM: true)
            let outISO = vmManager.installerISOPath(for: config.name)
            appendLog(stream: .stdout, text: String(localized: "+ remaster \(srcISO.lastPathComponent) → VM installer"))
            let used = try await Task.detached(priority: .userInitiated) { () -> String in
                try Remaster.remasterInstaller(srcISO: srcISO, outISO: outISO,
                                               preseedCfg: preseed)
            }.value
            try FileManager.default.setAttributes([.posixPermissions: 0o600],
                                                  ofItemAtPath: outISO.path)
            didRemasterForTest = true
            appendLog(stream: .stdout, text: String(localized: "+ installer family: \(used)"))
        } catch {
            reportOperationFailure(error)
            await vmManager.deleteServer(named: config.name)
            return
        }

        // Shred the single-use recipe, exactly like a successful USB burn.
        try? FileManager.default.removeItem(at: recipe)
        await vmManager.beginInstall(named: config.name)
        showHostedServer(config.name)
    }

    private final class Box<T> {
        var value: T
        init(_ value: T) { self.value = value }
    }

    /// Refuse, creating nothing, when the box release the recipe installs isn't published where the
    /// bootstrap will download it (ArtifactPreflight). true = go ahead. `arch` is the guest's.
    private func boxReleaseIsPublished(recipe: URL, arch: IsoArch) async -> Bool {
        let commit: String
        do {
            commit = try RecipeLoader.load(contentsOf: recipe).installerGitRef
        } catch {
            reportOperationFailure(error)
            return false
        }
        if OlderAppRecipe.isFromOlderApp(installerGitRef: commit) {
            reportOperationFailure(OlderAppRecipe.message)
            return false
        }
        let verdict = await ArtifactPreflight.check(commit: commit, arch: arch)
        if let refusal = ArtifactPreflight.message(for: verdict) {
            reportOperationFailure(refusal)
            return false
        }
        return true
    }

    private func reportOperationFailure(_ error: Error) {
        reportOperationFailure((error as? LocalizedError)?.errorDescription ?? error.localizedDescription)
    }

    private func reportOperationFailure(_ message: String) {
        operationError = message
        appendLog(stream: .stderr, text: message)
    }

    func clearLog() {
        logLines.removeAll()
    }

    private func appendLog(stream: CLILogLine.Stream, text: String) {
        // Trim trailing CR that often shows up alongside LF.
        let cleaned = text.hasSuffix("\r") ? String(text.dropLast()) : text
        logLines.append(CLILogLine(stream: stream, text: cleaned))
    }
}
