import Foundation
import Observation
import CryptoKit
import Flagship
import FlagshipAPI
import FlagshipCore

/// "Migrate to new machine / VM" — the server-migration orchestrator for the
/// server-detail screen (docs/server-migration.md). Same owner, same
/// `<server>.<user>` name, NEW box.
///
/// Two modes, mirroring the webapp dialog:
///   - no session → the admin-signed INITIATE ceremony (resolve the box's
///     CURRENT STK from the directory, disposition picker, backup pre-flight
///     gate, sign + deposit, record the SWK migration hold);
///   - live session → the 8-step progress timeline (5s poll while visible)
///     with the phase-appropriate action (hand off / abort).
///
/// The migration ORDER/CONTROL are SENSITIVE (Slice D) → they sign with the
/// admin master root when this device holds one, else the legacy owner IRK
/// (the same key `Keystore.sensitiveOrderSigningKey` would return); the
/// mailbox AUTH stays IRK-signed. The box STK is resolved from the directory
/// BEFORE the biometric (same trust model as the Replace flow).
@Observable
@MainActor
public final class MigrationViewModel {

    public enum Mode: Equatable, Sendable {
        case loading
        /// No live session — show the initiate ceremony.
        case initiate
        /// A session exists — show the timeline (poll drives updates).
        case progress
        case failed(String)
    }

    public private(set) var mode: Mode = .loading
    /// True once the backup pre-flight found NO enrolled peer-backup. The
    /// restore rides peer-backup, so a no-backup box can only migrate with
    /// `keep` (the old disk remains the fallback copy) — same fail-closed
    /// posture as the Replace pre-flight gate.
    public private(set) var backupMissing = false
    /// The migrating box's CURRENT STK from the directory (nil ⇒ can't start).
    public private(set) var oldStkPubHex: String?
    /// Always wipe-after-handoff: the old server is retired, bricked and wiped.
    public let disposition: ServerMigrationFlow.Disposition = .wipeAfterHandoff
    public private(set) var session: MigrationSession?
    public private(set) var working = false
    /// Inline error surfaced next to the action (the mode stays usable).
    public private(set) var errorMessage: String?

    public let serverFqdn: String
    private let username: String
    private let migration: any ServerMigrationClient
    private let mailbox: any SecretMailboxClient
    private let screens: any ScreensClient
    private let commander: any BoxCommanding
    private let holdStore: MigrationHoldStore
    /// The server keys this device pinned at first blessing (docs/first-contact.md).
    private let pins: ServerKeyPins
    /// ONE biometric ceremony → the IRK (mailbox auth) + the admin root when
    /// this device holds one (the sensitive order signer, `orderKey ?? irk`).
    private let signer: @MainActor (String) async throws -> (irk: Curve25519.Signing.PrivateKey, orderKey: Curve25519.Signing.PrivateKey?)
    private let now: () -> Int64
    private let randomNonce: () -> Data
    private let pollIntervalNs: UInt64

    public init(
        migration: any ServerMigrationClient,
        mailbox: any SecretMailboxClient,
        screens: any ScreensClient,
        commander: any BoxCommanding,
        serverFqdn: String,
        username: String,
        holdStore: MigrationHoldStore = MigrationHoldStore(),
        pins: ServerKeyPins = ServerKeyPins(),
        signer: (@MainActor (String) async throws -> (irk: Curve25519.Signing.PrivateKey, orderKey: Curve25519.Signing.PrivateKey?))? = nil,
        now: @escaping () -> Int64 = { Int64(Date().timeIntervalSince1970 * 1000) },
        randomNonce: @escaping () -> Data = { ServerMigrationFlow.random32() },
        pollIntervalNs: UInt64 = 5_000_000_000
    ) {
        self.migration = migration
        self.mailbox = mailbox
        self.screens = screens
        self.commander = commander
        self.serverFqdn = serverFqdn
        self.username = username
        self.holdStore = holdStore
        self.pins = pins
        self.now = now
        self.randomNonce = randomNonce
        self.pollIntervalNs = pollIntervalNs
        self.signer = signer ?? { reason in
            let irk = try await Keystore.deriveIRK(reason: reason)
            let orderKey = Keystore.isAdminDevice
                ? try await Keystore.adminSigningKey(reason: reason)
                : nil
            return (irk, orderKey)
        }
    }

    // MARK: - Timeline projection

    public var steps: [ServerMigrationTimeline.Step] {
        guard let session else { return [] }
        return ServerMigrationTimeline.steps(for: session)
    }

    public var waitCopy: String {
        guard let session else { return "" }
        return ServerMigrationTimeline.waitCopy(for: session, nowMs: now())
    }

    /// Abort is offered at every pre-take-over step — everything before
    /// take-over aborts cleanly (the old box stays authoritative with all its
    /// data); `.com` 409s after (the point of no return).
    public var canAbort: Bool {
        guard let session else { return false }
        return session.abortedAt == nil && session.takenOverAt == nil
    }

    public var isTerminal: Bool {
        guard let session else { return false }
        return session.done || session.abortedAt != nil
    }

    /// The wipe-after-handoff gate (mirrors the Replace pre-flight posture).
    public var startBlocked: Bool {
        backupMissing || oldStkPubHex == nil
    }

    // MARK: - Load / poll

    /// An in-flight session wins — render its timeline. Otherwise resolve the
    /// initiate context (STK + backup signal) before offering the ceremony.
    public func load() async {
        mode = .loading
        let existing: MigrationSession?
        do {
            existing = try await migration.fetchMigration(serverDomain: serverFqdn)
        } catch {
            mode = .failed(String(localized: "Couldn't check for a migration in progress. Check your connection and try again."))
            return
        }
        if let existing, existing.abortedAt == nil {
            session = existing
            reconcileHold(existing)
            mode = .progress
            return
        }
        await prepareInitiate()
    }

    private func prepareInitiate() async {
        do {
            let pods = try await mailbox.fetchPods(username: username)
            guard let listed = pods.identityPubKey(forServerDomain: serverFqdn) else {
                mode = .failed(String(localized: "Couldn't read this server's current key from the directory — is it online? It must be reachable to migrate."))
                return
            }
            // The key this phone pinned at the server's first blessing; `.com`'s
            // directory may only refuse (docs/first-contact.md).
            guard let pinned = pins.pinnedStkHex(serverFqdn) else {
                mode = .failed(String(localized: "Approve this server once from this phone first, then migrate it."))
                return
            }
            guard pinned == listed.lowercased() else {
                mode = .failed(FirstContact.keyChangedText)
                return
            }
            oldStkPubHex = pinned
        } catch {
            mode = .failed(String(localized: "Couldn't reach your account directory. Check your connection and try again."))
            return
        }
        do {
            let status = try await screens.peerBackupStatus()
            backupMissing = !(status.participating && !status.peersBackingYouUp.isEmpty)
        } catch {
            // An unreadable backup signal gates CONSERVATIVELY, like the
            // Replace pre-flight — wipe-after-handoff stays blocked.
            backupMissing = true
        }
        mode = .initiate
    }

    /// One poll tick. Transient errors keep the last render.
    public func refresh() async {
        guard let s = try? await migration.fetchMigration(serverDomain: serverFqdn) else { return }
        session = s
        reconcileHold(s)
        if mode != .progress { mode = .progress }
    }

    /// Poll while the screen is visible — run from `.task` so SwiftUI cancels
    /// it on disappear.
    public func pollLoop() async {
        while !Task.isCancelled, mode == .progress, !isTerminal {
            try? await Task.sleep(nanoseconds: pollIntervalNs)
            if Task.isCancelled { return }
            await refresh()
        }
    }

    private func reconcileHold(_ s: MigrationSession) {
        // Terminal ⇒ the SWK hold is moot: aborted keeps the old box, and at
        // take-over the directory identity is already rebound to the new box.
        if s.abortedAt != nil || s.takenOverAt != nil {
            holdStore.clearHold(for: serverFqdn)
        }
    }

    // MARK: - Initiate (phase 1)

    public func start() async {
        errorMessage = nil
        guard let oldStk = oldStkPubHex else {
            errorMessage = String(localized: "Couldn't read this server's current key — refresh and try again.")
            return
        }
        if backupMissing {
            errorMessage = String(localized: "This server has no backup yet — enable backup first.")
            return
        }
        working = true
        defer { working = false }
        do {
            let (irk, orderKey) = try await signer(String(localized: "Migrate \(serverFqdn) to a new server"))
            var body = try ServerMigrationFlow.buildStartDeposit(
                serverFqdn: serverFqdn,
                username: username,
                irk: irk,
                orderKey: orderKey,
                oldStkPubHex: oldStk,
                disposition: disposition,
                issuedAt: now(),
                nonce: randomNonce(),
                authNonce: randomNonce()
            )
            body.pqSignature = await QuantumSafetyService.orderPqSignature(canonical: body.canonicalOrderBytes, edKey: orderKey ?? irk, username: username)
            try await migration.startMigration(serverDomain: serverFqdn, body: body)
        } catch let e as ScreensClientError {
            errorMessage = e.errorDescription ?? String(localized: "That didn't work. Try again in a moment.")
            return
        } catch {
            errorMessage = String(localized: "Couldn't start the migration: \(UserErrorText.of(error))")
            return
        }
        // The SWK hold makes the NEXT added pod's SWK deposit migration-aware
        // (MigrationSwkResolver, consulted by SwkDepositCoordinator).
        holdStore.setHold(for: serverFqdn)
        mode = .progress
        await refresh()
    }

    // MARK: - Hand off (phases 4+5)

    /// Confirm-ready + freeze under ONE biometric ceremony (two signatures,
    /// one user tap — mirrors the webapp: the confirm is the health checkpoint
    /// the user is looking at right now, and splitting them into two
    /// ceremonies adds a prompt without adding safety; the machine still
    /// enforces pre-seeded → ready → freezing server-side). If the freeze half
    /// fails after confirm-ready landed, the next poll shows `ready` and the
    /// button becomes a freeze-only retry.
    public func handOff() async {
        guard let s = session else { return }
        errorMessage = nil
        working = true
        defer { working = false }
        do {
            let (irk, orderKey) = try await signer(String(localized: "Hand \(serverFqdn) off to the new server"))
            if s.phase == "pre-seeded" {
                let confirm = try ServerMigrationFlow.buildControlDeposit(
                    action: "confirm-ready",
                    serverFqdn: serverFqdn,
                    username: username,
                    irk: irk,
                    orderKey: orderKey,
                    issuedAt: now(),
                    nonce: randomNonce(),
                    authNonce: randomNonce()
                )
                try await migration.confirmReady(serverDomain: serverFqdn, body: confirm)
            }
            // The old server is retired by the owner's `server.decommission` command (after-migrate, Q01 P31); the
            // migration is always wipe-after-handoff, which the command's mode says.
            guard s.disposition == ServerMigrationFlow.Disposition.wipeAfterHandoff.rawValue else {
                errorMessage = String(localized: "That didn't work. Try again in a moment.")
                return
            }
            let command = try await commander.sign(BoxCommandRequest(
                op: "server.decommission", serverDomain: serverFqdn, payload: ["mode": "after-migrate"], delivery: .lane,
                reason: String(localized: "Hand \(serverFqdn) off to the new server")))
            try await migration.freeze(serverDomain: serverFqdn, command: JSONObjectData(Data(try CanonicalJson.canonicalJsonBytes(command))))
        } catch let e as ScreensClientError {
            errorMessage = e.errorDescription ?? String(localized: "That didn't work. Try again in a moment.")
        } catch let e as BoxCommandRefusal {
            errorMessage = e.errorDescription ?? String(localized: "That didn't work. Try again in a moment.")
        } catch {
            errorMessage = String(localized: "Couldn't hand off: \(UserErrorText.of(error))")
        }
        // CUTOVER (client side of phase 6/7): after `takenOverAt` there is NO
        // client RCK re-point — no surface persists the RCK private key
        // (CreateServerViewModel mints it at create, registers the pub, and
        // discards it), so a SetRoutingTarget cannot be signed. The `.com`
        // take-over handler rebinds the directory identity server-side, and
        // the hub's eviction + the new box's HELLO claim move the live route.
        // The new box has its own key: this phone pins it at its first
        // blessing (docs/first-contact.md), like any new server.
        await refresh()
    }

    // MARK: - Abort

    public func abort() async {
        errorMessage = nil
        working = true
        defer { working = false }
        do {
            let (irk, orderKey) = try await signer(String(localized: "Abort migrating \(serverFqdn)"))
            let body = try ServerMigrationFlow.buildControlDeposit(
                action: "abort",
                serverFqdn: serverFqdn,
                username: username,
                irk: irk,
                orderKey: orderKey,
                issuedAt: now(),
                nonce: randomNonce(),
                authNonce: randomNonce()
            )
            try await migration.abortMigration(serverDomain: serverFqdn, body: body)
            holdStore.clearHold(for: serverFqdn)
        } catch let e as ScreensClientError {
            errorMessage = e.errorDescription ?? String(localized: "That didn't work. Try again in a moment.")
        } catch {
            errorMessage = String(localized: "Couldn't abort: \(UserErrorText.of(error))")
        }
        await refresh()
    }
}
