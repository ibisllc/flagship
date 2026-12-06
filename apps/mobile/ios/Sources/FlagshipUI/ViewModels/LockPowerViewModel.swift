import Foundation
import Observation
import CryptoKit
import Flagship
import FlagshipAPI
import FlagshipCore

/// Manual lock/power-off orchestrator for the server-detail screen.
///
/// Sends a `server.power` command v1 (pq-suites.md §29.5; Q01 P31) signed with this phone's credential
/// (`order:lifecycle`, a fresh head receipt) straight to the box. The box verifies it on its own copy of the account's
/// state, then locks its boot worker itself and powers off or restarts (a restart it cannot lock becomes a
/// shutdown, and it says so in its Activity).
///
/// SECURITY: it powers off / locks a box, so the UI gates each tap with an
/// "Are you sure?" confirm AND the biometric prompt fires when the credential opens.
@Observable
@MainActor
public final class LockPowerViewModel {

    public enum Phase: Equatable, Sendable {
        case idle
        case signing
        case posting
        /// The box took the command — the UI reflects this as "powering off…" → offline.
        case sent(PowerMode)
        case failed(String)
    }

    public private(set) var phase: Phase = .idle
    /// The durable lock at the boot service, reported apart from the power order
    /// (SEC-LOCK-001). Never `.confirmed` for less than a recorded lock.
    public private(set) var lockOutcome: BootLockOutcome?
    /// What the screen says about the last action, in words that don't overclaim.
    public private(set) var summary: String = ""

    private let commander: any BoxCommanding
    private let serverDomain: String
    /// Resumes or retries a lock at the boot service. nil on a box that doesn't unlock from the phone.
    private let bootLock: BootLock?
    private let irkSigner: @MainActor (String) async throws -> Curve25519.Signing.PrivateKey
    private let lockStore: BootLockStateStore

    public init(
        commander: any BoxCommanding,
        serverDomain: String,
        bootLock: BootLock? = nil,
        irkSigner: (@MainActor (String) async throws -> Curve25519.Signing.PrivateKey)? = nil,
        lockStore: BootLockStateStore = BootLockStateStore()
    ) {
        self.commander = commander
        self.serverDomain = serverDomain
        self.bootLock = bootLock
        self.lockStore = lockStore
        self.irkSigner = irkSigner ?? { reason in try await Keystore.deriveIRK(reason: reason) }
    }

    public func run(mode: PowerMode) async {
        summary = ""
        lockOutcome = nil
        phase = .signing
        let reason = mode == .off
            ? String(localized: "Lock and turn off \(serverDomain)")
            : String(localized: "Lock and restart \(serverDomain)")
        phase = .posting
        do {
            _ = try await commander.send(BoxCommandRequest(
                op: "server.power", serverDomain: serverDomain, payload: ["action": .string(mode == .restart ? "restart" : "power-off")],
                delivery: .box, reason: reason))
        } catch let e as BoxCommandRefusal {
            summary = LockWords.describe(lock: nil, powerSent: false, mode: mode)
            phase = .failed(e.errorDescription ?? UserErrorText.of(e))
            return
        } catch {
            summary = LockWords.describe(lock: nil, powerSent: false, mode: mode)
            phase = .failed(UserErrorText.of(error))
            return
        }
        summary = LockWords.describe(lock: nil, powerSent: true, mode: mode)
        phase = .sent(mode)
    }

    /// Retry a lock the boot service did not confirm earlier.
    public func retryPendingLock() async -> BootLockOutcome? {
        guard let bootLock else { return nil }
        let irk: Curve25519.Signing.PrivateKey
        do { irk = try await irkSigner(String(localized: "Lock \(serverDomain)")) } catch { return nil }
        let r = await bootLock.setOwner(serverDomain: serverDomain, action: .suspend, irk: irk)
        if case .confirmed = r {
            lockStore.setLastKnown(true, for: serverDomain)
            lockStore.clearPending(serverDomain)
        }
        lockOutcome = r
        return r
    }

    /// Resume: a signed new epoch. The next start can use a lease again once the
    /// owner turns auto-unlock back on; resume alone does not deposit one.
    public func resume() async -> BootLockOutcome? {
        guard let bootLock else { return nil }
        let irk: Curve25519.Signing.PrivateKey
        do { irk = try await irkSigner(String(localized: "Resume \(serverDomain)")) } catch { return nil }
        let r = await bootLock.setOwner(serverDomain: serverDomain, action: .resume, irk: irk)
        if case .confirmed = r {
            lockStore.setLastKnown(false, for: serverDomain)
            lockStore.clearPending(serverDomain)
        }
        return r
    }
}
