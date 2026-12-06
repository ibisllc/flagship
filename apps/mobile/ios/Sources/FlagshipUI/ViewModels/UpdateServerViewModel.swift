import Foundation
import Observation
import Flagship
import FlagshipAPI
import FlagshipCore

/// "Update this server" — the owner's in-place update (docs/server-update-mechanism.md) as a `server.update`
/// command v1 (pq-suites.md §29.5; Q01 P31): this phone signs it with its credential (`order:lifecycle`, fresh
/// head), naming the release, the release the box runs now and the signed manifest the box itself listed
/// (`endorsementDigest`). It goes straight to the box, or into `.com`'s command lane when the box can't be reached.
///
/// The command is the AUTHORIZATION half of the 2-of-2 gate only: the box verifies the signer on its own copy of the
/// account's state AND separately requires the target commit to be maintainer-ENDORSED (the daemon's ReleaseGate)
/// before applying — an order alone can never push unblessed code, and the box rolls back automatically if the new
/// version fails its boot health gate.
///
/// `fromCommit` is ALWAYS the box-reported `currentCommit` from server-detail — never a guess. Without it (old
/// daemon / not a git checkout) the action is disabled. Fire `update(targetCommit:)` once per tap.
@Observable
@MainActor
public final class UpdateServerViewModel {

    public enum Phase: Equatable, Sendable {
        case idle
        case signing
        case posting
        case done
        case failed(String)
    }

    public private(set) var phase: Phase = .idle

    public var isWorking: Bool { phase == .signing || phase == .posting }

    public var failureMessage: String? {
        if case .failed(let msg) = phase { return msg }
        return nil
    }

    private let serverFqdn: String
    /// The box-reported running commit (server-detail `currentCommit`).
    /// nil ⇒ the box hasn't reported ⇒ no order can be minted.
    private let currentCommit: String?
    private let mailbox: any SecretMailboxClient
    private let screens: any ScreensClient
    private let commander: any BoxCommanding
    private let now: () -> Int64
    private let pendingStore: PendingUpdateStore

    public init(
        serverFqdn: String,
        currentCommit: String?,
        mailbox: any SecretMailboxClient,
        screens: any ScreensClient,
        commander: any BoxCommanding,
        now: @escaping () -> Int64 = { Int64(Date().timeIntervalSince1970 * 1000) },
        pendingStore: PendingUpdateStore = PendingUpdateStore()
    ) {
        self.pendingStore = pendingStore
        self.serverFqdn = serverFqdn
        self.currentCommit = currentCommit?.lowercased()
        self.mailbox = mailbox
        self.screens = screens
        self.commander = commander
        self.now = now
    }

    /// True iff the box has reported a usable current commit — without it no
    /// order can be minted (`fromCommit` must be truth, never a guess).
    public var canUpdate: Bool {
        currentCommit.map(ServerUpdateFlow.isValidCommit) ?? false
    }

    /// The short display form of the running commit ("9f2c1ab3"), or nil.
    public var runningShort: String? {
        guard let c = currentCommit, ServerUpdateFlow.isValidCommit(c) else { return nil }
        return String(c.prefix(8))
    }

    /// Client-side validation for the target field (mirrors the webapp copy).
    /// Returns the failure copy, or nil when the target is orderable.
    public func targetProblem(_ raw: String) -> String? {
        let t = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if t.isEmpty { return nil }
        if !ServerUpdateFlow.isValidCommit(t) {
            return String(localized: "Enter the full 40-character commit hash of the blessed release.")
        }
        if t == currentCommit {
            return String(localized: "The server is already running this release.")
        }
        return nil
    }

    /// True iff `raw` names a complete, different, well-formed target.
    public func canOrder(_ raw: String) -> Bool {
        let t = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return canUpdate && ServerUpdateFlow.isValidCommit(t) && t != currentCommit
    }

    /// The signed manifest digest the box listed for `commit`, or nil when it didn't list one.
    private func digest(for commit: String) async -> String? {
        let catalog = try? await ReleaseCatalogLoader.load(screens: screens, mailbox: mailbox, currentCommit: currentCommit, refresh: false)
        let entries = (catalog?.releases ?? []) + [catalog?.latest].compactMap { $0 }
        return entries.first { $0.commit.lowercased() == commit }?.endorsementDigest
    }

    /// Sign and send the update command: look up the release's manifest digest, then sign and deliver.
    /// Returns true on success, and only then remembers the order as pending
    /// for this server (so the page doesn't offer the button again).
    @discardableResult
    public func update(targetCommit raw: String, targetTag: String? = nil) async -> Bool {
        guard let from = currentCommit, ServerUpdateFlow.isValidCommit(from) else {
            phase = .failed(String(localized: "This server hasn't reported its current version yet."))
            return false
        }
        let target = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard ServerUpdateFlow.isValidCommit(target) else {
            phase = .failed(String(localized: "Enter the full 40-character commit hash of the blessed release."))
            return false
        }
        guard target != from else {
            phase = .failed(String(localized: "The server is already running this release."))
            return false
        }

        phase = .signing
        guard let digest = await digest(for: target) else {
            phase = .failed(String(localized: "This server didn't list that release. Update the release list and try again."))
            return false
        }
        let payload: [String: JSONValue] = ["release": .string(target), "from": .string(from), "endorsementDigest": .string(digest)]
        switch commander.gate(op: "server.update", serverDomain: serverFqdn, payload: payload) {
        case .ok: break
        case .needsApproval, .noCredential:
            phase = .failed(BoxCommandRefusal(code: "permission-denied").errorDescription ?? "")
            return false
        case .notInAccount:
            phase = .failed(BoxCommandRefusal(code: "not-in-account").errorDescription ?? "")
            return false
        }

        phase = .posting
        let issuedAt: Int64
        do {
            let answer = try await commander.send(BoxCommandRequest(
                op: "server.update", serverDomain: serverFqdn, payload: payload, delivery: .boxThenLane,
                reason: String(localized: "Update \(serverFqdn)")))
            issuedAt = answer.issuedAt > 0 ? answer.issuedAt : now()
        } catch let e as BoxCommandRefusal {
            phase = .failed(e.errorDescription ?? UserErrorText.of(e))
            return false
        } catch {
            phase = .failed(String(localized: "Couldn't sign the update order: \(UserErrorText.of(error))"))
            return false
        }
        pendingStore.save(
            PendingUpdateOrder(targetCommit: target, targetTag: targetTag, fromCommit: from, orderedAt: issuedAt),
            serverFqdn: serverFqdn
        )
        phase = .done
        return true
    }

    /// Send again: the same release, signed afresh against the box's current
    /// commit. Replaces the pending order on success.
    @discardableResult
    public func resend(_ order: PendingUpdateOrder) async -> Bool {
        await update(targetCommit: order.targetCommit, targetTag: order.targetTag)
    }

    /// Forget it: the box never reported, so stop waiting on it.
    public func forgetPending() {
        pendingStore.clear(serverFqdn: serverFqdn)
    }
}
