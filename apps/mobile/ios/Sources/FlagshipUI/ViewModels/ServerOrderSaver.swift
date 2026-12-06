import Foundation
import CryptoKit
import LocalAuthentication
import Flagship
import FlagshipAPI
import FlagshipCore

/// Saves the owner's server order (docs/server-order.md). Home's drag and
/// server detail's "Make leader" both come here, and both read the order
/// back from `AppState`, so the change shows everywhere at once and is put
/// back everywhere if signing or posting fails.
///
/// The order is a `server.order` command v1 (Q01 P31, pq-suites.md §29.5) naming the servers by their ids in the
/// account's state. It goes into `.com`'s command lane, which keeps the newest for every box of the account, and
/// straight to each box that is up, so the Leader badge settles at once.
@MainActor
public struct ServerOrderSaver {
    public enum Outcome: Equatable, Sendable {
        case saved
        /// Kept on this device only (a demo account holds no keys).
        case local
        /// `.com` already holds a newer order: refetch `/pods`.
        case superseded
        case failed(String)
    }

    /// The key the quiet re-sign and other legacy callers use: the admin master root when this device holds one,
    /// else the account IRK. Gets at most one prompt.
    public typealias Signer = @MainActor (_ reason: String) async throws -> Curve25519.Signing.PrivateKey

    public static let reason = String(localized: "Confirm the new server order")

    private let app: AppState
    private let commander: any BoxCommanding
    private let now: () -> Int64

    public init(
        app: AppState,
        commander: any BoxCommanding,
        now: @escaping () -> Int64 = { Int64(Date().timeIntervalSince1970 * 1000) }
    ) {
        self.app = app
        self.commander = commander
        self.now = now
    }

    /// Show `podIds` (first = leader) as the order, then sign and send it.
    public func save(podIds: [String]) async -> Outcome {
        guard let user = app.currentUser, !user.isEmpty else { return .failed(String(localized: "Sign in first.")) }
        let issuedAt = now()
        let snapshot = app.beginServerOrderChange(podIds: podIds, issuedAt: issuedAt)
        if app.isDemoAccount {
            // A demo order never leaves the device: no box will acknowledge it.
            for pod in app.pods { app.recordServerOrderAck(podId: pod.podId, issuedAt: issuedAt) }
            app.finishServerOrderChange()
            return .local
        }
        let stks = app.serverOrder
        guard !stks.isEmpty else {
            app.finishServerOrderChange()
            return .local
        }
        let ids = commander.serverIds(ofStks: stks)
        guard !ids.isEmpty else {
            app.restoreServerOrder(snapshot)
            return .failed(BoxCommandRefusal(code: "not-in-account").errorDescription ?? "")
        }
        do {
            let answer = try await commander.send(BoxCommandRequest(
                op: "server.order", serverDomain: nil, payload: ["order": .array(ids.map { .string($0) })],
                delivery: .lane, reason: Self.reason))
            app.finishServerOrderChange()
            Task { await deliver(answer.command, issuedAt: answer.issuedAt) }
            return .saved
        } catch let e as BoxCommandRefusal where e.status == 409 && !e.isStale {
            app.restoreServerOrder(snapshot)
            return .superseded
        } catch {
            app.restoreServerOrder(snapshot)
            return .failed(Self.message(for: error))
        }
    }

    /// Hand the saved order to every server that is up, so each acts on it
    /// now instead of on its next check-in with `.com`, and record what each
    /// answers (Home shows the leader gray until the leader holds it). A box
    /// that can't be reached still gets the order from `.com`, which keeps only the newest one.
    public func deliver(_ command: JSONValue, issuedAt: Int64) async {
        let targets = app.pods.filter { $0.status == .online && !$0.isRevoked && !$0.fqdn.isEmpty }
        let commander = self.commander
        let acks = await withTaskGroup(of: (String, Int64?).self) { group in
            for pod in targets {
                group.addTask {
                    let ok = (try? await commander.deliver(command: command, serverDomain: pod.fqdn)) != nil
                    return (pod.podId, ok ? issuedAt : nil)
                }
            }
            var out: [(String, Int64)] = []
            for await (podId, held) in group { if let held { out.append((podId, held)) } }
            return out
        }
        for (podId, held) in acks { app.recordServerOrderAck(podId: podId, issuedAt: held) }
    }

    /// Move one server to the top of the order.
    public func makeLeader(podId: String) async -> Outcome {
        await save(podIds: app.orderWithLeader(podId))
    }

    static func message(for error: Error) -> String {
        if let r = error as? BoxCommandRefusal, r.code == "permission-denied" || r.code == "no-credential" { return AdminOrderGate.server }
        if BiometricGate.GateError.from(error) == .userCancelled {
            return String(localized: "The server order wasn't changed.")
        }
        if let r = error as? BoxCommandRefusal { return r.errorDescription ?? UserErrorText.of(error) }
        return String(localized: "Couldn't save the server order. Check your connection and try again.")
    }

    /// The key a legacy order is signed with: the admin root only.
    static func adminOrderKey(reason: String) async throws -> Curve25519.Signing.PrivateKey {
        guard Keystore.isAdminDevice else { throw AdminOrderRefused() }
        return try await sensitiveOrderKey(reason: reason)
    }

    static func sensitiveOrderKey(reason: String) async throws -> Curve25519.Signing.PrivateKey {
        if !Keystore.isAdminDevice, let irk = Keystore.sessionIRKIfCached() { return irk }
        let context = try await BiometricGate().evaluateReturningContext(reason: reason)
        Keystore.cacheSessionUMK(authenticatedBy: context)
        if Keystore.isAdminDevice { return try Keystore.adminSigningKey(authenticatedBy: context) }
        if let irk = Keystore.sessionIRKIfCached() { return irk }
        return try await Keystore.deriveIRK(reason: reason)
    }
}
