import Foundation
import Observation
import CryptoKit
import Flagship
import FlagshipAPI
import FlagshipCore

/// "Delete server" for any registered server, online or not, revoked or not.
///
/// One biometric for the whole flow:
///   1. Ask the box to erase itself: a `server.decommission` command v1 (`wipe-now`, Q01 P31) signed with this
///      phone's credential and put into `.com`'s box command lane for the box to pick up. Best-effort: an offline
///      box is still deleted.
///   2. Release the name (`ReleaseServerName`), which ends the registration so
///      the box can never come back and the name is free. A failure here keeps
///      the pod: the name is still reserved.
///   3. Drop the pod locally.
@Observable
@MainActor
public final class DeleteServerViewModel {

    public enum Phase: Equatable, Sendable {
        case idle
        case working
        /// `eraseRequested` is nil when the box never registered an identity
        /// (nothing to ask), else whether the erase command was kept in the lane.
        case completed(eraseRequested: Bool?)
        case failed(String)
    }

    public private(set) var phase: Phase = .idle

    public let serverFqdn: String
    private let identityPubKeyHex: String
    private let server: any FlagshipServerClient
    private let commander: any BoxCommanding
    private let username: () -> String?
    private let onDeleted: @MainActor () -> Void
    /// The sensitive-order key that releases the name (the admin root when this device holds one, else the IRK).
    private let releaseKey: @MainActor (String) async throws -> Curve25519.Signing.PrivateKey
    private let now: () -> Int64

    public init(
        server: any FlagshipServerClient,
        commander: any BoxCommanding,
        serverFqdn: String,
        identityPubKeyHex: String,
        username: @escaping () -> String?,
        onDeleted: @escaping @MainActor () -> Void,
        releaseKey: (@MainActor (String) async throws -> Curve25519.Signing.PrivateKey)? = nil,
        now: @escaping () -> Int64 = { Int64(Date().timeIntervalSince1970 * 1000) }
    ) {
        self.server = server
        self.commander = commander
        self.serverFqdn = serverFqdn
        self.identityPubKeyHex = identityPubKeyHex
        self.username = username
        self.onDeleted = onDeleted
        self.now = now
        self.releaseKey = releaseKey ?? { reason in try await Keystore.sensitiveOrderSigningKey(reason: reason) }
    }

    /// The `<server>` label the owner types to confirm, e.g. `home2`.
    public var serverLabel: String { Self.serverLabel(forFqdn: serverFqdn) }

    public static func serverLabel(forFqdn fqdn: String) -> String {
        String(fqdn.split(separator: ".").first ?? "").lowercased()
    }

    /// Case-insensitive, whitespace-trimmed match against the server label.
    public static func confirmationMatches(_ typed: String, serverLabel: String) -> Bool {
        let t = typed.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return !serverLabel.isEmpty && t == serverLabel.lowercased()
    }

    public func confirmationMatches(_ typed: String) -> Bool {
        Self.confirmationMatches(typed, serverLabel: serverLabel)
    }

    public static func completionMessage(name: String, eraseRequested: Bool?) -> String {
        switch eraseRequested {
        case .some(true):  return String(localized: "Deleted \(name). If it's online it will erase itself and power off.")
        case .some(false): return String(localized: "Deleted \(name). It couldn't be asked to erase itself.")
        case .none:        return String(localized: "Deleted \(name).")
        }
    }

    public func run(typedName: String) async {
        if case .working = phase { return }
        guard confirmationMatches(typedName) else {
            phase = .failed(String(localized: "Type \(serverLabel) to confirm."))
            return
        }
        guard let user = username(), !user.isEmpty else {
            phase = .failed(String(localized: "No active account on this device."))
            return
        }
        // A row that names no `<server>.<user>` (an old ghost) holds no name on
        // `.com`: there is nothing to release, so drop it without a call.
        if !Endpoints.isWellFormedServerFqdn(serverFqdn) {
            onDeleted()
            phase = .completed(eraseRequested: nil)
            return
        }
        phase = .working
        let orderKey: Curve25519.Signing.PrivateKey
        do {
            orderKey = try await releaseKey(String(localized: "Delete server \(serverLabel)"))
        } catch {
            phase = .failed(String(localized: "Couldn't access your account key: \(UserErrorText.of(error))"))
            return
        }

        var eraseRequested: Bool? = nil
        if !identityPubKeyHex.isEmpty {
            eraseRequested = await depositErase()
        }

        let issuedAt = now()
        do {
            let sig = try orderKey.signature(for: ReleaseServerName.canonicalBytes(
                username: user, serverDomain: serverFqdn, issuedAt: issuedAt
            ))
            try await server.releaseServerName(.init(
                request: .init(username: user, serverDomain: serverFqdn, issuedAt: issuedAt),
                signature: HexUtil.encode(sig)
            ))
        } catch {
            // The real reason, in words: a refusal `.com` sent and a dropped
            // connection must not read the same.
            phase = .failed(String(localized: "Couldn't delete it, so the name is still reserved. \(UserErrorText.of(error))"))
            return
        }

        PendingRckStore().clear(for: serverFqdn)
        onDeleted()
        phase = .completed(eraseRequested: eraseRequested)
    }

    private func depositErase() async -> Bool {
        do {
            _ = try await commander.send(BoxCommandRequest(
                op: "server.decommission", serverDomain: serverFqdn, payload: ["mode": "wipe-now"], delivery: .lane,
                reason: String(localized: "Delete server \(serverLabel)")))
            return true
        } catch {
            return false
        }
    }
}
