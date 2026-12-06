import Foundation
import CryptoKit
import Observation
import Flagship
import FlagshipAPI
import FlagshipCore

/// The server page's "Debug access" (docs/recipe-delivery-and-remote-install.md
/// "Debug access"): an admin device lets one SSH key in as `debug` for 1 hour,
/// 24 hours or 7 days, renews it, or turns it off. Every change is a `debug.grant` / `debug.revoke` command v1
/// (pq-suites.md §29.5; Q01 P31) the box verifies against the account's state; other
/// devices see the state read-only. Mirrors the webapp and Android.
@MainActor
@Observable
public final class DebugAccessViewModel {
    public static let warning = String(localized: "Anyone with this key can read everything on this server while it's on.")
    public static let adminOnly = String(localized: "Only an admin device can turn debug access on or off.")

    /// A fresh Face ID / passcode for each grant, never the unlocked session's.
    public typealias Confirm = @Sendable (_ reason: String) async throws -> Void

    public let serverDomain: String
    public let canManage: Bool
    public private(set) var view: DebugAccessView
    /// The pasted key (prefilled with the last one this device used here).
    public var keyText: String
    public var duration: DebugAccess.Duration = .oneDay
    public private(set) var busy = false
    public private(set) var error: String?
    public private(set) var notice: String?

    private let commander: any BoxCommanding
    private let confirmGrant: Confirm
    private let now: () -> Int64
    private let defaults: UserDefaults
    private let onChanged: () async -> Void

    public init(
        serverDomain: String,
        view: DebugAccessView?,
        commander: any BoxCommanding,
        canManage: Bool? = nil,
        confirmGrant: Confirm? = nil,
        now: @escaping () -> Int64 = { Int64(Date().timeIntervalSince1970 * 1000) },
        defaults: UserDefaults = .standard,
        onChanged: @escaping () async -> Void = {}
    ) {
        self.serverDomain = serverDomain
        self.view = view ?? .off
        self.commander = commander
        self.canManage = canManage ?? (commander.gate(op: "debug.grant", serverDomain: serverDomain) == .ok)
        self.confirmGrant = confirmGrant ?? { reason in _ = try await BiometricGate().evaluateReturningContext(reason: reason) }
        self.now = now
        self.defaults = defaults
        self.onChanged = onChanged
        self.keyText = defaults.string(forKey: Self.keyDefaultsKey(serverDomain)) ?? ""
    }

    static func keyDefaultsKey(_ domain: String) -> String { "flagship.debugAccess.key.\(domain.lowercased())" }

    /// One fresh biometric per grant (like an admin invite), then the admin
    /// root with that context; the IRK only on a device without one. (Other signers of the old orders use it.)
    public static func freshSensitiveKey(reason: String) async throws -> Curve25519.Signing.PrivateKey {
        let context = try await BiometricGate().evaluateReturningContext(reason: reason)
        if Keystore.isAdminDevice { return try Keystore.adminSigningKey(authenticatedBy: context) }
        Keystore.cacheSessionUMK(authenticatedBy: context)
        if let irk = Keystore.sessionIRKIfCached() { return irk }
        return try await Keystore.deriveIRK(reason: reason)
    }

    /// The box sent a newer server-detail.
    public func adopt(_ v: DebugAccessView?) {
        view = v ?? .off
    }

    public var isOn: Bool {
        guard view.on, let e = view.expiresAt else { return false }
        return e > now()
    }

    /// "Debug access is on until <time>." or nil when off.
    public var bannerText: String? {
        guard isOn, let e = view.expiresAt else { return nil }
        return Self.banner(expiresAt: e)
    }

    public static func banner(expiresAt: Int64) -> String {
        String(localized: "Debug access is on until \(time(expiresAt)).")
    }

    static func time(_ ms: Int64) -> String {
        Date(timeIntervalSince1970: TimeInterval(ms) / 1000).formatted(date: .abbreviated, time: .shortened)
    }

    /// Turn on, or renew with a new end time (and maybe a new key).
    public func turnOn() async {
        guard canManage, !busy else { return }
        error = nil
        notice = nil
        let grant: DebugAccess.Grant
        do {
            grant = try DebugAccess.makeGrant(serverDomain: serverDomain, rawKey: keyText,
                                              issuedAt: now(), duration: duration.ms)
        } catch {
            self.error = UserErrorText.of(error)
            return
        }
        busy = true
        defer { busy = false }
        let reason = isOn ? String(localized: "Renew debug access") : String(localized: "Turn on debug access")
        let confirm = confirmGrant
        do {
            let answer = try await commander.send(BoxCommandRequest(
                op: "debug.grant", serverDomain: serverDomain,
                payload: ["sshPublicKey": .string(grant.sshPublicKey), "endsAt": .int(grant.expiresAt)],
                delivery: .box, reason: reason, confirm: { try await confirm(reason) }))
            if let v = Self.debugView(answer) { view = v }
            defaults.set(grant.sshPublicKey, forKey: Self.keyDefaultsKey(serverDomain))
            keyText = grant.sshPublicKey
            notice = view.expiresAt.map(Self.banner) ?? String(localized: "Debug access is on.")
            await onChanged()
        } catch {
            self.error = Self.message(for: error)
        }
    }

    public func turnOff() async {
        guard canManage, !busy else { return }
        error = nil
        notice = nil
        busy = true
        defer { busy = false }
        do {
            let answer = try await commander.send(BoxCommandRequest(
                op: "debug.revoke", serverDomain: serverDomain, payload: ["grantId": .string(Self.randomId16())],
                delivery: .box, reason: String(localized: "Turn off debug access")))
            if let v = Self.debugView(answer) { view = v }
            notice = String(localized: "Debug access is off.")
            await onChanged()
        } catch {
            self.error = Self.message(for: error)
        }
    }

    static func randomId16() -> String { HexUtil.encode(Data((0..<16).map { _ in UInt8.random(in: 0...255) })) }

    /// The box's view of debug access after the command (`outcome.debugAccess`).
    static func debugView(_ answer: BoxCommandAnswer) -> DebugAccessView? {
        guard let v = answer.outcome?["debugAccess"], let bytes = try? CanonicalJson.canonicalJsonBytes(v) else { return nil }
        return try? JSONDecoder().decode(DebugAccessView.self, from: Data(bytes))
    }

    /// The box's own sentence when it sent one.
    static func message(for error: Error) -> String {
        if BiometricGate.GateError.from(error) == .userCancelled { return String(localized: "Debug access wasn't changed.") }
        if let r = error as? BoxCommandRefusal {
            return r.code == "permission-denied" || r.code == "no-credential" ? adminOnly : (r.errorDescription ?? UserErrorText.of(error))
        }
        if let r = error as? DebugAccess.Refusal { return r.localizedDescription }
        return ScreensClientError.userFacing(error)
    }
}
