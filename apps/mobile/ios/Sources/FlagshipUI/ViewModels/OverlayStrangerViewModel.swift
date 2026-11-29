import Foundation
import CryptoKit
import Observation
import Flagship
import FlagshipAPI
import FlagshipCore

/// The server page's "Direct paths for strangers" (docs/overlay-network.md §10): the owner's opt-in for offering
/// people outside the account a direct path, which shows them the server's network address. An admin device signs
/// each change behind a fresh biometric after the warning; other devices see the state. Mirrors the webapp's
/// `views/overlay-stranger.js` and Android's `OverlayStrangerViewModel.kt`.
@MainActor
@Observable
public final class OverlayStrangerViewModel {
    public typealias Signer = @MainActor (_ reason: String) async throws -> Curve25519.Signing.PrivateKey

    public static var warning: String {
        String(localized: "A direct path shows the other side this server's network address, and shows this server theirs. With this on, people outside your account, such as someone calling from your voi.ci page or a visitor you haven't approved, may be offered one. Leave it off to keep them on the relay, so neither side sees the other's address.")
    }
    public static var adminOnly: String { String(localized: "Only an admin device can change this. This device can see it.") }

    public let serverDomain: String
    public let canManage: Bool
    public private(set) var supported = true
    public private(set) var loaded = false
    public private(set) var view: OverlayStranger.View?
    public private(set) var busy = false
    public private(set) var error: String?
    public private(set) var notice: String?

    private let box: any ScreensClient
    private let signer: Signer
    private let now: () -> Int64

    public init(
        serverDomain: String,
        box: any ScreensClient,
        canManage: Bool = Keystore.isAdminDevice,
        signer: Signer? = nil,
        now: @escaping () -> Int64 = { Int64(Date().timeIntervalSince1970 * 1000) }
    ) {
        self.serverDomain = serverDomain.lowercased()
        self.box = box
        self.canManage = canManage
        self.signer = signer ?? { reason in try await DebugAccessViewModel.freshSensitiveKey(reason: reason) }
        self.now = now
    }

    public var isOn: Bool { view?.on == true }

    public func load() async {
        do {
            view = try await box.strangerDirect()
        } catch ScreensClientError.notImplemented {
            supported = false
        } catch ScreensClientError.http(404, _) {
            supported = false
        } catch {
            view = nil
        }
        loaded = true
    }

    /// Turn on or off: sign once behind the biometric, send to the box.
    @discardableResult
    public func set(_ enabled: Bool) async -> Bool {
        guard canManage, !busy else { return false }
        busy = true
        error = nil
        notice = nil
        defer { busy = false }
        do {
            let key = try await signer(enabled ? String(localized: "Offer strangers a direct path?") : String(localized: "Keep strangers on the relay?"))
            let order = OverlayStranger.Order(serverDomain: serverDomain, enabled: enabled, issuedAt: now())
            let change = try await box.setStrangerDirect(OverlayStranger.SignedOrder(order: order, signatureHex: try OverlayStranger.sign(order, key: key)))
            view = change.strangerDirect
            notice = change.strangerDirect.on ? String(localized: "Strangers may be offered a direct path.") : String(localized: "Strangers stay on the relay.")
            return true
        } catch {
            if BiometricGate.GateError.from(error) == .userCancelled {
                self.error = String(localized: "Direct paths for strangers weren't changed.")
            } else {
                self.error = ScreensClientError.boxReason(error) ?? String(localized: "This setting couldn't be changed. Try again.")
            }
            return false
        }
    }
}
