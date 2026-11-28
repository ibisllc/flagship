import Foundation
import Observation
import Flagship
import FlagshipAPI
import FlagshipCore

/// B7 — Replace device. Drives the IRK rotation ceremony:
///
///   1. Derive the NEW IRK locally at the next HKDF version.
///      (UMK preserved; only the version counter bumps.)
///   2. Sign re-pair-initiate canonical bytes with the NEW IRK over
///      (username, newIrkPub, oldIrkPub, issuedAt).
///   3. POST /api/users/:u/re-pair with the captured devices ETag as
///      If-Match. 412 → refresh + retry. 409 → already pending.
///   4. Persist Keystore.setPendingIrkRotationVersion(newVersion) so
///      a subsequent app launch / explicit Complete tap can finalize
///      after the 24-hour grace elapses.
///
/// The current device KEEPS its existing IRK active until the
/// complete leg fires — Keystore.deriveIRK() still reads
/// `currentIrkVersion()`. Replace device on this phone effectively
/// says: "I'm the device that will own the new IRK; other devices
/// holding the old IRK private key are about to be displaced."
@Observable
@MainActor
public final class ReplaceDeviceViewModel {

    public enum Phase: Equatable, Sendable {
        case idle
        case signing
        case posting
        case pending(completesAt: Int64)   // grace running
        case completing
        case completed                     // server swap done, latch local
        case failed(String)
    }

    public private(set) var phase: Phase = .idle

    private let server: FlagshipServerClient
    private let username: () -> String?

    public init(server: FlagshipServerClient, username: @escaping () -> String?) {
        self.server = server
        self.username = username
    }

    /// True iff this device has a pending IRK rotation marked locally —
    /// i.e. `initiate` succeeded and `complete` hasn't latched yet. The
    /// finalize screen uses this to decide whether to offer Complete vs.
    /// tell the user there's nothing in flight.
    public var hasPendingRotation: Bool {
        Keystore.pendingIrkRotationVersion() != nil
    }

    /// Re-seat the VM into `.pending` from a known deadline — used when
    /// the finalize screen is (re)opened for an already-initiated
    /// rotation (e.g. straight after `initiate`, or on a later app launch
    /// where only the route's `completesAt` survived). Pure local state;
    /// touches no network. No-op if a terminal/active phase is already in
    /// progress so we never clobber an in-flight `complete`.
    public func resume(completesAt: Int64) {
        switch phase {
        case .idle, .pending, .failed:
            phase = .pending(completesAt: completesAt)
        case .signing, .posting, .completing, .completed:
            break
        }
    }

    /// Whether the 24-hour grace window has elapsed relative to `now`
    /// (defaulting to the wall clock). Pure + injectable so the finalize
    /// screen's countdown + button-gate are unit-testable. Returns true
    /// when `completesAt` is in the past (or now).
    public static func graceElapsed(completesAt: Int64, now: Date = Date()) -> Bool {
        Int64(now.timeIntervalSince1970 * 1000) >= completesAt
    }

    /// M4 — should the Trusted-devices "Replace pending" banner render
    /// for this snapshot? Mirrors the webapp's `shouldRenderBanner`: a
    /// missing snapshot, a missing row, or an OBJECTED row (the rotation
    /// was cancelled by another device) all mean "no banner". Pure so the
    /// banner-gate is unit-tested independent of SwiftUI.
    public static func shouldRenderPendingBanner(_ snapshot: PendingRePairSnapshot?) -> Bool {
        guard let pending = snapshot?.pending else { return false }
        return pending.objectedAt == nil
    }

    /// Kick off the ceremony. `currentEtag` is the value the caller
    /// captured from its most recent `listDevices` call — passing it
    /// fences the device-list-shifted race. Pass nil to skip the
    /// fence (less safe but tolerated by the Worker).
    public func initiate(currentEtag: String?) async {
        guard let user = username(), !user.isEmpty else {
            phase = .failed(String(localized: "No active account on this device."))
            return
        }
        phase = .signing

        // 1 — derive OLD + NEW IRKs locally. We don't yet bump the
        // stored counter; that happens only after a successful
        // server complete.
        let oldVersion = Keystore.currentIrkVersion()
        let newVersion = oldVersion + 1
        let oldKey: Curve25519.Signing.PrivateKey
        let newKey: Curve25519.Signing.PrivateKey
        do {
            oldKey = try await Keystore.deriveIRK(reason: String(localized: "Confirm replace device"), version: oldVersion)
            newKey = try await Keystore.deriveIRK(reason: String(localized: "Authorize replace device"), version: newVersion)
        } catch {
            phase = .failed(String(localized: "Couldn't access your account keys: \(UserErrorText.of(error))"))
            return
        }
        let oldPubHex = HexUtil.encode(oldKey.publicKey.rawRepresentation)
        let newPubHex = HexUtil.encode(newKey.publicKey.rawRepresentation)
        let issuedAt = Int64(Date().timeIntervalSince1970 * 1000)
        let canonical = RePairInitiate.canonicalBytes(
            username: user,
            newIrkPubHex: newPubHex,
            oldIrkPubHex: oldPubHex,
            issuedAt: issuedAt
        )
        let signature: Data
        let oldSignature: Data
        do {
            signature = try newKey.signature(for: canonical)
            // The CREDENTIAL. `signature` above is made by the key we're
            // asking .com to install and `oldIrkPub` is public, so
            // neither proves we own the account; a signature by the
            // CURRENTLY REGISTERED key does, and this device holds it.
            // Without it .com refuses the rotation.
            oldSignature = try oldKey.signature(for: canonical)
        } catch {
            phase = .failed(String(localized: "Couldn't sign the rotation request: \(UserErrorText.of(error))"))
            return
        }

        // 2 — POST initiate.
        phase = .posting
        do {
            let resp = try await server.initiateRePair(
                username: user,
                body: RePairInitiateRequest(
                    request: .init(
                        username: user,
                        newIrkPub: newPubHex,
                        oldIrkPub: oldPubHex,
                        issuedAt: issuedAt
                    ),
                    signature: HexUtil.encode(signature),
                    oldIrkSignature: HexUtil.encode(oldSignature),
                    adminSignature: Keystore.isAdminDevice
                        ? (try? await Keystore.adminSigningKey(reason: String(localized: "Authorize an admin action")).signature(for: canonical)).map { HexUtil.encode($0) }
                        : nil
                ),
                ifMatch: currentEtag
            )
            // 3 — Persist pending marker.
            do {
                try Keystore.setPendingIrkRotationVersion(newVersion)
            } catch {
                // Non-fatal — the server side has accepted; we just
                // can't remember it across launches. Surface a soft
                // warning rather than throwing the whole ceremony.
            }
            phase = .pending(completesAt: resp.completesAt)
        } catch let e where RePairRefusalText.refusal(e) != nil {
            // A refusal with a code (security report F3): a used request, a veto in the last day, a clock off.
            phase = .failed(RePairRefusalText.refusal(e)!)
        } catch ScreensClientError.http(let status, _) where status == 412 {
            phase = .failed(String(localized: "Your device list changed in the background. Refresh and try again."))
        } catch ScreensClientError.http(let status, _) where status == 409 {
            phase = .failed(String(localized: "A device replacement is already pending on this account."))
        } catch {
            if let r = RateLimitedRefusal.from(error) {
                phase = .failed(r.message)
            } else {
                phase = .failed(UserErrorText.of(error))
            }
        }
    }

    /// Finalize the rotation after the grace window. Server returns
    /// 425 if it's too early; surfaces as a stay-in-pending state.
    public func complete() async {
        guard let user = username(), !user.isEmpty else {
            phase = .failed(String(localized: "No active account on this device."))
            return
        }
        guard let pending = Keystore.pendingIrkRotationVersion() else {
            phase = .failed(String(localized: "No pending rotation found on this device."))
            return
        }
        phase = .completing
        do {
            // Signed by the PENDING version — the key the swap installs,
            // not the one this device is still signing with. `.com`
            // refuses an unsigned finalization.
            let newKey = try await Keystore.deriveIRK(
                reason: String(localized: "Finish replacing this device"),
                version: pending
            )
            let newPubHex = HexUtil.encode(newKey.publicKey.rawRepresentation)
            let issuedAt = Int64(Date().timeIntervalSince1970 * 1000)
            let completeSig = try newKey.signature(
                for: RePairComplete.canonicalBytes(
                    username: user,
                    newIrkPubHex: newPubHex,
                    issuedAt: issuedAt
                )
            )
            _ = try await server.completeRePair(
                username: user,
                body: RePairCompleteRequest(
                    request: .init(username: user, newIrkPub: newPubHex, issuedAt: issuedAt),
                    signature: HexUtil.encode(completeSig)
                )
            )
            try Keystore.setCurrentIrkVersion(pending)
            try Keystore.setPendingIrkRotationVersion(nil)
            // The IRK just rotated. Any watch-delegate key was attested by the
            // OLD IRK, so .com's list re-verify already stops honoring it
            // (the primary auto-revoke). Clear the now-orphaned local key so a
            // stale delegate can't linger on this device. The user re-enables
            // "Quick approve from Watch" if they still want it.
            Keystore.clearWatchDelegate()
            phase = .completed
        } catch ScreensClientError.http(let status, _) where status == 425 {
            // Grace not elapsed yet — surface as still-pending so the
            // UI re-shows the timer.
            phase = .failed(String(localized: "The 24-hour grace hasn't ended yet. Try again later."))
        } catch ScreensClientError.http(let status, _) where status == 409 {
            phase = .failed(String(localized: "This replacement was cancelled. Local state stays unchanged."))
            try? Keystore.setPendingIrkRotationVersion(nil)
        } catch {
            phase = .failed(String(localized: "Couldn't complete: \(UserErrorText.of(error))"))
        }
    }
}

#if canImport(CryptoKit)
import CryptoKit
#endif
