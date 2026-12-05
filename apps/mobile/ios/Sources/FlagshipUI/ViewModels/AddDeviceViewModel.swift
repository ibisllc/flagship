import Foundation
import Observation
import CryptoKit
import Flagship
import FlagshipAPI
import FlagshipCore

/// Add a device from this admin phone (Q01 P07; pq-suites.md §34.4). This phone is the displayer D: it shows a QR pipe
/// v3 code, the new device scans it and both screens show the same six digits. The new device sends its credential's
/// public record, the permissions it asks for and its name; this phone challenges it, checks its proof, and shows the
/// admin the request (name, kind, key fingerprint, custody, each permission with a plain line) beside the code. Only
/// when the admin confirms that the codes match and approves does this phone, holding a fresh receipt for its head,
/// sign a `change` adding the credential with the permissions kept, publish it, and seal exactly the secrets §34.5
/// allows to the new device (the UMK and SRK only to an admin phone).
///
/// Only a phone whose own credential holds `admin` can do this; any other phone is told to use an admin device.
@MainActor
@Observable
public final class AddDeviceViewModel {

    public enum Phase: Equatable, Sendable {
        case preparing
        /// The code is showing; waiting for the new device to scan it and ask.
        case waitingForDevice(qrUrl: String)
        /// The request and the code, for the admin to check and approve. `gateExpired` turns true after a short pause so
        /// Approve cannot be tapped by reflex.
        case review(request: EnrolApproveV3.Request, gateExpired: Bool)
        /// Signing and publishing the change, then sending the sealed result.
        case approving
        case added(name: String)
        case failed(String)
        case invalidated(String)
        /// This phone cannot add devices (no admin credential).
        case unavailable(String)
    }

    public private(set) var phase: Phase = .preparing
    /// The member-level permissions the admin keeps ticked on the review screen.
    public var kept: Set<String> = []
    /// "Make this an admin phone": adds the admin-level permissions the request named. Off by default (orchestrator
    /// decision 2026-12-05: least privilege; the request names them as the ceiling, §34.4 granted ⊆ requested).
    public var makeAdmin = false
    /// "Both screens show the same code".
    public var codesMatch = false

    public typealias SecretsFor = (CredentialSession, String, [String]) async throws -> [String: [UInt8]]

    private let open: QrRelayV3Opener
    private let client: AuthStateClient
    private let session: () throws -> CredentialSession?
    private let signer: () async throws -> CredentialSigner
    private let secretsFor: SecretsFor
    private let persist: (CredentialChainRecord) -> Void
    private var decision: CheckedContinuation<[String]?, Never>?
    private var running: Task<Void, Never>?

    public init(open: QrRelayV3Opener? = nil, client: AuthStateClient = AuthStateClient(),
                session: (() throws -> CredentialSession?)? = nil,
                signer: (() async throws -> CredentialSigner)? = nil,
                secretsFor: SecretsFor? = nil,
                persist: ((CredentialChainRecord) -> Void)? = nil) {
        self.open = open ?? JoinAccountViewModel.liveOpener
        self.client = client
        self.session = session ?? { try PhoneCredentialStore.shared.session() }
        self.signer = signer ?? { try await PhoneCredentialStore.shared.signer(reason: String(localized: "Approve the new device")) }
        self.secretsFor = secretsFor ?? Self.secretsOnThisPhone
        self.persist = persist ?? { try? PhoneCredentialStore.shared.saveChain($0) }
    }

    /// Shows a new code and waits for a device (also "Try again").
    public func start() async {
        running?.cancel()
        decision?.resume(returning: nil)
        decision = nil
        kept = []
        makeAdmin = false
        codesMatch = false
        phase = .preparing
        let s: CredentialSession?
        do { s = try session() } catch {
            phase = .unavailable(EnrolText.refusal(error))
            return
        }
        guard let s, s.isAdmin, s.kind == "phone" else {
            phase = .unavailable(EnrolText.refusal(CredentialSessionError("needs-admin-device")))
            return
        }
        running = Task { await run(s) }
    }

    private func run(_ s: CredentialSession) async {
        do {
            let out = try await EnrolApproveV3.run(
                session: s, signer: signer, client: client, open: open, controlHost: Endpoints.controlHost,
                showQr: { [weak self] url in self?.phase = .waitingForDevice(qrUrl: url) },
                confirm: { [weak self] req in await self?.review(req) ?? nil },
                secretsFor: { [secretsFor] kind, perms in try await secretsFor(s, kind, perms) },
                persist: { [persist] chain in persist(chain) })
            _ = out
            phase = .added(name: lastRequest?.label ?? "")
        } catch {
            if case .invalidated = phase { return }
            if Task.isCancelled { return }
            phase = .failed(EnrolText.refusal(error))
        }
    }

    private var lastRequest: EnrolApproveV3.Request?

    private func review(_ req: EnrolApproveV3.Request) async -> [String]? {
        lastRequest = req
        kept = req.defaultKept
        makeAdmin = false
        codesMatch = false
        phase = .review(request: req, gateExpired: false)
        Task { [weak self] in
            try? await Task.sleep(nanoseconds: 600_000_000)
            guard let self, case .review(let r, false) = self.phase else { return }
            self.phase = .review(request: r, gateExpired: true)
        }
        return await withCheckedContinuation { decision = $0 }
    }

    /// The admin approves with the permissions still ticked (the codes must have been confirmed).
    public func approve() {
        guard case .review(let req, true) = phase, codesMatch else { return }
        let perms = granted(req)
        guard !perms.isEmpty else { return }
        phase = .approving
        decision?.resume(returning: perms)
        decision = nil
    }

    /// What Approve would grant now.
    public func granted(_ req: EnrolApproveV3.Request) -> [String] {
        req.requested.filter { EnrolApproveV3.adminLevel.contains($0) ? makeAdmin : kept.contains($0) }
    }

    /// "No": the session ends on both devices.
    public func deny() {
        decision?.resume(returning: nil)
        decision = nil
    }

    /// Ends the session (a screenshot): the other device sees it end too.
    public func invalidate(reason: String) {
        if case .added = phase { return }
        phase = .invalidated(reason)
        decision?.resume(returning: nil)
        decision = nil
        running?.cancel()
    }

    public func cancel() async {
        decision?.resume(returning: nil)
        decision = nil
        running?.cancel()
    }

    /// The default `secretsFor`: this admin phone's stored enrolment secrets, re-verified against its chain and opened
    /// with its kemBackup seed; sub-roots from the SRK, the wallet key as delivered or from the UMK.
    static func secretsOnThisPhone(_ s: CredentialSession, kind: String, permissions: [String]) async throws -> [String: [UInt8]] {
        let allowed = EnrolmentV3.secretsAllowed(kind: kind, permissions: permissions)
        if allowed.isEmpty { return [:] }
        let seed = try await PhoneCredentialStore.shared.kemBackupSeed(reason: String(localized: "Approve the new device"))
        let mine = try s.openEnrolSecrets(kemBackupSeed: seed, now: QrPipeV3.nowMs())
        guard let umk = mine["umk"], let srk = mine["srk"] else { throw CredentialSessionError("needs-admin-device") }
        let sub = try EnrolmentV3.deriveSubRoots(srk: srk)
        var out: [String: [UInt8]] = [:]
        for name in allowed {
            switch name {
            case "umk": out[name] = umk
            case "srk": out[name] = srk
            case "wallet": out[name] = mine["wallet"] ?? walletKey(umk: umk)
            default:
                guard let v = sub[name] else { throw CredentialSessionError("enrol-mismatch") }
                out[name] = v
            }
        }
        return out
    }

    /// The voucher wallet key (O-9): HKDF-SHA256(UMK, empty salt, "flagship/voucher-wallet/v1"), as the recovery window.
    static func walletKey(umk: [UInt8]) -> [UInt8] {
        let k = HKDF<SHA256>.deriveKey(inputKeyMaterial: SymmetricKey(data: umk), salt: Data(), info: Data("flagship/voucher-wallet/v1".utf8), outputByteCount: 32)
        return k.withUnsafeBytes { Array($0) }
    }
}
