import Foundation
import Observation
import CryptoKit
import Flagship
import FlagshipAPI
import FlagshipCore

/// Join an account from this phone (Q01 P07; pq-suites.md §34). This phone is the scanner S: an admin device (an admin
/// phone, or the account's recovery window in a browser) shows a QR pipe v3 code; this phone makes its own credential
/// (`PhoneCredentialStore`), checks the other device's key against the code, and both screens show the same six digits.
/// Only after the person confirms the digits here does the phone send its request (its credential's public record,
/// the permissions it asks for and its name). The admin confirms on the other device; this phone then receives the
/// account's chain, a receipt and exactly the secrets its permissions allow (the UMK and SRK only as an admin phone),
/// sealed to its own key, verifies them and keeps them.
///
/// Entered from the in-app scanner or a `/join#v=3…` link (`DeepLink.joinAccount`). One attempt per code: a "No", a
/// screenshot or a dropped connection ends it for both devices.
@MainActor
@Observable
public final class JoinAccountViewModel {

    public enum Phase: Equatable, Sendable {
        case idle
        case connecting
        /// The six digits to compare with the other screen, with this phone's name.
        case confirmCode(code: String)
        /// The request went out; the admin is approving on the other device.
        case waitingForApproval
        /// Verifying what arrived and keeping it on this phone.
        case finishing
        case joined(account: String, admin: Bool)
        case failed(String)
        case invalidated(String)
    }

    public private(set) var phase: Phase = .idle
    public private(set) var admittedProfile: AdmittedProfile?

    public struct AdmittedProfile: Equatable, Sendable {
        public let cloudName: String
        public let deviceId: String
        public let deviceDisplayName: String
        public let quarantineUntil: Int64?
    }

    /// What a new phone of the owner asks for (§34.5: every `use:*`, plus what the admin ticks); the admin may untick any.
    public nonisolated static let phoneRequested = [
        "admin", "order:apps", "order:debug", "order:lifecycle", "order:members", "restore-unlock", "unlock:*",
        "use:apps", "use:calls", "use:directory", "use:household", "use:vault", "wallet",
    ]

    /// Keeps a finished join on this phone (the account name it returns, the credential, the UMK on an admin phone,
    /// the chain).
    public typealias Keep = @MainActor (_ joined: EnrolJoinV3.Joined, _ pending: PhoneCredentialStore.Pending) async throws -> String

    private let open: QrRelayV3Opener
    private let receiptKeys: @Sendable () async -> [HeadReceipt.ReceiptKey]
    private let keep: Keep
    /// After the join is kept: best-effort extras (the device name sealed under the directory key, the push token).
    public typealias AfterJoin = @MainActor (_ joined: EnrolJoinV3.Joined, _ pending: PhoneCredentialStore.Pending, _ name: String) async -> Void
    private let afterJoin: AfterJoin
    private let makeCredential: () throws -> PhoneCredentialStore.Pending
    private var codeAnswer: CheckedContinuation<Bool, Never>?
    private var label = ""
    private var cancelled = false

    public init(open: QrRelayV3Opener? = nil, client: AuthStateClient = AuthStateClient(),
                receiptKeys: (@Sendable () async -> [HeadReceipt.ReceiptKey])? = nil,
                makeCredential: @escaping () throws -> PhoneCredentialStore.Pending = { try PhoneCredentialStore.generate() },
                keep: Keep? = nil, afterJoin: AfterJoin? = nil) {
        self.open = open ?? Self.liveOpener
        self.receiptKeys = receiptKeys ?? {
            HeadReceiptStore.keys(from: (try? await client.receiptKeyCerts()) ?? [], now: QrPipeV3.nowMs())
        }
        self.makeCredential = makeCredential
        self.keep = keep ?? { joined, pending in try await Self.keepOnThisPhone(joined, pending, client: client) }
        self.afterJoin = afterJoin ?? { joined, pending, name in
            await Self.writeOwnLabel(joined, pending, name: name, client: client)
            await PushRegistrar.current?.registerAgain()
        }
    }

    /// The live relay on the control apex (one attempt, no reconnect).
    public nonisolated static let liveOpener: QrRelayV3Opener = { sid, role in
        try await LiveQrRelayV3.open(sid: sid, role: role, controlHost: Endpoints.controlHost,
                                     secure: Endpoints.controlBaseUrl.scheme == "https")
    }

    /// True for a link (or scanned text) this screen can join with.
    public nonisolated static func isJoinLink(_ raw: String) -> Bool { EnrolJoinV3.parseLink(raw) != nil }

    /// Starts the join for `joinUrl` (a `/join#v=3…` link or its fragment).
    public func connect(joinUrl: String) async {
        guard EnrolJoinV3.parseLink(joinUrl) != nil else {
            phase = .failed(EnrolText.refusal(QrPipeError("bad-encoding")))
            return
        }
        phase = .connecting
        let pending: PhoneCredentialStore.Pending
        do { pending = try makeCredential() } catch {
            phase = .failed(EnrolText.refusal(error))
            return
        }
        do {
            let keys = await receiptKeys()
            let joined = try await EnrolJoinV3.join(
                link: joinUrl, label: "", requested: Self.phoneRequested, credential: pending.enrolCredential, open: open,
                receiptKeys: keys, labelFor: { [weak self] in self?.label ?? "" },
                onSas: { [weak self] code in await self?.askCode(code) ?? false },
                onStep: { [weak self] step in
                    if step == .approval { Task { @MainActor in self?.phase = .waitingForApproval } }
                })
            phase = .finishing
            let account = try await keep(joined, pending)
            admittedProfile = AdmittedProfile(cloudName: account, deviceId: joined.chain.credId, deviceDisplayName: label, quarantineUntil: nil)
            phase = .joined(account: account, admin: joined.permissions.contains("admin"))
            await afterJoin(joined, pending, label)
        } catch {
            if cancelled { return }
            if case .invalidated = phase { return }
            phase = .failed(EnrolText.refusal(error))
        }
    }

    private func askCode(_ code: String) async -> Bool {
        if cancelled { return false }
        phase = .confirmCode(code: code)
        return await withCheckedContinuation { codeAnswer = $0 }
    }

    /// The person compared the digits: `matches` with this phone's name (1-64 bytes), or a "No".
    public func answerCode(matches: Bool, name: String = "") throws {
        if matches {
            let n = name.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !n.isEmpty, n.utf8.count <= 64 else { throw CredentialError("bad-encoding") }
            label = n
        }
        codeAnswer?.resume(returning: matches)
        codeAnswer = nil
    }

    /// Ends the session (a screenshot): the other device sees it end too.
    public func invalidate(reason: String = String(localized: "For your security this pairing was cancelled. Scan the admin's code again to join.")) {
        if case .joined = phase { return }
        phase = .invalidated(reason)
        codeAnswer?.resume(returning: false)
        codeAnswer = nil
    }

    public func cancel() async {
        cancelled = true
        codeAnswer?.resume(returning: false)
        codeAnswer = nil
    }

    /// The default `keep`: the account's name from `.com` (a read token minted with the new credential), then the
    /// profile switches to it, the UMK goes into its slot on an admin phone, and the credential and the chain are kept.
    static func keepOnThisPhone(_ joined: EnrolJoinV3.Joined, _ pending: PhoneCredentialStore.Pending, client: AuthStateClient) async throws -> String {
        let session = try CredentialSession(chain: joined.chain, now: QrPipeV3.nowMs())
        _ = try await session.readToken(client: client, signer: { pending.signer }, now: QrPipeV3.nowMs)
        guard let account = session.chain.username, !account.isEmpty else { throw CredentialSessionError("auth-state-unknown") }
        Keystore.setActiveProfile(account)
        let reason = String(localized: "Join \(account) on this device")
        if let umk = joined.secrets["umk"] {
            try await Keystore.installUMK(SymmetricKey(data: umk), reason: reason)
        }
        try await PhoneCredentialStore.shared.save(pending, accountId: joined.accountId, reason: reason)
        try PhoneCredentialStore.shared.saveChain(session.chain)
        return account
    }

    /// The name typed at join, sealed under the directory key this phone was delivered (`com.device-label`), when it
    /// holds `use:directory`. Best effort: Trusted devices falls back to the device kind.
    static func writeOwnLabel(_ joined: EnrolJoinV3.Joined, _ pending: PhoneCredentialStore.Pending, name: String, client: AuthStateClient) async {
        guard !name.isEmpty, joined.permissions.contains("use:directory"),
              let held = try? SubRoots.held(joined.secrets), held[SubRoots.directoryKey] != nil,
              let session = try? CredentialSession(chain: joined.chain, now: QrPipeV3.nowMs()) else { return }
        let dir = CredentialDirectory(session: session, client: client, signer: { pending.signer },
                                      subRoot: { try SubRoots.require(held, $0) }, now: QrPipeV3.nowMs)
        try? await dir.writeOwnDeviceLabel(name)
    }
}
