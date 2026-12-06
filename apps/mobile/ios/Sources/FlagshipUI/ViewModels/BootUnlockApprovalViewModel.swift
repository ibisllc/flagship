import Foundation
import Observation
import Flagship
import FlagshipAPI
import FlagshipCore

/// The narrow capability `BootUnlockApprovalViewModel` needs from the
/// boot-secret relay. Production backs this with `SecretRequestCoordinator`
/// (built from the environment exactly as `SecretRequestsContainer` does);
/// tests back it with a fake so the VM drives without network or biometric.
@MainActor
public protocol ApprovalSource {
    /// The freshest verified, non-expired unlock-key requests for the account,
    /// re-verified against the directory STK. Still used by the account-wide
    /// approvals LIST (`SecretRequestsContainer`), which is user-initiated.
    /// Biometric (IRK) fires inside here, so it must NOT run on a timer.
    func verifiedRequests() async throws -> [SecretRequestCoordinator.VerifiedRequest]
    /// Approve one already-fetched request. (Used by the full approvals list.)
    func approve(_ request: SecretRequestCoordinator.VerifiedRequest) async throws
    /// One-tap approval for the directory-driven server card: fetch+verify the
    /// live unlock request for `serverDomain` and respond. No separate "check"
    /// step: the directory's `awaitingUnlock` flag already told the UI a request
    /// is pending. Throws when the box gave up between the directory refresh
    /// and the tap.
    func approvePendingUnlock(serverDomain: String, expectedStkPubHex: String?) async throws
    /// One-tap approval for the directory-driven ENTITLEMENT card (serve-auth) —
    /// fetch+verify the live `entitlement` request for `serverDomain` and respond
    /// under a single biometric. Satisfied directly by the coordinator's method.
    func approvePendingEntitlement(serverDomain: String, expectedStkPubHex: String?) async throws
}

/// The serve authorization (entitlement) is still answered by `SecretRequestCoordinator`; a start-up unlock is not
/// (Q01 P19): it is answered with the phone's own credential (`UnlockV3ApprovalSource`).
extension SecretRequestCoordinator: ApprovalSource {
    public func verifiedRequests() async throws -> [SecretRequestCoordinator.VerifiedRequest] {
        try await fetchVerifiedRequests()
    }
    public func approve(_ request: SecretRequestCoordinator.VerifiedRequest) async throws {
        try await confirmAndRespond(request)
    }
    public func approvePendingUnlock(serverDomain: String, expectedStkPubHex: String?) async throws {
        throw CoordinatorError.unlockUsesCredential
    }
}

/// The approval source of this phone's own credential (Q01 P19): a start-up unlock is answered on unlock v3 (`flow`);
/// the serve authorization (entitlement) request stays with `entitlement` until it moves onto a command.
@MainActor
public final class UnlockV3ApprovalSource: ApprovalSource {
    private let flow: BootUnlockV3Flow
    private let entitlement: any ApprovalSource

    public init(flow: BootUnlockV3Flow, entitlement: any ApprovalSource) {
        self.flow = flow
        self.entitlement = entitlement
    }

    /// The source for this phone: its own credential answers start-up unlocks. The mock gym and a phone with no
    /// credential (a demo account) keep the coordinator alone.
    public static func forPhone(entitlement: SecretRequestCoordinator, mailbox: any SecretMailboxClient) -> any ApprovalSource {
        #if DEBUG
        if GymLaunch.usesMocks { return entitlement }
        #endif
        guard PhoneCredentialStore.shared.current() != nil else { return entitlement }
        return UnlockV3ApprovalSource(flow: .phone(mailbox: mailbox), entitlement: entitlement)
    }

    /// Whether this phone answers start-up unlocks with its own credential (so the old first-contact code is not shown).
    public static var phoneUsesCredential: Bool {
        #if DEBUG
        if GymLaunch.usesMocks { return false }
        #endif
        return PhoneCredentialStore.shared.current() != nil
    }

    public func verifiedRequests() async throws -> [SecretRequestCoordinator.VerifiedRequest] {
        // Opening the list also keeps the unattended-start leases of `lease` servers deposited (O-11), quietly.
        _ = try? await flow.tickLeaseDeposits()
        let unlock = ((try? await flow.pendingRequests()) ?? []).map(SecretRequestCoordinator.VerifiedRequest.init(unlockV3:))
        let rest = ((try? await entitlement.verifiedRequests()) ?? []).filter { $0.purpose != .unlockKey }
        return unlock + rest
    }

    public func approve(_ request: SecretRequestCoordinator.VerifiedRequest) async throws {
        if let pending = request.unlockV3 {
            try await flow.respond(pending)
        } else {
            try await entitlement.approve(request)
        }
    }

    public func approvePendingUnlock(serverDomain: String, expectedStkPubHex: String?) async throws {
        try await flow.respond(serverDomain: serverDomain)
    }

    public func approvePendingEntitlement(serverDomain: String, expectedStkPubHex: String?) async throws {
        try await entitlement.approvePendingEntitlement(serverDomain: serverDomain, expectedStkPubHex: expectedStkPubHex)
    }
}

/// Backs the per-server boot-unlock approval card. DIRECTORY-DRIVEN: the box's
/// pending request is detected by the pod's cheap `awaitingUnlock` flag (from
/// the unauthenticated `/pods` directory — NO biometric), so the card surfaces
/// the Approve/Deny prompt the instant the directory says the box is waiting,
/// with no "check for unlock request" tap and no Face ID just to look. Face ID
/// fires ONCE, only when the owner taps Approve (the whole ceremony — mailbox
/// fetch, unseal, response, lease — runs under a single biometric).
@MainActor
@Observable
public final class BootUnlockApprovalViewModel {
    public enum State: Equatable {
        /// The directory doesn't show this box waiting — render nothing.
        case idle
        /// The directory says the box is waiting; show Approve/Deny. No
        /// biometric has fired (or will, until the owner taps Approve).
        case requestPending
        /// Approval crypto + POST in flight (the one Face ID happened here).
        case approving
        /// Approval delivered; the box should come online shortly.
        case approved
        /// The approve failed (incl. the box already gave up). Retry re-arms.
        case failed(String)
        /// `.com` lists a box key other than the one this device pinned:
        /// nothing was sent. The owner may trust the new key (a reinstall).
        case keyChanged(BoxKeyChangedError)
    }

    public private(set) var state: State = .idle

    /// What the card shows about the server's key above Approve (docs/first-contact.md).
    public enum KeyNote: Equatable, Sendable {
        /// The key the card expects is pinned: nothing to show.
        case none
        /// No pin yet: the code computed here from the key the server is listed with.
        case code(String)
        /// Studio read that same key on the server's console.
        case confirmedByStudio
        /// The server is listed with a key other than the pinned one: refused.
        case keyChanged
    }
    public private(set) var keyNote: KeyNote
    private var expectedStkPubHex: String?
    private let serverKeys: ServerKeyPins
    private let studioSeen: StudioSeenStore

    static func note(serverDomain: String, listed: String?, serverKeys: ServerKeyPins,
                     studioSeen: StudioSeenStore) -> (KeyNote, String?) {
        let hex = listed?.lowercased() ?? ""
        guard let stk = HexUtil.decode(hex), stk.count == 32, let code = Enrollment.serverCode(stkPubHex: hex) else {
            return (.none, nil)
        }
        switch serverKeys.check(stk, for: serverDomain) {
        case .matches: return (.none, hex)
        case .changed: return (.keyChanged, hex)
        case .unpinned:
            return (studioSeen.confirmed(serverDomain: serverDomain, stkPubHex: hex) ? .confirmedByStudio : .code(code), hex)
        }
    }

    /// The directory listed the server under a (new) key: show its code, or refuse a changed one.
    public func setListedStk(_ listed: String?) {
        guard state != .approving else { return }
        (keyNote, expectedStkPubHex) = Self.note(serverDomain: serverDomain, listed: listed,
                                                 serverKeys: serverKeys, studioSeen: studioSeen)
    }

    private let serverDomain: String
    /// Which inbox request this card approves: `.unlockKey` (release the disk
    /// key) or `.entitlement` (authorize the box to serve). The detection flag
    /// and the approve dispatch both key off this, so ONE card type serves both
    /// lanes of the Box Request Inbox.
    private let purpose: SecretPurpose
    private let makeCoordinator: () -> ApprovalSource?
    /// Latches when the owner taps Deny, so the card doesn't immediately
    /// reappear while the directory flag is still set this session.
    private var denied = false
    /// Forgets the pin after the owner confirms with Face ID, so the server's next request goes
    /// through first contact again with its code above Approve. Injectable for tests.
    private let confirmNewKey: (BoxKeyChangedError) async throws -> Void

    public static let liveConfirmNewKey: (BoxKeyChangedError) async throws -> Void = { e in
        _ = try await Keystore.deriveIRK(reason: String(localized: "Trust the new key of \(e.serverDomain)"))
        BoxKeyPins.shared.forget(username: e.username, serverDomain: e.serverDomain)
    }

    public init(
        serverDomain: String,
        purpose: SecretPurpose = .unlockKey,
        makeCoordinator: @escaping () -> ApprovalSource?,
        initialAwaiting: Bool = false,
        listedStkPubHex: String? = nil,
        serverKeys: ServerKeyPins = ServerKeyPins(),
        studioSeen: StudioSeenStore = .shared,
        confirmNewKey: @escaping (BoxKeyChangedError) async throws -> Void = BootUnlockApprovalViewModel.liveConfirmNewKey
    ) {
        (keyNote, expectedStkPubHex) = Self.note(serverDomain: serverDomain, listed: listedStkPubHex,
                                                  serverKeys: serverKeys, studioSeen: studioSeen)
        self.serverKeys = serverKeys
        self.studioSeen = studioSeen
        self.confirmNewKey = confirmNewKey
        self.serverDomain = serverDomain
        self.purpose = purpose
        self.makeCoordinator = makeCoordinator
        // Seed the state from the directory flag so the FIRST body render is
        // already the request card (a non-empty view) when the box is waiting —
        // instead of an `EmptyView` (.idle) that depends on `.onAppear` firing to
        // flip it (a zero-size view's onAppear can silently no-op inside a
        // ScrollView; that left the Approve card permanently blank for a box that
        // was already waiting when the screen opened — the live office.harry2 bug).
        if initialAwaiting { self.state = .requestPending }
    }

    /// Directory-driven surfacing — NO biometric, NO network. The card calls
    /// this with the pod's `awaitingUnlock` flag on appear and whenever it
    /// changes. `true` arms the Approve/Deny prompt; `false` (box unlocked or
    /// gave up) clears it. Never disturbs an in-flight or terminal approve.
    public func setAwaitingUnlock(_ awaiting: Bool) {
        switch state {
        case .approving, .approved:
            return
        case .failed, .keyChanged:
            // Keep a failure visible until the user acts; but if the box is no
            // longer waiting, the failure is moot — clear it.
            if !awaiting { state = .idle; denied = false }
            return
        case .idle, .requestPending:
            break
        }
        if awaiting {
            state = denied ? .idle : .requestPending
        } else {
            denied = false
            state = .idle
        }
    }

    /// Owner tapped Approve. ONE biometric ceremony: fetch+verify the live
    /// request, read this credential's wrap, respond, and (lease mode) deposit the lease.
    public func approve() async {
        if keyNote == .keyChanged {
            state = .failed(FirstContact.keyChangedText)
            return
        }
        guard let coord = makeCoordinator() else {
            state = .failed(String(localized: "Sign in to approve this server."))
            return
        }
        state = .approving
        do {
            switch purpose {
            case .unlockKey:
                try await coord.approvePendingUnlock(serverDomain: serverDomain, expectedStkPubHex: expectedStkPubHex)
            case .entitlement:
                try await coord.approvePendingEntitlement(serverDomain: serverDomain, expectedStkPubHex: expectedStkPubHex)
            }
            state = .approved
        } catch {
            // `.com` answers 409 when the request was already answered (a second
            // tap, another device): the approval stands, so there is no error to show.
            if SecretRequestsModel.isAlreadyAnswered(error) { state = .approved; return }
            if let changed = error as? BoxKeyChangedError { state = .keyChanged(changed); return }
            state = .failed(HumanError.humanize(error))
        }
    }

    /// Owner tapped Deny — hide the prompt for this session without contacting
    /// the box (it simply times out on its own and power-cycles to re-ask).
    public func deny() {
        denied = true
        state = .idle
    }

    /// The owner says the key change is theirs (a reinstall, a replacement):
    /// forget the pin after Face ID, then back to the pending prompt, now showing the code.
    public func trustNewKey() async {
        guard case .keyChanged(let changed) = state else { return }
        do {
            try await confirmNewKey(changed)
            denied = false
            setListedStk(expectedStkPubHex)
            state = .requestPending
        } catch {
            state = .failed(HumanError.humanize(error))
        }
    }

    /// Re-arm after a failure (the card's Retry) — back to the pending prompt.
    public func retry() {
        denied = false
        state = .requestPending
    }

    /// No background work to tear down anymore (detection is directory-driven),
    /// but the card still calls this on disappear.
    public func stop() {}
}
