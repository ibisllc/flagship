import Foundation
import CryptoKit
import FlagshipAPI

/// Drives the phone's half of the boot-secret RELAY handshake
/// (docs/security-phone-as-unlock-endpoint.md):
///
///   1. fetchPending — builds an IRK-signed `DeviceEndpointClaim`
///      mailbox-auth credential, POSTs `/api/secret-requests`, and
///      RE-VERIFIES every returned request's signature under the key it names,
///      then weighs that key against this device's pin (docs/first-contact.md):
///      the pinned key, first sight (no pin yet: the server code is computed
///      here from that key, and the enrollment proof must verify when this
///      device made the recipe), or refused (a different key than the pin, or
///      a recipe proof that fails). `.com` is not a trust anchor: its
///      directory only filters to servers of the account.
///   2. confirm — for the verified request the user taps "yes, this is my
///      box" (the device-info backstop). By purpose:
///        - unlock-key:  take the disk key from `diskKeyProvider` (never `.com`'s
///                       backup), re-seal it for the box (nonce/purpose-bound),
///                       POST it.
///        - entitlement: sign a root-only `RootEntitlement` under the ADMIN
///                       master root (Slice D; owner-IRK when no admin root is
///                       held), serialize it as the daemon's EntitlementBundle
///                       carrier, hex, POST it.
///
/// The crypto lives in the `Flagship` target; this coordinator only
/// orchestrates + decides. All freshness windows mirror the Worker's
/// ±5-min mailbox-auth window.
@MainActor
public final class SecretRequestCoordinator {

    public enum CoordinatorError: Error, LocalizedError, Equatable {
        case noSealedLuksKey
        case luksUnsealFailed
        case directoryMissingServer(String)
        case purposeUnsupported(String)
        case noPendingRequest(String)
        /// The request names a key other than the one this device pinned.
        case keyChanged(String)
        /// This device made the recipe and the box's enrollment proof is missing or wrong.
        case notFromRecipe(String)
        /// A server not pinned yet was approved where its code was not on screen.
        case codeNotShown(String)
        /// A start-up unlock is answered with this phone's own credential, not by this coordinator (Q01 P19).
        case unlockUsesCredential

        public var errorDescription: String? {
            switch self {
            case .noSealedLuksKey:
                return String(localized: "No sealed disk key is on file for this box yet.")
            case .luksUnsealFailed:
                return String(localized: "Couldn't unseal the disk key with this phone's keys.")
            case .directoryMissingServer(let d):
                return String(localized: "This box (\(d)) isn't registered to your account.")
            case .purposeUnsupported(let p):
                return String(localized: "Unsupported secret request type: \(p).")
            case .noPendingRequest:
                return String(localized: "Your box stopped waiting. Power-cycle it (unplug, plug back in) and it'll ask again.")
            case .keyChanged:
                return FirstContact.keyChangedText
            case .notFromRecipe:
                return FirstContact.notFromRecipeText
            case .codeNotShown:
                return String(localized: "Check this server's code before you approve it. Open Server approvals in Activity.")
            case .unlockUsesCredential:
                return String(localized: "Approve this start-up from the server's page. It uses this phone's own key.")
            }
        }
    }

    /// A request whose signature verified under the key it names, weighed
    /// against this device's pin. Refused ones (`trust.isRefused`) are kept so
    /// the approvals list can say why; they can never be approved.
    public struct VerifiedRequest: Equatable, Sendable, Identifiable {
        public let pending: PendingSecretRequest
        /// The server's STK the request is under (64 lowercase hex): the key it names, or the STK
        /// that vouched for the boot key it was signed with.
        public let stkPubHex: String
        public let trust: FirstContactTrust
        /// Studio reported this exact key from the server's console, under the key this device gave it.
        public let studioConfirmed: Bool
        /// The key a disk-key reply or lease is sealed to: the STK, or (an
        /// unlock request from a box whose disk is still shut) the boot key
        /// the STK vouched for. nil means the STK.
        public var recipientPubHex: String? = nil
        /// A start-up unlock on v3 (Q01 P19): answered by `BootUnlockV3Flow` with this phone's credential, not by this coordinator.
        public var unlockV3: BootUnlockV3Flow.Pending? = nil
        public init(pending: PendingSecretRequest, stkPubHex: String, trust: FirstContactTrust = .pinned,
                    studioConfirmed: Bool = false, recipientPubHex: String? = nil) {
            self.pending = pending
            self.stkPubHex = stkPubHex.lowercased()
            self.trust = trust
            self.studioConfirmed = studioConfirmed
            self.recipientPubHex = recipientPubHex?.lowercased()
        }
        /// The card for a start-up request that verified on unlock v3: the account's own chain vouches for its STK.
        public init(unlockV3 p: BootUnlockV3Flow.Pending) {
            self.init(pending: PendingSecretRequest(
                serverDomain: p.serverDomain, requestNonceHex: p.request.nonce, stkPub: p.stkEd, purpose: SecretPurpose.unlockKey.rawValue,
                issuedAt: p.request.issuedAt, requestSignature: p.request.sig, deviceInfo: nil, postedAt: p.request.issuedAt,
                expiresAt: p.request.expiresAt), stkPubHex: p.stkEd, trust: .pinned)
            self.unlockV3 = p
        }
        public var id: String { pending.id }
        /// The six-digit code for a first sight, computed here from the request's key.
        public var serverCode: String? {
            if case .firstSight(let code, _) = trust { return code }
            return nil
        }
        public var serverDomain: String { pending.serverDomain }
        public var purpose: SecretPurpose? { SecretPurpose(rawValue: pending.purpose) }
        public var deviceInfo: DeviceInfoHint? { pending.deviceInfo }
    }

    private let mailbox: SecretMailboxClient
    private let username: String
    /// Resolves the user IRK private key (biometric-gated). Injectable so
    /// tests don't touch the Keychain / Secure Enclave.
    private let irkProvider: () async throws -> Curve25519.Signing.PrivateKey
    /// Slice D — resolves the ADMIN MASTER ROOT signing key when this device
    /// holds one, else nil. The RootEntitlement this coordinator mints is an
    /// administrative "authorize this box to serve" order: a reburned
    /// admin-pinned box REJECTS an IRK-signed RootEntitlement at HELLO
    /// (`entitlementRelay` gates it under `requireMasterAdmin`), so on an
    /// admin-root account it MUST be signed under the admin root. nil ⇒ legacy /
    /// pre-wipe (no admin root pinned) ⇒ fall back to the owner IRK, which those
    /// boxes still accept. Injectable; defaults to "no admin root" so every
    /// existing call site + test signs under the IRK, byte-for-byte unchanged.
    /// In the memoized boot ceremony this resolves from the SAME
    /// single-biometric key cache as `irkProvider`, so authorizing a box costs
    /// no extra Face ID. Only the entitlement mint uses it; every boot/mailbox
    /// AUTH envelope stays IRK.
    private let orderKeyProvider: () async throws -> Curve25519.Signing.PrivateKey?
    private let now: () -> Int64
    private let nonceGen: () -> Data
    /// The box keys this device pinned: the only trust anchor for a server's key.
    private let serverKeys: ServerKeyPins
    /// The enrollment secrets this device keeps for servers it created.
    private let firstContactSecrets: FirstContactSecretStore
    private let studioSeen: StudioSeenStore
    /// Where the app-name grant signed at a first blessing is kept until the server takes it.
    private let wildcardGrants: ServerWildcardGrantKeeper
    /// The box keys this device pinned; a reply is never sealed to another.
    private let pins: BoxKeyPins

    public init(
        mailbox: SecretMailboxClient,
        username: String,
        irkProvider: @escaping () async throws -> Curve25519.Signing.PrivateKey,
        orderKeyProvider: @escaping () async throws -> Curve25519.Signing.PrivateKey? = { nil },
        now: @escaping () -> Int64 = { Int64(Date().timeIntervalSince1970 * 1000) },
        nonceGen: @escaping () -> Data = { SecretRequestCoordinator.randomNonce() },
        serverKeys: ServerKeyPins = ServerKeyPins(),
        firstContactSecrets: FirstContactSecretStore = KeychainFirstContactSecrets(),
        studioSeen: StudioSeenStore = .shared,
        wildcardGrants: ServerWildcardGrantKeeper = .shared,
        pins: BoxKeyPins? = nil
    ) {
        // One pin store: the PQ pins are a view of `serverKeys`.
        let boxPins = pins ?? BoxKeyPins(serverKeys: serverKeys)
        self.pins = boxPins
        self.serverKeys = boxPins.serverKeys
        self.firstContactSecrets = firstContactSecrets
        self.studioSeen = studioSeen
        self.wildcardGrants = wildcardGrants
        self.mailbox = mailbox
        self.username = username
        self.irkProvider = irkProvider
        self.orderKeyProvider = orderKeyProvider
        self.now = now
        self.nonceGen = nonceGen
    }

    public nonisolated static func randomNonce() -> Data {
        var b = Data(count: 32)
        _ = b.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, 32, $0.baseAddress!) }
        return b
    }

    // MARK: - 1. Fetch + re-verify

    /// Build the mailbox auth, fetch the account's pending requests, keep
    /// those signed by the key they name for a server of the account, and
    /// weigh each key against this device's pin. A request that fails its
    /// signature is SILENTLY dropped; a refused one is returned marked so.
    public func fetchVerifiedRequests() async throws -> [VerifiedRequest] {
        let irk = try await irkProvider()
        let auth = try buildMailboxAuth(irk: irk)
        let pendingResp = try await mailbox.fetchPendingRequests(auth: auth)
        let directory = try await mailbox.fetchPods(username: username)

        var verified: [VerifiedRequest] = []
        for pending in pendingResp.requests {
            // Only a server of this account. Its listed key is never what gets approved: before a
            // pin it is only the STK a boot key's binding is checked under.
            guard let listedHex = directory.identityPubKey(forServerDomain: pending.serverDomain)?.lowercased(),
                  let echoData = HexUtil.decode(pending.stkPub), echoData.count == 32,
                  let echoKey = try? Curve25519.Signing.PublicKey(rawRepresentation: echoData),
                  let purpose = SecretPurpose(rawValue: pending.purpose),
                  let nonce = HexUtil.decode(pending.requestNonceHex),
                  let sig = HexUtil.decode(pending.requestSignature)
            else { continue }
            // The request names the server's own STK, or (a disk unlock from a box whose disk is
            // still shut) is signed by the boot key that STK vouches for: the pinned STK, or before
            // a pin the listed one, which is the key the reply would go to then anyway. A pinned
            // server whose ML-DSA key changed vouches for no boot key, so its request is refused.
            let echo = HexUtil.encode(echoData)
            let pin = serverKeys.pinnedStkHex(pending.serverDomain)
            let anchor = pin ?? listedHex
            var stkHex = echo
            var recipient: String?
            if echo != anchor {
                var boot: String?
                if pin != nil {
                    if purpose == .unlockKey {
                        boot = await BootKey.forServer(username: username, serverDomain: pending.serverDomain,
                                                       mailbox: mailbox, pins: pins)
                    }
                } else {
                    let wire = try? await mailbox.fetchBootKeyBinding(serverDomain: pending.serverDomain)
                    if purpose == .unlockKey {
                        boot = wire.flatMap { BootKey.verified($0, serverDomain: pending.serverDomain, stkPubHex: anchor) }
                    }
                    // A key the box published as its boot key is never shown or pinned as its STK.
                    if boot != echo, wire?.binding.bootPubHex.lowercased() == echo { continue }
                }
                if let boot, boot == echo {
                    stkHex = anchor
                    recipient = boot
                }
            }
            let request = SecretRequest(
                serverDomain: pending.serverDomain,
                stkPub: echoData,
                purpose: purpose,
                nonce: nonce,
                issuedAt: pending.issuedAt
            )
            // RE-VERIFY the box's request under the key it names; the pin decides from there. A first
            // sight never pins a key that could sign anything (test-vectors/ed25519-low-order).
            guard Ed25519Keys.isAcceptableHex(stkHex),
                  SecretRequest.verify(request, signature: sig, stkPub: echoKey) else { continue }
            let v = VerifiedRequest(
                pending: pending,
                stkPubHex: stkHex,
                trust: trust(for: pending, stkPubHex: stkHex, purpose: purpose),
                studioConfirmed: studioSeen.confirmed(serverDomain: pending.serverDomain, stkPubHex: stkHex),
                recipientPubHex: recipient
            )
            verified.append(v)
        }
        return verified
    }

    private func trust(for pending: PendingSecretRequest, stkPubHex: String, purpose: SecretPurpose) -> FirstContactTrust {
        FirstContact.assess(
            serverDomain: pending.serverDomain,
            stkPubHex: stkPubHex,
            purpose: purpose,
            enrollmentProof: pending.deviceInfo?.enrollmentProof,
            pins: serverKeys,
            secrets: firstContactSecrets
        )
    }

    // MARK: - 2. Confirm (one tap = the human backstop)

    /// The user has confirmed "yes, this is my box": answers a serve authorization (entitlement): mints the admin-root
    /// RootEntitlement carrier and posts it. A start-up unlock is answered with this phone's own credential
    /// (`BootUnlockV3Flow`, Q01 P19), never here: the old IRK-signed disk-key reply and auto-unlock lease are gone.
    public func confirmAndRespond(_ verified: VerifiedRequest) async throws {
        guard let purpose = verified.purpose else {
            throw CoordinatorError.purposeUnsupported(verified.pending.purpose)
        }
        guard purpose == .entitlement else { throw CoordinatorError.unlockUsesCredential }
        guard let stkPubData = HexUtil.decode(verified.stkPubHex), stkPubData.count == 32,
              let nonce = HexUtil.decode(verified.pending.requestNonceHex)
        else {
            throw CoordinatorError.directoryMissingServer(verified.serverDomain)
        }
        // Weigh the key again now: a pin made since the list loaded counts.
        let standing = trust(for: verified.pending, stkPubHex: verified.stkPubHex, purpose: purpose)
        let pinsNow: Bool
        switch standing {
        case .keyChanged: throw CoordinatorError.keyChanged(verified.serverDomain)
        case .notFromRecipe: throw CoordinatorError.notFromRecipe(verified.serverDomain)
        case .pinned: pinsNow = false
        case .firstSight(_, let pinsOnApprove): pinsNow = pinsOnApprove
        }
        // Before any prompt: a pinned server's key must still be the pin.
        if standing == .pinned {
            try pins.require(username: username, serverDomain: verified.serverDomain, reportedHex: verified.stkPubHex)
        }
        let request = SecretRequest(
            serverDomain: verified.serverDomain,
            stkPub: stkPubData,
            purpose: purpose,
            nonce: nonce,
            issuedAt: verified.pending.issuedAt
        )
        let irk = try await irkProvider()
        // First blessing: pin the key, then everything below is sealed to the pin.
        if pinsNow {
            guard serverKeys.pin(stkPubData, for: verified.serverDomain) else {
                throw CoordinatorError.keyChanged(verified.serverDomain)
            }
            firstContactSecrets.delete(for: verified.serverDomain)
            studioSeen.forget(verified.serverDomain)
        }
        // The RootEntitlement is an admin "authorize this box" order: it signs under the admin master root when this
        // device holds one (resolved from the same memoized ceremony cache as the IRK), else the IRK.
        let orderKey = try await orderKeyProvider()
        let sealedHex = try buildEntitlementReply(request: request, irk: irk, orderKey: orderKey)
        let body = SecretResponseBody(
            serverDomain: request.serverDomain,
            requestNonceHex: HexUtil.encode(nonce),
            purpose: purpose.rawValue,
            sealed: sealedHex,
            issuedAt: now()
        )
        // The reply goes to the dedicated boot worker (where the box polls), authed with the owner-IRK header.
        let respAuth = try BootAuth.ownerHeader(
            serverDomain: request.serverDomain,
            method: "POST",
            path: "/api/boot/response",
            irk: irk,
            now: now(),
            nonce: nonceGen()
        )
        try await mailbox.postResponse(response: body, bootAuth: respAuth)
        // The app-name grant, signed in the same biometric session over the PINNED key with the sensitive-order key
        // (admin root where pinned, else the IRK), kept until the server takes it. Best-effort.
        if pinsNow {
            try? wildcardGrants.sign(username: username, serverDomain: verified.serverDomain,
                                     pinnedStk: stkPubData, key: orderKey ?? irk, issuedAt: now())
            let domain = verified.serverDomain, grants = wildcardGrants, pins = serverKeys
            Task { await grants.deliverKept(domain, pins: pins) }
        }
    }

    /// One-tap approval for the directory-driven ENTITLEMENT card — the Box
    /// Request Inbox's serve-authorization lane (docs/box-request-inbox.md). The
    /// box's pending `entitlement` request is detected by the pod's cheap
    /// `awaitingEntitlement` flag (no biometric); this fetches + re-verifies the
    /// live request and responds (mint the admin-root RootEntitlement carrier,
    /// owner-IRK when no admin root), all under ONE biometric — the admin root
    /// resolves from the same memoized ceremony key cache as the IRK, so no
    /// second Face ID. Throws
    /// `.noPendingRequest` if the box gave up between the refresh and the tap.
    public func approvePendingEntitlement(serverDomain: String, expectedStkPubHex: String? = nil) async throws {
        let verified = try await fetchVerifiedRequests()
        let mine = verified
            .filter { $0.serverDomain.lowercased() == serverDomain.lowercased() && $0.purpose == .entitlement }
            .sorted { $0.pending.postedAt > $1.pending.postedAt }
        guard let live = mine.first(where: { now() <= $0.pending.expiresAt }) else {
            throw CoordinatorError.noPendingRequest(serverDomain)
        }
        try Self.requireShownKey(live, expectedStkPubHex: expectedStkPubHex)
        try await confirmAndRespond(live)
    }

    /// The server card shows the code of the key it expects before Approve; a
    /// request naming any other key is not the server the owner looked at.
    static func requireShownKey(_ live: VerifiedRequest, expectedStkPubHex: String?) throws {
        if live.trust == .keyChanged { throw CoordinatorError.keyChanged(live.serverDomain) }
        if live.trust == .notFromRecipe { throw CoordinatorError.notFromRecipe(live.serverDomain) }
        guard live.trust != .pinned else { return }
        // A first sight is approved only after its code was on screen.
        guard let expected = expectedStkPubHex?.lowercased(), !expected.isEmpty else {
            throw CoordinatorError.codeNotShown(live.serverDomain)
        }
        if expected != live.stkPubHex { throw CoordinatorError.keyChanged(live.serverDomain) }
    }

    /// Kill switch — revoke a server's auto-unlock lease. The box can no
    /// longer self-unlock and falls back to phone-gated approval (a downgrade,
    /// not a brick). `leaseId` is the one returned by confirmAndRespond at
    /// deposit (stored per-server by the caller).
    public func revokeAutoUnlockLease(serverDomain: String, leaseId: String) async throws {
        let irk = try await irkProvider()
        let issuedAt = now()
        // The boot worker's DELETE is authorized by the owner-IRK
        // Flagship-Boot-v1 gate (no separate body signature). The signed
        // path includes the domain + leaseId, so it can't replay elsewhere.
        let auth = try BootAuth.ownerHeader(
            serverDomain: serverDomain,
            method: "DELETE",
            path: "/api/boot/lease/\(serverDomain)/\(leaseId)",
            irk: irk,
            now: issuedAt,
            nonce: nonceGen()
        )
        try await mailbox.revokeBoxSealedLease(
            request: LeaseRevokeWire(serverDomain: serverDomain, leaseId: leaseId, issuedAt: issuedAt),
            bootAuth: auth
        )
    }

    // MARK: - entitlement

    /// Sign a root-only RootEntitlement binding (username, podPubKey =
    /// box STK, podCanonical = serverDomain) and serialize it as the
    /// daemon's EntitlementBundle on-disk carrier, hex-encoded.
    ///
    /// Slice D — the RootEntitlement is an ADMIN "authorize this box to serve"
    /// order, so it signs under the admin master root (`orderKey`) when this
    /// device holds one, else the owner IRK (legacy / pre-wipe boxes still
    /// accept the IRK; a reburned admin-pinned box requires the admin root).
    /// Canonical bytes are IDENTICAL either way — only the signing key changes.
    private func buildEntitlementReply(
        request: SecretRequest,
        irk: Curve25519.Signing.PrivateKey,
        orderKey: Curve25519.Signing.PrivateKey?
    ) throws -> String {
        let cert = RootEntitlement(
            username: username,
            podPubKey: request.stkPub,
            podCanonical: request.serverDomain,
            issuedAt: now()
        )
        let sig = try cert.sign(with: orderKey ?? irk)
        let carrier = EntitlementBundleCarrier.serialize(rootEntitlement: cert, rootEntitlementSig: sig)
        return HexUtil.encode(carrier)
    }

    // MARK: - mailbox auth

    private func buildMailboxAuth(irk: Curve25519.Signing.PrivateKey) throws -> MailboxAuthEnvelope {
        let issuedAt = now()
        let claim = DeviceEndpointClaim(
            username: username,
            // There is no hosted endpoint; "device" is a constant label
            // (the Worker only checks phoneIrkPub == account IRK).
            endpointLabel: "device",
            phoneIrkPub: irk.publicKey.rawRepresentation,
            issuedAt: issuedAt,
            // Short-lived — the claim only needs to live for one fetch/post.
            expiresAt: issuedAt + 120_000,
            nonce: nonceGen()
        )
        let sig = try claim.sign(with: irk)
        return MailboxAuthEnvelope(
            auth: .init(
                username: claim.username,
                endpointLabel: claim.endpointLabel,
                phoneIrkPub: HexUtil.encode(claim.phoneIrkPub),
                issuedAt: claim.issuedAt,
                expiresAt: claim.expiresAt,
                nonce: HexUtil.encode(claim.nonce)
            ),
            authSignature: HexUtil.encode(sig)
        )
    }
}
