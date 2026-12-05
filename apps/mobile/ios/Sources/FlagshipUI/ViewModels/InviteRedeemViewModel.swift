import Foundation
import Observation
import CryptoKit
import Flagship
import FlagshipAPI
import FlagshipCore

/// Friend-side redeem orchestrator (docs/service-access-gating.md, "## v2 hardening").
///
/// The owner shares `https://<server>/invite#<secret>&a=<authorAID>[&i=…]&s=<serviceRef>`.
/// The friend opens it (deep-link → InviteRedeem screen); this VM:
///   1. derives the friend's id for THAT app on the box's account
///      (`deriveAppAccountId(UMK, accountZone, serviceRef)`: the zone of the box
///      it redeems on, never the link; the link's `s=`): nothing it presents is
///      shared between apps or between two accounts hosting one app id, and it
///      is the same whoever invited them — never the global AID.
///      A link without `s=` (made before per-app ids) is refused.
///   2. signs the redeem over { secretHash, visitorAID, redeemedAt } and POSTs
///      the raw secret to the BOX's redeem endpoint,
///   3a. AUTO-approve → the box binds the id + confirms — the friend now has
///       access (and gets a `Flagship-App-Session` cookie),
///   3b. MANUAL-approve → the box returns {pending}; the VM signs an
///       `AcceptServiceInvite` (with the SAME id + the link's inviteId)
///       and surfaces a REPLY link/QR the friend sends back through the same
///       private channel for the AUTHOR to finalize.
@Observable
@MainActor
public final class InviteRedeemViewModel {

    public enum Phase: Equatable, Sendable {
        case idle
        case redeeming
        case done(serviceRef: String, firstBind: Bool)
        /// MANUAL-approve: the friend must send `replyLink` back to the author,
        /// who finalizes the bind. The reply embeds the friend's contact-AID
        /// acceptance signature.
        case pendingApproval(serviceRef: String, replyLink: String)
        case failed(String)
    }

    public private(set) var phase: Phase = .idle

    private let client: any ServiceAccessClient
    private let serverDomain: String
    private let secretHex: String
    /// Author's stable AID from the link (hex). Drives the per-author contact AID.
    /// nil for a v1 bare link ⇒ fall back to the global AID.
    private let authorAidHex: String?
    /// The inviteId from the link — REQUIRED to sign a manual-approve acceptance.
    private let inviteId: String?
    /// The app the invite is for (the link's `s=`): selects the friend's id.
    private let serviceRef: String?
    /// The friend's id for an app on the box's account (one biometric).
    private let redeemAid: @MainActor (_ accountZone: String, _ serviceRef: String, _ reason: String) async throws -> Curve25519.Signing.PrivateKey
    /// The data apex the box name must sit under (its account zone scopes the id).
    private let dataApex: String
    /// Where the box is remembered so a later knock on it can sign with the
    /// friend's id for the knock's app (KnockAuthorizeViewModel).
    private let owners: any InviteOwnerStoring
    private let now: () -> Int64

    public init(
        client: any ServiceAccessClient,
        serverDomain: String,
        secretHex: String,
        authorAidHex: String? = nil,
        inviteId: String? = nil,
        serviceRef: String? = nil,
        redeemAid: (@MainActor (_ accountZone: String, _ serviceRef: String, _ reason: String) async throws -> Curve25519.Signing.PrivateKey)? = nil,
        dataApex: String = Endpoints.dataApex,
        owners: any InviteOwnerStoring = InviteOwnerStore(),
        now: @escaping () -> Int64 = { Int64(Date().timeIntervalSince1970 * 1000) }
    ) {
        self.client = client
        self.serverDomain = serverDomain
        self.secretHex = secretHex.lowercased()
        self.authorAidHex = authorAidHex?.lowercased()
        self.inviteId = inviteId?.lowercased()
        self.serviceRef = serviceRef.flatMap { ServiceInvite.isAppRef($0) ? $0 : nil }
        self.owners = owners
        self.now = now
        self.dataApex = dataApex
        self.redeemAid = redeemAid ?? { accountZone, serviceRef, reason in
            try await Keystore.deriveAppAccountId(accountZone: accountZone, appRef: serviceRef, reason: reason)
        }
    }

    /// Shown for a link made before per-app ids (no `s=`).
    public static let oldLinkMessage = String(localized: "This invite link is from an older version of Flagship. Ask the owner for a new link.")

    public var serverHost: String { serverDomain }

    public func redeem() async {
        if case .redeeming = phase { return }
        guard secretHex.range(of: "^[0-9a-f]{64}$", options: .regularExpression) != nil else {
            phase = .failed(String(localized: "This invite link is missing or malformed."))
            return
        }
        guard let serviceRef else {
            phase = .failed(Self.oldLinkMessage)
            return
        }
        // The id is scoped to the account of the box we redeem on (TLS proves
        // the name), never to anything the link says.
        guard let zone = ServiceInvite.appAccountZone(serverId: serverDomain, dataApex: dataApex) else {
            phase = .failed(String(localized: "This invite link is unknown or was withdrawn."))
            return
        }
        phase = .redeeming
        do {
            let key = try await redeemAid(zone, serviceRef, "Accept this invite")
            let aidPub = key.publicKey.rawRepresentation
            guard let secret = HexUtil.decode(secretHex) else {
                phase = .failed(String(localized: "This invite link is malformed.")); return
            }
            let secretHash = ServiceInvite.secretHash(secret: secret)
            let ts = now()
            let bytes = try ServiceInvite.canonicalRedeem(secretHash: secretHash, visitorAID: aidPub, redeemedAt: ts)
            let sig = try ServiceInvite.sign(bytes, with: key)
            let result = try await client.redeemInvite(
                serverDomain: serverDomain,
                secretHex: secretHex,
                visitorAidHex: HexUtil.encode(aidPub),
                aidSigHex: HexUtil.encode(sig),
                redeemedAt: ts)
            if let authorAidHex {
                owners.remember(serverDomain: serverDomain, ownerAidHex: authorAidHex)
            }
            owners.rememberApp(serverDomain: serverDomain, serviceRef: serviceRef)
            if result.pending {
                await handlePending(serviceRef: result.serviceRef, contactAid: key)
            } else {
                phase = .done(serviceRef: result.serviceRef, firstBind: result.firstBind)
            }
        } catch ServiceAccessError.inviteUnknown {
            phase = .failed(String(localized: "This invite link is unknown or was withdrawn."))
        } catch ServiceAccessError.inviteAlreadyBound {
            phase = .failed(String(localized: "This invite is already linked to another account."))
        } catch ServiceAccessError.inviteRevoked {
            phase = .failed(String(localized: "This invite has been revoked."))
        } catch ServiceAccessError.inviteExpiredOrFull {
            phase = .failed(String(localized: "This invite has expired or is full."))
        } catch let e as SubRootError where e.code == "needs-approval" {
            phase = .failed(HumanError.needsApprovalCopy)
        } catch let e as ScreensClientError {
            phase = .failed(e.errorDescription ?? String(localized: "That didn't work. Try again in a moment."))
        } catch {
            phase = .failed(String(localized: "Couldn't reach the server. Check your connection and try again."))
        }
    }

    /// MANUAL-approve: sign the acceptance with the SAME contact AID + the link's
    /// inviteId, and build the reply link/QR the friend sends back to the author.
    private func handlePending(serviceRef: String, contactAid: Curve25519.Signing.PrivateKey) async {
        guard let inviteId, !inviteId.isEmpty else {
            // A manual invite whose link omitted the inviteId can't be accepted.
            phase = .failed(String(localized: "This invite needs the owner's approval, but the link is missing information. Ask them to resend it."))
            return
        }
        do {
            let contactPub = contactAid.publicKey.rawRepresentation
            let acceptedAt = now()
            let sig = try ServiceInvite.signAcceptServiceInvite(
                inviteId: inviteId, serviceRef: serviceRef, contactAID: contactPub,
                acceptedAt: acceptedAt, contactAid: contactAid)
            guard let reply = ServiceInviteLinks.acceptReplyLink(
                serverDomain: serverDomain, inviteId: inviteId, serviceRef: serviceRef,
                contactAidHex: HexUtil.encode(contactPub), acceptSigHex: HexUtil.encode(sig),
                acceptedAt: acceptedAt) else {
                phase = .failed(String(localized: "Couldn't prepare the approval reply."))
                return
            }
            phase = .pendingApproval(serviceRef: serviceRef, replyLink: reply)
        } catch {
            phase = .failed(String(localized: "Couldn't prepare the approval reply."))
        }
    }
}
