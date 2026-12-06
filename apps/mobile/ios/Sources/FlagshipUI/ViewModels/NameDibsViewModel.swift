import Foundation
import Observation
import CryptoKit
import Flagship
import FlagshipAPI
import FlagshipCore

/// "Claim your .com name" for a service's custom voi.ci name — the dibs flow (docs/named-links.md,
/// docs/naming-recovery-and-name-change.md §7). An account's own name is proved only at sign-up
/// (`ChooseAccountNameViewModel.prove()`).
///
/// While the one-year window is open, a name matching a registered `.com` is
/// held for whoever controls that domain. The flow:
///   1. load the window (closed ⇒ explain; open ⇒ ask for the name),
///   2. start a claim (IRK-signed) — `.com` returns the record to publish,
///   3. publish it (DNS TXT or HTTPS file), then check (IRK-signed),
///   4. proven ⇒ the name is held for this account; switching to it is the
///      paid name change.
/// Re-starting a pending claim returns the same record, so leaving the screen
/// while DNS propagates is safe.
@MainActor
@Observable
public final class NameDibsViewModel {
    public enum Phase: Equatable {
        case loading
        /// The window isn't open; `opensAt` is set when it's announced but in the future.
        case closed(opensAt: Int64?)
        case enterName(closesAt: Int64?)
        case working
        case publish(DibsClaim)
        case proven(name: String)
        case failed(String)
    }

    /// What the proof is for: the account's name, or a service's custom voi.ci
    /// name (the same `.com` proof covers both, docs/named-links.md).
    public enum Kind: Equatable, Sendable {
        case account
        case link
    }

    public private(set) var phase: Phase = .loading
    /// The last refusal shown inline (e.g. "no proof found yet").
    public private(set) var inlineError: String?

    private let client: any NameDibsClient
    private let username: String
    private let linkServiceId: String?
    public let kind: Kind
    /// The name the field starts with, hyphens dropped (a `.com` has none).
    public let presetName: String
    private let signer: @MainActor (String) async throws -> Curve25519.Signing.PrivateKey
    private let now: () -> Int64
    private var claim: DibsClaim?
    private var lastWindow: DibsWindow?

    public init(
        client: any NameDibsClient,
        username: String,
        kind: Kind = .account,
        presetName: String = "",
        linkServiceId: String? = nil,
        signer: (@MainActor (String) async throws -> Curve25519.Signing.PrivateKey)? = nil,
        now: @escaping () -> Int64 = { Int64(Date().timeIntervalSince1970 * 1000) }
    ) {
        self.client = client
        self.username = username.lowercased()
        self.kind = kind
        self.linkServiceId = kind == .link ? linkServiceId : nil
        self.presetName = presetName.replacingOccurrences(of: "-", with: "")
        self.signer = signer ?? { reason in try await Keystore.deriveIRK(reason: reason) }
        self.now = now
    }

    private var kindField: String? { kind == .link ? "link" : nil }

    private func linkOrder(serviceId: String, name: String, claimNonce: String?) async throws -> VoiciNameSaveBody {
        let store = PhoneCredentialStore.shared
        guard let session = try store.session() else {
            throw DibsClientError(status: 403, message: String(localized: "Couldn't save. Try again."), code: "no-credential")
        }
        var payload: [String: JSONValue] = [
            "ref": .string(serviceId), "name": .string(name),
            "change": .string(claimNonce == nil ? "dibs-start" : "dibs-verify")
        ]
        if let claimNonce { payload["claimNonce"] = .string(claimNonce) }
        let command = try await session.signCommand(op: "com.voici-name", payload: payload, now: now,
            signer: { try await store.signer(reason: String(localized: "Change your link")) })
        return VoiciNameSaveBody(command: JSONObjectData(Data(try CanonicalJson.canonicalJsonBytes(command.wire))))
    }

    public func load() async {
        phase = .loading
        do {
            let w = try await client.window()
            lastWindow = w
            if w.open {
                phase = .enterName(closesAt: w.end)
            } else {
                let future = w.configured && (w.start ?? 0) > now()
                phase = .closed(opensAt: future ? w.start : nil)
            }
        } catch {
            phase = .failed(error.localizedDescription)
        }
    }

    /// Normalize what the user typed ("Acme.com " → "acme").
    public static func normalize(_ raw: String) -> String {
        var s = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if s.hasSuffix(".com") { s.removeLast(4) }
        return s
    }

    public func start(name raw: String) async {
        let name = Self.normalize(raw)
        guard !name.isEmpty else { inlineError = String(localized: "Enter a name."); return }
        inlineError = nil
        let previous = phase
        phase = .working
        do {
            let c: DibsClaim
            if let linkServiceId {
                let order = try await linkOrder(serviceId: linkServiceId, name: name, claimNonce: nil)
                c = try await client.initiateLink(username: username, serviceId: linkServiceId, body: order)
            } else {
                let key = try await signer(String(localized: "Claim \(name).com"))
                let request = DibsInitiateRequest(
                    username: username,
                    name: name,
                    irkPubHex: HexUtil.encode(key.publicKey.rawRepresentation),
                    issuedAt: now()
                )
                let sig = try key.signature(for: NameDibsInitiate.canonicalBytes(
                    username: request.username, name: request.name, irkPubHex: request.irkPubHex, issuedAt: request.issuedAt
                ))
                c = try await client.initiate(DibsInitiateBody(request: request, signature: HexUtil.encode(sig), kind: kindField))
            }
            claim = c
            phase = c.verified ? .proven(name: c.name) : .publish(c)
        } catch {
            inlineError = error.localizedDescription
            phase = previous
        }
    }

    public func check() async {
        guard let c = claim else { return }
        inlineError = nil
        phase = .working
        do {
            let r: DibsVerifyResult
            if let linkServiceId {
                let order = try await linkOrder(serviceId: linkServiceId, name: c.name, claimNonce: c.nonce)
                r = try await client.verifyLink(username: username, serviceId: linkServiceId, body: order)
            } else {
                let key = try await signer(String(localized: "Check \(c.name).com"))
                let request = DibsVerifyRequest(username: username, name: c.name, nonce: c.nonce, issuedAt: now())
                let sig = try key.signature(for: NameDibsVerify.canonicalBytes(
                    username: request.username, name: request.name, nonce: request.nonce, issuedAt: request.issuedAt
                ))
                r = try await client.verify(DibsVerifyBody(request: request, signature: HexUtil.encode(sig), kind: kindField))
            }
            phase = r.verified ? .proven(name: r.name) : .publish(c)
        } catch {
            inlineError = error.localizedDescription
            phase = .publish(c)
        }
    }

    /// Back from the publish step to pick a different name.
    public func restart() {
        claim = nil
        inlineError = nil
        phase = .enterName(closesAt: lastWindow?.end)
    }
}
