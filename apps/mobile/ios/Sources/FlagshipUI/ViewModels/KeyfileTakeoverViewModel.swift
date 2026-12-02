import Foundation
import Observation
import CryptoKit
import Flagship
import FlagshipAPI
import FlagshipCore

/// Signing in with a key file (docs/multi-device.md "A recovered device"; webapp `lib/keyfileImportTakeover.js`,
/// Android `core/KeyfileSignIn.kt`). A file that holds the account's current key signs this phone in at once; it
/// never starts a takeover. What is left of the takeover is one an older build started: this phone may cancel it
/// (the re-pair objection, signed by the key the request would install) or finish it.
public enum KeyfileSignIn {
    /// The key file's admin root, only when it is the account's: its public key must equal the admin root `.com`
    /// serves for the account and, if this phone already pinned one, that pin too. Anything else (an older root,
    /// another account's, none served) is nil and nothing is installed.
    public struct AdminRoot: Equatable, Sendable {
        public let seed: Data
        public let pubHex: String
    }

    public static func matchingAdminRoot(seed: Data?, accountAdminRootPub: String?, localPin: String?) -> AdminRoot? {
        guard let seed, seed.count == 32, let want = accountAdminRootPub?.lowercased(), isHex64(want) else { return nil }
        if let localPin, localPin.lowercased() != want { return nil }
        guard let key = try? Curve25519.Signing.PrivateKey(rawRepresentation: seed) else { return nil }
        let pub = HexUtil.encode(key.publicKey.rawRepresentation).lowercased()
        return pub == want ? AdminRoot(seed: seed, pubHex: pub) : nil
    }

    /// A takeover `.com` holds that this phone's account key started (this app's derivation).
    public struct OwnTakeover: Equatable, Sendable, Identifiable {
        public let username: String
        public let version: Int
        public let newIrkPubHex: String
        public let completesAt: Int64
        public var id: String { newIrkPubHex }
    }

    /// The pending re-pair is a takeover this phone can cancel or finish: not objected, its new key is this app's
    /// derivation of `umk` at some version, and not a Replace this phone runs itself (that one keeps its own banner
    /// and finalize screen, `localPendingVersion`).
    public static func ownTakeover(username: String, umk: SymmetricKey, pending: PendingRePairInfo?,
                                   localPendingVersion: Int?) -> OwnTakeover? {
        guard let pending, pending.objectedAt == nil else { return nil }
        let want = pending.newIrkPub.lowercased()
        guard isHex64(want) else { return nil }
        for v in 1...IrkLineage.maxVersion {
            guard let k = try? IrkLineage.key(umk: umk, scheme: IrkLineage.own, version: v), k.pubHex.lowercased() == want else { continue }
            return v == localPendingVersion ? nil : OwnTakeover(username: username, version: v, newIrkPubHex: want, completesAt: pending.completesAt)
        }
        return nil
    }

    /// The signed objection for `key` (the key the pending row would install).
    public static func objection(username: String, key: Curve25519.Signing.PrivateKey, issuedAt: Int64) throws -> RePairObjectRequest {
        let pub = HexUtil.encode(key.publicKey.rawRepresentation).lowercased()
        let sig = try key.signature(for: RePairObject.canonicalBytes(username: username, newIrkPubHex: pub, issuedAt: issuedAt))
        return RePairObjectRequest(request: .init(username: username, newIrkPub: pub, issuedAt: issuedAt), signature: HexUtil.encode(sig))
    }

    static func isHex64(_ s: String) -> Bool { s.utf8.count == 64 && s.allSatisfy(\.isHexDigit) }
}

/// A takeover this phone's key started (KeyfileSignIn.ownTakeover), reopened from Trusted devices: finish it once the
/// wait is over (the re-pair completion, signed by the key it installs) or cancel it (the re-pair objection, signed
/// by the same key; `.com` marks the row objected and it can never complete). Closing keeps it pending. Either way the
/// phone stays signed in. Mirrors Android's KeyfileTakeoverViewModel and the webapp's runImportGraceCountdown.
@MainActor
@Observable
public final class KeyfileTakeoverViewModel {
    public enum Phase: Equatable, Sendable {
        case waiting
        case busy
        /// Cancelled here, or already gone on `.com`: the account keeps its key.
        case cancelled
        /// Finished: the account's key is now the one this request installed.
        case finished
        case failed(String)
    }

    public private(set) var phase: Phase = .waiting
    public let takeover: KeyfileSignIn.OwnTakeover

    private let server: any FlagshipServerClient
    private let now: () -> Int64
    /// The new key's signer: this app's derivation of the account key at the request's version.
    var newKey: @MainActor (_ version: Int, _ reason: String) async throws -> Curve25519.Signing.PrivateKey = { version, reason in
        try await Keystore.deriveIRK(reason: reason, version: version)
    }
    /// After a finish: this phone signs with the installed key from now on.
    var adoptInstalled: @MainActor (Int) -> Void = { version in
        try? Keystore.setCurrentIrkVersion(version)
        try? Keystore.setPendingIrkRotationVersion(nil)
        Keystore.clearWatchDelegate()
    }

    public init(server: any FlagshipServerClient, takeover: KeyfileSignIn.OwnTakeover,
                now: @escaping () -> Int64 = { Int64(Date().timeIntervalSince1970 * 1000) }) {
        self.server = server
        self.takeover = takeover
        self.now = now
    }

    private func key(_ reason: String) async throws -> Curve25519.Signing.PrivateKey {
        let k = try await newKey(takeover.version, reason)
        // Never sign for a key other than the one the row installs.
        guard HexUtil.encode(k.publicKey.rawRepresentation).lowercased() == takeover.newIrkPubHex else {
            throw KeyfileTakeoverError.notThisRequestsKey
        }
        return k
    }

    /// "Cancel this request": the new key signs `.com`'s re-pair objection.
    public func cancel() async {
        guard phase != .busy else { return }
        phase = .busy
        do {
            let k = try await key(String(localized: "Cancel this request"))
            _ = try await server.objectRePair(username: takeover.username,
                                              body: try KeyfileSignIn.objection(username: takeover.username, key: k, issuedAt: now()))
            // Cancelled or gone: either way nothing is pending any more.
            phase = .cancelled
        } catch {
            phase = .failed(RateLimitedRefusal.from(error)?.message
                            ?? String(localized: "Couldn't cancel the request. \(UserErrorText.of(error))"))
        }
    }

    /// "Finish now", once the wait is over: the completion signed by the key the swap installs.
    public func finish() async {
        guard phase != .busy else { return }
        phase = .busy
        do {
            let k = try await key(String(localized: "Finish bringing this device in"))
            let pub = HexUtil.encode(k.publicKey.rawRepresentation).lowercased()
            let issuedAt = now()
            let sig = try k.signature(for: RePairComplete.canonicalBytes(username: takeover.username, newIrkPubHex: pub, issuedAt: issuedAt))
            _ = try await server.completeRePair(username: takeover.username, body: RePairCompleteRequest(
                request: .init(username: takeover.username, newIrkPub: pub, issuedAt: issuedAt), signature: HexUtil.encode(sig)))
            adoptInstalled(takeover.version)
            phase = .finished
        } catch ScreensClientError.http(let status, _) where status == 410 {
            phase = .failed(String(localized: "This expired before it was completed. Start again."))
        } catch {
            phase = .failed(String(localized: "Couldn't finish bringing this device in. \(HumanError.humanize(error))"))
        }
    }

    public func dismissFailure() {
        if case .failed = phase { phase = .waiting }
    }
}

enum KeyfileTakeoverError: Error { case notThisRequestsKey }
