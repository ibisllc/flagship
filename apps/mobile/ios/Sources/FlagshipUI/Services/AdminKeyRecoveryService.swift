import Foundation
import CryptoKit
import Flagship
import FlagshipAPI
import FlagshipCore

/// The phone's side of recovering the admin key after the device that held it is lost (docs/account-key-rotation.md
/// "Lost the device that held the admin key"): this account's request in the Keychain, and the calls to `.com`. The
/// pure part is `AdminKeyRecovery` (FlagshipCore).
public enum AdminKeyRecoveryService {
    struct KeychainStore: AdminKeyRecovery.Store {
        func load(_ username: String) -> AdminKeyRecovery.Pending? {
            Keystore.adminKeyRecoveryItem(username).flatMap { try? JSONDecoder().decode(AdminKeyRecovery.Pending.self, from: $0) }
        }
        func save(_ username: String, _ p: AdminKeyRecovery.Pending) {
            Keystore.setAdminKeyRecoveryItem(username, try? JSONEncoder().encode(p))
        }
        func forget(_ username: String) { Keystore.setAdminKeyRecoveryItem(username, nil) }
    }

    static let store = KeychainStore()
    static var now: Int64 { Int64(Date().timeIntervalSince1970 * 1000) }

    static func com(_ server: any FlagshipServerClient) -> AdminKeyRecovery.Com {
        { method, path, body in
            let data = try body.map { try JSONSerialization.data(withJSONObject: $0) }
            let (status, out) = try await server.accountKeyCall(method: method, path: path, authorization: nil, body: data)
            return (status, (try? JSONSerialization.jsonObject(with: out)) as? [String: Any])
        }
    }

    /// Right after a cloud recovery whose admin-root escrow `.com` held back: ask for it while the proof is fresh.
    @discardableResult
    public static func begin(server: any FlagshipServerClient, username: String, wrapKey: Data, proofToken: String,
                             digestHex: String?) async -> AdminKeyRecovery.Status? {
        guard let root = try? await server.pinnedAdminRoot(username: username), !root.isEmpty, root != "none" else { return nil }
        return try? await AdminKeyRecovery.begin(username: username, adminRootPubHex: root, wrapKey: wrapKey, proofToken: proofToken,
                                                 digestHex: digestHex, com: com(server), store: store, now: now)
    }

    public static func pending(_ username: String) -> AdminKeyRecovery.Pending? { store.load(username.lowercased()) }

    public static func status(server: any FlagshipServerClient, username: String) async -> AdminKeyRecovery.Status? {
        await AdminKeyRecovery.status(username: username, com: com(server))
    }

    public static func cancel(server: any FlagshipServerClient, username: String) async {
        _ = try? await AdminKeyRecovery.cancel(username: username, com: com(server), store: store, now: now)
    }

    /// After the wait: the escrowed root, checked and stored on this phone as its admin root.
    public static func finish(server: any FlagshipServerClient, username: String) async throws {
        let seed = try await AdminKeyRecovery.release(username: username, com: com(server), store: store, now: now) { b64, key in
            try AdminRootEscrow.unwrap(base64: b64, wrapKey: key)
        }
        _ = try await Keystore.importAdminRoot(seed: seed, reason: String(localized: "Restore your admin key"))
    }

    /// An admin of this phone rejects the account's request (the admin key's unlock).
    public static func veto(server: any FlagshipServerClient, username: String, status: AdminKeyRecovery.Status) async throws {
        let key = try await Keystore.adminSigningKey(reason: String(localized: "Reject the recovery of the admin key"))
        let pub = HexUtil.encode(key.publicKey.rawRepresentation)
        try await AdminKeyRecovery.veto(username: username, status: status, vetoerPubHex: pub, sign: { try key.signature(for: $0) },
                                        com: com(server), now: now)
    }
}
