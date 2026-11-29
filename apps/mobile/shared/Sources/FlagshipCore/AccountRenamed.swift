import Foundation
import CryptoKit
import Security

/// "My account was renamed" (docs/naming-recovery-and-name-change.md §5, "Re-home as built"). Same rules as the
/// webapp's lib/accountRenamed.js and Android's AccountRenamed.kt.
///
/// After another device renamed the account, `.com` answers this device's own-account calls with `404
/// account-not-found`, the same answer a deleted account gets (AccountGone.swift). Before "This account was removed"
/// shows, the device asks `GET /api/accounts/<old>/renamed`, signed with its account device key for the old name (the
/// directory request it already signs). Only a device of the renamed account gets the new name. The device then
/// carries its copy of the account to the new name: its Keychain slot moves, the device key `.com` knows is kept (a
/// key derived from the old name is stored under the new profile), and the app state takes the new name.
public enum AccountRenamed {
    public struct Found: Equatable, Sendable {
        public let username: String
        public let names: [String]
    }

    /// What the move touches on this device: the Keystore and AppState in the app, fakes in the tests.
    @MainActor
    public protocol Ops {
        func moveSlot(_ old: String, _ new: String)
        /// The account device key stored for `deviceId` under `account`'s profile, if any.
        func storedKey(account: String, deviceId: String) -> Curve25519.Signing.PrivateKey?
        func storeKey(_ key: Curve25519.Signing.PrivateKey, account: String, deviceId: String)
        func renamed(_ old: String, _ new: String)
    }

    public static func path(_ old: String) -> String {
        let n = old.lowercased().addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? old.lowercased()
        return "/api/accounts/\(n)/renamed"
    }

    /// The directory request headers for the question, signed by the account device key for the old name.
    public static func headers(old: String, deviceId: String, key: Curve25519.Signing.PrivateKey, now: Int64,
                               requestId: String = randomHex(16)) throws -> [String: String] {
        let pub = HexUtil.encode(key.publicKey.rawRepresentation)
        let bytes = AccountMetadata.canonicalDirectoryRequest(
            accountId: old.lowercased(), deviceId: deviceId, signerPubHex: pub, method: "GET",
            path: path(old), requestId: requestId, issuedAt: now)
        return [
            "x-flagship-device-id": deviceId,
            "x-flagship-device-pub": pub,
            "x-flagship-request-id": requestId,
            "x-flagship-issued-at": String(now),
            "x-flagship-signature": HexUtil.encode(try key.signature(for: bytes)),
        ]
    }

    private static func isName(_ s: String) -> Bool {
        s.range(of: "^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$", options: .regularExpression) != nil
    }

    /// `.com`'s answer: the new name for this device's own renamed account, else nil (deleted, not ours).
    public static func parse(old: String, status: Int, body: Data) -> Found? {
        guard status == 200,
              let o = try? JSONSerialization.jsonObject(with: body) as? [String: Any],
              (o["renamed"] as? Bool) == true,
              let raw = o["username"] as? String else { return nil }
        let username = raw.lowercased()
        guard isName(username), username != old.lowercased() else { return nil }
        let names = (o["names"] as? [Any])?.compactMap { $0 as? String }.filter(isName) ?? [old.lowercased(), username]
        return Found(username: username, names: names)
    }

    /// Carries this device's copy of the account from `old` to `new`. `key` is the device key `.com` knows. Safe to
    /// run twice.
    @MainActor
    public static func adopt(old: String, new: String, deviceId: String, key: Curve25519.Signing.PrivateKey, ops: any Ops) {
        let o = old.lowercased(), n = new.lowercased()
        ops.moveSlot(o, n)
        if ops.storedKey(account: n, deviceId: deviceId) == nil { ops.storeKey(key, account: n, deviceId: deviceId) }
        ops.renamed(o, n)
    }

    /// Asks and, when the account was renamed, adopts the new name. `ask` performs the GET (path, headers) and returns
    /// (status, body). True when the device now holds the account under its new name.
    @MainActor
    public static func follow(old: String, deviceId: String, key: Curve25519.Signing.PrivateKey, ops: any Ops,
                              now: Int64 = Int64(Date().timeIntervalSince1970 * 1000),
                              ask: (String, [String: String]) async throws -> (Int, Data)) async -> Bool {
        guard let h = try? headers(old: old, deviceId: deviceId, key: key, now: now),
              let (status, body) = try? await ask(path(old), h),
              let found = parse(old: old, status: status, body: body) else { return false }
        adopt(old: old, new: found.username, deviceId: deviceId, key: key, ops: ops)
        return true
    }

    public static func randomHex(_ n: Int) -> String {
        var b = [UInt8](repeating: 0, count: n)
        _ = SecRandomCopyBytes(kSecRandomDefault, n, &b)
        return HexUtil.encode(Data(b))
    }
}
