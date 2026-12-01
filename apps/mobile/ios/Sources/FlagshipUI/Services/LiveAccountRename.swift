import Foundation
import CryptoKit
import Flagship
import FlagshipAPI
import FlagshipCore

/// Settings → "Change your account name" on this phone (ChangeAccountName.swift): the account's keys, what `.com`
/// holds that the rename needs, and the work after it.
@MainActor
enum LiveAccountRename {
    /// The account's keys, as the choose-name screen needs them (Face ID unless the session holds them).
    static func openKeys(app: AppState, username: String) async throws -> OpenedAccountKeys {
        let reason = AccountRenameText.entry
        let umkKey = try await Keystore.currentUMK(reason: reason)
        let umk = umkKey.withUnsafeBytes { Data($0) }
        let irk = try await Keystore.deriveIRK(reason: reason)
        let adminRoot: Curve25519.Signing.PrivateKey
        if let held = Keystore.sessionAdminRoot() { adminRoot = held } else { adminRoot = try await Keystore.adminRootKey(reason: reason) }
        guard let deviceId = Keystore.accountDeviceId(accountId: username) ?? app.activeProfile?.deviceId else {
            throw Keystore.KeystoreError.keyNotFound
        }
        let deviceKey = try Keystore.storedAccountDeviceSigningKey(accountId: username, deviceId: deviceId)
            ?? AccountMetadata.deriveAccountDeviceKey(umk: umk, accountId: username, deviceId: deviceId)
        return OpenedAccountKeys(
            username: username, deviceId: deviceId, grantId: "", scopes: OpenAccountViewModel.foundingScopes,
            irk: irk, adminRoot: adminRoot, deviceKey: deviceKey, umk: umk,
            accountDisplayName: app.activeProfile?.accountDisplayName ?? username,
            deviceDisplayName: app.activeProfile?.deviceDisplayName ?? "")
    }

    /// The account holds something only the webapp signs again under a new name so far.
    nonisolated static func needsWebapp(page: JSONValue?, messages: JSONValue?, serving: AccountServingResponse?, direct: DirectAccountState?) -> Bool {
        if page != nil || messages != nil { return true }
        if serving?.servers.contains(where: { $0.policy != nil }) == true { return true }
        if let direct, direct.servers.contains(where: \.on) || direct.names.contains(where: \.enabled) { return true }
        return false
    }

    static func settings(app: AppState, server: any FlagshipServerClient, voici: (any VoiciComClient)?, direct: any DirectNamesClient,
                         mailbox: any SecretMailboxClient, sessions: (any SessionStoring)?) -> SettingsAccountRename {
        // The directory read under the old name, before the rename: this device's grant, the other devices' grants,
        // the profiles' revisions.
        let snapshot = Box<AccountDirectoryResponse>()
        let client: any AccountNameChangeClient = LiveAccountNameChangeClient()
        return SettingsAccountRename(
            preflight: { keys in
                let u = keys.username
                // Without the voi.ci client this phone can't tell whether a page or Messages would be left behind.
                guard let voici else { return .refuse(AccountRenameText.useWebapp) }
                do {
                    snapshot.value = try await directory(server: server, keys: keys)
                    let page = try await voici.page(username: u)
                    let messages = try await voici.messagesState(username: u)
                    let serving = try await mailbox.fetchServing(username: u)
                    let state = try await direct.state(username: u)
                    if needsWebapp(page: page, messages: messages, serving: serving, direct: state) { return .refuse(AccountRenameText.useWebapp) }
                } catch {
                    return .refuse(UserErrorText.of(error))
                }
                let own = snapshot.value.map { AccountRenameReHome.ownGrantIds($0, deviceId: keys.deviceId) } ?? []
                return .go(ownGrantId: own.first ?? "")
            },
            settle: { rec, keys in
                guard let d = snapshot.value else { throw Keystore.KeystoreError.keyNotFound }
                try await AccountRenameReHome(client: client, server: server).run(directory: d, rec: rec, keys: keys)
                // This phone's copy follows, as when another device renamed: slot, device key, key pins, box sessions,
                // quantum-safe keys bound again under the new name.
                AccountRenamed.adopt(old: rec.oldName, new: rec.newName, deviceId: rec.deviceId, key: keys.deviceKey,
                                     ops: LiveAccountRenamedOps(app: app, sessions: sessions))
            })
    }

    private static func directory(server: any FlagshipServerClient, keys: OpenedAccountKeys) async throws -> AccountDirectoryResponse {
        let devicePub = HexUtil.encode(keys.deviceKey.publicKey.rawRepresentation)
        let requestId = try AccountMetadata.generateDeviceId()
        let issuedAt = Int64(Date().timeIntervalSince1970 * 1000)
        let path = "/api/accounts/\(keys.username)/directory"
        let sig = try keys.deviceKey.signature(for: AccountMetadata.canonicalDirectoryRequest(
            accountId: keys.username, deviceId: keys.deviceId, signerPubHex: devicePub,
            method: "GET", path: path, requestId: requestId, issuedAt: issuedAt))
        return try await server.accountDirectory(
            accountId: keys.username,
            authorization: AccountDirectoryAuthorization(deviceId: keys.deviceId, signerPubHex: devicePub, requestId: requestId,
                                                         issuedAt: issuedAt, signatureHex: HexUtil.encode(sig)))
    }

    /// A value the two closures share.
    final class Box<T> { var value: T? }
}
