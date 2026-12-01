import Foundation
import CryptoKit
import Flagship
import FlagshipAPI
import FlagshipCore

/// Settings → "Change your account name" on this phone (ChangeAccountName.swift): the account's keys and the live
/// clients the rename reads and signs through.
@MainActor
public enum LiveAccountRename {
    /// The account's keys, as the choose-name screen needs them (Face ID unless the session holds them).
    static func openKeys(app: AppState, username: String) async throws -> OpenedAccountKeys {
        try await keys(username: username, deviceId: Keystore.accountDeviceId(accountId: username) ?? app.activeProfile?.deviceId,
                       reason: AccountRenameText.entry,
                       accountDisplayName: app.activeProfile?.accountDisplayName ?? username,
                       deviceDisplayName: app.activeProfile?.deviceDisplayName ?? "")
    }

    /// The keys for a rename the app was interrupted in: the device key `.com` knows, under the new name or the old.
    public static func resumeKeys(_ rec: PendingAccountRename, reason: String) async throws -> OpenedAccountKeys {
        try await keys(username: rec.oldName, deviceId: rec.deviceId, reason: reason, accountDisplayName: rec.accountDisplayName,
                       deviceDisplayName: rec.deviceDisplayName, stored: [rec.newName, rec.oldName])
    }

    private static func keys(username: String, deviceId: String?, reason: String, accountDisplayName: String, deviceDisplayName: String,
                             stored: [String]? = nil) async throws -> OpenedAccountKeys {
        let umkKey = try await Keystore.currentUMK(reason: reason)
        let umk = umkKey.withUnsafeBytes { Data($0) }
        let irk = try await Keystore.deriveIRK(reason: reason)
        let adminRoot: Curve25519.Signing.PrivateKey
        if let held = Keystore.sessionAdminRoot() { adminRoot = held } else { adminRoot = try await Keystore.adminRootKey(reason: reason) }
        guard let deviceId else { throw Keystore.KeystoreError.keyNotFound }
        var deviceKey: Curve25519.Signing.PrivateKey?
        for name in stored ?? [username] where deviceKey == nil {
            deviceKey = try Keystore.storedAccountDeviceSigningKey(accountId: name, deviceId: deviceId)
        }
        return OpenedAccountKeys(
            username: username, deviceId: deviceId, grantId: "", scopes: OpenAccountViewModel.foundingScopes,
            irk: irk, adminRoot: adminRoot,
            deviceKey: try deviceKey ?? AccountMetadata.deriveAccountDeviceKey(umk: umk, accountId: username, deviceId: deviceId), umk: umk,
            accountDisplayName: accountDisplayName, deviceDisplayName: deviceDisplayName)
    }

    public static func settings(app: AppState, server: any FlagshipServerClient, voici: (any VoiciComClient)?, direct: any DirectNamesClient,
                         mailbox: any SecretMailboxClient, clients: PodScreensClientFactory?, sessions: (any SessionStoring)?) -> SettingsAccountRename {
        let box: ServingRenewer.BoxClient = { domain in await clients?.client(forFqdn: domain) }
        let carrier = AccountRenameCarrier(
            voici: voici, mailbox: mailbox, direct: direct, box: box,
            renewer: { new in
                let deviceId = app.activeProfile?.deviceId ?? ""
                return ServingRenewer(username: new, mailbox: mailbox, box: box, deviceKeyPub: {
                    Keystore.sessionAccountDeviceKey(accountId: new, deviceId: deviceId).map { HexUtil.encode($0.publicKey.rawRepresentation) }
                })
            },
            pqServerOrder: { bytes, key, new in
                guard QuantumSafetyService.anyStrict(username: new) else { return nil }
                return await QuantumSafetyService.pqSignature(canonical: bytes, edKey: key, role: .adminRoot, username: new)
            })
        return SettingsAccountRename.make(
            client: LiveAccountNameChangeClient(), server: server, mailbox: mailbox, direct: direct,
            serverOrder: { app.serverOrder }, carrier: carrier,
            adopt: { rec, keys in
                // This phone's copy follows, as when another device renamed: slot, device key, key pins, box sessions,
                // quantum-safe keys bound again under the new name.
                AccountRenamed.adopt(old: rec.oldName, new: rec.newName, deviceId: rec.deviceId, key: keys.deviceKey,
                                     ops: LiveAccountRenamedOps(app: app, sessions: sessions))
            })
    }
}
