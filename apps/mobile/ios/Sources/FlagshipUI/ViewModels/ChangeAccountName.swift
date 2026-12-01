import Foundation
import CryptoKit
import Flagship
import FlagshipAPI
import FlagshipCore

// Settings → "Change your account name" (owner, 2026-12-01; webapp lib/accountRename.js, Android
// ChangeAccountName.kt). The name screen, its precheck, the price, the payment and the rename are the sign-up
// choice's (ChooseAccountNameViewModel in its settings mode); this file is what Settings adds: who sees the entry,
// the warning that comes first, the typed name, and what the renaming phone signs again afterwards.
//
// The phone carries its own grant, every other device's grant, the two profiles, its key pins and box sessions, and
// its quantum-safe keys (AccountRenamed.adopt, as when another device renamed). What only the webapp signs again so
// far (a voi.ci page, Messages, the serving settings, direct access and direct names) stops the rename before
// anything is paid: the phone says to change the name from the webapp instead.

/// What Settings hands the choose-name screen.
public struct SettingsAccountRename {
    public enum Preflight: Equatable, Sendable {
        /// The phone can carry everything: this device's grant id under the current name.
        case go(ownGrantId: String)
        /// The sentence to show; nothing is paid or signed.
        case refuse(String)
    }

    /// Before paying, with the account's keys: read what the rename will need.
    public var preflight: @MainActor (OpenedAccountKeys) async -> Preflight
    /// After `.com` renamed the account: everything the renaming device signs again, then the local move.
    public var settle: @MainActor (PendingAccountRename, OpenedAccountKeys) async throws -> Void

    public init(preflight: @escaping @MainActor (OpenedAccountKeys) async -> Preflight,
                settle: @escaping @MainActor (PendingAccountRename, OpenedAccountKeys) async throws -> Void) {
        self.preflight = preflight
        self.settle = settle
    }
}

public enum AccountRenameText {
    /// How long `.com` holds the old name for the account (storage names.ts NAME_HOLD_MS).
    public static let oldNameHoldDays = 30

    /// The Settings entry: the release switch, an admin device (it holds the admin root), never a demo.
    public static func canChange(enabled: Bool = ProductFeatures.accountRename, holdsAdminRoot: Bool, isDemo: Bool) -> Bool {
        enabled && holdsAdminRoot && !isDemo
    }

    public static var entry: String { String(localized: "Change your account name") }
    public static var title: String { String(localized: "This can't be undone") }
    public static func intro(_ current: String) -> String {
        String(localized: "Changing your account name moves everything from \(current) to the new name.")
    }
    public static func items(_ current: String) -> [String] {
        [
            String(localized: "Visitors and members of your apps can't find the new name. They lose their access until you send each of them a new invite."),
            String(localized: "Links to your servers, apps and invites under \(current) stop working."),
            String(localized: "Your voi.ci page moves to the new name, and its old address stops working."),
            String(localized: "Draft posts for your voi.ci page must be sent or discarded first."),
            String(localized: "Servers that unlock themselves will ask your phone once at their next start."),
            String(localized: "\(current) stays held for you for \(String(oldNameHoldDays)) days, so nobody else can take it."),
        ]
    }
    public static var go: String { String(localized: "I understand, continue") }
    public static func confirmPrompt(_ name: String) -> String { String(localized: "Type \(name) to confirm.") }
    public static var changeName: String { String(localized: "Change name") }
    public static var useWebapp: String {
        String(localized: "This account has a voi.ci page, Messages or server settings that only Flagship on the web can move to a new name for now. Change the name there, on a device that holds your admin key.")
    }

    /// The typed confirmation matches only the new name exactly (spaces around it aside).
    public static func matches(_ typed: String, _ wanted: String) -> Bool {
        !wanted.isEmpty && typed.trimmingCharacters(in: .whitespaces) == wanted
    }
}

/// What the renaming phone signs again under the new name, from the directory it read under the old one.
@MainActor
public struct AccountRenameReHome {
    let client: any AccountNameChangeClient
    let server: any FlagshipServerClient
    let now: () -> Int64

    public init(client: any AccountNameChangeClient, server: any FlagshipServerClient,
                now: @escaping () -> Int64 = { Int64(Date().timeIntervalSince1970 * 1000) }) {
        self.client = client; self.server = server; self.now = now
    }

    /// This device's live grants in a directory read under the old name.
    public static func ownGrantIds(_ d: AccountDirectoryResponse, deviceId: String) -> [String] {
        d.grants.filter { $0.revokedAt == nil && $0.deviceId.lowercased() == deviceId.lowercased() }.map(\.grantId)
    }

    static func scopes(_ g: AccountDirectoryGrant) -> [String] {
        (try? JSONDecoder().decode([String].self, from: Data(g.scopesJson.utf8))) ?? []
    }

    /// 1. this device's grant under the new name (admin root), its old ones revoked (IRK); 2. every other device's
    /// live grant signed again (admin grants with the admin root, others with the IRK, the old one revoked first, as
    /// `.com` keeps one per device); 3. the account profile and this device's profile, one revision up.
    public func run(directory d: AccountDirectoryResponse, rec: PendingAccountRename, keys: OpenedAccountKeys) async throws {
        let new = rec.newName
        let devicePub = HexUtil.encode(keys.deviceKey.publicKey.rawRepresentation)
        let started = now()
        let mine = DeviceCapabilityGrantEnvelope(grantId: rec.newGrantId, username: new, deviceId: rec.deviceId, devicePubKeyHex: devicePub,
                                                 scopes: OpenAccountViewModel.foundingScopes, issuedAt: started, expiresAt: started + 90 * 24 * 3_600_000)
        try await client.mintDeviceGrant(mine, signatureHex: HexUtil.encode(try keys.adminRoot.signature(for: mine.canonicalBytes())))
        for id in Set(Self.ownGrantIds(d, deviceId: rec.deviceId)) { try await revoke(id, username: new, irk: keys.irk) }

        for g in d.grants where g.revokedAt == nil && g.deviceId.lowercased() != rec.deviceId.lowercased() && g.issuedAt < started {
            let scopes = Self.scopes(g)
            guard !scopes.isEmpty, g.devicePubHex.count == 64 else { continue }
            let admin = scopes.contains("admin")
            if !admin { try await revoke(g.grantId, username: new, irk: keys.irk) }
            let issuedAt = now()
            let grant = DeviceCapabilityGrantEnvelope(grantId: UUID().uuidString.lowercased(), username: new, deviceId: g.deviceId.lowercased(),
                                                      devicePubKeyHex: g.devicePubHex.lowercased(), scopes: scopes, issuedAt: issuedAt,
                                                      expiresAt: max(issuedAt + 24 * 3_600_000, g.expiresAt))
            let bytes = try grant.canonicalBytes()
            let sig = admin ? try keys.adminRoot.signature(for: bytes) : try keys.irk.signature(for: bytes)
            try await client.mintDeviceGrant(grant, signatureHex: HexUtil.encode(sig))
        }

        try await putProfiles(d, rec: rec, keys: keys, devicePub: devicePub)
    }

    private func revoke(_ grantId: String, username: String, irk: Curve25519.Signing.PrivateKey) async throws {
        let at = now()
        let sig = try irk.signature(for: RevokeDeviceCapabilityGrantEnvelope.canonicalBytes(grantId: grantId, username: username, reason: "replaced", issuedAt: at))
        do {
            try await client.revokeDeviceGrant(username: username, grantId: grantId, reason: "replaced", issuedAt: at, signatureHex: HexUtil.encode(sig))
        } catch let r as NameChangeRefusal where r.status == 404 {
            // Already gone.
        }
    }

    private func authorization(_ rec: PendingAccountRename, keys: OpenedAccountKeys, devicePub: String, method: String, path: String) throws -> AccountDirectoryAuthorization {
        let requestId = try AccountMetadata.generateDeviceId()
        let issuedAt = now()
        let sig = try keys.deviceKey.signature(for: AccountMetadata.canonicalDirectoryRequest(
            accountId: rec.newName, deviceId: rec.deviceId, signerPubHex: devicePub,
            method: method, path: path, requestId: requestId, issuedAt: issuedAt))
        return AccountDirectoryAuthorization(deviceId: rec.deviceId, signerPubHex: devicePub, requestId: requestId, issuedAt: issuedAt, signatureHex: HexUtil.encode(sig))
    }

    /// The name inside a profile sealed for the old name, else the record's own name (what the person sees today).
    private func open(_ nonceHex: String, _ ciphertextHex: String, key: Data, _ coordinates: AccountMetadataCoordinates, fallback: String) -> String {
        (try? AccountMetadata.decrypt(ciphertext: .init(nonceHex: nonceHex, ciphertextHex: ciphertextHex), keyBytes: key, coordinates: coordinates)) ?? fallback
    }

    private func putProfiles(_ d: AccountDirectoryResponse, rec: PendingAccountRename, keys: OpenedAccountKeys, devicePub: String) async throws {
        let new = rec.newName, old = rec.oldName
        let adminPub = HexUtil.encode(keys.adminRoot.publicKey.rawRepresentation)
        if let p = d.accountProfile {
            let key = try AccountMetadata.deriveAccountProfileKey(umk: keys.umk)
            let name = open(p.nonceHex, p.ciphertextHex, key: key,
                            .init(accountId: old, recordType: .accountProfile, revision: p.revision, keyVersion: p.keyVersion), fallback: rec.accountDisplayName)
            let rev = p.revision + 1
            let issuedAt = now()
            let ct = try AccountMetadata.encrypt(displayName: name, keyBytes: key,
                                                 coordinates: .init(accountId: new, recordType: .accountProfile, revision: rev, keyVersion: p.keyVersion))
            let sig = try keys.adminRoot.signature(for: AccountMetadata.canonicalAccountProfile(
                accountId: new, revision: rev, keyVersion: p.keyVersion, ciphertext: ct, issuedAt: issuedAt, signerPubHex: adminPub))
            try await tolerateConflict {
                try await server.putAccountProfile(
                    accountId: new, authorization: try authorization(rec, keys: keys, devicePub: devicePub, method: "PUT", path: "/api/accounts/\(new)/profile"),
                    body: .init(profile: .init(accountId: new, revision: rev, keyVersion: p.keyVersion, nonceHex: ct.nonceHex, ciphertextHex: ct.ciphertextHex,
                                               issuedAt: issuedAt, signerPubHex: adminPub, signatureHex: HexUtil.encode(sig)), expectedRevision: p.revision))
            }
        }
        if let p = d.selfProfiles.first(where: { $0.deviceId.lowercased() == rec.deviceId.lowercased() }) {
            let key = try AccountMetadata.deriveDeviceDirectoryKey(umk: keys.umk)
            let name = open(p.nonceHex, p.ciphertextHex, key: key,
                            .init(accountId: old, deviceId: rec.deviceId, recordType: .deviceSelfProfile, revision: p.revision, keyVersion: p.keyVersion),
                            fallback: rec.deviceDisplayName)
            let rev = p.revision + 1
            let issuedAt = now()
            let ct = try AccountMetadata.encrypt(displayName: name, keyBytes: key,
                                                 coordinates: .init(accountId: new, deviceId: rec.deviceId, recordType: .deviceSelfProfile, revision: rev, keyVersion: p.keyVersion))
            let sig = try keys.deviceKey.signature(for: AccountMetadata.canonicalDeviceSelfProfile(
                accountId: new, deviceId: rec.deviceId, revision: rev, keyVersion: p.keyVersion, ciphertext: ct, issuedAt: issuedAt, signerPubHex: devicePub))
            let path = "/api/accounts/\(new)/devices/\(rec.deviceId.lowercased())/profile"
            try await tolerateConflict {
                try await server.putDeviceSelfProfile(
                    accountId: new, deviceId: rec.deviceId, authorization: try authorization(rec, keys: keys, devicePub: devicePub, method: "PUT", path: path),
                    body: .init(profile: .init(accountId: new, deviceId: rec.deviceId, revision: rev, keyVersion: p.keyVersion, nonceHex: ct.nonceHex,
                                               ciphertextHex: ct.ciphertextHex, issuedAt: issuedAt, signerPubHex: devicePub, signatureHex: HexUtil.encode(sig)),
                                expectedRevision: p.revision))
            }
        }
    }

    private func tolerateConflict(_ f: () async throws -> Void) async throws {
        do { try await f() } catch ScreensClientError.http(let status, _) where status == 409 {}
    }
}
