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
// The phone carries everything the webapp's settle does (lib/chooseName.js settleRenamedAccount): its own grant, every
// other device's grant, the two profiles, its key pins, box sessions and quantum-safe keys (AccountRenamed.adopt, as
// when another device renamed), then the server order, each server's serving setting and first lease, direct access
// and the derived direct names, the voi.ci page's index and the sealed Messages state and call hours (best effort,
// AccountRenameCarrier). What `.com` drops with the rename is read before paying and kept in the pending record, so
// a resume after a crash runs the same settle.

/// What Settings hands the choose-name screen.
public struct SettingsAccountRename {
    public enum Preflight: Equatable, Sendable {
        /// This device's grant id under the current name, and what the settle signs again under the new one.
        case go(ownGrantId: String, carry: AccountRenameCarry)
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

    /// The typed confirmation matches only the new name exactly (spaces around it aside).
    public static func matches(_ typed: String, _ wanted: String) -> Bool {
        !wanted.isEmpty && typed.trimmingCharacters(in: .whitespaces) == wanted
    }
}

/// What the renaming phone signs again under the new name: its grant, every other device's grant and the profiles.
@MainActor
public struct AccountRenameReHome {
    let client: any AccountNameChangeClient
    let server: any FlagshipServerClient
    let now: () -> Int64
    /// A phone with its own credential keeps its names keyed by the accountId: a rename signs no profile again.
    let holdsCredential: @MainActor () -> Bool

    public init(client: any AccountNameChangeClient, server: any FlagshipServerClient,
                now: @escaping () -> Int64 = { Int64(Date().timeIntervalSince1970 * 1000) },
                holdsCredential: @escaping @MainActor () -> Bool = { PhoneCredentialStore.shared.current() != nil }) {
        self.client = client; self.server = server; self.now = now; self.holdsCredential = holdsCredential
    }

    /// This device's live grants in a directory.
    public static func ownGrantIds(_ d: AccountDirectoryResponse, deviceId: String) -> [String] {
        d.grants.filter { $0.revokedAt == nil && $0.deviceId.lowercased() == deviceId.lowercased() }.map(\.grantId)
    }

    static func scopes(_ g: AccountDirectoryGrant) -> [String] {
        (try? JSONDecoder().decode([String].self, from: Data(g.scopesJson.utf8))) ?? []
    }

    /// 1. this device's grant under the new name (admin root); 2. the directory read under the new name, this device's
    /// older grants revoked (IRK); 3. every other device's live grant signed again (admin grants with the admin root,
    /// others with the IRK, the old one revoked first, as `.com` keeps one per device); 4. the account profile and this
    /// device's profile, one revision up, unless already readable under the new name. Safe to run again (a resume).
    public func run(rec: PendingAccountRename, keys: OpenedAccountKeys) async throws {
        let new = rec.newName
        let devicePub = HexUtil.encode(keys.deviceKey.publicKey.rawRepresentation)
        let started = now()
        let mine = DeviceCapabilityGrantEnvelope(grantId: rec.newGrantId, username: new, deviceId: rec.deviceId, devicePubKeyHex: devicePub,
                                                 scopes: OpenAccountViewModel.foundingScopes, issuedAt: started, expiresAt: started + 90 * 24 * 3_600_000)
        try await client.mintDeviceGrant(mine, signatureHex: HexUtil.encode(try keys.adminRoot.signature(for: mine.canonicalBytes())))

        let d = try await server.accountDirectory(
            accountId: new, authorization: try authorization(rec, keys: keys, devicePub: devicePub, method: "GET", path: "/api/accounts/\(new)/directory"))
        let own = Set(([rec.oldGrantId] + Self.ownGrantIds(d, deviceId: rec.deviceId)).filter { !$0.isEmpty && $0 != rec.newGrantId })
        for id in own.sorted() { try await revoke(id, username: new, irk: keys.irk) }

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

        if !holdsCredential() { try await putProfiles(d, rec: rec, keys: keys, devicePub: devicePub) }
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

    /// True when the profile already opens under the new name (a settle that ran before).
    private func opens(_ nonceHex: String, _ ciphertextHex: String, key: Data, _ coordinates: AccountMetadataCoordinates) -> Bool {
        (try? AccountMetadata.decrypt(ciphertext: .init(nonceHex: nonceHex, ciphertextHex: ciphertextHex), keyBytes: key, coordinates: coordinates)) != nil
    }

    /// The name inside a profile sealed for the old name, else the record's own name (what the person sees today).
    private func open(_ nonceHex: String, _ ciphertextHex: String, key: Data, _ coordinates: AccountMetadataCoordinates, fallback: String) -> String {
        (try? AccountMetadata.decrypt(ciphertext: .init(nonceHex: nonceHex, ciphertextHex: ciphertextHex), keyBytes: key, coordinates: coordinates)) ?? fallback
    }

    private func putProfiles(_ d: AccountDirectoryResponse, rec: PendingAccountRename, keys: OpenedAccountKeys, devicePub: String) async throws {
        let new = rec.newName, old = rec.oldName
        let adminPub = HexUtil.encode(keys.adminRoot.publicKey.rawRepresentation)
        if let p = d.accountProfile, let key = try? AccountMetadata.deriveAccountProfileKey(umk: keys.umk),
           !opens(p.nonceHex, p.ciphertextHex, key: key, .init(accountId: new, recordType: .accountProfile, revision: p.revision, keyVersion: p.keyVersion)) {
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
        if let p = d.selfProfiles.first(where: { $0.deviceId.lowercased() == rec.deviceId.lowercased() }),
           let key = try? AccountMetadata.deriveDeviceDirectoryKey(umk: keys.umk),
           !opens(p.nonceHex, p.ciphertextHex, key: key,
                  .init(accountId: new, deviceId: rec.deviceId, recordType: .deviceSelfProfile, revision: p.revision, keyVersion: p.keyVersion)) {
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

/// The rest of the webapp's settle (lib/chooseName.js steps 6 to 8), after the grants, the profiles and the local
/// move: the server order, each server's serving setting (its first lease with it), direct access and the derived
/// direct names, signed again under the new name from the pending record's carry; then the voi.ci page's index (one
/// seq up, the share card left out until the next edit) and the sealed Messages state and call hours. Each step is
/// best effort and skipped when already done, so a resume can run it again.
@MainActor
public struct AccountRenameCarrier {
    /// What was carried, for the tests.
    public struct Outcome: Equatable, Sendable {
        public var serverOrder = false
        public var policies = 0
        public var access = 0
        public var names = 0
        public var page = false
        public var messages = false
        public var callHours = false
    }

    let voici: (any VoiciComClient)?
    let mailbox: any SecretMailboxClient
    let direct: any DirectNamesClient
    let box: ServingRenewer.BoxClient
    let renewer: @MainActor (String) -> ServingRenewer
    let apex: String
    /// The admin root's hybrid signature over a server order for a strict account, else nil.
    let pqServerOrder: @MainActor (Data, Curve25519.Signing.PrivateKey, String) async -> PqSignatureWire?
    /// The thread-seed root (`use:calls`, Q01 P15) the voi.ci keys derive from; nil skips the voi.ci reseal.
    let threadSeedRoot: () -> [UInt8]?
    let now: () -> Int64

    public init(voici: (any VoiciComClient)?, mailbox: any SecretMailboxClient, direct: any DirectNamesClient,
                box: @escaping ServingRenewer.BoxClient, renewer: @escaping @MainActor (String) -> ServingRenewer,
                apex: String = Endpoints.dataApex,
                pqServerOrder: @escaping @MainActor (Data, Curve25519.Signing.PrivateKey, String) async -> PqSignatureWire? = { _, _, _ in nil },
                threadSeedRoot: @escaping () -> [UInt8]? = { Keystore.subRootIfCached(SubRoots.threadSeedRoot) },
                now: @escaping () -> Int64 = { Int64(Date().timeIntervalSince1970 * 1000) }) {
        self.voici = voici; self.mailbox = mailbox; self.direct = direct; self.box = box; self.renewer = renewer
        self.apex = apex; self.pqServerOrder = pqServerOrder; self.threadSeedRoot = threadSeedRoot; self.now = now
    }

    @discardableResult
    public func run(rec: PendingAccountRename, keys: OpenedAccountKeys) async -> Outcome {
        let old = rec.oldName, new = rec.newName
        var out = Outcome()
        let carry = rec.carry ?? AccountRenameCarry()
        out.serverOrder = await serverOrder(carry.serverOrder, new: new, key: keys.adminRoot)
        let orders = carry.orders(old: old, new: new, apex: apex, now: now())
        for p in orders.policies {
            guard let boxPub = p.view.boxPub else { continue }
            let editor = ServingPolicyEditor(current: p.view, username: new, serverDomain: p.serverDomain, boxPub: boxPub, adminRoot: keys.adminRoot,
                                             mailbox: mailbox, box: await box(p.serverDomain), renewer: renewer(new), now: now)
            if await editor.save() { out.policies += 1 }
        }
        for o in orders.access {
            guard let sig = try? DirectAccess.sign(o, key: keys.adminRoot) else { continue }
            let signed = DirectAccess.SignedOrder(order: o, signatureHex: sig)
            guard (try? await direct.postAccessOrder(username: new, signed: signed)) != nil else { continue }
            out.access += 1
            // A box that has not re-homed yet ignores this copy; once it runs under its new name it takes `.com`'s.
            _ = try? await box(o.serverDomain)?.setDirectAccess(signed)
        }
        let nameApex = carry.directApex ?? DirectName.apex
        for o in orders.names where DirectName.problem(o, apex: nameApex) == nil {
            guard let sig = try? keys.adminRoot.signature(for: DirectName.canonical(o)) else { continue }
            if (try? await direct.postNameOrder(username: new, signed: DirectName.SignedOrder(order: o, signatureHex: HexUtil.encode(sig)))) != nil {
                out.names += 1
            }
        }
        if let voici {
            let device = MessagesStore.deviceSigner(username: new, deviceId: rec.deviceId, key: keys.deviceKey)
            out.page = (try? await republishPage(voici, old: old, new: new, adminRoot: keys.adminRoot)) ?? false
            if let thread = threadSeedRoot() {
                out.messages = (try? await resealMessages(voici, old: old, new: new, key: VoiciMessages.deriveMessagesStateKey(umk: thread), device: device)) ?? false
                out.callHours = (try? await resealCallHours(voici, old: old, new: new, key: VoiciCallSettingsSync.deriveKey(umk: thread), device: device)) ?? false
            }
        }
        return out
    }

    /// `.com` dropped the order with the rename: the same servers, signed again under the new name.
    private func serverOrder(_ stks: [String], new: String, key: Curve25519.Signing.PrivateKey) async -> Bool {
        let order = ServerOrder.make(user: new, stks: stks, now: now())
        guard !order.stks.isEmpty, let signature = try? order.sign(with: key) else { return false }
        var wire = SignedServerOrderWire(order: order.wire, signature: signature)
        if let bytes = try? order.canonicalBytes() { wire.pqSignature = await pqServerOrder(bytes, key, new) }
        return (try? await mailbox.postServerOrder(username: new, body: wire)) != nil
    }

    /// The page's index, still signed for the old name, signed again for the new one, one seq up (same pageId, keys and
    /// pieces; the share card, which shows the old name, left out until the next edit). False when there is nothing
    /// to do or this device doesn't hold the key the page must be signed with.
    private func republishPage(_ voici: any VoiciComClient, old: String, new: String, adminRoot: Curve25519.Signing.PrivateKey) async throws -> Bool {
        guard let raw = try await voici.page(username: new) else { return false }
        if let idx = VoiciPage.parseVoiciPageIndex(raw), idx.username == new { return false }
        let sensitive = try await voici.accountKeys(username: new).sensitive
        let pub = HexUtil.encode(adminRoot.publicKey.rawRepresentation)
        guard sensitive.kind == "admin-root", sensitive.pub == pub,
              case .ok(let prev) = VoiciPage.checkVoiciPageIndex(raw, username: old, sensitiveKind: sensitive.kind, sensitivePub: sensitive.pub) else { return false }
        var body = prev
        body.username = new
        body.seq = prev.seq + 1
        body.issuedAt = now()
        body.pieces = prev.pieces.filter { $0.role != "share" }
        body.signerKind = "admin-root"
        let signed = try VoiciPage.signVoiciPageIndex(body, signerSeed: Array(adminRoot.rawRepresentation))
        try await voici.publish(username: new, index: signed.json)
        return true
    }

    private func resealMessages(_ voici: any VoiciComClient, old: String, new: String, key: [UInt8], device: @escaping VoiciDeviceSigner) async throws -> Bool {
        guard let blob = try await voici.messagesState(username: new),
              VoiciMessages.openMessagesState(stateKey: key, username: new, blob: blob) == nil,
              let state = VoiciMessages.openMessagesState(stateKey: key, username: old, blob: blob) else { return false }
        let sealed = try VoiciMessages.sealMessagesState(stateKey: key, username: new, version: (blob["version"]?.time ?? 0) + 1, state: state)
        try await voici.putMessagesState(username: new, blob: sealed, device: device)
        return true
    }

    private func resealCallHours(_ voici: any VoiciComClient, old: String, new: String, key: [UInt8], device: @escaping VoiciDeviceSigner) async throws -> Bool {
        guard let blob = try await voici.callSettings(username: new),
              VoiciCallSettingsSync.open(key: key, username: new, blob: blob) == nil,
              let value = VoiciCallSettingsSync.open(key: key, username: old, blob: blob) else { return false }
        let sealed = try VoiciCallSettingsSync.seal(key: key, username: new, version: VoiciCallSettingsSync.version(blob) + 1, settings: value)
        try await voici.putCallSettings(username: new, sealed: sealed, device: device)
        return true
    }
}

extension SettingsAccountRename {
    /// The Settings rename from its parts (LiveAccountRename wires the live ones, the tests the mock worlds). Before
    /// paying: this device's grant and what `.com` will drop (serving settings, direct access and names, the server
    /// order), read under the old name. After the rename: the grants and profiles, this phone's copy, then the carry.
    public static func make(client: any AccountNameChangeClient, server: any FlagshipServerClient, mailbox: any SecretMailboxClient,
                            direct: any DirectNamesClient, serverOrder: @escaping @MainActor () -> [String], carrier: AccountRenameCarrier,
                            adopt: @escaping @MainActor (PendingAccountRename, OpenedAccountKeys) -> Void,
                            now: @escaping () -> Int64 = { Int64(Date().timeIntervalSince1970 * 1000) }) -> SettingsAccountRename {
        SettingsAccountRename(
            preflight: { keys in
                let u = keys.username
                do {
                    let devicePub = HexUtil.encode(keys.deviceKey.publicKey.rawRepresentation)
                    let requestId = try AccountMetadata.generateDeviceId()
                    let issuedAt = now()
                    let path = "/api/accounts/\(u)/directory"
                    let sig = try keys.deviceKey.signature(for: AccountMetadata.canonicalDirectoryRequest(
                        accountId: u, deviceId: keys.deviceId, signerPubHex: devicePub, method: "GET", path: path, requestId: requestId, issuedAt: issuedAt))
                    let d = try await server.accountDirectory(
                        accountId: u, authorization: AccountDirectoryAuthorization(deviceId: keys.deviceId, signerPubHex: devicePub, requestId: requestId,
                                                                                   issuedAt: issuedAt, signatureHex: HexUtil.encode(sig)))
                    let serving = try await mailbox.fetchServing(username: u)
                    let state = try await direct.state(username: u)
                    return .go(ownGrantId: AccountRenameReHome.ownGrantIds(d, deviceId: keys.deviceId).first ?? "",
                               carry: AccountRenameCarry.of(serving: serving, direct: state, serverOrder: serverOrder()))
                } catch {
                    return .refuse(UserErrorText.of(error))
                }
            },
            settle: { rec, keys in
                try await AccountRenameReHome(client: client, server: server, now: now).run(rec: rec, keys: keys)
                adopt(rec, keys)
                await carrier.run(rec: rec, keys: keys)
            })
    }
}
