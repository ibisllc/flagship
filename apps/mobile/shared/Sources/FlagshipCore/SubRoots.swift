import Foundation
import CryptoKit

/// Purpose sub-roots and what each one derives (docs/architecture-v2/pq-suites.md §26.3.1, §28.1.1, §34.5; Q01 P15).
/// Swift port of `packages/protocol/src/subRoots.ts`.
///
/// A member device never holds the UMK. It holds only the sub-roots its credential was granted (sealed to it at
/// enrolment, §34.4), and every derivation that used to start from the UMK starts from one of them with the same
/// formula and label: the sub-root stands where the UMK stood. An admin phone derives the sub-roots from its SRK and
/// runs the same functions, so every device of an account reaches the same per-app ids and keys.
///
///   visitor root      → account id (AID), per-app visitor ids (`flagship/app-aid/v2`)
///   directory key     → the account profile key, the device-directory key, credential and person labels
///   household key     → itself (seals invite bundles and share owner notes)
///   thread-seed root  → voi.ci: messages secret, inbox and owner keys, drafts, messages state, call settings
///   vault root        → Vault id, owner key, per-server slot
///   wallet key        → itself (delivered only to credentials holding `wallet`)
public struct SubRootError: Error, Equatable, CustomStringConvertible {
    /// "bad-encoding" | "decrypt-failed" | "needs-approval"
    public let code: String
    /// The permission an admin device must grant first (`needs-approval`).
    public let need: String?
    public init(_ code: String, need: String? = nil) { self.code = code; self.need = need }
    public var description: String { "sub-roots: \(code)\(need.map { " (\($0))" } ?? "")" }
}

public enum SubRoots {
    public static let tagCredentialLabel = "flagship/credential-label/v1"
    public static let tagPersonLabel = "flagship/person-label/v1"
    /// The account profile's key version while the SRK has no generation of its own (P27 bumps it with a fresh SRK).
    public static let profileKeyVersion: Int64 = 1

    public static let visitorRoot = "visitor-root"
    public static let directoryKey = "directory-key"
    public static let householdKey = "household-key"
    public static let threadSeedRoot = "thread-seed-root"
    public static let vaultRoot = "vault-root"
    public static let wallet = "wallet"

    /// The sub-root (or wallet key) each `use:*` / `wallet` permission unlocks (§34.5).
    public static let permission: [String: String] = [
        directoryKey: "use:directory", householdKey: "use:household", threadSeedRoot: "use:calls",
        vaultRoot: "use:vault", visitorRoot: "use:apps", wallet: "wallet",
    ]

    static func need32(_ root: [UInt8]?) throws -> [UInt8] {
        guard let root, root.count == 32 else { throw SubRootError("bad-encoding") }
        return root
    }

    /// The sub-roots and wallet key a device holds, by name, from what it was delivered (§34.4) or, on an admin phone,
    /// from the UMK and SRK it keeps. Anything else in `delivered` (the UMK, the SRK) stays out.
    public static func held(_ delivered: [String: [UInt8]]) throws -> [String: [UInt8]] {
        var out: [String: [UInt8]] = [:]
        if let srk = delivered["srk"] {
            do { out = try EnrolmentV3.deriveSubRoots(srk: srk) } catch { throw SubRootError("bad-encoding") }
        }
        for name in permission.keys {
            if let v = delivered[name] { out[name] = try need32(v) }
        }
        if out[wallet] == nil, let umk = delivered["umk"] { out[wallet] = VoucherWalletSync.deriveKey(umk: try need32(umk)) }
        return out
    }

    /// The named root, or `needs-approval` naming the permission an admin device must grant first.
    public static func require(_ held: [String: [UInt8]], _ name: String) throws -> [UInt8] {
        guard let v = held[name] else { throw SubRootError("needs-approval", need: permission[name]) }
        return try need32(v)
    }

    // MARK: visitor root (`use:apps`)

    /// The account's AID (`flagship/account-id/v1`) from the visitor root.
    public static func visitorAccountId(_ visitorRoot: [UInt8]) throws -> Curve25519.Signing.PrivateKey {
        guard let k = ServiceInvite.deriveAccountId(umkSeed: Data(try need32(visitorRoot))) else { throw SubRootError("bad-encoding") }
        return k
    }

    /// The per-app visitor id (`flagship/app-aid/v2|<zone>|<appRef>`) from the visitor root.
    public static func visitorAppAccountId(_ visitorRoot: [UInt8], accountZone: String, appRef: String) throws -> Curve25519.Signing.PrivateKey {
        guard let k = ServiceInvite.deriveAppAccountId(umkSeed: Data(try need32(visitorRoot)), accountZone: accountZone, appRef: appRef) else {
            throw SubRootError("bad-encoding")
        }
        return k
    }

    // MARK: directory key (`use:directory`)

    /// The account profile key (the display name, `com.profile-write`).
    public static func directoryProfileKey(_ directoryKey: [UInt8]) throws -> [UInt8] {
        [UInt8](try AccountMetadata.deriveAccountProfileKey(umk: Data(try need32(directoryKey))))
    }

    public static func directoryDeviceKey(_ directoryKey: [UInt8]) throws -> [UInt8] {
        [UInt8](try AccountMetadata.deriveDeviceDirectoryKey(umk: Data(try need32(directoryKey))))
    }

    static func labelKey(_ directoryKey: [UInt8], _ info: String) throws -> SymmetricKey {
        let prk = HKDF<SHA256>.extract(inputKeyMaterial: SymmetricKey(data: try need32(directoryKey)), salt: [UInt8](repeating: 0, count: 32))
        return HKDF<SHA256>.expand(pseudoRandomKey: prk, info: Data(info.utf8), outputByteCount: 32)
    }

    static func idBytes(_ id: String, _ n: Int) throws -> [UInt8] {
        guard CanonicalJson.isLowerHex(id, bytes: n) else { throw SubRootError("bad-encoding") }
        return try CanonicalJson.hexToBytes(id)
    }

    static func labelAad(_ accountId: String, _ subjectId: String, _ subjectBytes: Int) throws -> [UInt8] {
        try idBytes(accountId, 16) + idBytes(subjectId, subjectBytes)
    }

    static func validName(_ name: String) throws -> String {
        do { return try AccountMetadata.validateDisplayName(name) } catch { throw SubRootError("bad-encoding") }
    }

    static func sealLabel(_ key: SymmetricKey, _ aad: [UInt8], _ name: String, nonce: [UInt8]?) throws -> String {
        let n = nonce ?? PqBin.random(12)
        guard n.count == 12 else { throw SubRootError("bad-encoding") }
        let box = try AES.GCM.seal(Data(try validName(name).utf8), using: key, nonce: try AES.GCM.Nonce(data: n), authenticating: Data(aad))
        return CanonicalJson.hex(n) + CanonicalJson.hex([UInt8](box.ciphertext) + [UInt8](box.tag))
    }

    static func openLabel(_ key: SymmetricKey, _ aad: [UInt8], _ label: String) throws -> String {
        guard CanonicalJson.isLowerHex(label), label.count >= 2 * (12 + 16 + 1), let b = try? CanonicalJson.hexToBytes(label) else {
            throw SubRootError("bad-encoding")
        }
        let pt: Data
        do {
            let box = try AES.GCM.SealedBox(nonce: try AES.GCM.Nonce(data: b[0..<12]), ciphertext: b[12..<(b.count - 16)], tag: b[(b.count - 16)...])
            pt = try AES.GCM.open(box, using: key, authenticating: Data(aad))
        } catch {
            throw SubRootError("decrypt-failed")
        }
        guard let s = String(data: pt, encoding: .utf8) else { throw SubRootError("bad-encoding") }
        return try validName(s)
    }

    /// §28.1.1: `nonce(12) ‖ AES-256-GCM(key, nonce, aad = accountId(16) ‖ credId(32), utf8(name))`, hex.
    public static func sealCredentialLabel(_ directoryKey: [UInt8], accountId: String, credId: String, name: String, nonce: [UInt8]? = nil) throws -> String {
        try sealLabel(try labelKey(directoryKey, tagCredentialLabel), try labelAad(accountId, credId, 32), name, nonce: nonce)
    }

    public static func openCredentialLabel(_ directoryKey: [UInt8], accountId: String, credId: String, label: String) throws -> String {
        try openLabel(try labelKey(directoryKey, tagCredentialLabel), try labelAad(accountId, credId, 32), label)
    }

    /// §28.1: a person's sealed name, as §28.1.1 with `flagship/person-label/v1` and `aad = accountId(16) ‖ personId(16)`.
    public static func sealPersonLabel(_ directoryKey: [UInt8], accountId: String, personId: String, name: String, nonce: [UInt8]? = nil) throws -> String {
        try sealLabel(try labelKey(directoryKey, tagPersonLabel), try labelAad(accountId, personId, 16), name, nonce: nonce)
    }

    public static func openPersonLabel(_ directoryKey: [UInt8], accountId: String, personId: String, label: String) throws -> String {
        try openLabel(try labelKey(directoryKey, tagPersonLabel), try labelAad(accountId, personId, 16), label)
    }

    /// The account profile sealed under the directory key's profile key (`account-profile`, the accountMetadata AAD).
    public static func sealProfile(_ directoryKey: [UInt8], accountId: String, displayName: String, revision: Int64,
                                   nonce: [UInt8]? = nil) throws -> AccountMetadataCiphertext {
        let coords = AccountMetadataCoordinates(accountId: accountId, recordType: .accountProfile, revision: revision, keyVersion: profileKeyVersion)
        return try AccountMetadata.encrypt(displayName: displayName, keyBytes: Data(try directoryProfileKey(directoryKey)), coordinates: coords,
                                           nonceData: nonce.map { Data($0) })
    }

    public static func openProfile(_ directoryKey: [UInt8], accountId: String, revision: Int64, keyVersion: Int64,
                                   ciphertext: AccountMetadataCiphertext) throws -> String {
        let coords = AccountMetadataCoordinates(accountId: accountId, recordType: .accountProfile, revision: revision, keyVersion: keyVersion)
        return try AccountMetadata.decrypt(ciphertext: ciphertext, keyBytes: Data(try directoryProfileKey(directoryKey)), coordinates: coords)
    }

    /// The digest a `com.profile-write` command names: SHA-256(nonce ‖ ciphertext) of the sealed profile.
    public static func profileDigest(nonceHex: String, ciphertextHex: String) throws -> String {
        guard CanonicalJson.isLowerHex(nonceHex, bytes: 12), CanonicalJson.isLowerHex(ciphertextHex) else { throw SubRootError("bad-encoding") }
        return CanonicalJson.hex(Array(SHA256.hash(data: Data(try CanonicalJson.hexToBytes(nonceHex) + CanonicalJson.hexToBytes(ciphertextHex)))))
    }

    /// The digest a `com.device-label` command names: SHA-256 of the sealed label's bytes.
    public static func labelDigest(_ label: String) throws -> String {
        guard CanonicalJson.isLowerHex(label) else { throw SubRootError("bad-encoding") }
        return CanonicalJson.hex(Array(SHA256.hash(data: Data(try CanonicalJson.hexToBytes(label)))))
    }

    /// The digest a `com.push-token` command names: SHA-256 of the provider token's UTF-8 bytes.
    public static func pushTokenDigest(_ providerToken: String) throws -> String {
        guard !providerToken.isEmpty else { throw SubRootError("bad-encoding") }
        return CanonicalJson.hex(Array(SHA256.hash(data: Data(providerToken.utf8))))
    }

    // MARK: vault root (`use:vault`)

    public static func vaultKeys(_ vaultRoot: [UInt8], serverDomain: String? = nil) throws -> VaultKeys {
        try FlagshipVault.keys(umk: try need32(vaultRoot), serverDomain: serverDomain)
    }

    // MARK: thread-seed root (`use:calls`)

    public struct ThreadKeys: Sendable {
        public let messagesSecret: [UInt8]
        public let draftsKey: [UInt8]
        public let messagesStateKey: [UInt8]
        public let callSettingsKey: [UInt8]
    }

    /// voi.ci's per-account secrets from the thread-seed root (the same labels the UMK used).
    public static func threadKeys(_ threadSeedRoot: [UInt8]) throws -> ThreadKeys {
        let t = try need32(threadSeedRoot)
        return ThreadKeys(messagesSecret: VoiciMessages.deriveMessagesSecret(umk: t), draftsKey: VoiciMessages.deriveVoiciDraftsKey(umk: t),
                          messagesStateKey: VoiciMessages.deriveMessagesStateKey(umk: t), callSettingsKey: VoiciCallSettingsSync.deriveKey(umk: t))
    }

    public static func threadInboxKey(_ threadSeedRoot: [UInt8], pageId: String, inboxEpoch: Int64) throws -> (seed: [UInt8], publicKey: [UInt8]) {
        try VoiciMessages.deriveVoiciInboxKey(umk: try need32(threadSeedRoot), pageId: pageId, inboxEpoch: inboxEpoch)
    }

    public static func threadOwnerSignKey(_ threadSeedRoot: [UInt8], pageId: String, inboxEpoch: Int64) throws -> (seed: [UInt8], publicKey: [UInt8]) {
        try VoiciMessages.deriveVoiciOwnerSignKey(umk: try need32(threadSeedRoot), pageId: pageId, inboxEpoch: inboxEpoch)
    }
}
