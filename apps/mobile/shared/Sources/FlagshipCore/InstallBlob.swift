import Foundation
import CryptoKit
import FlagshipAPI

/// Phone-issued InstallBlob — the on-wire shape mirroring
/// apps/web/public/webapp/lib/buildDraft.js `canonicalInstallBlob`.
/// Both sides derive their signature input from `canonicalBytes()` so
/// the wire-format bytes are guaranteed identical.
///
/// The blob authorizes a freshly-booted server to register itself with
/// `.com` and serve traffic. It contains:
///   - the canonical FQDN `<serverName>.<username>.flagship.services`
///   - the IRK pubkey of the phone (the account-owner key)
///   - a delegated Ed25519 pubkey the server may use for its own ops
///   - the AuthCode + the user's IRK signature over it
///   - the RCK Ed25519 pubkey routing-control key
/// + a separate IRK signature over the canonical bytes (blobSignature).
public struct InstallBlob: Equatable, Sendable {
    public static let canonicalTag = "flagship/install-blob/v1"

    public var version: Int
    public var serverDomain: String
    public var username: String
    public var serverName: String
    public var phoneDelegatedPubKey: Data    // 32 bytes Ed25519
    public var registrationUrl: String
    public var authCode: AuthCode
    public var authCodeUserSignature: Data   // 64 bytes Ed25519
    // v2: blob.issuedAt + blob.expiresAt removed. authCode.expiresAt is
    // the sole TTL on the recipe.
    public var installerGitRef: String
    public var rckPubKey: Data               // 32 bytes Ed25519
    /// Boot-unlock policy chosen at server creation: "auto" (self-unlock via
    /// a box-sealed lease, the default) or "approve" (phone-gated every boot).
    /// Optional + conditionally appended to canonicalBytes for backward
    /// compatibility — nil ⇒ legacy bytes (consumers treat absence as "auto").
    public var bootUnlockMode: String?
    /// Disk-encryption policy chosen at server creation: "luks" (the default —
    /// LUKS-encrypt the data disk) or "none" (plaintext, for boxes that can't
    /// keep network at boot, e.g. Wi-Fi-only). Optional + conditionally
    /// appended LAST to canonicalBytes with a `de=` prefix; nil ⇒ omitted ⇒
    /// legacy bytes verify unchanged ⇒ consumers treat absence as "luks".
    /// MUST match the TS `de=<mode>` append byte-for-byte.
    public var diskEncryption: String?

    public init(
        version: Int = 2,
        serverDomain: String,
        username: String,
        serverName: String,
        phoneDelegatedPubKey: Data,
        registrationUrl: String = Endpoints.registrationUrl,
        authCode: AuthCode,
        authCodeUserSignature: Data,
        installerGitRef: String = BoxRelease.commit,
        rckPubKey: Data,
        bootUnlockMode: String? = nil,
        diskEncryption: String? = nil
    ) {
        self.version = version
        self.serverDomain = serverDomain
        self.username = username
        self.serverName = serverName
        self.phoneDelegatedPubKey = phoneDelegatedPubKey
        self.registrationUrl = registrationUrl
        self.authCode = authCode
        self.authCodeUserSignature = authCodeUserSignature
        self.installerGitRef = installerGitRef
        self.rckPubKey = rckPubKey
        self.bootUnlockMode = bootUnlockMode
        self.diskEncryption = diskEncryption
    }

    /// Canonical bytes — pipe-separated, tag prefix kept at v1 for the
    /// signature domain (the inner `version` field discriminates v1
    /// vs v2 inputs by byte difference). MUST match the TS
    /// `canonicalInstallBlob` byte-for-byte.
    /// The whole install blob as one value: these canonical bytes and the AuthCode's own, each length-prefixed
    /// (`<byte count>|<bytes>`). What a recipe pin signs (packages/protocol `installBlobDigest`); vectors:
    /// test-vectors/recipe-producer/.
    public func digestHex() -> String {
        var h = SHA256()
        for part in [canonicalBytes(), authCode.canonicalBytes()] {
            h.update(data: Data("\(part.count)|".utf8))
            h.update(data: part)
        }
        return HexUtil.encode(Data(h.finalize()))
    }

    public func canonicalBytes() -> Data {
        var parts: [String] = [
            InstallBlob.canonicalTag,
            String(version),
            serverDomain,
            username,
            serverName,
            HexUtil.encode(phoneDelegatedPubKey),
            registrationUrl,
            authCode.serial,
            HexUtil.encode(authCode.userPubKey),
            HexUtil.encode(authCodeUserSignature),
            installerGitRef,
            HexUtil.encode(rckPubKey),
        ]
        // Backward-compatible: absent ⇒ exact legacy bytes; present ⇒ appended
        // last so the signer commits to it. MUST match TS canonicalInstallBlob.
        if let mode = bootUnlockMode { parts.append(mode) }
        // diskEncryption appended LAST, after bootUnlockMode, with a `de=` prefix
        // that can't collide with a bootUnlockMode ("auto"/"approve") token.
        // Absent ⇒ omitted (legacy bytes verify unchanged). The signer
        // commits to it, so a relay can neither strip it (sig fails) nor flip
        // "luks"→"none" to downgrade an encrypted box to plaintext. MUST match
        // the TS canonicalInstallBlob `de=${mode}` append byte-for-byte.
        if let de = diskEncryption {
            parts.append("de=\(de)")
        }
        return Data(parts.joined(separator: "|").utf8)
    }
}

public struct AuthCode: Equatable, Sendable {
    public static let canonicalTag = "flagship/auth-code/v1"

    public var version: Int
    public var serial: String
    public var username: String
    public var serverName: String
    public var serverDomain: String
    public var delegatedPubKey: Data   // Ed25519
    public var userPubKey: Data        // Ed25519 (IRK)
    public var issuedAt: Int64
    public var expiresAt: Int64
    /// Slice D (docs/device-admin-tier-spec.md §1.3, D-1) — the account's pinned
    /// ADMIN MASTER ROOT pubkey (32 bytes Ed25519). Optional + backward-compatible:
    /// absent ⇒ canonical bytes are byte-identical to pre-D (old signatures still
    /// verify); present ⇒ appended `ar=<hex>` LAST so the IRK signs over it and a
    /// relay can neither strip nor swap the box's admin anchor. Mirrors the TS
    /// `canonicalAuthCode` in packages/protocol/src/installBlob.ts byte-for-byte.
    public var adminRootPubKey: Data?

    public init(
        version: Int = 1,
        serial: String,
        username: String,
        serverName: String,
        serverDomain: String,
        delegatedPubKey: Data,
        userPubKey: Data,
        issuedAt: Int64,
        expiresAt: Int64,
        adminRootPubKey: Data? = nil
    ) {
        self.version = version; self.serial = serial; self.username = username
        self.serverName = serverName; self.serverDomain = serverDomain
        self.delegatedPubKey = delegatedPubKey; self.userPubKey = userPubKey
        self.issuedAt = issuedAt; self.expiresAt = expiresAt
        self.adminRootPubKey = adminRootPubKey
    }

    public func canonicalBytes() -> Data {
        var parts: [String] = [
            AuthCode.canonicalTag,
            String(version),
            serial,
            username,
            serverName,
            serverDomain,
            HexUtil.encode(delegatedPubKey),
            HexUtil.encode(userPubKey),
            String(issuedAt),
            String(expiresAt),
        ]
        // Slice D backward-compatible extension — MUST match TS canonicalAuthCode:
        // an AuthCode WITHOUT adminRootPubKey yields the EXACT pre-D bytes; present
        // ⇒ appended with an `ar=` prefix (can't collide with the fixed hex/number
        // tokens above), committing the signer to it.
        if let ar = adminRootPubKey {
            parts.append("ar=\(HexUtil.encode(ar))")
        }
        return Data(parts.joined(separator: "|").utf8)
    }

    public static let adminCanonicalTag = "flagship/auth-code-admin/v1"

    /// An admin device's approval of this new server: adding a server is
    /// admin-only (owner rule 2026-10-16) and `.com` refuses an AuthCode on an
    /// admin-pinned account without it. The admin root signs
    /// `flagship/auth-code-admin/v1|<canonicalBytes()>`, which commits to the
    /// `ar=` root the box will pin; an AuthCode without one has no admin form.
    /// Pinned by packages/protocol/test-vectors/add-server/vectors.json.
    public func adminCanonicalBytes() throws -> Data {
        guard let ar = adminRootPubKey, ar.count == 32 else { throw AuthCodeAdminError.noAdminRoot }
        return Data("\(AuthCode.adminCanonicalTag)|".utf8) + canonicalBytes()
    }
}

public enum AuthCodeAdminError: Error, Equatable {
    case noAdminRoot
}

/// The IRK-signed username claim. v2 binds the AID and admin-root keys the body carries (an absent one is the empty
/// field), so a captured claim can't be replayed with other keys. Pinned by
/// packages/protocol/test-vectors/claim-username/vectors.json.
public enum UsernameClaim {
    public static let canonicalTag = "flagship/claim-username/v2"
    public static func canonicalBytes(
        username: String, irkPubHex: String, aidPubHex: String?, adminRootPubHex: String?, issuedAt: Int64
    ) -> Data {
        Data([
            canonicalTag, username, irkPubHex.lowercased(), aidPubHex?.lowercased() ?? "",
            adminRootPubHex?.lowercased() ?? "", String(issuedAt),
        ].joined(separator: "|").utf8)
    }
}

public enum RckRegister {
    public static let canonicalTag = "flagship/rck-register/v1"
    public static func canonicalBytes(username: String, subdomain: String, rckPubHex: String, issuedAt: Int64) -> Data {
        Data([canonicalTag, username, subdomain, rckPubHex, String(issuedAt)].joined(separator: "|").utf8)
    }

    /// The `server` of a `com.rck-register` command (pq-suites.md §36.2; protocol `rckRegisterServerRef`): the server
    /// joins no state before it exists, so the command commits to its name.
    public static func serverRef(subdomain: String) -> String {
        CanonicalJson.sha256Hex("flagship/rck-server/v1|" + subdomain.lowercased())
    }
}

/// The two `.com` commands that create a server (Q01 P34, pq-suites.md §36): `com.server-create` names the label and
/// commits to the exact AuthCode, `com.rck-register` registers its routing key. Signed by the creating phone's own
/// credential (permission `admin`); the AuthCode then carries 64 zero bytes in place of the IRK signature.
public enum ServerCreateCommands {
    /// The signature field of a code `.com` admitted on a command (`COMMAND_AUTH_CODE_SIGNATURE`).
    public static let authCodeMarker = Data(count: 64)

    public static func serverCreatePayload(_ code: AuthCode) -> [String: JSONValue] {
        ["name": .string(code.serverName), "authCodeDigest": .string(CanonicalJson.sha256Hex([UInt8](code.canonicalBytes())))]
    }

    public static func rckRegisterPayload(subdomain: String, rckPubHex: String) -> [String: JSONValue] {
        ["server": .string(RckRegister.serverRef(subdomain: subdomain)), "rckPub": .string(rckPubHex)]
    }
}

/// Revoke a previously issued auth-code so a freshly-booted box that
/// presents that serial gets rejected by `.com`. User-facing this is
/// the "Cancel order" action on a pending pod. The protocol-level
/// tag matches packages/protocol/src/auth.ts `TAG_AUTH_CODE_REVOKE`.
public enum AuthCodeRevoke {
    public static let canonicalTag = "flagship/auth-code-revoke/v1"
    public static func canonicalBytes(serial: String, username: String, issuedAt: Int64) -> Data {
        Data([canonicalTag, serial, username, String(issuedAt)].joined(separator: "|").utf8)
    }
}

/// Release a reserved server name so it can be claimed again. An
/// abandoned/failed install leaves the name pinned by its RCK routing
/// record; revoking the auth-code alone doesn't free it. The
/// IRK-signed envelope POSTs to `.com`'s `/api/server/release`, which
/// drops the routing record + active auth-codes + the server record.
/// The protocol-level tag matches packages/protocol/src/auth.ts
/// `TAG_RELEASE_SERVER_NAME` (`tag|username|serverDomain|issuedAt`).
public enum ReleaseServerName {
    public static let canonicalTag = "flagship/release-server-name/v1"
    public static func canonicalBytes(username: String, serverDomain: String, issuedAt: Int64) -> Data {
        Data([canonicalTag, username, serverDomain, String(issuedAt)].joined(separator: "|").utf8)
    }
}

/// Undo of a lost/stolen/decommissioned `ServerRevocationClaim` for the same
/// box. Its own tag (not a revocation with a "restore" reason) so a signature
/// that kills a box can never be replayed to revive one. Signed by the
/// sensitive-order key, like `ReleaseServerName`. Matches
/// packages/protocol/src/installBlob.ts `canonicalServerUnrevocation`.
public enum ServerUnrevocation {
    public static let canonicalTag = "flagship/server-unrevoke/v1"
    public static func canonicalBytes(username: String, serverDomain: String, issuedAt: Int64) -> Data {
        Data([canonicalTag, username, serverDomain, String(issuedAt)].joined(separator: "|").utf8)
    }
}

/// #43 — list the account's OUTSTANDING install orders. Signed by the
/// account IRK; the cloud verifies it against the registered irkPubHex
/// before returning the in-flight orders, the authority the phone
/// reconciles its local pending-server cache against. The protocol-level
/// tag matches packages/control-plane/src/outstandingOrders.ts
/// (`tag|username|issuedAt`).
public enum OutstandingOrders {
    public static let canonicalTag = "flagship/outstanding-orders/v1"
    public static func canonicalBytes(username: String, issuedAt: Int64) -> Data {
        Data([canonicalTag, username, String(issuedAt)].joined(separator: "|").utf8)
    }
}

/// P13 — per-server kill-switch envelope. Signed by the account IRK
/// to declare a server DEAD on its next boot. Unlike ReleaseServerName
/// (which frees the name so it can be re-claimed), this is the
/// "brick the box" path used when a phone/box is lost, stolen, or
/// being decommissioned. The protocol-level tag matches
/// packages/protocol/src/auth.ts `TAG_REVOKE`
/// (`tag|userId|revokedServerId|reason|issuedAt`).
public enum ServerRevocationClaim {
    public static let canonicalTag = "flagship/revoke/v1"
    /// Fixed reason vocabulary. Must match @flagship/protocol
    /// `RevocationReason` + the Android `ServerRevocationClaim.REASONS`
    /// + the webapp `REVOCATION_REASONS` constant.
    public static let reasons = ["lost", "stolen", "decommissioned"]
    public static func canonicalBytes(
        userId: String,
        revokedServerId: String,
        reason: String,
        issuedAt: Int64
    ) -> Data {
        Data([
            canonicalTag,
            userId,
            revokedServerId,
            reason,
            String(issuedAt),
        ].joined(separator: "|").utf8)
    }
}

/// B7 — Re-pair initiate envelope. Signed by the NEW IRK over a
/// claim that includes the OLD IRK pubkey (for .com's snapshot
/// match) + the NEW pubkey + a freshness timestamp. Mirrors
/// packages/protocol/src/auth.ts `TAG_RE_PAIR_INITIATE`.
public enum RePairInitiate {
    public static let canonicalTag = "flagship/re-pair-initiate/v1"
    public static func canonicalBytes(
        username: String,
        newIrkPubHex: String,
        oldIrkPubHex: String,
        issuedAt: Int64
    ) -> Data {
        Data([
            canonicalTag,
            username,
            newIrkPubHex.lowercased(),
            oldIrkPubHex.lowercased(),
            String(issuedAt),
        ].joined(separator: "|").utf8)
    }
}

/// Re-pair COMPLETE envelope. Signed by the NEW IRK — the key the
/// pending row installs — so `.com` finalizes a rotation only on the
/// instruction of whoever holds it. Mirrors
/// packages/protocol/src/recovery.ts `TAG_RE_PAIR_COMPLETE`.
///
/// Field shape is identical to the re-pair OBJECT (self-cancel)
/// envelope and both are signed by the same key, so the TAG is the only
/// thing separating "finish this recovery" from "abandon it". Never
/// reuse one signature for the other.
public enum RePairComplete {
    public static let canonicalTag = "flagship/re-pair-complete/v1"
    public static func canonicalBytes(
        username: String,
        newIrkPubHex: String,
        issuedAt: Int64
    ) -> Data {
        Data([
            canonicalTag,
            username,
            newIrkPubHex.lowercased(),
            String(issuedAt),
        ].joined(separator: "|").utf8)
    }
}

/// The recoverer cancels its own pending takeover (POST /api/users/:u/re-pair/object): the same fields as
/// `RePairComplete`, signed by the same key (the one the pending row would install), under its own tag. Mirrors
/// packages/protocol/src/recovery.ts `TAG_RE_PAIR_OBJECT` and the webapp's `objectRePair`.
public enum RePairObject {
    public static let canonicalTag = "flagship/re-pair-object/v1"
    public static func canonicalBytes(username: String, newIrkPubHex: String, issuedAt: Int64) -> Data {
        Data([canonicalTag, username, newIrkPubHex.lowercased(), String(issuedAt)].joined(separator: "|").utf8)
    }
}

/// V2 — Service URL-stem rename envelope. Signed by the user's current
/// IRK. The internal `serviceId` is preserved across renames; only the
/// user-visible `newDisplayLabel` changes. Mirrors
/// packages/protocol/src/auth.ts `TAG_SERVICE_RENAME`.
public enum ServiceRenameClaim {
    public static let canonicalTag = "flagship/service-rename/v1"
    public static func canonicalBytes(
        username: String,
        serviceId: String,
        newDisplayLabel: String,
        issuedAt: Int64
    ) -> Data {
        Data([
            canonicalTag,
            username,
            serviceId,
            newDisplayLabel.lowercased(),
            String(issuedAt),
        ].joined(separator: "|").utf8)
    }
}

/// #79A — attach an external (custom) domain to a service. Signed by the
/// user's current IRK. Mirrors @flagship/protocol
/// canonicalSetCustomDomain + the Android/webapp clients byte-for-byte
/// so Live == Mock on the wire (a drift here = "signed-by-IRK but .com
/// rejects the attach").
public enum SetCustomDomainClaim {
    public static let canonicalTag = "flagship/custom-domain/v1"
    public static func canonicalBytes(
        username: String,
        serviceId: String,
        fqdn: String,
        issuedAt: Int64
    ) -> Data {
        Data([
            canonicalTag,
            username,
            serviceId,
            fqdn.lowercased(),
            String(issuedAt),
        ].joined(separator: "|").utf8)
    }
}

/// E2 — Wipe & restart envelope. Signed by the OLD IRK over the
/// new IRK + new credentialID + SHA-256 of the new wrapped UMK.
/// Mirrors packages/protocol/src/auth.ts `TAG_WIPE_RESTART`.
public enum WipeRestartClaim {
    public static let canonicalTag = "flagship/wipe-restart/v1"
    public static func canonicalBytes(
        username: String,
        oldIrkPubHex: String,
        newIrkPubHex: String,
        newCredentialIdHex: String,
        newWrappedUmkHashHex: String,
        issuedAt: Int64
    ) -> Data {
        Data([
            canonicalTag,
            username,
            oldIrkPubHex.lowercased(),
            newIrkPubHex.lowercased(),
            newCredentialIdHex.lowercased(),
            newWrappedUmkHashHex.lowercased(),
            String(issuedAt),
        ].joined(separator: "|").utf8)
    }
}

/// Push-token registration claim. Mirrors
/// packages/protocol/src/auth.ts `TAG_PUSH_TOKEN_REGISTER` so the Worker
/// can `verifyPushTokenRegister` over the exact same bytes the phone
/// signed. Platform is one of `apns`, `fcm`, `webpush`; `providerToken`
/// is opaque to .com (APNs hex token or FCM registration ID).
public enum PushTokenRegister {
    public static let canonicalTag = "flagship/push-token-register/v2"
    public static func canonicalBytes(
        username: String,
        deviceId: String,
        platform: String,
        providerToken: String,
        pushX25519PubHex: String,
        issuedAt: Int64
    ) -> Data {
        Data([
            canonicalTag, username, deviceId, platform, providerToken, pushX25519PubHex, String(issuedAt)
        ].joined(separator: "|").utf8)
    }
}

/// Push-token REVOKE claim. Mirrors packages/protocol/src/auth.ts
/// `TAG_PUSH_TOKEN_REVOKE` so `.com` can `verifyPushTokenRevoke` over the
/// exact bytes the phone signed before deleting the device's push tether.
///
/// Revoke is IRK-signed: `.com` resolves the token's owner from the stored
/// row, looks up that user's registered IRK pub, and verifies this
/// signature. The envelope binds `tokenId` + `issuedAt` so a captured
/// signature can't be re-aimed at a different token nor replayed.
///
///   flagship/push-token-revoke/v1|<tokenId>|<issuedAt>
///
/// Byte-identical to the TS generator + the Kotlin mirror + the webapp —
/// pinned by `PushTokenRevokeCanonicalTests` here and
/// `packages/protocol/tests/pushTokenRevoke.test.ts`.
public enum PushTokenRevoke {
    public static let canonicalTag = "flagship/push-token-revoke/v1"
    public static func canonicalBytes(tokenId: String, issuedAt: Int64) -> Data {
        Data([canonicalTag, tokenId, String(issuedAt)].joined(separator: "|").utf8)
    }
}

/// Helper — every byte → 2 lowercase hex chars. Matches the JS side's
/// `bytesToHex`.
public enum HexUtil {
    public static func encode(_ data: Data) -> String {
        data.map { String(format: "%02x", $0) }.joined()
    }
    public static func decode(_ hex: String) -> Data? {
        guard hex.count % 2 == 0 else { return nil }
        var bytes = [UInt8]()
        bytes.reserveCapacity(hex.count / 2)
        var i = hex.startIndex
        while i < hex.endIndex {
            let next = hex.index(i, offsetBy: 2)
            guard let b = UInt8(hex[i..<next], radix: 16) else { return nil }
            bytes.append(b); i = next
        }
        return Data(bytes)
    }
}

/// Generates a 26-char hexlike serial — matches genSerial() in
/// create-server.js: a "01" prefix + 10 random bytes hexlified,
/// truncated to 26 chars.
public enum SerialGen {
    public static func random() -> String {
        let bytes = Data((0..<10).map { _ in UInt8.random(in: 0...255) })
        var s = "01"
        for b in bytes { s += String(format: "%02X", b) }
        return String(s.prefix(26))
    }
}
