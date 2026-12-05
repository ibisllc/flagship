import Foundation
import CryptoKit
import FlagshipArgon2
import FlagshipCore

/// Passphrase → prfSalt derivation for WebAuthn-PRF cloud recovery. This
/// is the iOS mirror of the webapp's canonical reference
/// `apps/web/public/recovery/recovery.js` (`derivePassphraseSecrets`). Any
/// drift here breaks cross-platform recovery: a passphrase enrolled on the
/// webapp must re-derive to the exact same prfSalt here, and vice-versa.
///
/// Contract (byte-for-byte with recovery.js):
/// ```
/// salt       = utf8("flagship.recovery.argon2.v1|" + username.lowercased())
/// masterKey  = Argon2id(passphrase_utf8, salt, t=3, m=46*1024 KiB, p=1, dkLen=32)
/// prfSalt    = HKDF-SHA256(ikm=masterKey, salt=<empty>, info=utf8("flagship.recovery.salt.v1"), L=32)
/// ```
///
/// `prfSalt` feeds WebAuthn's `prf.eval.first` and NEVER leaves the device.
/// Nothing derived from the passphrase is sent to `.com` or stored there
/// (owner decision 2026-12-04): the passkey's assertion alone gates the
/// download, and a wrong passphrase shows up as the AES-GCM unwrap failing
/// on the device.
///
/// The Argon2id work (46 MiB, t=3) takes ~1-2s — the flow is rare
/// (once per enrol / once per fresh-device recovery), so the latency is
/// acceptable and the offline-attack cost on a leaked ciphertext is high.
public enum RecoveryDerivation {

    /// Argon2id parameters (RFC 9106), pinned to match recovery.js.
    public static let argon2MemoryKiB: UInt32 = 46 * 1024 // 46 MiB
    public static let argon2Iterations: UInt32 = 3
    public static let argon2Parallelism: UInt32 = 1
    public static let argon2KeyBytes: UInt32 = 32

    /// `flagship.recovery.argon2.v1` — the per-user Argon2 salt namespace.
    /// The Argon2 salt itself is the lower-cased username; it only needs
    /// to be unique-per-passphrase to defeat rainbow tables, and a
    /// username is unique within Flagship + regenerable on a fresh device
    /// with no `.com` round-trip.
    public static let saltTag = "flagship.recovery.argon2.v1"

    /// HKDF `info` for the client-only PRF salt.
    static let prfSaltInfo = Data("flagship.recovery.salt.v1".utf8)

    /// The passphrase-derived secret: exactly 32 bytes, never sent anywhere.
    public struct Secrets: Sendable, Equatable {
        /// The WebAuthn PRF `eval.first` input — stays on-device.
        public let prfSalt: Data
        public init(prfSalt: Data) {
            self.prfSalt = prfSalt
        }
    }

    /// Argon2id-harden the passphrase, then HKDF the 32-byte master key
    /// into the PRF salt. Mirrors recovery.js exactly; see
    /// the known-answer vector in `RecoveryDerivationTests`.
    public static func derivePassphraseSecrets(
        _ passphrase: String,
        _ username: String
    ) throws -> Secrets {
        let salt = Data("\(saltTag)|\(username.lowercased())".utf8)
        let digest = try Argon2.hash(
            password: Data(passphrase.utf8),
            salt: salt,
            iterations: argon2Iterations,
            memory: argon2MemoryKiB,
            threads: argon2Parallelism,
            length: argon2KeyBytes,
            type: .id,
            version: .v13
        )
        let masterKey = SymmetricKey(data: digest.rawData)
        // HKDF-Extract+Expand with an empty salt (RFC 5869 default), the
        // same as recovery.js's `new Uint8Array()` HKDF salt.
        let prfSalt = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: masterKey,
            salt: Data(),
            info: prfSaltInfo,
            outputByteCount: 32
        ).withUnsafeBytes { Data($0) }
        return Secrets(prfSalt: prfSalt)
    }

    /// Record v4's Argon2id step (pq-suites.md §32.1 R2): `master = Argon2id(passphrase, "flagship/recovery-argon2/v4|" +
    /// accountId + "|" + personId)` with the same parameters; `RecoveryRecordV4.prfSalt(master:)` turns it into the PRF
    /// input. Salted by the random accountId and the admin person's id, not the username, so a rename keeps recovery working.
    public static func recordV4Master(_ passphrase: String, accountId: String, personId: String) throws -> [UInt8] {
        guard passphrase.count >= RecoveryRecordV4.passphraseMin else { throw RecoveryRecordV4.Failure.badEncoding }
        let digest = try Argon2.hash(
            password: Data(passphrase.utf8),
            salt: Data(try RecoveryRecordV4.argon2Salt(accountId: accountId, personId: personId)),
            iterations: argon2Iterations,
            memory: argon2MemoryKiB,
            threads: argon2Parallelism,
            length: argon2KeyBytes,
            type: .id,
            version: .v13
        )
        return Array(digest.rawData)
    }
}
