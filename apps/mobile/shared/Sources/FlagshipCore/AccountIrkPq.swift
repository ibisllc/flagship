import Foundation
import CryptoKit

/// The account key's (IRK's) ML-DSA-65 half, derived (pq-suites.md §25, 0.5 gate B-1, Q-B1-1 (c)):
///   accountIrkMldsaSeed = HKDF-SHA256(IKM = the IRK's Ed25519 seed, salt "", info "flagship/account-irk-mldsa/v1", 32)
/// The IRK seed is itself HKDF(UMK), so every device of the account (and the webapp) signs as the account key under
/// strict, and each IRK (a new version, a new account root) has its own ML-DSA key. `.com` keeps the first ML-DSA key
/// per Ed25519 key, so an IRK bound to a random key before 0.5 keeps it until the account's next IRK.
/// Vectors: `packages/protocol/test-vectors/account-irk-pq/vectors.json`.
public enum AccountIrkPq {
    public static let info = "flagship/account-irk-mldsa/v1"

    public struct Failure: Error, Equatable { public let code: String }

    public static func mldsaSeed(irkSeed: [UInt8]) throws -> [UInt8] {
        guard irkSeed.count == 32 else { throw Failure(code: "account-irk-seed") }
        let k = HKDF<SHA256>.deriveKey(inputKeyMaterial: SymmetricKey(data: irkSeed), salt: Data(), info: Data(info.utf8), outputByteCount: 32)
        return k.withUnsafeBytes { [UInt8]($0) }
    }

    /// The derived ML-DSA-65 public key (1952 bytes), hex.
    public static func mldsaPubHex(irkSeed: [UInt8]) throws -> String {
        PqBin.hex(try PqHybrid.mldsa65PublicKey(seed: try mldsaSeed(irkSeed: irkSeed)))
    }
}
