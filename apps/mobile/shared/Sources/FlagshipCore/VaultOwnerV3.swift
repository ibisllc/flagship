import Foundation

/// Per-Vault owner identity; never present it alongside an account or registered-box identity.
public enum VaultOwnerV3 {
    public static func derive(umk: [UInt8], vaultId: String, generation: Int64) throws -> (publicKey: [UInt8], secretKey: [UInt8]) {
        guard umk.count == 32, vaultId.utf8.count == 32,
              vaultId.utf8.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) }),
              generation >= 0, generation <= 9_007_199_254_740_991 else { throw VaultError("bad-owner-derivation-input") }
        let context = "flagship/vault-owner-key/v3|\(vaultId)|ed25519-mldsa65-v1|\(generation)"
        var edSeed = FlagshipVault.hkdf(umk, context + "|ed25519")
        var mlSeed = FlagshipVault.hkdf(umk, context + "|ml-dsa-65")
        defer { PqBin.zero(&edSeed); PqBin.zero(&mlSeed) }
        return try PqHybrid.hybridSigKeygen(edSeed: edSeed, mldsaSeed: mlSeed)
    }
}
