import Foundation
import CryptoKit

public struct VaultGenesisV3: Equatable, Sendable {
    public var vaultId: String
    public var ownerPub: String
    public var ownerGeneration: Int64
    public var policyDigest: String
    public var recoveryPub: String
    public init(vaultId: String, ownerPub: String, ownerGeneration: Int64, policyDigest: String, recoveryPub: String) {
        self.vaultId = vaultId; self.ownerPub = ownerPub; self.ownerGeneration = ownerGeneration
        self.policyDigest = policyDigest; self.recoveryPub = recoveryPub
    }
}
public struct VaultWriterEnrollmentV3: Equatable, Sendable {
    public var vaultId: String
    public var genesisDigest: String
    public var stateDigest: String
    public var grantId: String
    public var writerPub: String
    public var permissionsDigest: String
    public var pairingSession: String
    public var challenge: String
    public init(vaultId: String, genesisDigest: String, stateDigest: String, grantId: String, writerPub: String, permissionsDigest: String, pairingSession: String, challenge: String) {
        self.vaultId = vaultId; self.genesisDigest = genesisDigest; self.stateDigest = stateDigest; self.grantId = grantId
        self.writerPub = writerPub; self.permissionsDigest = permissionsDigest; self.pairingSession = pairingSession; self.challenge = challenge
    }
}
/// Byte/signature primitives only. Pairing must authenticate the expected owner/genesis and exact intended writer key.
public enum VaultAuthorityV3 {
    public static let genesisTag = "flagship/vault-genesis/v3"
    public static let enrollmentTag = "flagship/vault-writer-enrollment/v3"
    private static func hex(_ text: String, _ length: Int) -> Bool {
        text.utf8.count == length && text.utf8.allSatisfy { (48...57).contains($0) || (97...102).contains($0) }
    }
    public static func genesisCanonical(_ g: VaultGenesisV3) throws -> [UInt8] {
        guard hex(g.vaultId, 32), hex(g.ownerPub, PqHybrid.sigPublicKeyLen * 2), g.ownerGeneration >= 0,
              g.ownerGeneration <= 9_007_199_254_740_991, hex(g.policyDigest, 64), g.recoveryPub.isEmpty || hex(g.recoveryPub, PqHybrid.sigPublicKeyLen * 2) else { throw VaultError("vault-genesis-malformed") }
        return Array([genesisTag, g.vaultId, "hybrid-ed25519-mldsa65/v1", g.ownerPub, String(g.ownerGeneration), g.policyDigest, g.recoveryPub].joined(separator: "|").utf8)
    }
    public static func genesisDigest(_ g: VaultGenesisV3) throws -> String {
        CanonicalJson.hex(Array(SHA256.hash(data: Data(try genesisCanonical(g)))))
    }
    public static func signGenesis(_ g: VaultGenesisV3, ownerSecret: [UInt8]) throws -> String {
        CanonicalJson.hex(try PqHybrid.hybridSign(secretKey: ownerSecret, purpose: genesisTag, payload: genesisCanonical(g)))
    }
    public static func verifyGenesis(_ g: VaultGenesisV3, signature: String) -> Bool {
        do {
            guard hex(signature, PqHybrid.sigLen * 2) else { return false }
            try PqHybrid.hybridVerify(publicKey: CanonicalJson.hexToBytes(g.ownerPub), purpose: genesisTag, payload: genesisCanonical(g), signature: CanonicalJson.hexToBytes(signature))
            return true
        } catch { return false }
    }
    public static func enrollmentCanonical(_ e: VaultWriterEnrollmentV3) throws -> [UInt8] {
        guard hex(e.vaultId, 32), hex(e.grantId, 32), hex(e.writerPub, PqHybrid.sigPublicKeyLen * 2),
              [e.genesisDigest, e.stateDigest, e.permissionsDigest, e.pairingSession, e.challenge].allSatisfy({ hex($0, 64) }) else { throw VaultError("vault-enrollment-malformed") }
        return Array([enrollmentTag, e.vaultId, e.genesisDigest, e.stateDigest, e.grantId, e.writerPub, e.permissionsDigest, e.pairingSession, e.challenge].joined(separator: "|").utf8)
    }
    public static func verifyWriterPossession(_ e: VaultWriterEnrollmentV3, signature: String) -> Bool {
        do {
            guard hex(signature, PqHybrid.sigLen * 2) else { return false }
            try PqHybrid.hybridVerify(publicKey: CanonicalJson.hexToBytes(e.writerPub), purpose: enrollmentTag, payload: enrollmentCanonical(e), signature: CanonicalJson.hexToBytes(signature))
            return true
        } catch { return false }
    }
}
