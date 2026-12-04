import Foundation
import CryptoKit

/// The disk key's copy on `.com`, quantum-safe (pq-suites.md §24), the Swift twin of
/// `packages/protocol/src/diskDeposit.ts` (same bytes, same codes).
///
/// The copy is hybrid-sealed (X-Wing) to the account receive key, derived from the account root:
///   accountKemSeed = HKDF-SHA256(UMK, salt "", info "flagship/account-kem/v1", 32)
/// whose public half the account key (IRK) vouches for on `.com` (`flagship/account-kem-binding/v1`), so the
/// installer and the box can seal to it. A server installed before 0.5 still has an X25519 copy: the device that
/// opens it seals the same key again and moves it (`/sealed-luks-key/hybrid`), once.
/// Vectors: `packages/protocol/test-vectors/disk-deposit/vectors.json`.
public enum DiskDeposit {
    public static let infoAccountKem = "flagship/account-kem/v1"
    public static let tagBinding = "flagship/account-kem-binding/v1"
    public static let purpose = "flagship/luks-deposit/v2"
    public static let tagMigration = "flagship/luks-deposit-hybrid/v1"

    public struct Failure: Error, Equatable, CustomStringConvertible {
        public let code: String
        public var description: String { code }
    }

    public static func accountKemSeed(umk: [UInt8]) throws -> [UInt8] {
        guard umk.count == 32 else { throw Failure(code: "account-kem-malformed") }
        let k = HKDF<SHA256>.deriveKey(inputKeyMaterial: SymmetricKey(data: umk), salt: Data(), info: Data(infoAccountKem.utf8), outputByteCount: 32)
        return k.withUnsafeBytes { [UInt8]($0) }
    }

    public static func accountKemPublicKey(kemSeed: [UInt8]) throws -> [UInt8] {
        try PqHybrid.hybridSealKeygen(seed: kemSeed).publicKey
    }

    public static func keyIdHex(_ kemPub: [UInt8]) -> String {
        PqBin.hex(PqHybrid.pqKeyId(suite: PqHybrid.suiteHybridSealV1, publicKey: kemPub))
    }

    public static func canonicalBinding(username: String, irkPubHex: String, kemPubHex: String, issuedAt: Int64) throws -> [UInt8] {
        guard let kem = PqBin.unhex(kemPubHex), kem.count == PqHybrid.sealPublicKeyLen, issuedAt >= 0 else { throw Failure(code: "account-kem-malformed") }
        return Array([tagBinding, username, irkPubHex, keyIdHex(kem), String(issuedAt)].joined(separator: "|").utf8)
    }

    /// The binding wire (`PUT /api/accounts/:u/account-kem`), signed by the account key.
    public static func bindingJson(username: String, kemSeed: [UInt8], irk: Curve25519.Signing.PrivateKey, issuedAt: Int64) throws -> Data {
        let u = username.lowercased()
        let irkPubHex = PqBin.hex([UInt8](irk.publicKey.rawRepresentation))
        let kemPubHex = PqBin.hex(try accountKemPublicKey(kemSeed: kemSeed))
        let sig = try irk.signature(for: Data(try canonicalBinding(username: u, irkPubHex: irkPubHex, kemPubHex: kemPubHex, issuedAt: issuedAt)))
        return try JSONSerialization.data(withJSONObject: [
            "v": 1, "username": u, "irkPubHex": irkPubHex, "kemPubHex": kemPubHex,
            "issuedAt": NSNumber(value: issuedAt), "signature": PqBin.hex([UInt8](sig)),
        ] as [String: Any])
    }

    /// Whether a stored copy is the hybrid form (else the pre-0.5 X25519 copy, read only to migrate it).
    public static func isHybrid(_ sealed: [UInt8]) -> Bool {
        let magic = Array(PqHybrid.tagEnvelopeV2.utf8)
        return sealed.count > magic.count && Int(sealed[0]) == magic.count && Array(sealed[1...magic.count]) == magic
    }

    static func context(_ serverDomain: String) -> [[UInt8]] { [Array(serverDomain.lowercased().utf8)] }

    public static func seal(accountKemPub: [UInt8], serverDomain: String, diskKey: [UInt8], issuedAt: Int64, eseed: [UInt8]? = nil) throws -> [UInt8] {
        guard (16...256).contains(diskKey.count) else { throw Failure(code: "deposit-malformed") }
        let opts = HybridSealOptions(purpose: purpose, senderKeyId: [UInt8](repeating: 0, count: 32), issuedAt: UInt64(max(0, issuedAt)))
        if let eseed {
            return try PqHybrid.hybridSealWithRandomness(recipientPublicKey: accountKemPub, options: opts, context: context(serverDomain), plaintext: diskKey, eseed: eseed)
        }
        return try PqHybrid.hybridSeal(recipientPublicKey: accountKemPub, options: opts, context: context(serverDomain), plaintext: diskKey)
    }

    public static func open(kemSeed: [UInt8], serverDomain: String, sealed: [UInt8]) throws -> [UInt8] {
        try PqHybrid.hybridOpen(recipientSecretKey: kemSeed, expectedPurpose: purpose, context: context(serverDomain), sealed: sealed).plaintext
    }

    /// The account receive keys' seeds this device can open now (current account root first); the app sets it at
    /// launch (it unwraps the account root behind the device's unlock). Empty until then.
    public static var accountKemSeeds: () async -> [[UInt8]] = { [] }

    /// `.com`'s copy of a disk key, either form: the hybrid copy with an account receive key from `kemSeeds` (default:
    /// the app's), a pre-0.5 copy with the first of `ed25519Seeds` that opens it. Nil when none does.
    public static func openCopy(serverDomain: String, sealed: Data, ed25519Seeds: () async throws -> [Data],
                                kemSeeds: (() async -> [[UInt8]])? = nil) async throws -> Data? {
        let blob = [UInt8](sealed)
        if isHybrid(blob) {
            for seed in await (kemSeeds ?? accountKemSeeds)() {
                if let k = try? open(kemSeed: seed, serverDomain: serverDomain, sealed: blob) { return Data(k) }
            }
            return nil
        }
        for seed in try await ed25519Seeds() {
            if let k = try? SecretSeal.openWithEd25519Seed(blob: sealed, recipientEd25519Seed: seed) { return k }
        }
        return nil
    }

    public static func canonicalMigration(serverDomain: String, sealedKeyDigestHex: String, replacesDigestHex: String, issuedAt: Int64) -> [UInt8] {
        Array([tagMigration, serverDomain, sealedKeyDigestHex, replacesDigestHex, String(issuedAt)].joined(separator: "|").utf8)
    }

    /// The body of `POST /api/server/:host/sealed-luks-key/hybrid` (the move of a pre-0.5 copy). `eseed` for vectors only.
    public static func migrationBody(serverDomain: String, diskKey: [UInt8], classicalSealed: [UInt8], kemSeed: [UInt8],
                                     irk: Curve25519.Signing.PrivateKey, issuedAt: Int64, eseed: [UInt8]? = nil) throws -> Data {
        let d = serverDomain.lowercased()
        let sealed = try seal(accountKemPub: try accountKemPublicKey(kemSeed: kemSeed), serverDomain: d, diskKey: diskKey, issuedAt: issuedAt, eseed: eseed)
        let digest = PqBin.hex(Array(SHA256.hash(data: sealed)))
        let replaces = PqBin.hex(Array(SHA256.hash(data: classicalSealed)))
        let sig = try irk.signature(for: Data(canonicalMigration(serverDomain: d, sealedKeyDigestHex: digest, replacesDigestHex: replaces, issuedAt: issuedAt)))
        return try JSONSerialization.data(withJSONObject: [
            "migration": ["serverDomain": d, "sealedKeyDigestHex": digest, "replacesDigestHex": replaces, "issuedAt": NSNumber(value: issuedAt)] as [String: Any],
            "signatureHex": PqBin.hex([UInt8](sig)),
            "sealedKey": PqBin.hex(sealed),
        ] as [String: Any])
    }
}
