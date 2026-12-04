import Foundation
import CryptoKit

/// Device pairing v2 over `/qr-pipe` (pq-suites.md §22), the Swift twin of
/// `packages/protocol/src/devicePairingPq.ts`. The incoming device's hello key is its X25519
/// handshake key followed by an X-Wing key made for this one pairing; the leg key and the
/// 6-digit code commit to that X-Wing key, and the bundle (the account root) is hybrid-sealed
/// to it inside the leg key. A 32-byte (v1) hello is refused.
/// Vectors: `test-vectors/device-pairing-relay.json`.
public enum DevicePairingPq {
    public static let bundlePurpose = "flagship/device-pairing-bundle/v2"
    public static let helloKeyLen = 32 + PqHybrid.sealPublicKeyLen

    public enum Failure: Error, Equatable {
        case badHelloKey
        case badDeviceId
        case badSharedSecret
    }

    /// The incoming device's X-Wing key pair for one pairing (the seed never leaves this device).
    public struct PairingKem {
        public let seed: [UInt8]
        public let publicKey: [UInt8]

        public init(seed: [UInt8]) throws {
            let kp = try PqHybrid.hybridSealKeygen(seed: seed)
            self.seed = seed
            self.publicKey = kp.publicKey
        }

        public static func fresh() throws -> PairingKem {
            try PairingKem(seed: PqBin.random(PqHybrid.sealSecretKeyLen))
        }
    }

    public static func splitHelloKey(_ helloKey: Data) throws -> (x25519: Data, kem: [UInt8]) {
        guard helloKey.count == helloKeyLen else { throw Failure.badHelloKey }
        let kem = [UInt8](helloKey.dropFirst(32))
        do { try PqHybrid.parseHybridSealPublicKey(kem) } catch { throw Failure.badHelloKey }
        return (Data(helloKey.prefix(32)), kem)
    }

    public static func joinHelloKey(x25519: Data, kem: [UInt8]) throws -> Data {
        guard x25519.count == 32 else { throw Failure.badHelloKey }
        do { try PqHybrid.parseHybridSealPublicKey(kem) } catch { throw Failure.badHelloKey }
        return x25519 + Data(kem)
    }

    /// The leg key and the code from the raw X25519 shared secret.
    public static func material(sharedSecret: [UInt8], kemPublicKey: [UInt8]) throws -> QrRelay.DerivedMaterial {
        guard sharedSecret.count == 32, sharedSecret.contains(where: { $0 != 0 }) else { throw Failure.badSharedSecret }
        do { try PqHybrid.parseHybridSealPublicKey(kemPublicKey) } catch { throw Failure.badHelloKey }
        let kid = PqHybrid.pqKeyId(suite: PqHybrid.suiteHybridSealV1, publicKey: kemPublicKey)
        let ikm = SymmetricKey(data: sharedSecret)
        let salt = Data("flagship/qr/v2".utf8)
        let enc = HKDF<SHA256>.deriveKey(inputKeyMaterial: ikm, salt: salt, info: Data("flagship/qr/enc/v2".utf8) + Data(kid), outputByteCount: 32)
        let sas = HKDF<SHA256>.deriveKey(inputKeyMaterial: ikm, salt: salt, info: Data("flagship/qr/sas/v2".utf8) + Data(kid), outputByteCount: 4)
        let b = sas.withUnsafeBytes { [UInt8]($0) }
        let u32 = (UInt32(b[0]) << 24) | (UInt32(b[1]) << 16) | (UInt32(b[2]) << 8) | UInt32(b[3])
        let code = String(format: "%06u", u32 % 1_000_000)
        return QrRelay.DerivedMaterial(matchCode: code, aeadKey: enc)
    }

    /// The leg key and the code from this device's X25519 key and the peer's.
    public static func material(
        privateKey: Curve25519.KeyAgreement.PrivateKey,
        peerX25519: Data,
        kemPublicKey: [UInt8]
    ) throws -> QrRelay.DerivedMaterial {
        let peer = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: peerX25519)
        let shared = try privateKey.sharedSecretFromKeyAgreement(with: peer)
        return try material(sharedSecret: shared.withUnsafeBytes { [UInt8]($0) }, kemPublicKey: kemPublicKey)
    }

    static func context(admin: Data, incoming: Data, deviceIdHex: String) throws -> [[UInt8]] {
        guard admin.count == 32, incoming.count == 32 else { throw Failure.badHelloKey }
        guard deviceIdHex.utf8.count == 32, deviceIdHex.utf8.allSatisfy({ ($0 >= 0x30 && $0 <= 0x39) || ($0 >= 0x61 && $0 <= 0x66) }) else {
            throw Failure.badDeviceId
        }
        return [[UInt8](admin), [UInt8](incoming), Array(deviceIdHex.utf8)]
    }

    /// Admin side: the inner hybrid seal (the relay wraps it under the leg key).
    public static func sealBundle(
        kemPublicKey: [UInt8],
        adminX25519: Data,
        incomingX25519: Data,
        deviceIdHex: String,
        bundle: Data,
        issuedAt: UInt64,
        eseed: [UInt8]? = nil
    ) throws -> Data {
        let opts = HybridSealOptions(purpose: bundlePurpose, senderKeyId: Array(SHA256.hash(data: adminX25519)), issuedAt: issuedAt)
        let ctx = try context(admin: adminX25519, incoming: incomingX25519, deviceIdHex: deviceIdHex)
        if let eseed {
            return Data(try PqHybrid.hybridSealWithRandomness(recipientPublicKey: kemPublicKey, options: opts, context: ctx, plaintext: [UInt8](bundle), eseed: eseed))
        }
        return Data(try PqHybrid.hybridSeal(recipientPublicKey: kemPublicKey, options: opts, context: ctx, plaintext: [UInt8](bundle)))
    }

    /// Incoming side: opens the inner seal with this pairing's X-Wing seed.
    public static func openBundle(
        kemSeed: [UInt8],
        adminX25519: Data,
        incomingX25519: Data,
        deviceIdHex: String,
        sealed: Data
    ) throws -> Data {
        let ctx = try context(admin: adminX25519, incoming: incomingX25519, deviceIdHex: deviceIdHex)
        return Data(try PqHybrid.hybridOpen(recipientSecretKey: kemSeed, expectedPurpose: bundlePurpose, context: ctx, sealed: [UInt8](sealed)).plaintext)
    }
}
