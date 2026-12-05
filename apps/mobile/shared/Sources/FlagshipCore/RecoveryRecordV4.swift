import Foundation
import CryptoKit

/// Cloud recovery record v4, one per admin person (docs/architecture-v2/pq-suites.md §32.1 R2; Q01 P12, P12R): that
/// person's recovery authority and escrow KEM seeds and the state the record was written against, sealed under a key
/// from the person's recovery passkey's PRF output, whose salt the person's passphrase picks. The UMK and SRK are not
/// in the record: they are sealed to the person's escrow KEM key (`flagship/escrow-umk/v1`, `sealUmk`/`openUmk`). Port of packages/protocol/src/recoveryRecordV4.ts; vectors
/// packages/protocol/test-vectors/recovery-record-v4 (RecoveryRecordV4VectorTests). The Argon2id step that turns the
/// passphrase into `master` is the iOS package's (`RecoveryDerivation.recordV4Master`); everything after it is here.
///
/// One version only (§26.1): a plaintext with another `v` is refused with `unsupported-version`.
public enum RecoveryRecordV4 {
    public static let tagArgon2 = "flagship/recovery-argon2/v4"
    public static let tagSalt = "flagship/recovery-salt/v4"
    public static let tagWrap = "flagship/recovery-wrap/v4"
    public static let tagRecord = "flagship/recovery-record/v4"
    public static let tagEscrowUmk = "flagship/escrow-umk/v1"
    static let zero32 = String(repeating: "0", count: 64)
    public static let passphraseMin = 8
    static let nonceLen = 12
    static let blobMax = 4096

    public struct Failure: Error, Equatable {
        public let code: String
        public let got: String?
        init(_ code: String, got: String? = nil) { self.code = code; self.got = got }
        public static let badEncoding = Failure("bad-encoding")
    }

    /// `head` is the state the record was written against (§32.1 anchor fix; version 0 with zero hashes at signup).
    public struct Plaintext: Equatable, Sendable {
        public let accountId: String
        public let personId: String
        public let raEdSeed: String
        public let raMldsaXi: String
        public let escrowKemSeed: String
        public let genesisHash: String
        public let headVersion: Int64
        public let headStateHash: String
    }

    static func isHex(_ s: String, _ n: Int) -> Bool { CanonicalJson.isLowerHex(s, bytes: n) }

    /// The Argon2id salt: `"flagship/recovery-argon2/v4|" + accountId + "|" + personId` (§32.1 R2).
    public static func argon2Salt(accountId: String, personId: String) throws -> [UInt8] {
        guard isHex(accountId, 16), isHex(personId, 16) else { throw Failure("bad-encoding") }
        return Array("\(tagArgon2)|\(accountId)|\(personId)".utf8)
    }

    /// The WebAuthn PRF input `eval.first`, from the 32-byte Argon2id output.
    public static func prfSalt(master: [UInt8]) throws -> [UInt8] {
        guard master.count == 32 else { throw Failure("bad-encoding") }
        return hkdf(ikm: master, salt: [UInt8](repeating: 0, count: 32), info: Array(tagSalt.utf8))
    }

    /// `SHA-256(passkey credential id)[0..16]`, hex.
    public static func recipientKeyId(passkeyCredentialId: [UInt8]) -> String {
        CanonicalJson.hex(Array(CanonicalJson.sha256(passkeyCredentialId).prefix(16)))
    }

    /// info = accountId(16) ‖ personId(16) ‖ recipientKeyId(16) (§32.1 R2).
    public static func wrapKey(prfOut: [UInt8], accountId: String, personId: String, recipientKeyId: String) throws -> [UInt8] {
        guard prfOut.count == 32, isHex(accountId, 16), isHex(personId, 16), isHex(recipientKeyId, 16) else { throw Failure("bad-encoding") }
        let info = try CanonicalJson.hexToBytes(accountId) + CanonicalJson.hexToBytes(personId) + CanonicalJson.hexToBytes(recipientKeyId)
        return hkdf(ikm: prfOut, salt: Array(tagWrap.utf8), info: info)
    }

    static func hkdf(ikm: [UInt8], salt: [UInt8], info: [UInt8]) -> [UInt8] {
        HKDF<SHA256>.deriveKey(inputKeyMaterial: SymmetricKey(data: ikm), salt: salt, info: info, outputByteCount: 32)
            .withUnsafeBytes { Array($0) }
    }

    static func aad(_ accountId: String, _ personId: String, _ recipientKeyId: String) -> [UInt8] {
        Array("\(tagRecord)|\(accountId)|\(personId)|\(recipientKeyId)".utf8)
    }

    static let keys = ["accountId", "escrowKemSeed", "genesisHash", "head", "personId", "raEdSeed", "raMldsaXi", "v"]

    public static func parse(_ v: JSONValue) throws -> Plaintext {
        guard let o = v.object else { throw Failure("bad-encoding") }
        guard o["v"]?.safeInt == 4 else {
            let got: String
            if let n = o["v"]?.safeInt { got = String(n) } else if let s = o["v"]?.string { got = s } else { got = "undefined" }
            throw Failure("unsupported-version", got: got)
        }
        guard Set(o.keys) == Set(keys), o.count == keys.count,
              let accountId = o["accountId"]?.string, isHex(accountId, 16),
              let personId = o["personId"]?.string, isHex(personId, 16),
              let raEd = o["raEdSeed"]?.string, isHex(raEd, 32),
              let raMl = o["raMldsaXi"]?.string, isHex(raMl, 32),
              let kem = o["escrowKemSeed"]?.string, isHex(kem, 32),
              let genesis = o["genesisHash"]?.string, isHex(genesis, 32),
              let head = o["head"]?.object, head.count == 2,
              let version = head["version"]?.safeInt, version >= 0,
              let hash = head["stateHash"]?.string, isHex(hash, 32)
        else { throw Failure("bad-encoding") }
        // §32.1 anchor fix: version 0 (written against the empty state) names zero hashes; any other names real ones.
        let empty = version == 0
        guard empty == (hash == zero32), empty == (genesis == zero32) else { throw Failure("bad-encoding") }
        return Plaintext(accountId: accountId, personId: personId, raEdSeed: raEd, raMldsaXi: raMl, escrowKemSeed: kem, genesisHash: genesis, headVersion: version, headStateHash: hash)
    }

    public static func json(_ p: Plaintext) -> JSONValue {
        .object([
            "v": .int(4), "accountId": .string(p.accountId), "personId": .string(p.personId),
            "raEdSeed": .string(p.raEdSeed), "raMldsaXi": .string(p.raMldsaXi), "escrowKemSeed": .string(p.escrowKemSeed),
            "genesisHash": .string(p.genesisHash),
            "head": .object(["version": .int(p.headVersion), "stateHash": .string(p.headStateHash)]),
        ])
    }

    /// The blob, lowercase hex (nonce ‖ AES-256-GCM ciphertext ‖ tag); `nonce` only for vectors.
    public static func seal(_ p: Plaintext, prfOut: [UInt8], recipientKeyId: String, nonce: [UInt8]? = nil) throws -> String {
        let plain = try parse(json(p))
        let key = SymmetricKey(data: try wrapKey(prfOut: prfOut, accountId: plain.accountId, personId: plain.personId, recipientKeyId: recipientKeyId))
        let n = try AES.GCM.Nonce(data: nonce ?? PqBin.random(nonceLen))
        let box = try AES.GCM.seal(try CanonicalJson.canonicalJsonBytes(json(plain)), using: key, nonce: n, authenticating: aad(plain.accountId, plain.personId, recipientKeyId))
        return CanonicalJson.hex(Array(n) + Array(box.ciphertext) + Array(box.tag))
    }

    /// Opens a person's record. A wrong passphrase, another account, person or passkey is `decrypt-failed`.
    public static func open(blobHex: String, prfOut: [UInt8], accountId: String, personId: String, recipientKeyId: String) throws -> Plaintext {
        guard CanonicalJson.isLowerHex(blobHex), blobHex.count % 2 == 0, blobHex.count / 2 >= nonceLen + 18, blobHex.count / 2 <= blobMax,
              let blob = try? CanonicalJson.hexToBytes(blobHex)
        else { throw Failure("bad-encoding") }
        let key = SymmetricKey(data: try wrapKey(prfOut: prfOut, accountId: accountId, personId: personId, recipientKeyId: recipientKeyId))
        let plain: [UInt8]
        do {
            let box = try AES.GCM.SealedBox(nonce: AES.GCM.Nonce(data: blob.prefix(nonceLen)), ciphertext: blob.dropFirst(nonceLen).dropLast(16), tag: blob.suffix(16))
            plain = Array(try AES.GCM.open(box, using: key, authenticating: aad(accountId, personId, recipientKeyId)))
        } catch {
            throw Failure("decrypt-failed")
        }
        guard let v = JSONValue.parse(utf8: plain) else { throw Failure("bad-encoding") }
        let p = try parse(v)
        guard (try? CanonicalJson.canonicalJsonBytes(json(p))) == plain, p.accountId == accountId, p.personId == personId else { throw Failure("bad-encoding") }
        return p
    }

    /// `people[P].recovery.escrowDigest = SHA-256(blob bytes)`, hex.
    public static func escrowDigest(blobHex: String) throws -> String {
        guard CanonicalJson.isLowerHex(blobHex), blobHex.count % 2 == 0, blobHex.count / 2 >= nonceLen + 18, blobHex.count / 2 <= blobMax,
              let blob = try? CanonicalJson.hexToBytes(blobHex) else { throw Failure("bad-encoding") }
        return CanonicalJson.sha256Hex(blob)
    }

    static func umkContext(_ accountId: String, _ personId: String, _ umkEpoch: Int64) throws -> [[UInt8]] {
        guard isHex(accountId, 16), isHex(personId, 16), umkEpoch >= 1 else { throw Failure("bad-encoding") }
        return [try CanonicalJson.hexToBytes(accountId), try CanonicalJson.hexToBytes(personId), PqBin.u64be(UInt64(umkEpoch))]
    }

    /// `flagship/escrow-umk/v1`: UMK ‖ SRK sealed to the person's escrow KEM key, sender id 32 zero bytes, context
    /// [accountId, personId, u64be(umkEpoch)] (§32.1 R2). `eseed` only for vectors. Returns lowercase hex.
    public static func sealUmk(escrowKemPub: [UInt8], accountId: String, personId: String, umkEpoch: Int64, umk: [UInt8], srk: [UInt8],
                               issuedAt: UInt64, eseed: [UInt8]? = nil) throws -> String {
        guard umk.count == 32, srk.count == 32 else { throw Failure("bad-encoding") }
        let ctx = try umkContext(accountId, personId, umkEpoch)
        let opts = HybridSealOptions(purpose: tagEscrowUmk, senderKeyId: [UInt8](repeating: 0, count: 32), issuedAt: issuedAt)
        do {
            let sealed = try eseed.map { try PqHybrid.hybridSealWithRandomness(recipientPublicKey: escrowKemPub, options: opts, context: ctx, plaintext: umk + srk, eseed: $0) }
                ?? PqHybrid.hybridSeal(recipientPublicKey: escrowKemPub, options: opts, context: ctx, plaintext: umk + srk)
            return CanonicalJson.hex(sealed)
        } catch {
            throw Failure("bad-encoding")
        }
    }

    /// Opens the UMK seal with the record's escrow KEM seed: (umk, srk). Any failure past the shape is `decrypt-failed`.
    public static func openUmk(escrowKemSeed: [UInt8], accountId: String, personId: String, umkEpoch: Int64, sealHex: String) throws -> (umk: [UInt8], srk: [UInt8]) {
        guard CanonicalJson.isLowerHex(sealHex), sealHex.count % 2 == 0, sealHex.count / 2 <= 2048, let sealed = try? CanonicalJson.hexToBytes(sealHex)
        else { throw Failure("bad-encoding") }
        let ctx = try umkContext(accountId, personId, umkEpoch)
        let plain: [UInt8]
        do {
            plain = try PqHybrid.hybridOpen(recipientSecretKey: escrowKemSeed, expectedPurpose: tagEscrowUmk, context: ctx, sealed: sealed).plaintext
        } catch {
            throw Failure("decrypt-failed")
        }
        guard plain.count == 64 else { throw Failure("bad-encoding") }
        return (Array(plain.prefix(32)), Array(plain.suffix(32)))
    }
}
