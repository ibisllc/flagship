import Foundation
import CryptoKit

/// Cloud recovery record v4, the escrow (docs/architecture-v2/pq-suites.md §32.1; Q01 P12): the UMK, the recovery
/// authority's seeds and the chain anchor, sealed under a key from the recovery passkey's PRF output, whose salt the
/// recovery passphrase picks. Port of packages/protocol/src/recoveryRecordV4.ts; vectors
/// packages/protocol/test-vectors/recovery-record-v4 (RecoveryRecordV4VectorTests). The Argon2id step that turns the
/// passphrase into `master` is the iOS package's (`RecoveryDerivation.recordV4Master`); everything after it is here.
///
/// One version only (§26.1): a plaintext with another `v` is refused with `unsupported-version`.
public enum RecoveryRecordV4 {
    public static let tagArgon2 = "flagship/recovery-argon2/v4"
    public static let tagSalt = "flagship/recovery-salt/v4"
    public static let tagWrap = "flagship/recovery-wrap/v4"
    public static let tagRecord = "flagship/recovery-record/v4"
    public static let passphraseMin = 8
    static let nonceLen = 12
    static let blobMax = 4096

    public struct Failure: Error, Equatable {
        public let code: String
        public let got: String?
        init(_ code: String, got: String? = nil) { self.code = code; self.got = got }
        public static let badEncoding = Failure("bad-encoding")
    }

    public struct Plaintext: Equatable, Sendable {
        public let accountId: String
        public let umk: String
        public let umkEpoch: Int64
        public let raEdSeed: String
        public let raMldsaXi: String
        public let genesisHash: String
        public let headVersion: Int64
        public let headStateHash: String
    }

    static func isHex(_ s: String, _ n: Int) -> Bool { CanonicalJson.isLowerHex(s, bytes: n) }

    /// The Argon2id salt for `accountId`: `"flagship/recovery-argon2/v4|" + accountId`.
    public static func argon2Salt(accountId: String) throws -> [UInt8] {
        guard isHex(accountId, 16) else { throw Failure("bad-encoding") }
        return Array("\(tagArgon2)|\(accountId)".utf8)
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

    public static func wrapKey(prfOut: [UInt8], accountId: String, recipientKeyId: String) throws -> [UInt8] {
        guard prfOut.count == 32, isHex(accountId, 16), isHex(recipientKeyId, 16) else { throw Failure("bad-encoding") }
        let info = try CanonicalJson.hexToBytes(accountId) + CanonicalJson.hexToBytes(recipientKeyId)
        return hkdf(ikm: prfOut, salt: Array(tagWrap.utf8), info: info)
    }

    static func hkdf(ikm: [UInt8], salt: [UInt8], info: [UInt8]) -> [UInt8] {
        HKDF<SHA256>.deriveKey(inputKeyMaterial: SymmetricKey(data: ikm), salt: salt, info: info, outputByteCount: 32)
            .withUnsafeBytes { Array($0) }
    }

    static func aad(_ accountId: String, _ recipientKeyId: String) -> [UInt8] { Array("\(tagRecord)|\(accountId)|\(recipientKeyId)".utf8) }

    static let keys = ["accountId", "genesisHash", "head", "raEdSeed", "raMldsaXi", "umk", "umkEpoch", "v"]

    public static func parse(_ v: JSONValue) throws -> Plaintext {
        guard let o = v.object else { throw Failure("bad-encoding") }
        guard o["v"]?.safeInt == 4 else {
            let got: String
            if let n = o["v"]?.safeInt { got = String(n) } else if let s = o["v"]?.string { got = s } else { got = "undefined" }
            throw Failure("unsupported-version", got: got)
        }
        guard Set(o.keys) == Set(keys), o.count == keys.count,
              let accountId = o["accountId"]?.string, isHex(accountId, 16),
              let umk = o["umk"]?.string, isHex(umk, 32),
              let epoch = o["umkEpoch"]?.safeInt, epoch >= 1,
              let raEd = o["raEdSeed"]?.string, isHex(raEd, 32),
              let raMl = o["raMldsaXi"]?.string, isHex(raMl, 32),
              let genesis = o["genesisHash"]?.string, isHex(genesis, 32),
              let head = o["head"]?.object, head.count == 2,
              let version = head["version"]?.safeInt, version >= 1,
              let hash = head["stateHash"]?.string, isHex(hash, 32)
        else { throw Failure("bad-encoding") }
        return Plaintext(accountId: accountId, umk: umk, umkEpoch: epoch, raEdSeed: raEd, raMldsaXi: raMl, genesisHash: genesis, headVersion: version, headStateHash: hash)
    }

    public static func json(_ p: Plaintext) -> JSONValue {
        .object([
            "v": .int(4), "accountId": .string(p.accountId), "umk": .string(p.umk), "umkEpoch": .int(p.umkEpoch),
            "raEdSeed": .string(p.raEdSeed), "raMldsaXi": .string(p.raMldsaXi), "genesisHash": .string(p.genesisHash),
            "head": .object(["version": .int(p.headVersion), "stateHash": .string(p.headStateHash)]),
        ])
    }

    /// The blob, lowercase hex (nonce ‖ AES-256-GCM ciphertext ‖ tag); `nonce` only for vectors.
    public static func seal(_ p: Plaintext, prfOut: [UInt8], recipientKeyId: String, nonce: [UInt8]? = nil) throws -> String {
        let plain = try parse(json(p))
        let key = SymmetricKey(data: try wrapKey(prfOut: prfOut, accountId: plain.accountId, recipientKeyId: recipientKeyId))
        let n = try AES.GCM.Nonce(data: nonce ?? PqBin.random(nonceLen))
        let box = try AES.GCM.seal(try CanonicalJson.canonicalJsonBytes(json(plain)), using: key, nonce: n, authenticating: aad(plain.accountId, recipientKeyId))
        return CanonicalJson.hex(Array(n) + Array(box.ciphertext) + Array(box.tag))
    }

    /// Opens the escrow. A wrong passphrase, another account or another passkey is `decrypt-failed`.
    public static func open(blobHex: String, prfOut: [UInt8], accountId: String, recipientKeyId: String) throws -> Plaintext {
        guard CanonicalJson.isLowerHex(blobHex), blobHex.count % 2 == 0, blobHex.count / 2 >= nonceLen + 18, blobHex.count / 2 <= blobMax,
              let blob = try? CanonicalJson.hexToBytes(blobHex)
        else { throw Failure("bad-encoding") }
        let key = SymmetricKey(data: try wrapKey(prfOut: prfOut, accountId: accountId, recipientKeyId: recipientKeyId))
        let plain: [UInt8]
        do {
            let box = try AES.GCM.SealedBox(nonce: AES.GCM.Nonce(data: blob.prefix(nonceLen)), ciphertext: blob.dropFirst(nonceLen).dropLast(16), tag: blob.suffix(16))
            plain = Array(try AES.GCM.open(box, using: key, authenticating: aad(accountId, recipientKeyId)))
        } catch {
            throw Failure("decrypt-failed")
        }
        guard let v = JSONValue.parse(utf8: plain) else { throw Failure("bad-encoding") }
        let p = try parse(v)
        guard (try? CanonicalJson.canonicalJsonBytes(json(p))) == plain, p.accountId == accountId else { throw Failure("bad-encoding") }
        return p
    }
}
