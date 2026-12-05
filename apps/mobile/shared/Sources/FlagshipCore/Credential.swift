import Foundation
import CryptoKit
import Security

/// Per-device hybrid credentials (docs/architecture-v2/pq-suites.md §26.2, §27). Port of
/// packages/protocol/src/credential.ts: the record and its id, the §27.2 verification order, the §27.4 proof of
/// possession with its KEM confirmation, the runtime custody probe (§27.3) and generation and signing. Vectors:
/// packages/protocol/test-vectors/credential/ (CredentialVectorTests).
///
/// One version only (§26.1): any other `v` or `kind` is refused with `unsupported-version`, never read. R2: 32-byte
/// ids, no `uv`, no checkpoint key, distinct unlock and backup KEM keys, a KEM confirmation over the ciphertext
/// digests, and duplicate-member-safe parsing of wire text (§26.8, `StrictJson`).
public enum Credential {
    public static let tagCredentialId = "flagship/credential-id/v1"
    public static let tagCredentialRecord = "flagship/credential-record/v1"
    public static let tagEnrolPop = "flagship/enrol-pop/v1"
    public static let tagEnrolKemConfirm = "flagship/enrol-kem-confirm/v1"

    public static let kinds = ["phone", "watch", "browser", "key-surface", "share"]
    /// The only kinds that may hold `admin` (§28.4).
    public static let adminKinds = ["phone", "key-surface"]

    static let edPubLen = 32, mldsaPubLen = 1952, kemPubLen = 1216, edSigLen = 64, mldsaSigLen = 3309, credIdLen = 32
    static let baseKeys = ["createdAt", "custody", "edPub", "kemUnlockPub", "kind", "mldsaPub", "v"]
}

/// Duplicate-member-safe JSON (§26.8): `JSONSerialization` keeps one of two equal member names, so wire text is
/// scanned first and refused when some object names a member twice (compared after unescaping).
public enum StrictJson {
    public static func hasDuplicateMember(_ data: Data) -> Bool {
        let b = [UInt8](data)
        var stack: [Set<String>?] = []
        var expectKey = false
        var i = 0
        while i < b.count {
            switch b[i] {
            case 0x22:
                var j = i + 1
                while j < b.count && b[j] != 0x22 { j += b[j] == 0x5C ? 2 : 1 }
                if expectKey, let top = stack.last, var set = top {
                    let token = Data(b[i...min(j, b.count - 1)])
                    let key = (try? JSONSerialization.jsonObject(with: token, options: .fragmentsAllowed)) as? String ?? ""
                    if set.contains(key) { return true }
                    set.insert(key)
                    stack[stack.count - 1] = set
                    expectKey = false
                }
                i = j
            case 0x7B: stack.append(Set<String>()); expectKey = true
            case 0x5B: stack.append(nil); expectKey = false
            case 0x7D, 0x5D: if !stack.isEmpty { stack.removeLast() }; expectKey = false
            case 0x2C: if let top = stack.last { expectKey = top != nil } else { expectKey = false }
            default: break
            }
            i += 1
        }
        return false
    }

    /// `JSONSerialization.jsonObject` that also refuses a duplicate member; nil for either fault.
    public static func parse(_ data: Data) -> Any? {
        guard let v = try? JSONSerialization.jsonObject(with: data, options: .fragmentsAllowed), !hasDuplicateMember(data) else { return nil }
        return v
    }
}

/// A §26.5 refusal; `got` names the received value of an `unsupported-version`.
public struct CredentialError: Error, Equatable, CustomStringConvertible {
    public let code: String
    public let got: String?
    public init(_ code: String, got: String? = nil) { self.code = code; self.got = got }
    public var description: String { "credential: \(code)" }
}

/// Weakest first (§27.3).
public enum CredentialCustody: String, CaseIterable, Comparable, Sendable {
    case software
    case hardwareWrapped = "hardware-wrapped"
    case hardware

    var rank: Int { Self.allCases.firstIndex(of: self)! }
    public static func < (a: Self, b: Self) -> Bool { a.rank < b.rank }
    /// True when this label is at least `min` (`policy.minCustody`).
    public func meets(_ min: Self) -> Bool { self >= min }
}

/// A validated credential record.
public struct CredentialRecord: Equatable, Sendable {
    public let kind: String
    public let edPub: [UInt8]
    public let mldsaPub: [UInt8]
    public let kemUnlockPub: [UInt8]
    public let kemBackupPub: [UInt8]?
    public let custody: CredentialCustody
    public let createdAt: Int64
    public let credId: [UInt8]
    public let recordHash: [UInt8]

    public var credIdHex: String { PqBin.hex(credId) }
    public var recordHashHex: String { PqBin.hex(recordHash) }

    /// The record's canonical JSON (keys sorted; every value is an enum, lowercase hex, an integer or such an object).
    public var canonicalJson: String {
        var s = "{"
        s += "\"createdAt\":\(createdAt),\"custody\":\"\(custody.rawValue)\",\"edPub\":\"\(PqBin.hex(edPub))\","
        if let b = kemBackupPub { s += "\"kemBackupPub\":\"\(PqBin.hex(b))\"," }
        s += "\"kemUnlockPub\":\"\(PqBin.hex(kemUnlockPub))\",\"kind\":\"\(kind)\",\"mldsaPub\":\"\(PqBin.hex(mldsaPub))\","
        s += "\"v\":1}"
        return s
    }

    /// The record as a JSON object (for a wire body).
    public var json: [String: Any] {
        var o: [String: Any] = ["v": 1, "kind": kind, "edPub": PqBin.hex(edPub), "mldsaPub": PqBin.hex(mldsaPub),
                                "kemUnlockPub": PqBin.hex(kemUnlockPub), "custody": custody.rawValue, "createdAt": createdAt]
        if let b = kemBackupPub { o["kemBackupPub"] = PqBin.hex(b) }
        return o
    }
}

/// The wire signature object (§27.2).
public struct CredentialSig: Equatable, Sendable {
    public let cred: String
    public let ed: String
    public let mldsa: String
    public var json: [String: String] { ["cred": cred, "ed": ed, "mldsa": mldsa] }
}

private func isIntegerNumber(_ v: Any?) -> NSNumber? {
    guard let n = v as? NSNumber, CFGetTypeID(n) != CFBooleanGetTypeID(), !CFNumberIsFloatType(n) else { return nil }
    return n
}

private func hexField(_ o: [String: Any], _ k: String, _ len: Int) -> [UInt8]? {
    guard let s = o[k] as? String, s.utf8.count == len * 2, let b = PqBin.unhex(s) else { return nil }
    return b
}

extension Credential {
    /// credId = SHA-256("flagship/credential-id/v1" ‖ edPub ‖ mldsaPub), all 32 bytes (§26.2, R2).
    public static func credentialId(edPub: [UInt8], mldsaPub: [UInt8]) -> [UInt8] {
        Array(SHA256.hash(data: PqBin.utf8(tagCredentialId) + edPub + mldsaPub))
    }

    static func recordHash(canonical: String) -> [UInt8] {
        Array(SHA256.hash(data: PqBin.lp8(PqBin.utf8(tagCredentialRecord)) + PqBin.utf8(canonical)))
    }

    /// Parses and validates a record (§27.1): shape, `v`, `kind`, the field set, encodings, the public keys. Wire text
    /// (`Data` or `String`) with a duplicate member is `bad-encoding` (§26.8).
    public static func parseRecord(_ any: Any?) throws -> CredentialRecord {
        var value = any
        if let data = any as? Data { value = StrictJson.parse(data) }
        if let text = any as? String { value = StrictJson.parse(Data(text.utf8)) }
        guard let o = value as? [String: Any], let v = o["v"] else { throw CredentialError("bad-encoding") }
        guard let vn = isIntegerNumber(v), vn.int64Value == 1 else { throw CredentialError("unsupported-version", got: "\(v)") }
        guard let kind = o["kind"] as? String else { throw CredentialError("bad-encoding") }
        guard kinds.contains(kind) else { throw CredentialError("unsupported-version", got: kind) }
        let watch = kind == "watch"
        let want = (watch ? baseKeys : baseKeys + ["kemBackupPub"]).sorted()
        guard o.keys.sorted() == want else { throw CredentialError("bad-encoding") }
        guard let ed = hexField(o, "edPub", edPubLen), let ml = hexField(o, "mldsaPub", mldsaPubLen),
              let ku = hexField(o, "kemUnlockPub", kemPubLen) else { throw CredentialError("bad-encoding") }
        var kb: [UInt8]? = nil
        if !watch {
            guard let b = hexField(o, "kemBackupPub", kemPubLen) else { throw CredentialError("bad-encoding") }
            kb = b
        }
        guard let cs = o["custody"] as? String, let custody = CredentialCustody(rawValue: cs) else { throw CredentialError("bad-encoding") }
        guard let cn = isIntegerNumber(o["createdAt"]), cn.int64Value >= 0, cn.int64Value <= (1 << 53) - 1 else {
            throw CredentialError("bad-encoding")
        }
        guard PqPrim.edPoint(ed[...]),
              (try? PqHybrid.parseHybridSealPublicKey(ku)) != nil,
              kb.map({ (try? PqHybrid.parseHybridSealPublicKey($0)) != nil }) ?? true else { throw CredentialError("bad-public-key") }
        // §27.1 R2 (R-7): the unlock and backup keys differ.
        if let b = kb, b == ku { throw CredentialError("bad-public-key") }
        let partial = CredentialRecord(kind: kind, edPub: ed, mldsaPub: ml, kemUnlockPub: ku, kemBackupPub: kb, custody: custody,
                                       createdAt: cn.int64Value, credId: credentialId(edPub: ed, mldsaPub: ml), recordHash: [])
        return CredentialRecord(kind: kind, edPub: ed, mldsaPub: ml, kemUnlockPub: ku, kemBackupPub: kb, custody: custody,
                                createdAt: cn.int64Value, credId: partial.credId,
                                recordHash: recordHash(canonical: partial.canonicalJson))
    }

    // MARK: verification (§27.2)

    /// Step 1 and the wire shape `{ cred, ed, mldsa }`.
    static func sigShape(_ sig: Any?) throws -> [String: Any] {
        guard let o = sig as? [String: Any] else { throw CredentialError("signature-missing") }
        func empty(_ k: String) -> Bool { o[k] == nil || (o[k] as? String) == "" }
        if empty("ed") || empty("mldsa") { throw CredentialError("signature-missing") }
        guard o.count == 3, let cred = o["cred"] as? String, cred.utf8.count == credIdLen * 2, PqBin.unhex(cred) != nil,
              let ed = o["ed"] as? String, let ml = o["mldsa"] as? String else { throw CredentialError("bad-encoding") }
        // §26.2 R2: a half that is not lowercase hex is `bad-encoding` here (before the signer lookup); lowercase hex
        // of the wrong length, odd included, is `bad-signature` at step 3.
        func lowerHexDigits(_ s: String) -> Bool { s.utf8.allSatisfy { (0x30...0x39).contains($0) || (0x61...0x66).contains($0) } }
        guard lowerHexDigits(ed), lowerHexDigits(ml) else { throw CredentialError("bad-encoding") }
        return o
    }

    /// §27.2 steps 1 and 3-5 against one credential's keys; `sig.cred` must be these keys' id (else `signer-unknown`).
    public static func verifySignature(edPub: [UInt8], mldsaPub: [UInt8], purpose: String, payload: [UInt8], sig: Any?) throws {
        let o = try sigShape(sig)
        guard edPub.count == edPubLen, mldsaPub.count == mldsaPubLen, PqPrim.edPoint(edPub[...]) else {
            throw CredentialError("bad-public-key")
        }
        guard (o["cred"] as? String) == PqBin.hex(credentialId(edPub: edPub, mldsaPub: mldsaPub)) else {
            throw CredentialError("signer-unknown")
        }
        let edHex = o["ed"] as! String, mlHex = o["mldsa"] as! String
        guard let edSig = PqBin.unhex(edHex), let mlSig = PqBin.unhex(mlHex), edSig.count == edSigLen, mlSig.count == mldsaSigLen else {
            throw CredentialError("bad-signature")
        }
        let m: [UInt8]
        do { m = try PqHybrid.hybridSigMessage(publicKey: edPub + mldsaPub, purpose: purpose, payload: payload) } catch {
            throw CredentialError("bad-encoding")
        }
        let edOk = PqHybrid.edVerifyStrict(edSig, m, edPub)
        let mlOk = PqPrim.mldsaVerify(mldsaPub, m, ctx: PqBin.utf8(PqHybrid.tagHybridSigEd25519MlDsa65V1), sig: mlSig)
        if edOk && mlOk { return }
        throw CredentialError(edOk || mlOk ? "mixed-credential" : "bad-signature")
    }

    /// §27.2 in full: `known` are the credentials of the state used for the check.
    public static func verifySignature(among known: [CredentialRecord], purpose: String, payload: [UInt8], sig: Any?) throws {
        let o = try sigShape(sig)
        guard let r = known.first(where: { $0.credIdHex == (o["cred"] as? String) }) else { throw CredentialError("signer-unknown") }
        try verifySignature(edPub: r.edPub, mldsaPub: r.mldsaPub, purpose: purpose, payload: payload, sig: sig)
    }

    // MARK: proof of possession (§27.4)

    /// `flagship/enrol-pop/v1|<accountId>|<credId>|<recordHash>|<challenge>|<transcript or none>`.
    public static func popStatement(accountId: [UInt8], credId: [UInt8], recordHash: [UInt8], challenge: [UInt8], transcript: [UInt8]?) -> String {
        [tagEnrolPop, PqBin.hex(accountId), PqBin.hex(credId), PqBin.hex(recordHash), PqBin.hex(challenge),
         transcript.map { PqBin.hex($0) } ?? "none"].joined(separator: "|")
    }

    /// kemConfirm = HMAC-SHA256(confKey, "flagship/enrol-kem-confirm/v1|" ‖ recordHash ‖ SHA-256(ctU) ‖ SHA-256(ctB)),
    /// confKey by HKDF-SHA256 (§27.4, R2: the ciphertext digests bind the roles). `ssB` and `ctB` go together.
    public static func kemConfirm(accountId: [UInt8], credId: [UInt8], challenge: [UInt8], recordHash: [UInt8],
                                  ssU: [UInt8], ctU: [UInt8], ssB: [UInt8]?, ctB: [UInt8]?) -> [UInt8] {
        let ikm = SymmetricKey(data: ssU + (ssB ?? []))
        let confKey = HKDF<SHA256>.deriveKey(inputKeyMaterial: ikm, salt: PqBin.utf8(tagEnrolKemConfirm),
                                             info: accountId + credId + challenge, outputByteCount: 32)
        var msg = PqBin.utf8(tagEnrolKemConfirm + "|") + recordHash + Array(SHA256.hash(data: ctU))
        if let ctB { msg += Array(SHA256.hash(data: ctB)) }
        return Array(HMAC<SHA256>.authenticationCode(for: msg, using: confKey))
    }

    /// Approver, step 1: one X-Wing encapsulation per KEM key in the record; `eseeds` (64 bytes each) for vectors only.
    public static func kemConfirmChallenge(_ r: CredentialRecord, eseeds: (unlock: [UInt8], backup: [UInt8]?)? = nil) throws
        -> (ctU: [UInt8], ssU: [UInt8], ctB: [UInt8]?, ssB: [UInt8]?) {
        guard let u = PqPrim.xwingEncapsulate(r.kemUnlockPub, eseeds?.unlock ?? PqBin.random(64)) else { throw CredentialError("bad-public-key") }
        guard let kb = r.kemBackupPub else { return (u.ct, u.ss, nil, nil) }
        guard let b = PqPrim.xwingEncapsulate(kb, eseeds?.backup ?? PqBin.random(64)) else { throw CredentialError("bad-public-key") }
        return (u.ct, u.ss, b.ct, b.ss)
    }

    /// New device, step 2: decapsulate the approver's challenges and compute kemConfirm.
    public static func kemConfirmRespond(kemUnlockSeed: [UInt8], kemBackupSeed: [UInt8]?, accountId: [UInt8], credId: [UInt8],
                                         challenge: [UInt8], recordHash: [UInt8], ctU: [UInt8], ctB: [UInt8]?) throws -> [UInt8] {
        guard var ssU = PqPrim.xwingDecapsulate(ctU, kemUnlockSeed) else { throw CredentialError("decrypt-failed") }
        defer { PqBin.zero(&ssU) }
        var ssB: [UInt8]? = nil
        if let ctB {
            guard let seed = kemBackupSeed, let s = PqPrim.xwingDecapsulate(ctB, seed) else { throw CredentialError("decrypt-failed") }
            ssB = s
        }
        return kemConfirm(accountId: accountId, credId: credId, challenge: challenge, recordHash: recordHash, ssU: ssU, ctU: ctU, ssB: ssB, ctB: ctB)
    }

    /// Approver, step 3: the PoP under the record's own keys over this challenge, transcript and record, then the KEM
    /// confirmation over the approver's own ciphertexts in constant time.
    public static func verifyEnrolmentProof(record r: CredentialRecord, accountId: [UInt8], challenge: [UInt8], transcript: [UInt8]?,
                                            ssU: [UInt8], ctU: [UInt8], ssB: [UInt8]?, ctB: [UInt8]?, pop: Any?,
                                            kemConfirm confirm: [UInt8]) throws {
        if (r.kemBackupPub == nil) != (ssB == nil) || (ssB == nil) != (ctB == nil) { throw CredentialError("kem-confirm-failed") }
        let st = popStatement(accountId: accountId, credId: r.credId, recordHash: r.recordHash, challenge: challenge, transcript: transcript)
        do {
            try verifySignature(edPub: r.edPub, mldsaPub: r.mldsaPub, purpose: tagEnrolPop, payload: PqBin.utf8(st), sig: pop)
        } catch let e as CredentialError {
            if e.code == "signature-missing" || e.code == "bad-encoding" { throw e }
            throw CredentialError("pop-bad-signature")
        }
        let want = kemConfirm(accountId: accountId, credId: r.credId, challenge: challenge, recordHash: r.recordHash,
                              ssU: ssU, ctU: ctU, ssB: ssB, ctB: ctB)
        if !PqBin.equal(want, confirm) { throw CredentialError("kem-confirm-failed") }
    }
}

// MARK: - Custody probe (§27.3)

/// What this device can hold, found by trying at generation time (never from the OS version).
public struct CredentialCustodyProbe: Equatable, Sendable {
    /// The ML-DSA half: `hardware` when a `SecureEnclave.MLDSA65` key can be made, `hardware-wrapped` when a Secure
    /// Enclave exists to wrap a software seed, else `software`.
    public let mldsa: CredentialCustody
    /// The Ed25519 half: Apple's Secure Enclave has no Ed25519, so it is at best a seed the enclave wraps.
    public let ed: CredentialCustody
    /// The record's label: the weaker of the two halves (§27.3). An enclave ML-DSA key beside an enclave-wrapped
    /// Ed25519 seed is `hardware-wrapped`, never `hardware`.
    public var label: CredentialCustody { min(mldsa, ed) }

    public init(mldsa: CredentialCustody, ed: CredentialCustody) { self.mldsa = mldsa; self.ed = ed }

    /// R2: custody is a disclosed attribute only; nothing claims user verification (§27.1, finding 8).
    public static func run() -> CredentialCustodyProbe {
        let wrap: CredentialCustody = SecureEnclave.isAvailable ? .hardwareWrapped : .software
        return CredentialCustodyProbe(mldsa: enclaveMldsaWorks() ? .hardware : wrap, ed: wrap)
    }

    static func enclaveMldsaWorks() -> Bool {
        #if targetEnvironment(simulator)
        return false
        #else
        guard SecureEnclave.isAvailable else { return false }
        if #available(iOS 26.0, watchOS 26.0, macOS 26.0, *) {
            return (try? SecureEnclave.MLDSA65.PrivateKey()) != nil
        }
        return false
        #endif
    }
}

// MARK: - Generation and signing

/// A credential's signing halves; each may live in a different place (a Secure Enclave ML-DSA key, a wrapped seed).
public protocol CredentialSigner {
    var edPub: [UInt8] { get }
    var mldsaPub: [UInt8] { get }
    func edSign(_ message: [UInt8]) throws -> [UInt8]
    func mldsaSign(_ message: [UInt8], context: [UInt8]) throws -> [UInt8]
}

/// Seeds held in memory: the vectors, and a wrapped seed once opened for one operation.
public struct SoftwareCredentialSecrets: CredentialSigner {
    public let edSeed: [UInt8]
    public let mldsaSeed: [UInt8]
    public let kemUnlockSeed: [UInt8]
    public let kemBackupSeed: [UInt8]?
    public let edPub: [UInt8]
    public let mldsaPub: [UInt8]

    public init(edSeed: [UInt8], mldsaSeed: [UInt8], kemUnlockSeed: [UInt8], kemBackupSeed: [UInt8]?) throws {
        let (pk, _) = try PqHybrid.hybridSigKeygen(edSeed: edSeed, mldsaSeed: mldsaSeed)
        self.edSeed = edSeed; self.mldsaSeed = mldsaSeed; self.kemUnlockSeed = kemUnlockSeed; self.kemBackupSeed = kemBackupSeed
        edPub = Array(pk[0..<32]); mldsaPub = Array(pk[32...])
    }

    /// Fresh, independent seeds from the OS RNG (§27.1: nothing derived from the UMK or any account secret).
    public static func generate(kind: String) throws -> SoftwareCredentialSecrets {
        try SoftwareCredentialSecrets(edSeed: PqBin.random(32), mldsaSeed: PqBin.random(32), kemUnlockSeed: PqBin.random(32),
                                      kemBackupSeed: kind == "watch" ? nil : PqBin.random(32))
    }

    public func edSign(_ m: [UInt8]) throws -> [UInt8] {
        guard let k = try? Curve25519.Signing.PrivateKey(rawRepresentation: edSeed) else { throw CredentialError("bad-secret-key") }
        return Array(try k.signature(for: m))
    }

    public func mldsaSign(_ m: [UInt8], context: [UInt8]) throws -> [UInt8] {
        try PqHybrid.mldsa65Sign(seed: mldsaSeed, message: m, context: context)
    }

    /// The record of these keys.
    public func record(kind: String, custody: CredentialCustody, createdAt: Int64) throws -> CredentialRecord {
        guard let ku = PqPrim.xwingPublicKey(kemUnlockSeed) else { throw CredentialError("bad-secret-key") }
        var o: [String: Any] = ["v": 1, "kind": kind, "edPub": PqBin.hex(edPub), "mldsaPub": PqBin.hex(mldsaPub),
                                "kemUnlockPub": PqBin.hex(ku), "custody": custody.rawValue, "createdAt": createdAt]
        if let s = kemBackupSeed {
            guard let kb = PqPrim.xwingPublicKey(s) else { throw CredentialError("bad-secret-key") }
            o["kemBackupPub"] = PqBin.hex(kb)
        }
        return try Credential.parseRecord(o)
    }
}

extension Credential {
    /// The record of a credential whose signing halves may live apart (an enclave ML-DSA key beside wrapped seeds).
    public static func record(kind: String, signer: CredentialSigner, kemUnlockSeed: [UInt8], kemBackupSeed: [UInt8]?,
                              custody: CredentialCustody, createdAt: Int64) throws -> CredentialRecord {
        guard let ku = PqPrim.xwingPublicKey(kemUnlockSeed) else { throw CredentialError("bad-secret-key") }
        var o: [String: Any] = ["v": 1, "kind": kind, "edPub": PqBin.hex(signer.edPub), "mldsaPub": PqBin.hex(signer.mldsaPub),
                                "kemUnlockPub": PqBin.hex(ku), "custody": custody.rawValue, "createdAt": createdAt]
        if let s = kemBackupSeed {
            guard let kb = PqPrim.xwingPublicKey(s) else { throw CredentialError("bad-secret-key") }
            o["kemBackupPub"] = PqBin.hex(kb)
        }
        return try parseRecord(o)
    }
}

/// A hybrid key held as two seeds (a role signer in tests and vectors: the recovery authority, the UMK proof key).
public struct SoftwareHybridKey: CredentialSigner {
    public let edSeed: [UInt8]
    public let mldsaSeed: [UInt8]
    public let edPub: [UInt8]
    public let mldsaPub: [UInt8]

    public init(edSeed: [UInt8], mldsaSeed: [UInt8]) throws {
        let (pk, _) = try PqHybrid.hybridSigKeygen(edSeed: edSeed, mldsaSeed: mldsaSeed)
        self.edSeed = edSeed; self.mldsaSeed = mldsaSeed
        edPub = Array(pk[0..<32]); mldsaPub = Array(pk[32...])
    }

    public func edSign(_ m: [UInt8]) throws -> [UInt8] {
        guard let k = try? Curve25519.Signing.PrivateKey(rawRepresentation: edSeed) else { throw CredentialError("bad-secret-key") }
        return Array(try k.signature(for: m))
    }

    public func mldsaSign(_ m: [UInt8], context: [UInt8]) throws -> [UInt8] {
        try PqHybrid.mldsa65Sign(seed: mldsaSeed, message: m, context: context)
    }
}

extension Credential {
    /// Signs `payload` under `purpose`: both halves sign the same M' (§5.2) and the result is verified before it is
    /// returned, so halves from two credentials never leave here.
    public static func sign(_ signer: CredentialSigner, purpose: String, payload: [UInt8]) throws -> CredentialSig {
        let sig = try PqHybrid.hybridSign(edPublicKey: signer.edPub, mldsaPublicKey: signer.mldsaPub, purpose: purpose, payload: payload,
                                          edSign: { try signer.edSign($0) }, mldsaSign: { try signer.mldsaSign($0, context: $1) })
        return CredentialSig(cred: PqBin.hex(credentialId(edPub: signer.edPub, mldsaPub: signer.mldsaPub)),
                             ed: PqBin.hex(Array(sig[0..<64])), mldsa: PqBin.hex(Array(sig[64...])))
    }
}
