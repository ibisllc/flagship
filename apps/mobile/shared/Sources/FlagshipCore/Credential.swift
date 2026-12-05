import Foundation
import CryptoKit
import Security
import LocalAuthentication

/// Per-device hybrid credentials (docs/architecture-v2/pq-suites.md §26.2, §27). Port of
/// packages/protocol/src/credential.ts: the record and its id, the §27.2 verification order, the §27.4 proof of
/// possession with its KEM confirmation, the runtime custody probe (§27.3) and generation and signing. Vectors:
/// packages/protocol/test-vectors/credential/ (CredentialVectorTests).
///
/// One version only (§26.1): any other `v` or `kind` is refused with `unsupported-version`, never read.
public enum Credential {
    public static let tagCredentialId = "flagship/credential-id/v1"
    public static let tagCredentialRecord = "flagship/credential-record/v1"
    public static let tagEnrolPop = "flagship/enrol-pop/v1"
    public static let tagEnrolKemConfirm = "flagship/enrol-kem-confirm/v1"

    public static let kinds = ["phone", "watch", "browser", "key-surface", "share"]
    /// Kinds whose record carries a checkpoint key (§27.1, owner decision O-13).
    public static let checkpointKeyKinds = ["phone", "key-surface"]

    static let edPubLen = 32, mldsaPubLen = 1952, kemPubLen = 1216, edSigLen = 64, mldsaSigLen = 3309, credIdLen = 16
    static let baseKeys = ["createdAt", "custody", "edPub", "kemUnlockPub", "kind", "mldsaPub", "uv", "v"]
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

/// §27.1 `uv` (owner decision O-12): a live user verification at every signature, or not.
public enum CredentialUv: String, CaseIterable, Sendable {
    case perUse = "per-use"
    case none
}

/// The no-prompt checkpoint key of a `phone` or `key-surface` record (§27.1, §28.7).
public struct CredentialCheckpointKey: Equatable, Sendable {
    public let edPub: [UInt8]
    public let mldsaPub: [UInt8]
}

/// A validated credential record.
public struct CredentialRecord: Equatable, Sendable {
    public let kind: String
    public let edPub: [UInt8]
    public let mldsaPub: [UInt8]
    public let kemUnlockPub: [UInt8]
    public let kemBackupPub: [UInt8]?
    public let custody: CredentialCustody
    public let uv: CredentialUv
    public let checkpointKey: CredentialCheckpointKey?
    public let createdAt: Int64
    public let credId: [UInt8]
    public let recordHash: [UInt8]

    public var credIdHex: String { PqBin.hex(credId) }
    public var recordHashHex: String { PqBin.hex(recordHash) }

    /// The record's canonical JSON (keys sorted; every value is an enum, lowercase hex, an integer or such an object).
    public var canonicalJson: String {
        var s = "{"
        if let k = checkpointKey { s += "\"checkpointKey\":{\"edPub\":\"\(PqBin.hex(k.edPub))\",\"mldsaPub\":\"\(PqBin.hex(k.mldsaPub))\"}," }
        s += "\"createdAt\":\(createdAt),\"custody\":\"\(custody.rawValue)\",\"edPub\":\"\(PqBin.hex(edPub))\","
        if let b = kemBackupPub { s += "\"kemBackupPub\":\"\(PqBin.hex(b))\"," }
        s += "\"kemUnlockPub\":\"\(PqBin.hex(kemUnlockPub))\",\"kind\":\"\(kind)\",\"mldsaPub\":\"\(PqBin.hex(mldsaPub))\","
        s += "\"uv\":\"\(uv.rawValue)\",\"v\":1}"
        return s
    }

    /// The record as a JSON object (for a wire body).
    public var json: [String: Any] {
        var o: [String: Any] = ["v": 1, "kind": kind, "edPub": PqBin.hex(edPub), "mldsaPub": PqBin.hex(mldsaPub),
                                "kemUnlockPub": PqBin.hex(kemUnlockPub), "custody": custody.rawValue, "uv": uv.rawValue, "createdAt": createdAt]
        if let b = kemBackupPub { o["kemBackupPub"] = PqBin.hex(b) }
        if let k = checkpointKey { o["checkpointKey"] = ["edPub": PqBin.hex(k.edPub), "mldsaPub": PqBin.hex(k.mldsaPub)] }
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
    /// credId = SHA-256("flagship/credential-id/v1" ‖ edPub ‖ mldsaPub)[0..16].
    public static func credentialId(edPub: [UInt8], mldsaPub: [UInt8]) -> [UInt8] {
        Array(SHA256.hash(data: PqBin.utf8(tagCredentialId) + edPub + mldsaPub)).prefix(credIdLen).map { $0 }
    }

    static func recordHash(canonical: String) -> [UInt8] {
        Array(SHA256.hash(data: PqBin.lp8(PqBin.utf8(tagCredentialRecord)) + PqBin.utf8(canonical)))
    }

    /// Parses and validates a record (§27.1): shape, `v`, `kind`, the field set, encodings, the public keys.
    public static func parseRecord(_ any: Any?) throws -> CredentialRecord {
        var value = any
        if let data = any as? Data { value = try? JSONSerialization.jsonObject(with: data) }
        if let text = any as? String { value = try? JSONSerialization.jsonObject(with: Data(text.utf8)) }
        guard let o = value as? [String: Any], let v = o["v"] else { throw CredentialError("bad-encoding") }
        guard let vn = isIntegerNumber(v), vn.int64Value == 1 else { throw CredentialError("unsupported-version", got: "\(v)") }
        guard let kind = o["kind"] as? String else { throw CredentialError("bad-encoding") }
        guard kinds.contains(kind) else { throw CredentialError("unsupported-version", got: kind) }
        let watch = kind == "watch"
        let hasCkpt = checkpointKeyKinds.contains(kind)
        let want = (watch ? baseKeys : baseKeys + ["kemBackupPub"] + (hasCkpt ? ["checkpointKey"] : [])).sorted()
        guard o.keys.sorted() == want else { throw CredentialError("bad-encoding") }
        guard let ed = hexField(o, "edPub", edPubLen), let ml = hexField(o, "mldsaPub", mldsaPubLen),
              let ku = hexField(o, "kemUnlockPub", kemPubLen) else { throw CredentialError("bad-encoding") }
        var kb: [UInt8]? = nil
        if !watch {
            guard let b = hexField(o, "kemBackupPub", kemPubLen) else { throw CredentialError("bad-encoding") }
            kb = b
        }
        guard let cs = o["custody"] as? String, let custody = CredentialCustody(rawValue: cs) else { throw CredentialError("bad-encoding") }
        guard let us = o["uv"] as? String, let uv = CredentialUv(rawValue: us) else { throw CredentialError("bad-encoding") }
        guard let cn = isIntegerNumber(o["createdAt"]), cn.int64Value >= 0, cn.int64Value <= (1 << 53) - 1 else {
            throw CredentialError("bad-encoding")
        }
        var ck: CredentialCheckpointKey? = nil
        if hasCkpt {
            guard let c = o["checkpointKey"] as? [String: Any], c.keys.sorted() == ["edPub", "mldsaPub"],
                  let ced = hexField(c, "edPub", edPubLen), let cml = hexField(c, "mldsaPub", mldsaPubLen) else { throw CredentialError("bad-encoding") }
            ck = CredentialCheckpointKey(edPub: ced, mldsaPub: cml)
        }
        guard PqPrim.edPoint(ed[...]),
              (try? PqHybrid.parseHybridSealPublicKey(ku)) != nil,
              kb.map({ (try? PqHybrid.parseHybridSealPublicKey($0)) != nil }) ?? true else { throw CredentialError("bad-public-key") }
        if let k = ck, !PqPrim.edPoint(k.edPub[...]) || k.edPub == ed || k.mldsaPub == ml { throw CredentialError("bad-public-key") }
        let partial = CredentialRecord(kind: kind, edPub: ed, mldsaPub: ml, kemUnlockPub: ku, kemBackupPub: kb, custody: custody, uv: uv,
                                       checkpointKey: ck, createdAt: cn.int64Value, credId: credentialId(edPub: ed, mldsaPub: ml), recordHash: [])
        return CredentialRecord(kind: kind, edPub: ed, mldsaPub: ml, kemUnlockPub: ku, kemBackupPub: kb, custody: custody, uv: uv,
                                checkpointKey: ck, createdAt: cn.int64Value, credId: partial.credId,
                                recordHash: recordHash(canonical: partial.canonicalJson))
    }

    // MARK: verification (§27.2)

    /// Step 1 and the wire shape `{ cred, ed, mldsa }`.
    static func sigShape(_ sig: Any?) throws -> [String: Any] {
        guard let o = sig as? [String: Any] else { throw CredentialError("signature-missing") }
        func empty(_ k: String) -> Bool { o[k] == nil || (o[k] as? String) == "" }
        if empty("ed") || empty("mldsa") { throw CredentialError("signature-missing") }
        guard o.count == 3, let cred = o["cred"] as? String, cred.utf8.count == credIdLen * 2, PqBin.unhex(cred) != nil,
              o["ed"] is String, o["mldsa"] is String else { throw CredentialError("bad-encoding") }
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
        guard let edSig = PqBin.unhex(edHex), let mlSig = PqBin.unhex(mlHex) else { throw CredentialError("bad-encoding") }
        guard edSig.count == edSigLen, mlSig.count == mldsaSigLen else { throw CredentialError("bad-signature") }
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

    /// Verifies a bare `{ ed, mldsa }` under the record's checkpoint key (§27.1, §28.7, the enrolment `popCheckpoint`).
    public static func verifyCheckpointKeySignature(record r: CredentialRecord, purpose: String, payload: [UInt8], sig: Any?) throws {
        guard let k = r.checkpointKey else { throw CredentialError("signer-unknown") }
        guard let o = sig as? [String: Any] else { throw CredentialError("signature-missing") }
        if o["ed"] == nil || (o["ed"] as? String) == "" || o["mldsa"] == nil || (o["mldsa"] as? String) == "" {
            throw CredentialError("signature-missing")
        }
        guard let ed = o["ed"] as? String, let ml = o["mldsa"] as? String else { throw CredentialError("bad-encoding") }
        try verifySignature(edPub: k.edPub, mldsaPub: k.mldsaPub, purpose: purpose, payload: payload,
                            sig: ["cred": PqBin.hex(credentialId(edPub: k.edPub, mldsaPub: k.mldsaPub)), "ed": ed, "mldsa": ml])
    }

    // MARK: proof of possession (§27.4)

    /// `flagship/enrol-pop/v1|<accountId>|<credId>|<recordHash>|<challenge>|<transcript or none>`.
    public static func popStatement(accountId: [UInt8], credId: [UInt8], recordHash: [UInt8], challenge: [UInt8], transcript: [UInt8]?) -> String {
        [tagEnrolPop, PqBin.hex(accountId), PqBin.hex(credId), PqBin.hex(recordHash), PqBin.hex(challenge),
         transcript.map { PqBin.hex($0) } ?? "none"].joined(separator: "|")
    }

    /// kemConfirm = HMAC-SHA256(confKey, "flagship/enrol-kem-confirm/v1|" ‖ recordHash), confKey by HKDF-SHA256.
    public static func kemConfirm(accountId: [UInt8], credId: [UInt8], challenge: [UInt8], recordHash: [UInt8], ssU: [UInt8], ssB: [UInt8]?) -> [UInt8] {
        let ikm = SymmetricKey(data: ssU + (ssB ?? []))
        let confKey = HKDF<SHA256>.deriveKey(inputKeyMaterial: ikm, salt: PqBin.utf8(tagEnrolKemConfirm),
                                             info: accountId + credId + challenge, outputByteCount: 32)
        return Array(HMAC<SHA256>.authenticationCode(for: PqBin.utf8(tagEnrolKemConfirm + "|") + recordHash, using: confKey))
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
        return kemConfirm(accountId: accountId, credId: credId, challenge: challenge, recordHash: recordHash, ssU: ssU, ssB: ssB)
    }

    /// Approver, step 3: the PoP under the record's own keys over this challenge, transcript and record, then
    /// `popCheckpoint` (required exactly when the record has a checkpoint key) by that key over the same statement,
    /// then the KEM confirmation in constant time.
    public static func verifyEnrolmentProof(record r: CredentialRecord, accountId: [UInt8], challenge: [UInt8], transcript: [UInt8]?,
                                            ssU: [UInt8], ssB: [UInt8]?, pop: Any?, popCheckpoint: Any? = nil,
                                            kemConfirm confirm: [UInt8]) throws {
        if (r.kemBackupPub == nil) != (ssB == nil) { throw CredentialError("kem-confirm-failed") }
        let st = popStatement(accountId: accountId, credId: r.credId, recordHash: r.recordHash, challenge: challenge, transcript: transcript)
        do {
            try verifySignature(edPub: r.edPub, mldsaPub: r.mldsaPub, purpose: tagEnrolPop, payload: PqBin.utf8(st), sig: pop)
        } catch let e as CredentialError {
            if e.code == "signature-missing" || e.code == "bad-encoding" { throw e }
            throw CredentialError("pop-bad-signature")
        }
        if (r.checkpointKey == nil) != (popCheckpoint == nil) { throw CredentialError("pop-bad-signature") }
        if r.checkpointKey != nil {
            do {
                try verifyCheckpointKeySignature(record: r, purpose: tagEnrolPop, payload: PqBin.utf8(st), sig: popCheckpoint)
            } catch { throw CredentialError("pop-bad-signature") }
        }
        let want = kemConfirm(accountId: accountId, credId: r.credId, challenge: challenge, recordHash: r.recordHash, ssU: ssU, ssB: ssB)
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
    /// The record's `uv` (§27.1): `per-use` when both halves sit behind an enclave key whose access control
    /// (``perUseAccessControl()``) asks for a fresh biometric or passcode at every use (no reuse duration).
    public let uv: CredentialUv

    public init(mldsa: CredentialCustody, ed: CredentialCustody, uv: CredentialUv = .none) { self.mldsa = mldsa; self.ed = ed; self.uv = uv }

    public static func run() -> CredentialCustodyProbe {
        let wrap: CredentialCustody = SecureEnclave.isAvailable ? .hardwareWrapped : .software
        let perUse = SecureEnclave.isAvailable && perUseAccessControl() != nil &&
            LAContext().canEvaluatePolicy(.deviceOwnerAuthentication, error: nil)
        return CredentialCustodyProbe(mldsa: enclaveMldsaWorks() ? .hardware : wrap, ed: wrap, uv: perUse ? .perUse : .none)
    }

    /// The access control every signing-half enclave key is made with when `uv` is `per-use`: the current biometric
    /// set or the device passcode at each private-key use. The checkpoint key never gets it (it signs with no prompt).
    public static func perUseAccessControl() -> SecAccessControl? {
        SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly,
                                        [.privateKeyUsage, .userPresence], nil)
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
    /// The checkpoint key's signer (§27.1): present for `phone` and `key-surface`, kept with no user-verification gate.
    public let checkpoint: SoftwareHybridKey?
    public let edPub: [UInt8]
    public let mldsaPub: [UInt8]

    public init(edSeed: [UInt8], mldsaSeed: [UInt8], kemUnlockSeed: [UInt8], kemBackupSeed: [UInt8]?,
                checkpointEdSeed: [UInt8]? = nil, checkpointMldsaSeed: [UInt8]? = nil) throws {
        let (pk, _) = try PqHybrid.hybridSigKeygen(edSeed: edSeed, mldsaSeed: mldsaSeed)
        self.edSeed = edSeed; self.mldsaSeed = mldsaSeed; self.kemUnlockSeed = kemUnlockSeed; self.kemBackupSeed = kemBackupSeed
        edPub = Array(pk[0..<32]); mldsaPub = Array(pk[32...])
        if let e = checkpointEdSeed, let m = checkpointMldsaSeed { checkpoint = try SoftwareHybridKey(edSeed: e, mldsaSeed: m) } else { checkpoint = nil }
    }

    /// Fresh, independent seeds from the OS RNG (§27.1: nothing derived from the UMK or any account secret), with a
    /// fresh checkpoint key for `phone` and `key-surface`.
    public static func generate(kind: String) throws -> SoftwareCredentialSecrets {
        let ckpt = Credential.checkpointKeyKinds.contains(kind)
        return try SoftwareCredentialSecrets(edSeed: PqBin.random(32), mldsaSeed: PqBin.random(32), kemUnlockSeed: PqBin.random(32),
                                             kemBackupSeed: kind == "watch" ? nil : PqBin.random(32),
                                             checkpointEdSeed: ckpt ? PqBin.random(32) : nil, checkpointMldsaSeed: ckpt ? PqBin.random(32) : nil)
    }

    public func edSign(_ m: [UInt8]) throws -> [UInt8] {
        guard let k = try? Curve25519.Signing.PrivateKey(rawRepresentation: edSeed) else { throw CredentialError("bad-secret-key") }
        return Array(try k.signature(for: m))
    }

    public func mldsaSign(_ m: [UInt8], context: [UInt8]) throws -> [UInt8] {
        try PqHybrid.mldsa65Sign(seed: mldsaSeed, message: m, context: context)
    }

    /// The record of these keys.
    public func record(kind: String, custody: CredentialCustody, uv: CredentialUv, createdAt: Int64) throws -> CredentialRecord {
        guard let ku = PqPrim.xwingPublicKey(kemUnlockSeed) else { throw CredentialError("bad-secret-key") }
        var o: [String: Any] = ["v": 1, "kind": kind, "edPub": PqBin.hex(edPub), "mldsaPub": PqBin.hex(mldsaPub),
                                "kemUnlockPub": PqBin.hex(ku), "custody": custody.rawValue, "uv": uv.rawValue, "createdAt": createdAt]
        if Credential.checkpointKeyKinds.contains(kind) {
            guard let c = checkpoint else { throw CredentialError("bad-secret-key") }
            o["checkpointKey"] = ["edPub": PqBin.hex(c.edPub), "mldsaPub": PqBin.hex(c.mldsaPub)]
        }
        if let s = kemBackupSeed {
            guard let kb = PqPrim.xwingPublicKey(s) else { throw CredentialError("bad-secret-key") }
            o["kemBackupPub"] = PqBin.hex(kb)
        }
        return try Credential.parseRecord(o)
    }
}

/// A hybrid key held as two seeds: the checkpoint key (§27.1), which signs checkpoints and `popCheckpoint` with no
/// prompt.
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
    /// Signs with a credential's checkpoint key (§28.7 checkpoints, the enrolment `popCheckpoint`): `{ ed, mldsa }`.
    public static func signWithCheckpointKey(_ key: CredentialSigner, purpose: String, payload: [UInt8]) throws -> [String: String] {
        let s = try sign(key, purpose: purpose, payload: payload)
        return ["ed": s.ed, "mldsa": s.mldsa]
    }

    /// Signs `payload` under `purpose`: both halves sign the same M' (§5.2) and the result is verified before it is
    /// returned, so halves from two credentials never leave here.
    public static func sign(_ signer: CredentialSigner, purpose: String, payload: [UInt8]) throws -> CredentialSig {
        let sig = try PqHybrid.hybridSign(edPublicKey: signer.edPub, mldsaPublicKey: signer.mldsaPub, purpose: purpose, payload: payload,
                                          edSign: { try signer.edSign($0) }, mldsaSign: { try signer.mldsaSign($0, context: $1) })
        return CredentialSig(cred: PqBin.hex(credentialId(edPub: signer.edPub, mldsaPub: signer.mldsaPub)),
                             ed: PqBin.hex(Array(sig[0..<64])), mldsa: PqBin.hex(Array(sig[64...])))
    }
}
