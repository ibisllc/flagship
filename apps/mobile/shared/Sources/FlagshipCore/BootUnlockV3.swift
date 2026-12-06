import CryptoKit
import Foundation

/// Unlock v3, the phone side (docs/architecture-v2/pq-suites.md §30.2-§30.7; Q01 P19): check the box's hybrid-signed
/// request, open this credential's own unlock wrap, answer with a reply sealed to the request's one-time reply key and
/// signed by this credential, and seal an unattended-start lease (O-11) to the box's lease key. Swift port of the app
/// side of packages/protocol/src/bootUnlockV3.ts and the webapp's `lib/bootUnlockV3.js` (and Android's
/// `core/pq/BootUnlockV3.kt`): same bytes, same codes, vectors `test-vectors/boot-unlock-v3`. The box side (opening a
/// reply or a lease) lives only in the premount; the phone never opens either.
public enum BootUnlockV3 {
    public static let tagUnlockRequest = "flagship/secret-request/v2"
    public static let tagBootReply = "flagship/boot-reply/v3"
    public static let tagAutoUnlockLease = "flagship/auto-unlock-lease/v4"
    public static let tagDiskUnlockWrap = "flagship/disk-unlock-wrap/v1"
    public static let requestLifetimeMs: Int64 = 6 * 3_600_000
    public static let leaseMaxUses = 16
    public static let bootSecretLen = 64
    private static let authSkewMs: Int64 = 300_000
    private static let kemPkLen = 1216
    private static let raPrefix = "recovery-authority:"

    /// A refusal with the §30 code (`bad-encoding`, `expired`, `decrypt-failed`, ...).
    public struct Failure: Error, Equatable, CustomStringConvertible {
        public let code: String
        public var description: String { code }
        public init(_ code: String) { self.code = code }
    }

    private static func fail(_ code: String) -> Failure { Failure(code) }

    private static func isHex(_ s: String?, _ bytes: Int? = nil) -> Bool {
        guard let s, PqBin.unhex(s) != nil else { return false }
        return bytes == nil || s.utf8.count == bytes! * 2
    }
    private static func isGen(_ n: Int64?) -> Bool { n != nil && n! >= 1 }
    private static func isTime(_ n: Int64?) -> Bool { n != nil && n! >= 0 }
    private static func unhex(_ s: String) throws -> [UInt8] {
        guard let b = PqBin.unhex(s) else { throw fail("bad-encoding") }
        return b
    }
    private static func sha256Hex(_ b: [UInt8]) -> String { PqBin.hex(Array(SHA256.hash(data: b))) }

    private static func domainOk(_ s: String) -> Bool {
        let labels = s.split(separator: ".", omittingEmptySubsequences: false)
        guard labels.count >= 2, s.utf8.count <= 253 else { return false }
        return labels.allSatisfy { l in
            let u = Array(l.utf8)
            guard (1...63).contains(u.count) else { return false }
            func alnum(_ c: UInt8) -> Bool { (0x61...0x7a).contains(c) || (0x30...0x39).contains(c) }
            return alnum(u.first!) && alnum(u.last!) && u.allSatisfy { alnum($0) || $0 == 0x2d }
        }
    }

    private static func exactKeys(_ o: [String: JSONValue], _ keys: Set<String>) throws {
        if Set(o.keys) != keys { throw fail("bad-encoding") }
    }

    /// The X-Wing key id (suite 0x0001) the statements name.
    public static func kemKeyId(_ pk: [UInt8]) -> String { PqBin.hex(PqHybrid.pqKeyId(suite: PqHybrid.suiteHybridSealV1, publicKey: pk)) }

    /// The hybrid signature key id (suite 0x0002): `bootKeyId` of a boot key, `serverId` of an STK.
    public static func sigKeyId(_ pk: [UInt8]) -> String { PqBin.hex(PqHybrid.pqKeyId(suite: PqHybrid.suiteHybridSigEd25519MlDsa65V1, publicKey: pk)) }

    // MARK: the request (§30.4, box to apps)

    public struct Request: Equatable, Sendable {
        public let serverDomain: String
        public let bootPubHex: String
        public let bootKeyId: String
        public let nonce: String
        public let replyKemPub: String
        public let issuedAt: Int64
        public let expiresAt: Int64
        public let projVersion: Int64
        public let projHash: String
        public let shareGen: Int64
        public let sig: String

        public init(serverDomain: String, bootPubHex: String, bootKeyId: String, nonce: String, replyKemPub: String, issuedAt: Int64,
                    expiresAt: Int64, projVersion: Int64, projHash: String, shareGen: Int64, sig: String) {
            self.serverDomain = serverDomain; self.bootPubHex = bootPubHex; self.bootKeyId = bootKeyId; self.nonce = nonce
            self.replyKemPub = replyKemPub; self.issuedAt = issuedAt; self.expiresAt = expiresAt; self.projVersion = projVersion
            self.projHash = projHash; self.shareGen = shareGen; self.sig = sig
        }
    }

    private static let requestKeys: Set<String> = ["v", "purpose", "serverDomain", "bootPubHex", "bootKeyId", "nonce", "replyKemPub", "issuedAt",
                                                   "expiresAt", "projVersion", "projHash", "shareGen", "sig"]

    private static func checkRequest(_ r: Request) throws {
        guard domainOk(r.serverDomain), isHex(r.bootPubHex, 32), isHex(r.bootKeyId, 32), isHex(r.nonce, 32) else { throw fail("bad-encoding") }
        guard isHex(r.replyKemPub, kemPkLen), isHex(r.projHash, 32), isGen(r.projVersion), isGen(r.shareGen) else { throw fail("bad-encoding") }
        guard isTime(r.issuedAt), r.expiresAt == r.issuedAt + requestLifetimeMs else { throw fail("bad-encoding") }
    }

    /// `flagship/secret-request/v2|<domain>|<bootPubHex>|unlock-key|<nonce>|<replyKemKeyId>|<issuedAt>|<expiresAt>|<projVersion>|<projHash>|<shareGen>`.
    public static func canonicalSecretRequest(_ r: Request) throws -> [UInt8] {
        try checkRequest(r)
        let kem = try unhex(r.replyKemPub)
        return PqBin.utf8([tagUnlockRequest, r.serverDomain, r.bootPubHex, "unlock-key", r.nonce, kemKeyId(kem), String(r.issuedAt),
                           String(r.expiresAt), String(r.projVersion), r.projHash, String(r.shareGen)].joined(separator: "|"))
    }

    /// The request under the boot hybrid key (boot Ed || boot ML-DSA, from the verified v3 boot-key binding). Same
    /// refusals as the TS reference; `now` refuses an expired request (`expired`) and one from the future (`not-yet-valid`).
    public static func verifyRequest(_ wire: JSONValue?, bootHybridPublicKey: [UInt8], now: Int64) throws -> Request {
        guard let o = wire?.object else { throw fail("bad-encoding") }
        guard let v = o["v"]?.safeInt, v == 3 else {
            if o["v"] == nil { throw fail("bad-encoding") }
            throw fail("unsupported-version")
        }
        try exactKeys(o, requestKeys)
        guard o["purpose"]?.string == "unlock-key" else { throw fail("bad-encoding") }
        func s(_ k: String) throws -> String { guard let x = o[k]?.string else { throw fail("bad-encoding") }; return x }
        func n(_ k: String) throws -> Int64 { guard let x = o[k]?.safeInt else { throw fail("bad-encoding") }; return x }
        let r = Request(serverDomain: try s("serverDomain"), bootPubHex: try s("bootPubHex"), bootKeyId: try s("bootKeyId"), nonce: try s("nonce"),
                        replyKemPub: try s("replyKemPub"), issuedAt: try n("issuedAt"), expiresAt: try n("expiresAt"),
                        projVersion: try n("projVersion"), projHash: try s("projHash"), shareGen: try n("shareGen"), sig: try s("sig"))
        try checkRequest(r)
        do { try PqHybrid.parseHybridSealPublicKey(try unhex(r.replyKemPub)) } catch { throw fail("bad-public-key") }
        guard bootHybridPublicKey.count >= 32, sigKeyId(bootHybridPublicKey) == r.bootKeyId,
              PqBin.hex(Array(bootHybridPublicKey[0..<32])) == r.bootPubHex else { throw fail("wrong-server") }
        guard isHex(r.sig, PqHybrid.sigLen) else { throw fail("bad-signature") }
        do {
            try PqHybrid.hybridVerify(publicKey: bootHybridPublicKey, purpose: tagUnlockRequest, payload: try canonicalSecretRequest(r),
                                      signature: try unhex(r.sig))
        } catch { throw fail("bad-signature") }
        if r.issuedAt > now + authSkewMs { throw fail("not-yet-valid") }
        if now >= r.expiresAt { throw fail("expired") }
        return r
    }

    // MARK: the reply (§30.5, apps to box)

    private static func isSigner(_ s: String, kind: String) -> Bool {
        if s.utf8.count == 64 && isHex(s) { return true }
        return kind == "restore" && s.hasPrefix(raPrefix) && isHex(String(s.dropFirst(raPrefix.count)), 16)
    }

    public struct ReplyStatement: Sendable {
        public let kind: String, accountId: String, serverId: String, bootKeyId: String, nonce: String, replyKemKeyId: String
        public let signer: String, authVersion: Int64, projHash: String, shareGen: Int64, sealedDigest: String, issuedAt: Int64
        public init(kind: String, accountId: String, serverId: String, bootKeyId: String, nonce: String, replyKemKeyId: String, signer: String,
                    authVersion: Int64, projHash: String, shareGen: Int64, sealedDigest: String, issuedAt: Int64) {
            self.kind = kind; self.accountId = accountId; self.serverId = serverId; self.bootKeyId = bootKeyId; self.nonce = nonce
            self.replyKemKeyId = replyKemKeyId; self.signer = signer; self.authVersion = authVersion; self.projHash = projHash
            self.shareGen = shareGen; self.sealedDigest = sealedDigest; self.issuedAt = issuedAt
        }
    }

    public static func canonicalBootReply(_ s: ReplyStatement) -> [UInt8] {
        PqBin.utf8([tagBootReply, s.kind, s.accountId, s.serverId, s.bootKeyId, s.nonce, s.replyKemKeyId, s.signer, String(s.authVersion),
                    s.projHash, String(s.shareGen), s.sealedDigest, String(s.issuedAt)].joined(separator: "|"))
    }

    /// Signs one statement with a credential: purpose and payload in, `{cred, ed, mldsa}` out.
    public typealias Sign = (_ purpose: String, _ payload: [UInt8]) throws -> CredentialSig

    private static func sigJSON(_ s: CredentialSig) -> JSONValue { .object(["cred": .string(s.cred), "ed": .string(s.ed), "mldsa": .string(s.mldsa)]) }

    /// Answers a verified `request`: seals `secret` (S for `unlock`, P for `restore`; 64 bytes) to its reply key and signs
    /// it (encrypt-then-sign). `signer` is this credential's id (or `recovery-authority:<person>` for a restore).
    /// `eseed` is for vectors only. Returns the wire reply.
    public static func buildReply(kind: String, accountId: String, serverId: String, request: Request, signer: String, secret: [UInt8],
                                  issuedAt: Int64, sign: Sign, eseed: [UInt8]? = nil) throws -> JSONValue {
        guard kind == "unlock" || kind == "restore", isSigner(signer, kind: kind) else { throw fail("bad-encoding") }
        guard isHex(accountId, 16), isHex(serverId, 32), secret.count == bootSecretLen, isTime(issuedAt) else { throw fail("bad-encoding") }
        let pk = try unhex(request.replyKemPub)
        let opts = HybridSealOptions(purpose: tagBootReply, senderKeyId: [UInt8](repeating: 0, count: 32), issuedAt: UInt64(issuedAt),
                                     sessionNonce: try unhex(request.nonce))
        let ctx: [[UInt8]] = [try unhex(accountId), try unhex(serverId), PqBin.utf8(kind), try unhex(request.nonce), PqBin.u64be(UInt64(request.shareGen))]
        let sealed = try eseed != nil
            ? PqHybrid.hybridSealWithRandomness(recipientPublicKey: pk, options: opts, context: ctx, plaintext: secret, eseed: eseed!)
            : PqHybrid.hybridSeal(recipientPublicKey: pk, options: opts, context: ctx, plaintext: secret)
        let statement = canonicalBootReply(ReplyStatement(
            kind: kind, accountId: accountId, serverId: serverId, bootKeyId: request.bootKeyId, nonce: request.nonce, replyKemKeyId: kemKeyId(pk),
            signer: signer, authVersion: request.projVersion, projHash: request.projHash, shareGen: request.shareGen,
            sealedDigest: sha256Hex(sealed), issuedAt: issuedAt))
        return .object([
            "v": .int(3), "kind": .string(kind), "accountId": .string(accountId), "serverId": .string(serverId), "signer": .string(signer),
            "authVersion": .int(request.projVersion), "shareGen": .int(request.shareGen), "issuedAt": .int(issuedAt),
            "sealed": .string(PqBin.hex(sealed)), "sig": sigJSON(try sign(tagBootReply, statement)),
        ])
    }

    // MARK: the lease (§30.7)

    public static func canonicalLease(accountId: String, serverId: String, leaseKemKeyId: String, leaseId: String, shareGen: Int64, credId: String,
                                      authVersion: Int64, projHash: String, sealedDigest: String, issuedAt: Int64, expiresAt: Int64,
                                      maxUses: Int) -> [UInt8] {
        PqBin.utf8([tagAutoUnlockLease, accountId, serverId, leaseKemKeyId, leaseId, String(shareGen), credId, String(authVersion), projHash,
                    sealedDigest, String(issuedAt), String(expiresAt), String(maxUses)].joined(separator: "|"))
    }

    /// Seals the boot share S to the box's lease key for the projection `(authVersion, projHash, shareGen)` and signs it.
    /// O-11: only while the server's unlock mode is `lease`; the box refuses a lease otherwise.
    public static func sealLease(accountId: String, serverId: String, leaseKemPub: [UInt8], leaseId: String, shareGen: Int64, credId: String,
                                 authVersion: Int64, projHash: String, share: [UInt8], issuedAt: Int64, expiresAt: Int64, maxUses: Int,
                                 sign: Sign, eseed: [UInt8]? = nil) throws -> JSONValue {
        guard isHex(accountId, 16), isHex(serverId, 32), isHex(leaseId, 16), isHex(credId, 32), isHex(projHash, 32) else { throw fail("bad-encoding") }
        guard isGen(shareGen), isGen(authVersion), isTime(issuedAt), isTime(expiresAt), expiresAt > issuedAt else { throw fail("bad-encoding") }
        guard maxUses >= 1, maxUses <= leaseMaxUses, share.count == bootSecretLen else { throw fail("bad-encoding") }
        let opts = HybridSealOptions(purpose: tagAutoUnlockLease, senderKeyId: [UInt8](repeating: 0, count: 32), issuedAt: UInt64(issuedAt),
                                     expiresAt: UInt64(expiresAt))
        let ctx: [[UInt8]] = [try unhex(accountId), try unhex(serverId), try unhex(leaseId), PqBin.u64be(UInt64(shareGen))]
        let sealed = try eseed != nil
            ? PqHybrid.hybridSealWithRandomness(recipientPublicKey: leaseKemPub, options: opts, context: ctx, plaintext: share, eseed: eseed!)
            : PqHybrid.hybridSeal(recipientPublicKey: leaseKemPub, options: opts, context: ctx, plaintext: share)
        let statement = canonicalLease(accountId: accountId, serverId: serverId, leaseKemKeyId: kemKeyId(leaseKemPub), leaseId: leaseId, shareGen: shareGen,
                                       credId: credId, authVersion: authVersion, projHash: projHash, sealedDigest: sha256Hex(sealed),
                                       issuedAt: issuedAt, expiresAt: expiresAt, maxUses: maxUses)
        return .object([
            "v": .int(4), "accountId": .string(accountId), "serverId": .string(serverId), "leaseId": .string(leaseId), "shareGen": .int(shareGen),
            "credId": .string(credId), "authVersion": .int(authVersion), "issuedAt": .int(issuedAt), "expiresAt": .int(expiresAt),
            "maxUses": .int(Int64(maxUses)), "sealed": .string(PqBin.hex(sealed)), "sig": sigJSON(try sign(tagAutoUnlockLease, statement)),
        ])
    }

    // MARK: the credential's own unlock wrap (§30.2)

    private static let wrapKeys: Set<String> = ["v", "accountId", "serverId", "credId", "shareGen", "shareId", "authVersion", "sealed"]

    public struct Wrap: Equatable, Sendable {
        public let accountId: String, serverId: String, credId: String
        public let shareGen: Int64
        public let shareId: String
        public let authVersion: Int64
        public let sealed: String
    }

    public static func parseUnlockWrap(_ x: JSONValue?) throws -> Wrap {
        guard let o = x?.object else { throw fail("bad-encoding") }
        guard let v = o["v"]?.safeInt, v == 1 else {
            if o["v"] == nil { throw fail("bad-encoding") }
            throw fail("unsupported-version")
        }
        try exactKeys(o, wrapKeys)
        func s(_ k: String) throws -> String { guard let t = o[k]?.string else { throw fail("bad-encoding") }; return t }
        func n(_ k: String) throws -> Int64 { guard let t = o[k]?.safeInt else { throw fail("bad-encoding") }; return t }
        let w = Wrap(accountId: try s("accountId"), serverId: try s("serverId"), credId: try s("credId"), shareGen: try n("shareGen"),
                     shareId: try s("shareId"), authVersion: try n("authVersion"), sealed: try s("sealed"))
        guard isHex(w.accountId, 16), isHex(w.serverId, 32), isHex(w.credId, 32), isHex(w.shareId, 16) else { throw fail("bad-encoding") }
        guard isGen(w.shareGen), isGen(w.authVersion) else { throw fail("bad-encoding") }
        guard !w.sealed.isEmpty, isHex(w.sealed) else { throw fail("bad-encoding") }
        return w
    }

    public struct OpenedWrap: Sendable {
        public var share: [UInt8]
        public let wrap: Wrap
    }

    /// Opens this credential's wrap with its unlock KEM seed: returns S (64 bytes). Any cryptographic failure is `decrypt-failed`.
    public static func openUnlockWrap(kemUnlockSeed: [UInt8], wire: JSONValue?, accountId: String, serverId: String, credId: String) throws -> OpenedWrap {
        let w = try parseUnlockWrap(wire)
        if w.accountId != accountId || w.serverId != serverId || w.credId != credId { throw fail("wrong-server") }
        do {
            let ctx: [[UInt8]] = [try unhex(w.accountId), try unhex(w.serverId), PqBin.u64be(UInt64(w.shareGen)), try unhex(w.credId),
                                  PqBin.u64be(UInt64(w.authVersion))]
            let opened = try PqHybrid.hybridOpen(recipientSecretKey: kemUnlockSeed, expectedPurpose: tagDiskUnlockWrap, context: ctx, sealed: try unhex(w.sealed))
            guard PqBin.hex(opened.header.senderKeyId) == w.serverId, opened.plaintext.count == bootSecretLen else { throw fail("decrypt-failed") }
            return OpenedWrap(share: opened.plaintext, wrap: w)
        } catch let e as Failure {
            throw e
        } catch {
            throw fail("decrypt-failed")
        }
    }
}
