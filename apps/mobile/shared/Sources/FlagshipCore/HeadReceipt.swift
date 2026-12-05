import Foundation

/// Verify-only Swift port of packages/protocol/src/headReceipt.ts (pq-suites.md §26.7, §32.3; Q01 P46): the receipt-key
/// certificate, head receipts, recovery decisions, freshness, the cross-check and equivocation proofs. `.com` signs; a
/// client only verifies. Pinned by packages/protocol/test-vectors/head-receipt (HeadReceiptVectorTests). Refusals are
/// `bad-encoding`, `unsupported-version` and `receipt-bad`; freshness answers "fresh", "needs-fetch" or
/// "auth-state-stale"; a cross-check conflict returns the `equivocation` proof.
public enum HeadReceipt {
    public static let tagHeadReceipt = "flagship/head-receipt/v1"
    public static let tagRecoveryDecision = "flagship/recovery-decision/v1"
    public static let tagHeadReceiptKey = "flagship/head-receipt-key/v1"
    public static let tagEquivocationProof = "flagship/equivocation-proof/v1"
    /// §26.7.1: a receipt-key certificate covers at most 90 days.
    public static let receiptKeyMaxSpanMs: Int64 = 90 * 86_400_000
    static let mldsaPubBytes = 1952

    public struct Refusal: Error, Equatable {
        public let code: String
        init(_ code: String) { self.code = code }
    }

    /// The CA keys a holder trusts to certify receipt keys: keyId(0x0002, ed ‖ mldsa) of each.
    public struct CaPin: Equatable {
        public var keyIds: [String]
        public init(keyIds: [String]) { self.keyIds = keyIds }
    }

    /// A receipt key whose certificate verified.
    public struct ReceiptKey: Equatable {
        public let keyId: String
        public let publicKey: [UInt8]
        public let notBefore: Int64
        public let notAfter: Int64
    }

    public struct Receipt: Equatable {
        public let accountId: String
        public let version: Int64
        public let stateHash: String
        /// `"none"` or `"<proposalHash hex>:<cancelBy>"`.
        public let pending: String
        public let issuedAt: Int64
    }

    // MARK: helpers

    static func str(_ v: JSONValue?, _ k: String) -> String { v?[k]?.string ?? "" }
    static func int(_ v: JSONValue?, _ k: String) -> Int64 { v?[k]?.safeInt ?? -1 }
    static func hexOk(_ v: JSONValue?, _ n: Int) -> Bool { CanonicalJson.isLowerHex(v, bytes: n) }
    static func time(_ v: JSONValue?) -> Bool { v?.time != nil }
    static func pos(_ v: JSONValue?) -> Bool { (v?.safeInt ?? 0) >= 1 }
    static func unhex(_ s: String) -> [UInt8] { (try? CanonicalJson.hexToBytes(s)) ?? [] }

    static func exactKeys(_ o: [String: JSONValue], _ req: [String]) -> Bool {
        o.count == req.count && req.allSatisfy { o[$0] != nil }
    }

    static func pendingOk(_ p: String) -> Bool {
        if p == "none" { return true }
        let parts = p.split(separator: ":", omittingEmptySubsequences: false).map(String.init)
        guard parts.count == 2, CanonicalJson.isLowerHex(parts[0], bytes: 32) else { return false }
        let d = parts[1].utf8
        guard (1...15).contains(d.count), d.allSatisfy({ (0x30...0x39).contains($0) }) else { return false }
        return d.count == 1 || d.first != 0x30
    }

    static func sigShape(_ v: JSONValue?, role: String) -> Bool {
        guard let o = v?.object, exactKeys(o, ["role", "key", "ed", "mldsa"]) else { return false }
        return o["role"]?.string == role && hexOk(o["key"], 32) && hexOk(o["ed"], 64) && hexOk(o["mldsa"], 3309)
    }

    static func hybridPub(_ edPub: String, _ mldsaPub: String) -> [UInt8] { unhex(edPub) + unhex(mldsaPub) }

    static func verifies(_ pk: [UInt8], _ purpose: String, _ payload: [UInt8], _ sig: JSONValue?) -> Bool {
        let s = unhex(str(sig, "ed")) + unhex(str(sig, "mldsa"))
        return (try? PqHybrid.hybridVerify(publicKey: pk, purpose: purpose, payload: payload, signature: s)) != nil
    }

    /// The receipt key's id: keyId(0x0002, ed ‖ mldsa), hex.
    public static func receiptKeyId(_ publicKey: [UInt8]) -> String {
        CanonicalJson.hex(PqHybrid.pqKeyId(suite: PqHybrid.suiteHybridSigEd25519MlDsa65V1, publicKey: publicKey))
    }

    /// Wire text read duplicate-member-safe (§26.8): a duplicate member is `bad-encoding`.
    public static func parse(text: String) throws -> JSONValue {
        guard !StrictJson.hasDuplicateMember(Data(text.utf8)), let v = JSONValue.parse(text) else { throw Refusal("bad-encoding") }
        return v
    }

    // MARK: canonical statements

    public static func headReceiptBytes(_ r: Receipt) -> [UInt8] {
        Array([tagHeadReceipt, r.accountId, String(r.version), r.stateHash, r.pending, String(r.issuedAt)].joined(separator: "|").utf8)
    }

    /// The decision's fields as `AuthState.decisionFields` returns them.
    public static func recoveryDecisionBytes(_ d: JSONValue) -> [UInt8] {
        Array([tagRecoveryDecision, str(d, "accountId"), str(d, "proposalHash"), str(d, "outcome"), String(int(d, "baseVersion")),
               str(d, "baseHash"), String(int(d, "cancelBy")), String(int(d, "decidedAt")), str(d, "cancelDigest")].joined(separator: "|").utf8)
    }

    static func receiptKeyCertBytes(_ c: JSONValue) -> [UInt8] {
        Array([tagHeadReceiptKey, str(c, "keyId"), str(c, "edPub"), str(c, "mldsaPub"), String(int(c, "notBefore")),
               String(int(c, "notAfter"))].joined(separator: "|").utf8)
    }

    // MARK: the certificate

    static func certShape(_ x: JSONValue?) throws -> [String: JSONValue] {
        guard let o = x?.object else { throw Refusal("bad-encoding") }
        guard o["v"]?.isOne == true else { throw Refusal("unsupported-version") }
        guard exactKeys(o, ["v", "keyId", "edPub", "mldsaPub", "notBefore", "notAfter", "ca"]), hexOk(o["keyId"], 32), hexOk(o["edPub"], 32),
              hexOk(o["mldsaPub"], mldsaPubBytes), time(o["notBefore"]), time(o["notAfter"]) else { throw Refusal("bad-encoding") }
        guard let ca = o["ca"]?.object, exactKeys(ca, ["edPub", "mldsaPub", "ed", "mldsa"]), hexOk(ca["edPub"], 32),
              hexOk(ca["mldsaPub"], mldsaPubBytes), hexOk(ca["ed"], 64), hexOk(ca["mldsa"], 3309) else { throw Refusal("bad-encoding") }
        return o
    }

    /// verifyReceiptKeyCert of headReceipt.ts (§26.7.1): signed by a pinned CA key (both halves), `keyId` is the key's own
    /// id, the span is at most 90 days, it has started (`now + SKEW`) and receipts it covers can still be young.
    public static func verifyReceiptKeyCert(_ cert: JSONValue?, caPin: CaPin, now: Int64) throws -> ReceiptKey {
        let c = try certShape(cert)
        let w = JSONValue.object(c)
        let ca = c["ca"]
        let caPub = hybridPub(str(ca, "edPub"), str(ca, "mldsaPub"))
        let pinned = Set(caPin.keyIds.map { $0.lowercased() })
        guard pinned.contains(receiptKeyId(caPub)) else { throw Refusal("receipt-bad") }
        let pk = hybridPub(str(w, "edPub"), str(w, "mldsaPub"))
        let keyId = str(w, "keyId"), nb = int(w, "notBefore"), na = int(w, "notAfter")
        guard receiptKeyId(pk) == keyId else { throw Refusal("receipt-bad") }
        guard na > nb, na - nb <= receiptKeyMaxSpanMs else { throw Refusal("receipt-bad") }
        guard nb <= now + AuthState.skewMs, now <= na + AuthState.receiptMaxAgeMs else { throw Refusal("receipt-bad") }
        guard verifies(caPub, tagHeadReceiptKey, receiptKeyCertBytes(w), ca) else { throw Refusal("receipt-bad") }
        return ReceiptKey(keyId: keyId, publicKey: pk, notBefore: nb, notAfter: na)
    }

    /// Every certificate in `certs` that verifies; the rest do not count.
    public static func receiptKeysFrom(_ certs: [JSONValue], caPin: CaPin, now: Int64) -> [ReceiptKey] {
        var out: [ReceiptKey] = []
        for c in certs {
            guard let k = try? verifyReceiptKeyCert(c, caPin: caPin, now: now) else { continue }
            if let i = out.firstIndex(where: { $0.keyId == k.keyId && $0.notBefore == k.notBefore && $0.notAfter == k.notAfter }) {
                out[i] = k
            } else {
                out.append(k)
            }
        }
        return out
    }

    static func keyFor(_ keys: [ReceiptKey], _ keyId: String, at: Int64) -> ReceiptKey? {
        keys.first { $0.keyId == keyId && $0.notBefore <= at && at <= $0.notAfter }
    }

    // MARK: receipts

    static func parseHeadReceipt(_ x: JSONValue?) throws -> [String: JSONValue] {
        guard let o = x?.object else { throw Refusal("bad-encoding") }
        guard o["v"]?.isOne == true else { throw Refusal("unsupported-version") }
        guard exactKeys(o, ["v", "accountId", "version", "stateHash", "pending", "issuedAt", "sig"]), hexOk(o["accountId"], 16), pos(o["version"]),
              hexOk(o["stateHash"], 32), let p = o["pending"]?.string, pendingOk(p), time(o["issuedAt"]),
              sigShape(o["sig"], role: "head-receipt") else { throw Refusal("bad-encoding") }
        return o
    }

    /// verifyHeadReceipt of headReceipt.ts (§26.7.2): the signature under a receipt key certified at its `issuedAt`.
    public static func verifyHeadReceipt(_ r: JSONValue?, keys: [ReceiptKey]) throws -> Receipt {
        let o = try parseHeadReceipt(r)
        let w = JSONValue.object(o)
        let receipt = Receipt(accountId: str(w, "accountId"), version: int(w, "version"), stateHash: str(w, "stateHash"),
                              pending: str(w, "pending"), issuedAt: int(w, "issuedAt"))
        guard let key = keyFor(keys, str(o["sig"], "key"), at: receipt.issuedAt),
              verifies(key.publicKey, tagHeadReceipt, headReceiptBytes(receipt), o["sig"]) else { throw Refusal("receipt-bad") }
        return receipt
    }

    /// The proposal hash a receipt's `pending` names, or nil for `"none"`.
    public static func pendingProposal(_ pending: String) -> String? {
        pending == "none" ? nil : pending.split(separator: ":", omittingEmptySubsequences: false).first.map(String.init)
    }

    // MARK: decisions

    /// verifyRecoveryDecision of headReceipt.ts (§32.3): `AuthState.decisionFields` plus the receipt-key signature
    /// under a key certified at its `decidedAt`. Returns the fields without `v` and `sig`.
    public static func verifyRecoveryDecision(_ d: JSONValue?, keys: [ReceiptKey]) throws -> JSONValue {
        let f: JSONValue
        do { f = try AuthState.decisionFields(d) } catch let r as AuthState.Refusal { throw Refusal(r.code) }
        let sig = d?["sig"]
        guard sigShape(sig, role: "recovery-decision") else { throw Refusal("receipt-bad") }
        guard let key = keyFor(keys, str(sig, "key"), at: int(f, "decidedAt")),
              verifies(key.publicKey, tagRecoveryDecision, recoveryDecisionBytes(f), sig) else { throw Refusal("receipt-bad") }
        return f
    }

    /// `AuthState.effectiveHead`'s `verifyDecision` over a set of certified receipt keys.
    public static func decisionVerifier(_ keys: [ReceiptKey]) -> (JSONValue?) throws -> JSONValue {
        { try verifyRecoveryDecision($0, keys: keys) }
    }

    // MARK: freshness (§26.7.3, §26.7.4)

    /// A receipt a holder keeps, with its own measurements of when it first verified it.
    public struct HeldReceipt {
        public var receipt: JSONValue
        /// `trustedNow` at first verification.
        public var firstVerifiedAt: Int64
        /// The elapsed clock at first verification.
        public var firstVerifiedElapsedMs: Int64
        /// False for a receipt verified before the holder's last restart (it never counts).
        public var verifiedThisBoot: Bool?
        public init(receipt: JSONValue, firstVerifiedAt: Int64, firstVerifiedElapsedMs: Int64, verifiedThisBoot: Bool? = nil) {
            self.receipt = receipt; self.firstVerifiedAt = firstVerifiedAt
            self.firstVerifiedElapsedMs = firstVerifiedElapsedMs; self.verifiedThisBoot = verifiedThisBoot
        }
    }

    /// freshness of headReceipt.ts: verifies each held receipt (`issuedAt ≤ trustedNow + SKEW`) and calls
    /// `AuthState.receiptFreshness`. Without a trusted wall clock (`trustedNow` nil) the answer is "auth-state-stale".
    public static func freshness(accountId: String, version: Int64, stateHash: String, held: [HeldReceipt],
                                 trustedNow: Int64?, elapsedMs: Int64, keys: [ReceiptKey]) -> String {
        guard let now = trustedNow, CanonicalJson.isTime(now) else { return "auth-state-stale" }
        var verified: [AuthState.VerifiedHeadReceipt] = []
        for h in held {
            guard let r = try? verifyHeadReceipt(h.receipt, keys: keys), r.issuedAt <= now + AuthState.skewMs else { continue }
            verified.append(AuthState.VerifiedHeadReceipt(accountId: r.accountId, version: r.version, stateHash: r.stateHash, pending: r.pending,
                                                          issuedAt: r.issuedAt, firstVerifiedAt: h.firstVerifiedAt,
                                                          elapsedSinceVerifyMs: elapsedMs - h.firstVerifiedElapsedMs,
                                                          verifiedThisBoot: h.verifiedThisBoot))
        }
        return AuthState.receiptFreshness(accountId: accountId, version: version, stateHash: stateHash, receipts: verified)
    }

    // MARK: cross-check and equivocation proofs (§26.7.2)

    /// Two statements by the receipt key that cannot both be true, in canonical order.
    public struct EquivocationProof: Equatable {
        public let accountId: String
        /// "same-version", "rollback", "decisions" or "hidden-pending".
        public let reason: String
        public let a: JSONValue
        public let b: JSONValue
        public var json: JSONValue {
            .object(["v": .int(1), "accountId": .string(accountId), "reason": .string(reason), "a": a, "b": b])
        }
    }

    enum Verified {
        case receipt(Receipt)
        case decision(JSONValue)
        var accountId: String {
            switch self {
            case .receipt(let r): return r.accountId
            case .decision(let d): return HeadReceipt.str(d, "accountId")
            }
        }
    }

    static func verifyStatement(_ x: JSONValue?, _ keys: [ReceiptKey]) -> Verified? {
        if let o = x?.object, o["outcome"] != nil { return (try? verifyRecoveryDecision(x, keys: keys)).map { Verified.decision($0) } }
        return (try? verifyHeadReceipt(x, keys: keys)).map { Verified.receipt($0) }
    }

    static func conflict(_ x: Verified, _ y: Verified) -> String? {
        let skew = AuthState.skewMs
        switch (x, y) {
        case (.receipt(let rx), .receipt(let ry)):
            let (a, b) = rx.issuedAt <= ry.issuedAt ? (rx, ry) : (ry, rx)
            if a.version == b.version && a.stateHash != b.stateHash { return "same-version" }
            if a.issuedAt < b.issuedAt - skew && a.version > b.version { return "rollback" }
            // Every decision moves the head, so at one head a waiting proposal can only stay named: one that vanishes, or
            // turns into another, without a new head was hidden from someone.
            if a.version == b.version && a.stateHash == b.stateHash && a.pending != b.pending && a.pending != "none" && b.issuedAt > a.issuedAt + skew {
                return "hidden-pending"
            }
            return nil
        case (.decision(let dx), .decision(let dy)):
            return str(dx, "proposalHash") == str(dy, "proposalHash") && str(dx, "outcome") != str(dy, "outcome") ? "decisions" : nil
        case (.receipt(let r), .decision(let d)), (.decision(let d), .receipt(let r)):
            // Receipts name a proposal until its decision: one still naming it well after the decision is a second view.
            if let p = pendingProposal(r.pending), p == str(d, "proposalHash"), r.issuedAt > int(d, "decidedAt") + skew { return "hidden-pending" }
            return nil
        }
    }

    /// crossCheck of headReceipt.ts (§26.7.2): both statements must verify (`receipt-bad` otherwise); statements of two
    /// accounts never conflict. Returns nil when consistent, else the equivocation proof.
    public static func crossCheck(_ a: JSONValue?, _ b: JSONValue?, keys: [ReceiptKey]) throws -> EquivocationProof? {
        guard let x = verifyStatement(a, keys), let y = verifyStatement(b, keys), let a, let b else { throw Refusal("receipt-bad") }
        if x.accountId != y.accountId { return nil }
        guard let reason = conflict(x, y) else { return nil }
        let ka = (try? CanonicalJson.canonicalJsonBytes(a)) ?? [], kb = (try? CanonicalJson.canonicalJsonBytes(b)) ?? []
        let (pa, pb) = kb.lexicographicallyPrecedes(ka) ? (b, a) : (a, b)
        return EquivocationProof(accountId: x.accountId, reason: reason, a: pa, b: pb)
    }

    /// verifyEquivocationProof of headReceipt.ts: both statements verify and conflict for the stated reason.
    public static func verifyEquivocationProof(_ p: JSONValue?, keys: [ReceiptKey]) throws -> EquivocationProof {
        guard let o = p?.object else { throw Refusal("bad-encoding") }
        guard o["v"]?.isOne == true else { throw Refusal("unsupported-version") }
        guard exactKeys(o, ["v", "accountId", "reason", "a", "b"]), hexOk(o["accountId"], 16) else { throw Refusal("bad-encoding") }
        guard let r = try? crossCheck(o["a"], o["b"], keys: keys), r.accountId == o["accountId"]?.string, r.reason == o["reason"]?.string else {
            throw Refusal("receipt-bad")
        }
        return r
    }

    /// The proof's id: SHA-256 over `flagship/equivocation-proof/v1|` ‖ its canonical JSON.
    public static func equivocationProofId(_ p: EquivocationProof) throws -> String {
        let body = try CanonicalJson.canonicalJsonBytes(p.json)
        return CanonicalJson.sha256Hex(Array((tagEquivocationProof + "|").utf8) + body)
    }
}
