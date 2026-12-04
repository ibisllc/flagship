import Foundation

/// The signed feature rights (docs/payments-privacy-and-rails.md "Client contract for the rights UI";
/// packages/protocol/src/featureRightsDocument.ts and caKeyPq.ts). `.com` resolves an account's or an org's rights from
/// its revisioned policy and signs them with the CA's hybrid key; the phone verifies the document as a box does, under
/// the CA keys the maintainer chain authorizes on this device and the ca-track holder's statement for the CA's hybrid
/// key, then shows it. Display only: every decision stays with `.com` and the box. Same checks, order and codes as the
/// TS original; vectors test-vectors/feature-rights and test-vectors/ca-key-pq.
public enum FeatureRights {
    public static let tag = "flagship/feature-rights/v1"
    public static let tagCaKeyPq = "flagship/ca-key-pq/v1"
    static let maxTtlMs: Int64 = 27 * 60 * 60_000
    static let clockSkewMs: Int64 = 60_000

    public enum CapabilityType: Sendable { case limit, flag }

    /// Every capability this build understands (featureRights.ts FEATURE_CAPABILITIES).
    public static let known: [String: CapabilityType] = [
        "access-lists.per-server": .flag, "ai.monthly-tokens": .limit, "cluster-backup.servers": .limit,
        "co-manager.shares": .limit, "custom-domains.count": .limit, "egress.monthly-bytes": .limit,
        "egress.monthly-bytes-per-seat": .limit, "org.directory-connectors": .flag, "org.seats": .limit,
        "outbound-proxy": .flag, "sync.apps": .limit, "vault.included-blocks": .limit, "voici.name-claims": .limit,
        "voici.names": .limit,
    ]

    /// A right's value: a finite limit, unlimited, or a flag.
    public enum Value: Equatable, Sendable {
        case limit(Int64)
        case unlimited
        case flag(Bool)
    }

    public struct Refusal: Error, Equatable, Sendable {
        public let reason: String
        public init(_ reason: String) { self.reason = reason }
    }

    public struct PendingChange: Equatable, Sendable {
        public struct Line: Equatable, Sendable {
            public var id: String
            public var from: Value?
            public var to: Value?
        }
        public var revision: Int64
        public var activatesAt: Int64
        public var rights: [Line]
    }

    /// A verified document's fields the screens use.
    public struct Document: Equatable, Sendable {
        public var subjectKind: String
        public var subjectId: String
        public var incarnation: Int64
        public var keyEpoch: Int64
        public var plan: String
        public var policyRevision: Int64
        public var paidThrough: Int64
        public var graceUntil: Int64
        public var issuedAt: Int64
        public var expiresAt: Int64
        public var runningUntil: Int64
        public var signature: String
        public var rights: [String: Value]
        public var pendingChange: PendingChange?
    }

    public struct Verified: Equatable, Sendable {
        public var doc: Document
        public var fresh: Bool
    }

    /// What this device trusts for CA artifacts: the CA keys the lease chain authorizes now, and the ca-track
    /// holder's bindings served beside the leases (`/api/maintainer-blessing` `caLeasePq.bindings`).
    public struct Trust: @unchecked Sendable {
        public var authorizedCaKeys: [String]
        public var holderBindings: [Any]
        public var pin: CaLeasePq.Pin
        public init(authorizedCaKeys: [String], holderBindings: [Any], pin: CaLeasePq.Pin = CaLeasePq.pin) {
            self.authorizedCaKeys = authorizedCaKeys; self.holderBindings = holderBindings; self.pin = pin
        }
    }

    // MARK: numbers and strings as JSONSerialization hands them

    static func nat(_ v: Any?) -> Int64? {
        guard let n = v as? NSNumber, CFGetTypeID(n) != CFBooleanGetTypeID() else { return nil }
        let d = n.doubleValue
        guard d.isFinite, d == d.rounded(), d >= 0, d <= 9_007_199_254_740_991 else { return nil }
        return Int64(d)
    }

    static func bool(_ v: Any?) -> Bool? {
        guard let n = v as? NSNumber, CFGetTypeID(n) == CFBooleanGetTypeID() else { return nil }
        return n.boolValue
    }

    static func value(_ v: Any?) -> Value? {
        if let b = bool(v) { return .flag(b) }
        if let s = v as? String, s == "unlimited" { return .unlimited }
        if let n = nat(v) { return .limit(n) }
        return nil
    }

    private static func valueText(_ v: Any?) throws -> String {
        guard let x = value(v) else { throw Refusal("rights-malformed") }
        switch x {
        case .flag(let b): return b ? "true" : "false"
        case .unlimited: return "unlimited"
        case .limit(let n): return String(n)
        }
    }

    private static func matches(_ s: String, _ pattern: String) -> Bool {
        s.range(of: pattern, options: .regularExpression) != nil
    }

    static func isHex32(_ s: String) -> Bool { matches(s, "^[0-9a-f]{64}$") }

    /// The rights field of the canonical bytes.
    static func canonicalRights(_ rights: [String: Any]) throws -> String {
        try rights.keys.sorted { Array($0.utf8).lexicographicallyPrecedes(Array($1.utf8)) }.map { id in
            guard matches(id, "^[a-z0-9][a-z0-9.-]{0,63}$") else { throw Refusal("rights-malformed") }
            let t = try valueText(rights[id])
            guard matches(t, "^(unlimited|true|false|0|[1-9][0-9]{0,15})$") else { throw Refusal("rights-malformed") }
            return "\(id)=\(t)"
        }.joined(separator: ";")
    }

    /// The signed bytes (featureRightsDocument.ts canonicalFeatureRights); throws `rights-malformed`.
    public static func canonical(_ o: [String: Any]) throws -> [UInt8] {
        let bad = Refusal("rights-malformed")
        guard let kind = o["subjectKind"] as? String, kind == "account" || kind == "org" else { throw bad }
        guard let subject = o["subjectId"] as? String,
              matches(subject, kind == "account" ? "^[a-z0-9][a-z0-9-]{0,62}$" : "^[0-9a-f]{32}$") else { throw bad }
        guard let audience = o["audience"] as? String,
              matches(audience, "^(s:[a-z0-9.-]{1,253}|d:[0-9a-f]{32}|o:[0-9a-f]{32}|irk|demo)$") else { throw bad }
        guard let plan = o["plan"] as? String, ["free", "pro", "pro-max", "business", "business-lapsed"].contains(plan) else { throw bad }
        guard let digest = o["policyDigest"] as? String, isHex32(digest) else { throw bad }
        var n: [String: Int64] = [:]
        for k in ["incarnation", "keyEpoch", "policyRevision", "paidThrough", "graceUntil", "issuedAt", "expiresAt", "runningUntil"] {
            guard let v = nat(o[k]) else { throw bad }
            n[k] = v
        }
        if n["policyRevision"]! < 1 { throw bad }
        if n["expiresAt"]! <= n["issuedAt"]! || n["expiresAt"]! - n["issuedAt"]! > maxTtlMs { throw bad }
        if n["graceUntil"]! < n["paidThrough"]! { throw bad }
        if n["runningUntil"]! < n["expiresAt"]! { throw bad }
        guard let rights = o["rights"] as? [String: Any] else { throw bad }
        let parts: [String] = [
            tag, kind, subject, String(n["incarnation"]!), String(n["keyEpoch"]!), audience, plan, String(n["policyRevision"]!), digest,
            String(n["paidThrough"]!), String(n["graceUntil"]!), String(n["issuedAt"]!), String(n["expiresAt"]!), String(n["runningUntil"]!),
            try canonicalRights(rights),
        ]
        return Array(parts.joined(separator: "|").utf8)
    }

    /// The ca-track bindings the pin names, verified, by key id.
    static func caTrackBindings(_ wires: [Any], pin: CaLeasePq.Pin, now: Int64) -> [String: VerifiedPqKeyBinding] {
        let pinned = Set(pin.keyIds.map { $0.lowercased() })
        var out: [String: VerifiedPqKeyBinding] = [:]
        for raw in wires {
            guard let o = raw as? [String: Any], let ed = o["ed25519PubHex"] as? String,
                  let b = try? PqTrust.verifyPqKeyBinding(raw, PqBindingExpectation(role: "release-key", subjectId: CaLeasePq.bindingSubject, ed25519PubHex: ed, now: now)),
                  pinned.contains(b.keyIdHex) else { continue }
            out[b.keyIdHex] = b
        }
        return out
    }

    /// The CA's hybrid key (caKeyPq.ts verifyCaKeyPq).
    public static func verifyCaKeyPq(_ wire: Any?, trust: Trust, now: Int64) throws -> VerifiedPqKeyBinding {
        if trust.pin.keyIds.isEmpty { throw Refusal("ca-pq-pin-unconfigured") }
        guard let w = wire as? [String: Any] else { throw Refusal("ca-pq-malformed") }
        guard w["kind"] as? String == "CaKeyPq", nat(w["version"]) == 1, let sigHex = w["signature"] as? String, !sigHex.isEmpty,
              let sig = PqBin.unhex(sigHex) else { throw Refusal("ca-pq-malformed") }
        guard let ca = w["caEd25519PubHex"] as? String, isHex32(ca), let caKeyId = w["caKeyId"] as? String, isHex32(caKeyId),
              let holderKeyId = w["holderKeyId"] as? String, isHex32(holderKeyId), let issuedAt = nat(w["issuedAt"]) else {
            throw Refusal("ca-pq-malformed")
        }
        let statement = Array([tagCaKeyPq, ca, caKeyId, holderKeyId, String(issuedAt)].joined(separator: "|").utf8)
        if !trust.authorizedCaKeys.map({ $0.lowercased() }).contains(ca) { throw Refusal("ca-pq-not-authorized") }
        let binding: VerifiedPqKeyBinding
        do {
            binding = try PqTrust.verifyPqKeyBinding(w["binding"], PqBindingExpectation(role: "ca-key", subjectId: "flagship-ca", ed25519PubHex: ca, now: now))
        } catch {
            throw Refusal("ca-pq-binding")
        }
        if binding.keyIdHex != caKeyId { throw Refusal("ca-pq-key-mismatch") }
        guard let holder = caTrackBindings(trust.holderBindings, pin: trust.pin, now: now)[holderKeyId] else { throw Refusal("ca-pq-holder-unknown") }
        do {
            try PqHybrid.hybridVerify(publicKey: holder.hybridPublicKey, purpose: tagCaKeyPq, payload: statement, signature: sig)
        } catch {
            throw Refusal("ca-pq-statement")
        }
        return binding
    }

    static let strictPolicy = PolicyState(scope: PolicyScope(kind: .installation, id: "flagship-release"), profile: .strict, rollout: .enforced,
                                          generation: 1, headDigest: AssurancePolicy.genesisDigest, enforcedEver: true)

    /// featureRightsDocument.ts verifyFeatureRights. `audience` nil: any holder may read (display).
    public static func verify(_ raw: Any?, subjectKind: String, subjectId: String, audience: String? = nil, now: Int64,
                              trust: Trust, allowRunning: Bool = false) throws -> Verified {
        guard let o = raw as? [String: Any] else { throw Refusal("rights-malformed") }
        guard o["kind"] as? String == "FeatureRights", nat(o["version"]) == 1, o["suite"] as? String == "hybrid-ed25519-mldsa65/v1" else {
            throw Refusal("rights-version")
        }
        guard let signature = o["signature"] as? String, let rawRights = o["rights"] as? [String: Any] else { throw Refusal("rights-malformed") }
        let msg = try canonical(o)
        if o["subjectKind"] as? String != subjectKind || o["subjectId"] as? String != subjectId { throw Refusal("rights-subject") }
        if let audience, o["audience"] as? String != audience { throw Refusal("rights-audience") }
        let issuedAt = nat(o["issuedAt"])!, expiresAt = nat(o["expiresAt"])!, runningUntil = nat(o["runningUntil"])!
        if issuedAt > now + clockSkewMs { throw Refusal("rights-not-yet-valid") }
        let fresh = now < expiresAt
        if !fresh && !(allowRunning && now < runningUntil) { throw Refusal("rights-expired") }
        let binding = try verifyCaKeyPq(o["caPq"], trust: trust, now: now)
        do {
            _ = try PqTrust.verifyCriticalSignature(message: msg, expectedPurpose: tag, envelope: SignatureEnvelope(suite: "hybrid-ed25519-mldsa65/v1", signature: signature),
                                                    signerEd25519PubHex: binding.ed25519PubHex, binding: binding, policy: strictPolicy)
        } catch {
            throw Refusal("ca-pq-signature")
        }
        var rights: [String: Value] = [:]
        for (id, v) in rawRights {
            guard let t = known[id], let x = value(v) else { continue }
            switch (t, x) {
            case (.flag, .flag), (.limit, .limit), (.limit, .unlimited): rights[id] = x
            default: continue
            }
        }
        let doc = Document(subjectKind: subjectKind, subjectId: subjectId, incarnation: nat(o["incarnation"])!, keyEpoch: nat(o["keyEpoch"])!,
                           plan: o["plan"] as! String, policyRevision: nat(o["policyRevision"])!, paidThrough: nat(o["paidThrough"])!,
                           graceUntil: nat(o["graceUntil"])!, issuedAt: issuedAt, expiresAt: expiresAt, runningUntil: runningUntil,
                           signature: signature, rights: rights, pendingChange: pendingChange(o["pendingChange"]))
        return Verified(doc: doc, fresh: fresh)
    }

    /// The unsigned notice of a reduction for the document's own plan (known rights only); display only.
    static func pendingChange(_ raw: Any?) -> PendingChange? {
        guard let p = raw as? [String: Any], let rev = nat(p["revision"]), let at = nat(p["activatesAt"]), let lines = p["rights"] as? [[String: Any]] else { return nil }
        let out = lines.compactMap { l -> PendingChange.Line? in
            guard let id = l["id"] as? String, known[id] != nil else { return nil }
            return PendingChange.Line(id: id, from: value(l["from"]), to: value(l["to"]))
        }
        return out.isEmpty ? nil : PendingChange(revision: rev, activatesAt: at, rights: out)
    }

    /// What a holder keeps to refuse a rollback.
    public struct Mark: Codable, Equatable, Sendable {
        public var incarnation: Int64
        public var keyEpoch: Int64
        public var policyRevision: Int64
        public var issuedAt: Int64
        public init(incarnation: Int64, keyEpoch: Int64, policyRevision: Int64, issuedAt: Int64) {
            self.incarnation = incarnation; self.keyEpoch = keyEpoch; self.policyRevision = policyRevision; self.issuedAt = issuedAt
        }
    }

    /// Whether `next` may replace the held document (rightsUpdateRefusal). Nil: take it.
    public static func updateRefusal(held: Mark?, next: Mark) -> String? {
        guard let held else { return nil }
        if next.incarnation != held.incarnation { return "rights-other-incarnation" }
        if next.keyEpoch < held.keyEpoch { return "rights-old-key-epoch" }
        if next.policyRevision < held.policyRevision { return "rights-old-revision" }
        if next.issuedAt <= held.issuedAt { return "rights-not-newer" }
        return nil
    }
}

extension FeatureRights.Document {
    public var mark: FeatureRights.Mark { .init(incarnation: incarnation, keyEpoch: keyEpoch, policyRevision: policyRevision, issuedAt: issuedAt) }
}

/// What the screens show for a subject's rights: checking (nothing yet), known (a document in date), unknown (none in
/// date: "can't check your plan right now", never Free), update (a format this build can't read).
public enum RightsStatus: Equatable, Sendable {
    case checking
    case known(FeatureRights.Document, offline: Bool)
    case unknown
    case update

    public var document: FeatureRights.Document? { if case .known(let d, _) = self { return d } else { return nil } }

    /// The plan's grace: past paid-through, still kept.
    public func inGrace(now: Int64) -> Bool {
        guard let d = document, d.paidThrough > 0 else { return false }
        return now >= d.paidThrough && now < d.graceUntil
    }

    /// The reduction still ahead (display only).
    public func pendingChange(now: Int64) -> FeatureRights.PendingChange? {
        guard let p = document?.pendingChange, p.activatesAt > now else { return nil }
        return p
    }
}

/// One subject's newest verified document, kept on this device (UserDefaults) so the screens can show it offline
/// until its signed expiry; never replaced by an older one.
public final class FeatureRightsHolder: @unchecked Sendable {
    public struct Loaded: Equatable, Sendable {
        public var doc: FeatureRights.Document?
        /// Why the last fetch failed: "update", "network", "refused", or `.com`'s code.
        public var error: String?
        public init(doc: FeatureRights.Document?, error: String?) { self.doc = doc; self.error = error }

        public func status(now: Int64) -> RightsStatus {
            if let d = doc, now < d.expiresAt { return .known(d, offline: error != nil) }
            return error == "update" ? .update : .unknown
        }
    }

    private let defaults: UserDefaults
    private let lock = NSLock()
    public init(defaults: UserDefaults = .standard) { self.defaults = defaults }

    private func key(_ kind: String, _ id: String) -> String { "flagship.rights.\(kind).\(id.lowercased())" }

    /// The held document's raw JSON (verified when it was stored), re-read as a Document.
    public func held(kind: String, id: String) -> FeatureRights.Document? {
        lock.withLock { heldUnlocked(kind: kind, id: id) }
    }

    private var memory: [String: FeatureRights.Document] = [:]

    private func heldUnlocked(kind: String, id: String) -> FeatureRights.Document? {
        if let d = memory[key(kind, id)] { return d }
        guard let data = defaults.data(forKey: key(kind, id)), let raw = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let d = Self.storedDocument(raw) else { return nil }
        memory[key(kind, id)] = d
        return d
    }

    /// A stored document's fields (it verified when it was stored; a device that can't verify again offline still shows it until expiry).
    static func storedDocument(_ o: [String: Any]) -> FeatureRights.Document? {
        guard let kind = o["subjectKind"] as? String, let subject = o["subjectId"] as? String, let plan = o["plan"] as? String,
              let sig = o["signature"] as? String, let rights = o["rights"] as? [String: Any] else { return nil }
        let n = FeatureRights.nat
        guard let inc = n(o["incarnation"]), let epoch = n(o["keyEpoch"]), let rev = n(o["policyRevision"]), let paid = n(o["paidThrough"]),
              let grace = n(o["graceUntil"]), let iss = n(o["issuedAt"]), let exp = n(o["expiresAt"]), let run = n(o["runningUntil"]) else { return nil }
        var r: [String: FeatureRights.Value] = [:]
        for (id, v) in rights where FeatureRights.known[id] != nil { if let x = FeatureRights.value(v) { r[id] = x } }
        return FeatureRights.Document(subjectKind: kind, subjectId: subject, incarnation: inc, keyEpoch: epoch, plan: plan, policyRevision: rev,
                                      paidThrough: paid, graceUntil: grace, issuedAt: iss, expiresAt: exp, runningUntil: run, signature: sig,
                                      rights: r, pendingChange: FeatureRights.pendingChange(o["pendingChange"]))
    }

    /// Fetch, verify and keep the newest. `fetch` returns the HTTP status and the parsed body (nil on a network failure).
    public func load(kind: String, id: String, now: Int64, trust: () async -> FeatureRights.Trust?,
                     fetch: () async -> (status: Int, body: Any?)?) async -> Loaded {
        let sid = id.lowercased()
        var failure: String?
        let got = await fetch()
        if let got, (200..<300).contains(got.status) {
            if let t = await trust() {
                do {
                    let v = try FeatureRights.verify(got.body, subjectKind: kind, subjectId: sid, now: now, trust: t)
                    keep(kind: kind, id: sid, doc: v.doc, body: got.body)
                } catch let r as FeatureRights.Refusal {
                    failure = r.reason == "rights-version" ? "update" : "refused"
                } catch {
                    failure = "refused"
                }
            } else {
                failure = "network"
            }
        } else if let got {
            failure = ((got.body as? [String: Any])?["code"] as? String) ?? (got.status == 426 ? "update" : "network")
        } else {
            failure = "network"
        }
        return Loaded(doc: held(kind: kind, id: sid), error: failure)
    }

    /// Keeps `doc` unless the held one is newer (rightsUpdateRefusal).
    private func keep(kind: String, id: String, doc: FeatureRights.Document, body: Any?) {
        lock.withLock {
            if FeatureRights.updateRefusal(held: heldUnlocked(kind: kind, id: id)?.mark, next: doc.mark) != nil { return }
            memory[key(kind, id)] = doc
            if let body, let data = try? JSONSerialization.data(withJSONObject: body) { defaults.set(data, forKey: key(kind, id)) }
        }
    }

    /// Drop what this device holds (sign-out, wipe).
    public func forgetAll() {
        lock.withLock {
            memory.removeAll()
            for k in defaults.dictionaryRepresentation().keys where k.hasPrefix("flagship.rights.") { defaults.removeObject(forKey: k) }
        }
    }

    public static let shared = FeatureRightsHolder()
}
