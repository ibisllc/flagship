import Foundation
import CryptoKit

/// Carrying a policy chain across an account rename: the Swift twin of
/// packages/protocol/src/assurancePolicyCarry.ts (vectors `test-vectors/assurance-policy/carry.json`). The first entry
/// under the new name names the old head and the owner's rename order; it keeps the profile, so a strict server stays
/// strict, and the generation goes on from the old head.
public struct AssurancePolicyCarry: Codable, Equatable, Sendable {
    public var account: String
    public var scope: PolicyScope
    public var fromAccount: String
    public var fromScopeId: String
    public var fromGeneration: Int
    public var fromHeadDigest: String
    public var renameOrderDigest: String
    public var profile: AssuranceProfile
    public var generation: Int
    public var signerKind: PolicySignerKind
    public var signerKeyId: String
    public var suite: SignatureSuite
    public var issuedAt: Int64

    public static let tag = "flagship/assurance-policy-carry/v1"
}

/// The owner's rename order (`flagship/name-change/v1`) as a carry entry carries it.
public struct CarriedRenameOrder: Codable, Equatable, Sendable {
    public struct Request: Codable, Equatable, Sendable {
        public var aidPubHex: String
        public var oldUsername: String
        public var newUsername: String
        public var issuedAt: Int64
    }
    public var request: Request
    public var signatureHex: String

    public var canonical: [UInt8] {
        [UInt8](NameChangeEnvelope.canonicalBytes(aidPubHex: request.aidPubHex, oldUsername: request.oldUsername,
                                                  newUsername: request.newUsername, issuedAt: request.issuedAt))
    }
}

/// One entry of a served chain: an owner-signed change, or a carry with the rename order it names.
public enum AssurancePolicyEntry: Decodable, Equatable, Sendable {
    case change(AssurancePolicy.SignedChange)
    case carry(AssurancePolicyCarry, renameOrder: CarriedRenameOrder?, signature: SignatureEnvelope)

    private enum Keys: String, CodingKey { case change, carry, renameOrder, signature }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: Keys.self)
        let sig = try c.decode(SignatureEnvelope.self, forKey: .signature)
        if c.contains(.carry) {
            self = .carry(try c.decode(AssurancePolicyCarry.self, forKey: .carry),
                          renameOrder: try? c.decodeIfPresent(CarriedRenameOrder.self, forKey: .renameOrder), signature: sig)
        } else {
            self = .change(AssurancePolicy.SignedChange(change: try c.decode(AssurancePolicyChange.self, forKey: .change), signature: sig))
        }
    }

    public var signedChange: AssurancePolicy.SignedChange? {
        if case .change(let s) = self { return s }
        return nil
    }
}

extension AssurancePolicyCarry {
    public static func canonical(_ c: AssurancePolicyCarry) throws -> [UInt8] {
        for (v, f) in [(c.account, "account"), (c.scope.id, "scope.id"), (c.fromAccount, "fromAccount"), (c.fromScopeId, "fromScopeId")] {
            try AssurancePolicy.assertCanonicalField(v, f)
        }
        for g in [c.fromGeneration, c.generation] where g < 1 || g > AssurancePolicy.maxGeneration {
            throw PolicyError("malformed", "assurance-policy-carry: bad generation")
        }
        if c.issuedAt < 0 { throw PolicyError("malformed", "assurance-policy-carry: bad issuedAt") }
        guard AssurancePolicy.isHex64(c.fromHeadDigest), AssurancePolicy.isHex64(c.renameOrderDigest) else {
            throw PolicyError("malformed", "assurance-policy-carry: digests must be 32-byte hex")
        }
        guard AssurancePolicy.isKeyId(c.signerKeyId) else { throw PolicyError("malformed", "assurance-policy-carry: bad signerKeyId") }
        let text = [
            tag, c.account, c.scope.kind.rawValue, c.scope.id, c.fromAccount, c.fromScopeId, String(c.fromGeneration), c.fromHeadDigest,
            c.renameOrderDigest, c.profile.rawValue, String(c.generation), c.signerKind.rawValue, c.signerKeyId, c.suite.rawValue, String(c.issuedAt),
        ].joined(separator: "|")
        return Array(text.utf8)
    }

    public static func digest(_ c: AssurancePolicyCarry) throws -> String {
        PqBin.hex(Array(SHA256.hash(data: try canonical(c))))
    }

    public static func renameOrderDigest(_ o: CarriedRenameOrder) -> String {
        PqBin.hex(Array(SHA256.hash(data: o.canonical)))
    }

    private static func isLabel(_ s: String) -> Bool {
        let b = Array(s.utf8)
        guard (1...63).contains(b.count), b.first != 0x2d, b.last != 0x2d else { return false }
        return b.allSatisfy { (0x61...0x7a).contains($0) || (0x30...0x39).contains($0) || $0 == 0x2d }
    }

    /// A scope id after the account moved `oldName` → `newName` (a device scope keeps its id); nil when not one of its.
    public static func renamedScopeId(kind: PolicyScopeKind, id: String, oldName: String, newName: String) -> String? {
        let from = oldName.lowercased(), to = newName.lowercased()
        guard isLabel(from), isLabel(to), from != to else { return nil }
        if kind == .device { return id }
        let colon = id.firstIndex(of: ":")
        if (kind == .installation) != (colon == nil) { return nil }
        let domain = colon.map { String(id[..<$0]) } ?? id
        let rest = colon.map { String(id[$0...]) } ?? ""
        var labels = domain.split(separator: ".", omittingEmptySubsequences: false).map(String.init)
        guard labels.count >= 3, labels[1] == from, labels.allSatisfy(isLabel) else { return nil }
        labels[1] = to
        return labels.joined(separator: ".") + rest
    }

    /// The unsigned carry for a scope's head under the old name (`state.scope.id` the old id); the signer signs its
    /// canonical bytes. Nil when the scope is not the renamed account's or has no chain. Same as the TS `carryForRename`.
    public static func forRename(state: PolicyState, order: CarriedRenameOrder.Request, signerKind: PolicySignerKind, signerKeyId: String,
                                 suite: SignatureSuite, issuedAt: Int64) -> AssurancePolicyCarry? {
        let from = order.oldUsername.lowercased(), to = order.newUsername.lowercased()
        guard let id = renamedScopeId(kind: state.scope.kind, id: state.scope.id, oldName: from, newName: to),
              state.generation >= 1, state.generation < AssurancePolicy.maxGeneration else { return nil }
        return AssurancePolicyCarry(account: to, scope: PolicyScope(kind: state.scope.kind, id: id), fromAccount: from, fromScopeId: state.scope.id,
                                    fromGeneration: state.generation, fromHeadDigest: state.headDigest,
                                    renameOrderDigest: renameOrderDigest(CarriedRenameOrder(request: order, signatureHex: "")),
                                    profile: state.profile, generation: state.generation + 1, signerKind: signerKind,
                                    signerKeyId: signerKeyId.lowercased(), suite: suite, issuedAt: issuedAt)
    }

    /// One scope `GET /api/accounts/:u/assurance-policy-carries` lists: its head as signed under the old name and the
    /// rename order the next carry names.
    public struct Pending: Decodable, Equatable, Sendable {
        public let state: PolicyState
        public let renameOrder: CarriedRenameOrder
    }

    public typealias SignatureCheck = (_ msg: [UInt8], _ carry: AssurancePolicyCarry) -> (suiteVerified: Bool, signerActive: Bool)

    /// Same checks, order and codes as the TS `applyPolicyCarry`. `renameOrder` is the order already verified, or nil.
    public static func apply(_ state: PolicyState, _ carry: AssurancePolicyCarry, account: String, renameOrder: CarriedRenameOrder?,
                             check: SignatureCheck) throws -> PolicyState {
        guard let order = renameOrder else { throw PolicyError("no-rename-order", "a carried policy needs the rename order it names") }
        if carry.account != account.lowercased() { throw PolicyError("wrong-account", "the carry is for another account") }
        if renameOrderDigest(order) != carry.renameOrderDigest { throw PolicyError("rename-mismatch", "the carry names another rename") }
        if order.request.oldUsername.lowercased() != carry.fromAccount || order.request.newUsername.lowercased() != carry.account {
            throw PolicyError("rename-mismatch", "the rename order moves another account")
        }
        if state.scope.kind != carry.scope.kind || state.scope.id != carry.fromScopeId { throw PolicyError("wrong-scope", "the carry is for another scope") }
        if renamedScopeId(kind: carry.scope.kind, id: carry.fromScopeId, oldName: carry.fromAccount, newName: carry.account) != carry.scope.id {
            throw PolicyError("wrong-scope", "the carried scope is not the old one under the new name")
        }
        if state.generation < 1 { throw PolicyError("no-change", "there is no chain to carry") }
        if carry.fromGeneration != state.generation || carry.fromHeadDigest != state.headDigest {
            throw PolicyError("broken-chain", "the carry does not start at the policy in force")
        }
        if carry.generation != state.generation + 1 { throw PolicyError("stale-generation", "the carry skips a generation") }
        if carry.profile != state.profile { throw PolicyError("wrong-prior", "the carry changes the profile") }
        if carry.signerKind != .adminDevice && carry.signerKind != .adminRoot {
            throw PolicyError("not-owner-authority", "only the owner's admin device or admin root can carry protection")
        }
        let v = check(try canonical(carry), carry)
        if !v.suiteVerified { throw PolicyError("bad-signature", "the signature does not verify") }
        if !v.signerActive { throw PolicyError("signer-not-active", "the signer is not an active device of the account") }
        if AssurancePolicy.strictInForce(state) && carry.suite != .hybrid {
            throw PolicyError("classical-signer-refused", "a strict scope can only be carried by a signer that meets strict")
        }
        return PolicyState(scope: carry.scope, profile: state.profile, rollout: state.rollout, generation: carry.generation,
                           headDigest: try digest(carry), enforcedEver: state.enforcedEver)
    }
}

extension QuantumSafety {
    /// `replay` for a served chain that may carry it from an earlier name of the account: the part after the last carry
    /// is this account's own; each carry's old side names the part before it (an earlier name, the server's old scope
    /// id). A carry counts only with a rename order `verifyRenameOrder` accepts.
    public static func replayEntries(scope: PolicyScope, account: String, entries: [AssurancePolicyEntry], current: PolicyState?,
                                     adminRootHex: String?, isAdminDevice: (String) -> Bool,
                                     bindingFor: (String) -> VerifiedPqKeyBinding?,
                                     verifyRenameOrder: (CarriedRenameOrder) -> Bool) throws -> Replayed {
        var ctx = [(account: String, scopeId: String)?](repeating: nil, count: entries.count)
        var cur: (account: String, scopeId: String)? = (account.lowercased(), scope.id)
        for i in entries.indices.reversed() {
            guard let c = cur else { break }
            if case .carry(let carry, _, _) = entries[i] {
                guard carry.account == c.account, carry.scope.id == c.scopeId, carry.scope.kind == scope.kind else { cur = nil; continue }
                ctx[i] = c
                cur = (carry.fromAccount, carry.fromScopeId)
            } else {
                ctx[i] = c
            }
        }
        var s = AssurancePolicy.legacyState(PolicyScope(kind: scope.kind, id: ctx.first.flatMap { $0?.scopeId } ?? scope.id))
        var loss: [String] = []
        let ready = RolloutEvidence(capabilityAdvertised: true, boundPublicKeys: true, recipientsVerified: true, recoveryChecked: true)
        let root = adminRootHex?.lowercased()
        func active(_ kind: PolicySignerKind, _ key: String) -> Bool {
            kind == .adminRoot ? key == root : (kind == .adminDevice && isAdminDevice(key))
        }
        for (i, e) in entries.enumerated() {
            guard let c = ctx[i] else { throw PolicyError("wrong-scope", "the chain cannot be followed to this account") }
            switch e {
            case .carry(let carry, let order, let sig):
                let before = s
                let key = carry.signerKeyId.lowercased()
                let isActive = active(carry.signerKind, key)
                s = try AssurancePolicyCarry.apply(before, carry, account: c.account, renameOrder: order.flatMap { verifyRenameOrder($0) ? $0 : nil }) { msg, _ in
                    guard sig.suite == carry.suite.rawValue,
                          let v = try? PqTrust.verifyCriticalSignature(message: msg, expectedPurpose: AssurancePolicyCarry.tag, envelope: sig,
                                                                        signerEd25519PubHex: key, binding: bindingFor(key), policy: before)
                    else { return (false, isActive) }
                    return (v.suite == carry.suite, isActive)
                }
            case .change(let link):
                guard link.change.account == c.account, link.change.scope.id == c.scopeId, link.change.scope.kind == scope.kind else {
                    throw PolicyError("wrong-scope", "the change is for another scope")
                }
                if link.change.next == .strict {
                    if s.rollout == .legacy { s = try AssurancePolicy.advanceRollout(s, to: .capable, evidence: ready) }
                    if s.rollout == .capable { s = try AssurancePolicy.advanceRollout(s, to: .prepared, evidence: ready) }
                }
                let before = s
                let key = link.change.signerKeyId.lowercased()
                let isActive = active(link.change.signerKind, key)
                s = try AssurancePolicy.apply(s, link.change) { msg, _ in
                    AssurancePolicy.gateCheck(msg, link, stateBefore: before, binding: bindingFor(key), signerActive: isActive)
                }
                loss = link.change.acknowledgedLoss
            }
        }
        guard s.scope == scope else { throw PolicyError("wrong-scope", "the chain does not reach this account's scope") }
        return Replayed(state: try AssurancePolicy.adoptStoredState(current: current, stored: s), headLoss: loss)
    }
}
