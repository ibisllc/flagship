import Foundation

/// The box's X-Wing receive key (pq-suites.md §23), the Swift twin of `packages/protocol/src/boxKem.ts`
/// (same checks, same codes). keyd holds it next to the STK; the STK's hybrid key vouches for it:
///
///   flagship/box-kem-binding/v1|<serverDomain>|<stkPubHex>|<kemKeyIdHex>|<issuedAt>
///
/// The phone seals the SWK, the CGK, their re-keys and a disk re-key's passphrase only to a receive key it
/// verified under the box's box-stk binding, itself checked under the STK this device pinned.
/// Vectors: `packages/protocol/test-vectors/box-kem/vectors.json`.
public enum BoxKem {
    public static let tagBinding = "flagship/box-kem-binding/v1"
    public static let purposeSwkDelivery = "flagship/swk-delivery/v2"
    public static let purposeCgkDelivery = "flagship/cgk-delivery/v2"
    public static let purposeSwkRekey = "flagship/swk-rekey-seal/v1"
    public static let purposeCgkRekey = "flagship/cgk-rekey-seal/v1"
    public static let purposeDiskRekey = "flagship/disk-rekey-seal/v1"
    static let purposes: Set<String> = [purposeSwkDelivery, purposeCgkDelivery, purposeSwkRekey, purposeCgkRekey, purposeDiskRekey]
    static let withEpoch: Set<String> = [purposeSwkRekey, purposeCgkRekey]

    public struct Failure: Error, Equatable, CustomStringConvertible {
        public let code: String
        public var description: String { code }
    }
    static func fail(_ code: String) -> Failure { Failure(code: code) }

    public static func keyIdHex(_ kemPub: [UInt8]) -> String {
        PqBin.hex(PqHybrid.pqKeyId(suite: PqHybrid.suiteHybridSealV1, publicKey: kemPub))
    }

    static func domainOk(_ s: String) -> Bool {
        let labels = s.split(separator: ".", omittingEmptySubsequences: false)
        guard s.utf8.count <= 253, labels.count >= 2 else { return false }
        return labels.allSatisfy { l in
            let b = Array(l.utf8)
            guard (1...63).contains(b.count) else { return false }
            let alnum: (UInt8) -> Bool = { ($0 >= 0x61 && $0 <= 0x7a) || ($0 >= 0x30 && $0 <= 0x39) }
            return alnum(b.first!) && alnum(b.last!) && b.allSatisfy { alnum($0) || $0 == 0x2d }
        }
    }

    static func isLowerHex(_ s: String, count: Int) -> Bool {
        s.utf8.count == count && s.utf8.allSatisfy { ($0 >= 0x30 && $0 <= 0x39) || ($0 >= 0x61 && $0 <= 0x66) }
    }

    public static func canonicalBinding(serverDomain: String, stkPubHex: String, kemPubHex: String, issuedAt: Int64) throws -> [UInt8] {
        guard domainOk(serverDomain), isLowerHex(stkPubHex, count: 64), isLowerHex(kemPubHex, count: 2432),
              issuedAt >= 0, issuedAt <= 9_007_199_254_740_991, let kem = PqBin.unhex(kemPubHex)
        else { throw fail("kem-malformed") }
        do { try PqHybrid.parseHybridSealPublicKey(kem) } catch { throw fail("kem-malformed") }
        return Array([tagBinding, serverDomain, stkPubHex, keyIdHex(kem), String(issuedAt)].joined(separator: "|").utf8)
    }

    /// Verifies the receive key under the STK binding the caller verified; returns the X-Wing public key.
    /// Codes: `kem-malformed`, `kem-stk`, `kem-signature`.
    public static func verifyBinding(_ wire: Any?, serverDomain: String, stkBinding: VerifiedPqKeyBinding) throws -> [UInt8] {
        guard let o = wire as? [String: Any],
              Set(o.keys) == ["issuedAt", "kemPubHex", "serverDomain", "signature", "stkPubHex", "v"],
              (o["v"] as? NSNumber)?.intValue == 1,
              let domainW = o["serverDomain"] as? String, let stk = o["stkPubHex"] as? String,
              let kemHex = o["kemPubHex"] as? String, let sig = o["signature"] as? String,
              let issued = (o["issuedAt"] as? NSNumber)?.int64Value
        else { throw fail("kem-malformed") }
        let canonical = try canonicalBinding(serverDomain: domainW, stkPubHex: stk, kemPubHex: kemHex, issuedAt: issued)
        guard isLowerHex(sig, count: PqHybrid.sigLen * 2), let sigBytes = PqBin.unhex(sig) else { throw fail("kem-malformed") }
        let domain = serverDomain.lowercased()
        if domainW != domain { throw fail("kem-stk") }
        if stkBinding.role != "box-stk" || stkBinding.subjectId != domain || stkBinding.ed25519PubHex != stk { throw fail("kem-stk") }
        do {
            try PqHybrid.hybridVerify(publicKey: stkBinding.hybridPublicKey, purpose: tagBinding, payload: canonical, signature: sigBytes)
        } catch {
            throw fail("kem-signature")
        }
        return PqBin.unhex(kemHex)!
    }

    public static func context(serverDomain: String, purpose: String, toEpoch: Int64?) throws -> [[UInt8]] {
        let domain = serverDomain.lowercased()
        guard domainOk(domain), purposes.contains(purpose), withEpoch.contains(purpose) == (toEpoch != nil) else { throw fail("kem-malformed") }
        if let e = toEpoch {
            guard e >= 0 else { throw fail("kem-malformed") }
            return [Array(domain.utf8), Array(String(e).utf8)]
        }
        return [Array(domain.utf8)]
    }

    /// Seals a secret to the box's receive key (`eseed` for vectors only).
    public static func sealToBox(boxKemPub: [UInt8], purpose: String, serverDomain: String, toEpoch: Int64? = nil,
                                 plaintext: [UInt8], issuedAt: Int64, eseed: [UInt8]? = nil) throws -> [UInt8] {
        let ctx = try context(serverDomain: serverDomain, purpose: purpose, toEpoch: toEpoch)
        let opts = HybridSealOptions(purpose: purpose, senderKeyId: [UInt8](repeating: 0, count: 32), issuedAt: UInt64(max(0, issuedAt)))
        if let eseed {
            return try PqHybrid.hybridSealWithRandomness(recipientPublicKey: boxKemPub, options: opts, context: ctx, plaintext: plaintext, eseed: eseed)
        }
        return try PqHybrid.hybridSeal(recipientPublicKey: boxKemPub, options: opts, context: ctx, plaintext: plaintext)
    }

    /// keyd opens these on a box; here for the vectors.
    public static func openAtBox(kemSeed: [UInt8], purpose: String, serverDomain: String, toEpoch: Int64? = nil, sealed: [UInt8]) throws -> [UInt8] {
        try PqHybrid.hybridOpen(recipientSecretKey: kemSeed, expectedPurpose: purpose,
                                context: try context(serverDomain: serverDomain, purpose: purpose, toEpoch: toEpoch), sealed: sealed).plaintext
    }

    /// The box's receive key from `.com`, verified: its box-stk binding under the STK this device pinned
    /// (`stkPub`), then the receive key under that binding. Throws when either is missing or wrong, so nothing
    /// is sealed to a box whose receive key this device could not check.
    public static func fetchVerified(serverDomain: String, stkPub: Data,
                                     fetchBinding: () async throws -> Data?, fetchKem: () async throws -> Data?,
                                     now: Int64 = Int64(Date().timeIntervalSince1970 * 1000)) async throws -> [UInt8] {
        let domain = serverDomain.lowercased()
        guard let bindingData = try await fetchBinding(), let kemData = try await fetchKem() else { throw fail("kem-missing") }
        let binding = try PqTrust.verifyPqKeyBinding(try JSONSerialization.jsonObject(with: bindingData),
                                                      PqBindingExpectation(role: "box-stk", subjectId: domain, ed25519PubHex: HexUtil.encode(stkPub), now: now))
        return try verifyBinding(try JSONSerialization.jsonObject(with: kemData), serverDomain: domain, stkBinding: binding)
    }
}
