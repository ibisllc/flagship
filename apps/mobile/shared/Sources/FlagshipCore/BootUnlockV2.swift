import CryptoKit
import Foundation

/// The box's boot material, the phone side (packages/protocol/src/bootUnlockV2.ts, docs/architecture-v2/pq-suites.md
/// §19): verify what a box publishes beside its boot key (the boot key's hybrid half and the lease key) under the
/// STK's verified hybrid binding. Unlock v3 (`BootUnlockV3`, Q01 P19) takes the request, the reply and the lease from
/// here; the v2 reply, lease and request check are gone. Codes match the TS port and test-vectors/boot-unlock-v2.
public enum BootUnlockV2 {
    public static let tagBootKeyBindingV3 = "flagship/boot-key-binding/v3"

    public struct Failure: Error, Equatable, CustomStringConvertible {
        public let code: String
        public var description: String { code }
    }

    static func fail(_ code: String) -> Failure { Failure(code: code) }

    /// What a verified box's v2 material gives the phone.
    public struct Material: Equatable, Sendable {
        public let serverDomain: String
        public let bootPubHex: String
        public let bootHybridPublicKey: [UInt8]
        public let leaseKemPublicKey: [UInt8]
        public let custody: String
        public let issuedAt: Int64
    }

    static func isHex(_ s: String, bytes: Int) -> Bool {
        s.utf8.count == bytes * 2 && s.utf8.allSatisfy { (0x30...0x39).contains($0) || (0x61...0x66).contains($0) }
    }

    static func domainOk(_ s: String) -> Bool {
        let u = Array(s.utf8)
        guard let f = u.first, u.count <= 253, (0x61...0x7a).contains(f) || (0x30...0x39).contains(f) else { return false }
        return u.allSatisfy { (0x61...0x7a).contains($0) || (0x30...0x39).contains($0) || $0 == 0x2e || $0 == 0x2d }
    }

    public static func hybridKeyIdHex(_ pk: [UInt8]) -> String { PqBin.hex(PqHybrid.pqKeyId(suite: PqHybrid.suiteHybridSigEd25519MlDsa65V1, publicKey: pk)) }
    public static func kemKeyIdHex(_ pk: [UInt8]) -> String { PqBin.hex(PqHybrid.pqKeyId(suite: PqHybrid.suiteHybridSealV1, publicKey: pk)) }

    /// `flagship/boot-key-binding/v3|<domain>|<bootPub>|<bootHybridKeyId>|<leaseKemKeyId>|<custody>|<issuedAt>`.
    public static func canonicalBootKeyBindingV3(serverDomain: String, bootPubHex: String, bootMldsaPubHex: String,
                                                 leaseKemPubHex: String, custody: String, issuedAt: Int64) throws -> [UInt8] {
        guard let hk = PqBin.unhex(bootPubHex + bootMldsaPubHex), let kem = PqBin.unhex(leaseKemPubHex) else { throw fail("v2-malformed") }
        return PqBin.utf8([tagBootKeyBindingV3, serverDomain, bootPubHex, hybridKeyIdHex(hk), kemKeyIdHex(kem), custody, String(issuedAt)].joined(separator: "|"))
    }

    /// Verifies the `pq` object `.com` serves beside the boot-key binding. `bootPubHex` is the boot
    /// key the phone verified through its pinned STK; `stkBinding` the STK's verified binding.
    public static func verifyMaterial(_ wire: Any?, serverDomain: String, bootPubHex: String,
                                      stkBinding: VerifiedPqKeyBinding, now: Int64,
                                      pinnedBootMldsaPubHex: String? = nil) throws -> Material {
        guard let o = wire as? [String: Any],
              Set(o.keys) == ["bootBinding", "bootMldsaPubHex", "bootPubHex", "custody", "issuedAt", "leaseKemPubHex", "serverDomain", "stkSignature", "v"],
              (o["v"] as? NSNumber)?.intValue == 1,
              let domain = o["serverDomain"] as? String, domainOk(domain),
              let boot = o["bootPubHex"] as? String, isHex(boot, bytes: 32),
              let mldsa = o["bootMldsaPubHex"] as? String, isHex(mldsa, bytes: 1952),
              let kemHex = o["leaseKemPubHex"] as? String, isHex(kemHex, bytes: 1216),
              let custody = o["custody"] as? String, custody == "software" || custody == "tpm",
              let at = (o["issuedAt"] as? NSNumber)?.int64Value, at >= 0,
              let sigHex = o["stkSignature"] as? String, isHex(sigHex, bytes: PqHybrid.sigLen)
        else { throw fail("v2-malformed") }
        if domain != serverDomain.lowercased() || boot != bootPubHex.lowercased() { throw fail("material-boot-key") }
        if stkBinding.role != "box-stk" || stkBinding.subjectId != domain { throw fail("material-signature") }
        let bootBinding: VerifiedPqKeyBinding
        do {
            bootBinding = try PqTrust.verifyPqKeyBinding(o["bootBinding"], PqBindingExpectation(
                role: "boot-key", subjectId: domain, ed25519PubHex: boot, mldsaPubHex: pinnedBootMldsaPubHex ?? mldsa, now: now))
        } catch { throw fail("material-binding") }
        if bootBinding.mldsaPubHex != mldsa { throw fail("material-binding") }
        let kem = PqBin.unhex(kemHex)!
        do { try PqHybrid.parseHybridSealPublicKey(kem) } catch { throw fail("v2-malformed") }
        let statement = try canonicalBootKeyBindingV3(serverDomain: domain, bootPubHex: boot, bootMldsaPubHex: mldsa,
                                                      leaseKemPubHex: kemHex, custody: custody, issuedAt: at)
        do {
            try PqHybrid.hybridVerify(publicKey: stkBinding.hybridPublicKey, purpose: tagBootKeyBindingV3, payload: statement, signature: PqBin.unhex(sigHex)!)
        } catch { throw fail("material-signature") }
        return Material(serverDomain: domain, bootPubHex: boot, bootHybridPublicKey: bootBinding.hybridPublicKey,
                        leaseKemPublicKey: kem, custody: custody, issuedAt: at)
    }
}
