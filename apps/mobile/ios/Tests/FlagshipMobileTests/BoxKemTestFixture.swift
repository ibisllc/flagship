import Foundation
import CryptoKit
import FlagshipAPI
@testable import FlagshipCore

/// A box's STK binding and X-Wing receive key as `.com` serves them (pq-suites.md §23), for tests that seal to a
/// box. `serve(on:)` puts both on a mock mailbox; the receive key is made from `kemSeed`.
struct BoxKemTestFixture {
    let serverDomain: String
    let kemSeed: [UInt8]
    let kemPub: [UInt8]
    let bindingJson: Data
    let kemJson: Data

    init(serverDomain: String, stkSeed: Data, kemSeed: [UInt8]? = nil) throws {
        self.serverDomain = serverDomain.lowercased()
        let mldsaSeed = [UInt8](repeating: 0x5d, count: 32)
        let stkPubHex = HexUtil.encode(try Curve25519.Signing.PrivateKey(rawRepresentation: stkSeed).publicKey.rawRepresentation)
        let hybrid = try PqHybrid.hybridSigKeygen(edSeed: [UInt8](stkSeed), mldsaSeed: mldsaSeed)
        let sign: (String, [UInt8]) throws -> [UInt8] = { try PqHybrid.hybridSign(secretKey: hybrid.secretKey, purpose: $0, payload: $1) }
        let wire = try PqTrust.signPqKeyBinding(
            PqKeyBindingStatement(role: "box-stk", subjectId: self.serverDomain, ed25519PubHex: stkPubHex,
                                  mldsaPubHex: PqBin.hex(Array(hybrid.publicKey[32...])), issuedAt: 1),
            signer: sign)
        bindingJson = try JSONSerialization.data(withJSONObject: wire.jsonObject)
        self.kemSeed = kemSeed ?? [UInt8](stkSeed)
        kemPub = try PqHybrid.hybridSealKeygen(seed: self.kemSeed).publicKey
        let kemHex = PqBin.hex(kemPub)
        let canonical = try BoxKem.canonicalBinding(serverDomain: self.serverDomain, stkPubHex: stkPubHex, kemPubHex: kemHex, issuedAt: 1)
        let sig = try sign(BoxKem.tagBinding, canonical)
        kemJson = try JSONSerialization.data(withJSONObject: [
            "v": 1, "serverDomain": self.serverDomain, "stkPubHex": stkPubHex, "kemPubHex": kemHex,
            "issuedAt": NSNumber(value: 1), "signature": PqBin.hex(sig),
        ] as [String: Any])
    }

    func serve(on mailbox: MockSecretMailboxClient) {
        mailbox.boxPqKeyBindings[serverDomain] = bindingJson
        mailbox.boxKems[serverDomain] = kemJson
    }
}
