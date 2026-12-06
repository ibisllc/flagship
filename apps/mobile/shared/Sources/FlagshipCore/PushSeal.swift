public enum PushSeal {
    public static let purpose = "flagship/push-seal/v1"
    public static let publicKeyBytes = 1216

    public static func publicKey(seed: [UInt8]) throws -> [UInt8] {
        try PqHybrid.hybridSealKeygen(seed: seed).publicKey
    }

    public static func open(seed: [UInt8], tokenId: String, sealed: [UInt8]) throws -> [UInt8] {
        guard CanonicalJson.isLowerHex(tokenId, bytes: 16), sealed.count <= 4096 else {
            throw SubRootError("bad-encoding")
        }
        let opened = try PqHybrid.hybridOpen(recipientSecretKey: seed, expectedPurpose: purpose,
                                             context: [Array(tokenId.utf8)], sealed: sealed)
        guard opened.plaintext.count <= 2048 else { throw SubRootError("bad-encoding") }
        return opened.plaintext
    }
}
