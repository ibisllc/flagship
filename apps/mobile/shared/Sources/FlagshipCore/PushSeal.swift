import Foundation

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

    public static func fields(seed: [UInt8], tokenId: String, encoded: String) throws -> [String: String] {
        guard !encoded.isEmpty, encoded.utf8.count <= 3584, encoded.utf8.allSatisfy({
            (48...57).contains($0) || (65...90).contains($0) || (97...122).contains($0) || $0 == 45 || $0 == 95
        }) else { throw SubRootError("bad-encoding") }
        var b64 = encoded.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        b64 += String(repeating: "=", count: (4 - b64.utf8.count % 4) % 4)
        guard let sealed = Data(base64Encoded: b64) else { throw SubRootError("bad-encoding") }
        let plain = try open(seed: seed, tokenId: tokenId, sealed: Array(sealed))
        return try JSONDecoder().decode([String: String].self, from: Data(plain))
    }

}
