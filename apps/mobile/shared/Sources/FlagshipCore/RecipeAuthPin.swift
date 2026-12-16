import Foundation

/// The account pin a recipe carries, signed by this phone's admin credential for one order (pq-suites.md §31.6 [P48];
/// port of packages/protocol/src/recipeAuthPin.ts). Vectors: packages/protocol/test-vectors/recipe-auth-pin/.
public struct RecipeAuthPin: Codable, Equatable, Sendable {
    public static let tag = "flagship/recipe-auth-pin/v1"

    public struct Sig: Codable, Equatable, Sendable {
        public let cred: String
        public let ed: String
        public let mldsa: String
    }

    public let v: Int
    public let accountId: String
    public let genesisHash: String
    public let headVersion: Int64
    public let headHash: String
    public let serverDomain: String
    public let serial: String
    /// The id of the reserved join slot's key (ServerSlot), which the head named here already holds.
    public let joinKeyId: String
    public let issuedAt: Int64
    /// `InstallBlob.digestHex()` of the recipe this pin rides in: the pin names the one blob it is for (§31.9).
    public let blobDigest: String?
    public let sig: Sig

    /// The signed bytes: canonical JSON of every member but `sig`.
    public static func payload(accountId: String, genesisHash: String, headVersion: Int64, headHash: String,
                               serverDomain: String, serial: String, joinKeyId: String, issuedAt: Int64, blobDigest: String? = nil) throws -> [UInt8] {
        var o: [String: JSONValue] = [
            "v": 1, "accountId": .string(accountId), "genesisHash": .string(genesisHash), "headVersion": .int(headVersion),
            "headHash": .string(headHash), "serverDomain": .string(serverDomain), "serial": .string(serial), "joinKeyId": .string(joinKeyId),
            "issuedAt": .int(issuedAt),
        ]
        if let blobDigest { o["blobDigest"] = .string(blobDigest) }
        return try CanonicalJson.canonicalJsonBytes(.object(o))
    }

    /// Pins the head `session` verified, for the order `serial` creating `serverDomain`. Only an admin credential signs.
    public static func make(session: CredentialSession, signer: CredentialSigner, serverDomain: String, serial: String,
                            joinKeyId: String, blobDigest: String? = nil,
                            issuedAt: Int64 = Int64(Date().timeIntervalSince1970 * 1000)) throws -> RecipeAuthPin {
        guard session.isAdmin else { throw CredentialSessionError("needs-admin-device") }
        let bytes = try payload(accountId: session.accountId, genesisHash: session.chain.genesisHash, headVersion: session.version,
                                headHash: session.state.stateHash, serverDomain: serverDomain, serial: serial, joinKeyId: joinKeyId, issuedAt: issuedAt, blobDigest: blobDigest)
        let s = try Credential.sign(signer, purpose: tag, payload: bytes)
        return RecipeAuthPin(v: 1, accountId: session.accountId, genesisHash: session.chain.genesisHash, headVersion: session.version,
                             headHash: session.state.stateHash, serverDomain: serverDomain, serial: serial, joinKeyId: joinKeyId, issuedAt: issuedAt, blobDigest: blobDigest,
                             sig: Sig(cred: s.cred, ed: s.ed, mldsa: s.mldsa))
    }
}
