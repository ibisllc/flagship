import Foundation

/// This phone's half of a recipe's trust chain (pq-suites.md §31.9): the account key's word that this phone's
/// credential may sign recipes, for one day. Port of packages/protocol `signRecipeDelegation`; vectors:
/// packages/protocol/test-vectors/recipe-producer/.
public struct RecipeSigner: Sendable {
    public static let tag = "flagship/recipe-signer-delegation/v1"

    public let delegation: JSONValue
    public let credential: JSONValue

    /// `.com`'s `recipeAccount` completed into the recipe's `recipeTrust`.
    public func trust(_ recipeAccount: JSONValue) -> JSONValue {
        var o = recipeAccount.object ?? [:]
        o["delegation"] = delegation
        o["credential"] = credential
        return .object(o)
    }

    /// The signed members: everything but `sig`.
    static func body(accountId: String, accountKeyId: String, credId: String, recordHash: String, now: Int64) -> [String: JSONValue] {
        ["v": 1, "accountId": .string(accountId), "accountKeyId": .string(accountKeyId), "credId": .string(credId),
         "recordHash": .string(recordHash), "scope": "recipe-sign",
         "notBefore": .int(now - 300_000), "notAfter": .int(now + 86_400_000)]
    }

    /// Signs with the umk-proof key `umk` derives; refuses unless it is the one the head names (`headKeyId`).
    public static func make(umk: [UInt8], accountId: String, headKeyId: String?, credId: String, record: CredentialRecord,
                            now: Int64 = Int64(Date().timeIntervalSince1970 * 1000)) throws -> RecipeSigner {
        let key = try SoftwareHybridKey(edSeed: UmkRotation.derive(umk, "flagship/umk-proof/ed25519/v1"),
                                        mldsaSeed: UmkRotation.derive(umk, "flagship/umk-proof/mldsa65/v1"))
        let keyId = PqBin.hex(Credential.credentialId(edPub: key.edPub, mldsaPub: key.mldsaPub))
        guard keyId == headKeyId else { throw CredentialSessionError("recovery-mismatch") }
        var body = body(accountId: accountId, accountKeyId: keyId, credId: credId, recordHash: record.recordHashHex, now: now)
        let sig = try Credential.sign(key, purpose: tag, payload: try CanonicalJson.canonicalJsonBytes(.object(body)))
        body["sig"] = .object(["cred": .string(sig.cred), "ed": .string(sig.ed), "mldsa": .string(sig.mldsa)])
        guard let credential = JSONValue.parse(record.canonicalJson) else { throw CredentialSessionError("bad-encoding") }
        return RecipeSigner(delegation: .object(body), credential: credential)
    }
}
