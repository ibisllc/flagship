import Foundation
import CryptoKit
@testable import FlagshipAPI

/// A well-formed first (`genesis`) recovery upload for the mock server. The mock checks the chain,
/// the signed digests and that a passkey is named, as `.com` does; it does not check the signature,
/// so a throwaway key signs.
func makeRecoveryUpload(
    username: String,
    credentialIdHex: String = "aabbccddeeff00112233445566778899",
    wrappedUmk: String = Data([1, 2, 3, 4]).base64EncodedString(),
    wrappedAdminRoot: String? = nil,
    wrappedAcmeAccountKey: String? = nil,
    passkeyAttestationObject: String? = "o2NmbXQ",
    current: RecoveryRecordState? = nil
) throws -> RecoveryUploadRequest {
    let key = Curve25519.Signing.PrivateKey()
    let claim = try RecoveryRecordChain.next(
        username: username,
        irkPubHex: key.publicKey.rawRepresentation.map { String(format: "%02x", $0) }.joined(),
        adminRootPubHex: nil,
        current: current,
        credentialIdHex: credentialIdHex,
        wrappedUmk: wrappedUmk,
        wrappedAdminRoot: wrappedAdminRoot,
        wrappedAcmeAccountKey: wrappedAcmeAccountKey,
        issuedAt: 1_700_000_000_000
    )
    return RecoveryUploadRequest(
        claim: claim, signature: try claim.sign(with: key), wrappedUmk: wrappedUmk,
        wrappedAdminRoot: wrappedAdminRoot, wrappedAcmeAccountKey: wrappedAcmeAccountKey,
        passkeyAttestationObject: passkeyAttestationObject
    )
}

extension MockFlagshipServerClient {
    /// The gated fetch as a client makes it since SEC-REPAIR-001: a fresh challenge and a passkey answer
    /// (the mock checks only that the challenge is one it issued).
    func fetchChecked(username: String, totpCode: String? = nil) async throws -> RecoveryFetchResponse {
        let challenge = try await recoveryChallenge(username: username).challenge
        let passkey = RecoveryPasskeyAssertion(challenge: challenge, assertion: .init(
            credentialId: "aWQ", authenticatorData: "YWQ", clientDataJSON: "Y2Q", signature: "c2ln"))
        return try await fetchWrappedUmk(username: username, passkey: passkey, totpCode: totpCode)
    }
}
