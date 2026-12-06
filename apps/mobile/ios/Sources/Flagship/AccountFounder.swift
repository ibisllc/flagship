import Foundation
import CryptoKit
import FlagshipCore

/// Makes and keeps what a new account is founded with (Q01 P48): this phone's own credential, the account's sub-root
/// key, and the genesis naming them (`AccountGenesis`). All of it is stored BEFORE `.com` sees the genesis, so a retry
/// after a lost answer (or a relaunch) sends the same one: `.com` refuses a second genesis under the same name.
public enum AccountFounder {
    /// The genesis hop as canonical JSON text, for the ACTIVE profile (named `username`).
    public static func genesis(username: String, umk: Data, reason: String,
                               store: PhoneCredentialStore = .shared) async throws -> String {
        let umkBytes = [UInt8](umk)
        if let kept = store.loadChain(), kept.hops.count == 1, kept.enrolSecrets == nil, store.current()?.credId == kept.credId,
           let hop = kept.hops.first, let body = JSONValue.parse(hop)?["body"], body["transition"]?.string == "genesis",
           UmkRotation.candidateMatches(umkBytes, body) {
            return hop
        }
        let pending = try PhoneCredentialStore.generate()
        let made = try AccountGenesis.make(umk: umkBytes, record: pending.record, signer: pending.signer)
        let hop = try CanonicalJson.canonicalJson(made.hop)
        try await store.save(pending, accountId: made.accountId, founderSrk: SymmetricKey(size: .bits256).withUnsafeBytes { [UInt8]($0) }, reason: reason)
        try store.saveChain(CredentialChainRecord(
            accountId: made.accountId, credId: pending.record.credIdHex, record: pending.record.canonicalJson,
            genesisHash: made.state.stateHash, hops: [hop], receipt: nil, enrolSecrets: nil, username: username))
        return hop
    }

    /// The account's display name and this phone's name, sealed under the directory key and written as credential
    /// commands (the sign-up's `profile` blobs are not what a credential reads). Best effort: the account exists either
    /// way, and Trusted devices can write them later.
    public static func publishNames(client: AuthStateClient, accountName: String, deviceName: String, reason: String) async {
        guard let dir = PhoneCredentialStore.shared.directory(reason: reason, client: client) else { return }
        _ = try? await dir.writeDisplayName(accountName, revision: 0)
        try? await dir.writeOwnDeviceLabel(deviceName)
    }
}
