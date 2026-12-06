import Foundation

/// The genesis of an account created on a phone (docs/architecture-v2/pq-suites.md §28.1, §28.3 [P48]; Q01 P48): the
/// founder's person and this phone's admin credential, signed by that credential alone. The founder carries no recovery
/// factor set yet (backup is offered on Home; factors are added later by this person's own `change`), and the account
/// has no server.
public enum AccountGenesis {
    /// What a phone with admin control holds (§28.4: admin implies nothing else, so each is listed). A joining phone
    /// asks for the same set.
    public static let phonePermissions = [
        "admin", "order:apps", "order:debug", "order:lifecycle", "order:members", "restore-unlock", "unlock:*",
        "use:apps", "use:calls", "use:directory", "use:household", "use:vault", "wallet",
    ]

    public struct Made {
        public let accountId: String
        /// The signed genesis hop, as posted to `.com` and kept as the chain's first entry.
        public let hop: JSONValue
        public let state: AuthState.State
    }

    public static func make(umk: [UInt8], record: CredentialRecord, signer: CredentialSigner,
                            accountId: String? = nil, personId: String? = nil,
                            issuedAt: Int64 = Int64(Date().timeIntervalSince1970 * 1000)) throws -> Made {
        guard umk.count == 32 else { throw CredentialError("bad-encoding") }
        let accountId = accountId ?? PqBin.hex(PqBin.random(16))
        let personId = personId ?? PqBin.hex(PqBin.random(16))
        let edPub = try CanonicalJson.ed25519PublicKey(seed: UmkRotation.derive(umk, "flagship/umk-proof/ed25519/v1"))
        let mldsaPub = try PqHybrid.mldsa65PublicKey(seed: UmkRotation.derive(umk, "flagship/umk-proof/mldsa65/v1"))
        let xwing = try PqHybrid.hybridSealKeygen(seed: UmkRotation.derive(umk, "flagship/disk-backup/x-wing/v1")).publicKey
        let body: JSONValue = [
            "v": 1, "accountId": .string(accountId), "version": 1, "prevHash": .string(String(repeating: "0", count: 64)),
            "transition": "genesis", "issuedAt": .int(issuedAt), "umkEpoch": 1,
            "umkProofKey": ["id": .string(PqBin.hex(Credential.credentialId(edPub: edPub, mldsaPub: mldsaPub))),
                            "edPub": .string(PqBin.hex(edPub)), "mldsaPub": .string(PqBin.hex(mldsaPub))],
            "accountBackupRecipient": ["keyId": .string(PqBin.hex(PqHybrid.pqKeyId(suite: 0x0001, publicKey: xwing))),
                                       "xwingPub": .string(PqBin.hex(xwing))],
            "people": [["id": .string(personId), "level": "admin"]],
            "recoveryDelaySec": .int(AuthState.recoveryDelaySec), "servers": [],
            "credentials": [["id": .string(record.credIdHex), "kind": .string(record.kind), "recordHash": .string(record.recordHashHex),
                             "custody": .string(record.custody.rawValue), "permissions": .array(phonePermissions.sorted().map { .string($0) }),
                             "person": .string(personId)]],
        ]
        let sig = try Credential.sign(signer, purpose: AuthState.tagAuthState, payload: try CanonicalJson.canonicalJsonBytes(body))
        guard let recordValue = JSONValue.parse(record.canonicalJson) else { throw CredentialError("bad-encoding") }
        let hop: JSONValue = [
            "body": body,
            "sigs": [["role": "credential", "cred": .string(sig.cred), "ed": .string(sig.ed), "mldsa": .string(sig.mldsa)]],
            "records": [recordValue],
        ]
        // Verified here as `.com` will, so a hop it would refuse never leaves the phone.
        let state = try AuthState.verifyHop(nil, hop, now: issuedAt)
        return Made(accountId: accountId, hop: hop, state: state)
    }
}
