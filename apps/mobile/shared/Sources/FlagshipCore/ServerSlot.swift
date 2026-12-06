import Foundation
import CryptoKit

/// The reserved join slot a new server fills (pq-suites.md §28.12; port of packages/protocol/src/serverJoin.ts). The
/// creating admin phone reserves it in the account history at create; the recipe's enrolment secret derives the key.
public enum ServerSlot {
    static let edInfo = "flagship/server-join-key/ed25519/v1"
    static let mldsaInfo = "flagship/server-join-key/mldsa65/v1"

    /// The slot key of a recipe's 32-byte enrolment secret: `{ id, edPub, mldsaPub }`.
    public static func joinKey(enrolmentSecret: [UInt8]) throws -> JSONValue {
        guard enrolmentSecret.count == 32 else { throw CredentialSessionError("bad-encoding") }
        func derive(_ info: String) -> [UInt8] {
            let k = HKDF<SHA256>.deriveKey(inputKeyMaterial: SymmetricKey(data: enrolmentSecret), salt: Data(count: 32),
                                           info: Data(info.utf8), outputByteCount: 32)
            return k.withUnsafeBytes { Array($0) }
        }
        let key = try SoftwareHybridKey(edSeed: derive(edInfo), mldsaSeed: derive(mldsaInfo))
        return ["id": .string(PqBin.hex(Credential.credentialId(edPub: key.edPub, mldsaPub: key.mldsaPub))),
                "edPub": .string(PqBin.hex(key.edPub)), "mldsaPub": .string(PqBin.hex(key.mldsaPub))]
    }

    /// The `slots` of the change that reserves `domain`: replaces its earlier slot, drops expired ones, and names the
    /// server it replaces when the domain already has one.
    public static func slots(reserving domain: String, in body: JSONValue, key: JSONValue, expiresAt: Int64, unlockMode: String,
                             signer: String, now: Int64) -> [JSONValue] {
        var slot: [String: JSONValue] = ["domain": .string(domain), "enrolKey": key, "expiresAt": .int(expiresAt),
                                         "unlockMode": .string(unlockMode), "by": .string(signer)]
        if let held = body["servers"]?.array?.first(where: { $0["domain"]?.string == domain })?["serverId"] { slot["replaces"] = held }
        let kept = (body["slots"]?.array ?? []).filter { $0["domain"]?.string != domain && ($0["expiresAt"]?.safeInt ?? 0) > now }
        return (kept + [.object(slot)]).sorted { CanonicalJson.utf16Less($0["domain"]?.string ?? "", $1["domain"]?.string ?? "") }
    }
}

extension AuthStateHops {
    /// A `change` on `prev` whose only difference is `slots` (nil or empty removes the member), signed by this admin.
    public static func slotsChange(prev: AuthState.State, signer: CredentialSigner, signerCredId: String, slots: [JSONValue], now: Int64) throws -> JSONValue {
        guard var body = prev.body.object else { throw CredentialSessionError("bad-encoding") }
        body["version"] = .int((prev.body["version"]?.safeInt ?? 0) + 1)
        body["prevHash"] = .string(prev.stateHash)
        body["transition"] = "change"
        body["issuedAt"] = .int(max(now, (prev.body["issuedAt"]?.safeInt ?? 0) + 1))
        body["slots"] = slots.isEmpty ? nil : .array(slots)
        let b = JSONValue.object(body)
        let s = try Credential.sign(signer, purpose: AuthState.tagAuthState, payload: try CanonicalJson.canonicalJsonBytes(b))
        guard s.cred == signerCredId else { throw CredentialSessionError("signer-unknown") }
        return ["body": b, "sigs": [["role": "credential", "cred": .string(s.cred), "ed": .string(s.ed), "mldsa": .string(s.mldsa)]], "records": []]
    }
}

extension CredentialSession {
    /// Reserves a server's slot at create time (admin only): a `change` on a fresh head, published by compare-and-set
    /// (a lost race signs the same intent again on the new head, three tries). Returns the slot key's id.
    @discardableResult
    public func reserveServerSlot(domain: String, enrolmentSecret: [UInt8], expiresAt: Int64, unlockMode: String,
                                  client: AuthStateClient, signer: () async throws -> CredentialSigner,
                                  now: @escaping () -> Int64, persist: (CredentialChainRecord) async -> Void = { _ in }) async throws -> String {
        let key = try ServerSlot.joinKey(enrolmentSecret: enrolmentSecret)
        try await changeSlots(client: client, signer: signer, now: now, persist: persist) { body in
            ServerSlot.slots(reserving: domain, in: body, key: key, expiresAt: expiresAt, unlockMode: unlockMode, signer: self.credId, now: now())
        }
        return key["id"]?.string ?? ""
    }

    /// Revokes the slot held for `domain` (the server order was cancelled before it joined); no-op when none is held.
    public func revokeServerSlot(domain: String, client: AuthStateClient, signer: () async throws -> CredentialSigner,
                                 now: @escaping () -> Int64, persist: (CredentialChainRecord) async -> Void = { _ in }) async throws {
        try await changeSlots(client: client, signer: signer, now: now, persist: persist) { body in
            let slots = body["slots"]?.array ?? []
            guard slots.contains(where: { $0["domain"]?.string == domain }) else { return nil }
            return slots.filter { $0["domain"]?.string != domain }
        }
    }

    private func changeSlots(client: AuthStateClient, signer: () async throws -> CredentialSigner, now: @escaping () -> Int64,
                             persist: (CredentialChainRecord) async -> Void, next: (JSONValue) -> [JSONValue]?) async throws {
        guard isAdmin else { throw CredentialSessionError("needs-admin-device") }
        for attempt in 1...3 {
            _ = try await refresh(client: client, signer: signer, now: now)
            guard isFresh(now: now()) else { throw CredentialSessionError("auth-state-stale") }
            await persist(chain)
            guard let slots = next(state.body) else { return }
            let change = try AuthStateHops.slotsChange(prev: state, signer: try await signer(), signerCredId: credId, slots: slots, now: now())
            _ = try AuthState.verifyHop(state, change, records: state.records, now: now())
            do {
                let posted = try await client.postHops(accountId: accountId, hops: [change])
                let keys = HeadReceiptStore.keys(from: (try? await client.receiptKeyCerts()) ?? [], now: now())
                try adopt(published: [change], head: posted.head, receipt: posted.receipt, now: now(), keys: keys)
                await persist(chain)
                return
            } catch let e as AuthStateClient.Refused where e.code == "auth-state-conflict" && attempt < 3 {
                continue
            }
        }
        throw CredentialSessionError("auth-state-conflict")
    }
}
