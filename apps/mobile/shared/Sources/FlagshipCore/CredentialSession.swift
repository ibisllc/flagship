import Foundation

/// A device's own credential as its account session (docs/architecture-v2/pq-suites.md §27, §28, §29; Q01 P07). An
/// admin approved the credential's exact public keys and permissions (an admin phone over QR pipe v3, or the
/// account's recovery window); the device then signs every order as `flagship/command/v1` with it.
///
/// At rest (`ChainRecord`, public): the authorization chain from genesis, the newest verified head receipt and the
/// enrolment secrets in their §31.5 stored form (sealed to the credential's kemBackup key, with the approver's
/// delivery signature). The credential's private halves live with the platform (iOS: `PhoneCredentialStore`).
///
/// Swift counterpart of the webapp's `lib/browserSession.js`.
public struct CredentialChainRecord: Codable, Equatable, Sendable {
    public static let currentVersion = 1
    public var v: Int
    public var accountId: String
    public var credId: String
    /// The credential's record (§27.1) as canonical JSON text.
    public var record: String
    public var genesisHash: String
    /// Every chain entry from genesis, as canonical JSON text.
    public var hops: [String]
    public var receipt: HeldHeadReceipt?
    /// `EnrolmentV3.StoredSecrets.json` as canonical text (nil when nothing was delivered).
    public var enrolSecrets: String?
    /// The account's name as `.com` last answered it (a joined device knows only the accountId at first).
    public var username: String?

    public init(accountId: String, credId: String, record: String, genesisHash: String, hops: [String], receipt: HeldHeadReceipt?,
                enrolSecrets: String?, username: String?) {
        v = Self.currentVersion
        self.accountId = accountId; self.credId = credId; self.record = record; self.genesisHash = genesisHash; self.hops = hops
        self.receipt = receipt; self.enrolSecrets = enrolSecrets; self.username = username
    }

    public var entries: [JSONValue] { hops.compactMap { JSONValue.parse($0) } }
}

public struct CredentialSessionError: Error, Equatable, CustomStringConvertible {
    public let code: String
    public let op: String?
    public init(_ code: String, op: String? = nil) { self.code = code; self.op = op }
    public var description: String { "credential-session: \(code)" }
}

/// What a session may do with an op now (§28.4, §29.5).
public enum CredentialActionState: Equatable, Sendable {
    case ok
    /// The credential lacks the op's permission: the screen says "Needs approval on an admin device" or hides it.
    case needsApproval
    /// The op is F and no fresh receipt covers the head: the screen says "Waiting for the latest account state".
    case needsFresh
}

public final class CredentialSession: @unchecked Sendable {
    public private(set) var chain: CredentialChainRecord
    public private(set) var state: AuthState.State
    public private(set) var permissions: [String]
    public let credentialRecord: CredentialRecord
    public var kind: String { credentialRecord.kind }
    public var accountId: String { chain.accountId }
    public var credId: String { chain.credId }
    public var version: Int64 { state.body["version"]?.safeInt ?? 0 }
    private var readTokenCache: (token: String, expiresAt: Int64)?

    /// Verifies the stored chain from genesis and finds this credential's unexpired entry with its own record
    /// (`credential-revoked` when the head no longer names it).
    public init(chain: CredentialChainRecord, now: Int64, receiptKeys: [HeadReceipt.ReceiptKey] = []) throws {
        guard chain.v == CredentialChainRecord.currentVersion else { throw CredentialSessionError("unsupported-version") }
        let record: CredentialRecord
        do { record = try Credential.parseRecord(chain.record) } catch { throw CredentialSessionError("bad-encoding") }
        let state = try Self.verify(chain.entries, now: now, keys: receiptKeys)
        guard state.body["accountId"]?.string == chain.accountId else { throw CredentialSessionError("enrol-mismatch") }
        guard let entry = AuthState.credentialIn(state.body, chain.credId, now: now), entry["recordHash"]?.string == record.recordHashHex else {
            throw CredentialSessionError("credential-revoked")
        }
        self.chain = chain
        self.state = state
        self.credentialRecord = record
        self.permissions = entry["permissions"]?.array?.compactMap(\.string) ?? []
    }

    static func verify(_ entries: [JSONValue], now: Int64, keys: [HeadReceipt.ReceiptKey]) throws -> AuthState.State {
        guard !entries.isEmpty else { throw CredentialSessionError("bad-encoding") }
        do {
            let eff = try AuthState.effectiveHead(entries, now: now, holder: .client, verifyDecision: keys.isEmpty ? nil : HeadReceipt.decisionVerifier(keys))
            return eff.head
        } catch let r as AuthState.Refusal {
            throw CredentialSessionError(r.code)
        }
    }

    public var isAdmin: Bool { permissions.contains("admin") }

    /// Does the credential hold `permission` (exact, or `name:*`)?
    public func holds(_ permission: String) -> Bool { CommandV1.permissionMatches(permissions, permission) }

    /// "fresh" | "needs-fetch" | "auth-state-stale" for the head under the held receipt.
    public func freshness(now: Int64) -> String {
        HeadReceiptStore.freshness(accountId: accountId, version: version, stateHash: state.stateHash, held: chain.receipt, now: now)
    }

    public func isFresh(now: Int64) -> Bool { freshness(now: now) == "fresh" }

    /// What the session may do with `op` now.
    public func actionState(op: String, serverId: String = "*", payload: [String: JSONValue] = [:], now: Int64) -> CredentialActionState {
        if !CommandV1.maySign(permissions, op: op, serverId: serverId, payload: payload) { return .needsApproval }
        if CommandV1.needsReceipt(op, payload: payload) && !isFresh(now: now) { return .needsFresh }
        return .ok
    }

    /// The unsigned command for `op` on the session's head: the permission and F class checked first (nothing is
    /// opened when they fail). Every op carries an `opId` (§29.4): pass the intent's own in `payload["opId"]` to retry
    /// it with the same payload, else a new intent gets one now.
    public func command(op: String, serverId: String = "*", payload: [String: JSONValue] = [:], now: Int64, windowMs: Int64? = nil) throws -> CommandV1.Unsigned {
        guard let rule = CommandV1.rules[op] else { throw CredentialSessionError("unsupported-version", op: op) }
        switch actionState(op: op, serverId: serverId, payload: payload, now: now) {
        case .needsApproval: throw CredentialSessionError("needs-admin-device", op: op)
        case .needsFresh: throw CredentialSessionError("auth-state-stale", op: op)
        case .ok: break
        }
        var p = payload
        if p["opId"]?.string == nil { p["opId"] = .string(CommandV1.opId(intentAt: now)) }
        return CommandV1.Unsigned(op: op, accountId: accountId, serverId: serverId, signer: credId, authVersion: version,
                                  stateHash: state.stateHash, payload: p, nonce: CommandV1.nonce(), issuedAt: now,
                                  expiresAt: now + min(windowMs ?? rule.windowMs, rule.windowMs))
    }

    /// Signs `op` (see `command`); an F op without a fresh receipt refreshes once through `client` first.
    public func signCommand(op: String, serverId: String = "*", payload: [String: JSONValue] = [:], now: @escaping () -> Int64,
                            signer: () async throws -> CredentialSigner, client: AuthStateClient? = nil) async throws -> CommandV1.Signed {
        if actionState(op: op, serverId: serverId, payload: payload, now: now()) == .needsFresh, let client {
            do {
                try await refresh(client: client, signer: signer, now: now)
            } catch let e as CredentialSessionError where e.code == "credential-revoked" {
                throw e
            } catch {}
        }
        let c = try command(op: op, serverId: serverId, payload: payload, now: now())
        return try CommandV1.sign(c, signer: try await signer())
    }

    /// A read token for the session's account (`com.read-token`, 30 days), minted by accountId so a rename keeps it.
    public func readToken(client: AuthStateClient, signer: () async throws -> CredentialSigner, now: @escaping () -> Int64) async throws -> String {
        if let c = readTokenCache, c.expiresAt - 60_000 > now() { return c.token }
        let cmd = try await signCommand(op: "com.read-token", payload: ["scope": "account"], now: now, signer: signer)
        let r = try await client.readToken(accountId: accountId, command: cmd.wire)
        readTokenCache = (r.token, r.expiresAt)
        if let u = r.username { chain.username = u }
        return r.token
    }

    /// Fetches the entries after the session's head, verifies them on top of it (a lower or different chain is refused:
    /// `.com` can withhold, never rewrite), keeps them and the head's receipt (signed, or the interim while no receipt
    /// key is certified), and returns the new chain record for the caller to persist.
    @discardableResult
    public func refresh(client: AuthStateClient, signer: () async throws -> CredentialSigner, now: @escaping () -> Int64) async throws -> CredentialChainRecord {
        let token = try await readToken(client: client, signer: signer, now: now)
        let got = try await client.chain(accountId: accountId, after: version, token: token)
        if let h = got.head, h.version < version { throw CredentialSessionError("auth-state-rollback") }
        let keys = HeadReceiptStore.keys(from: (try? await client.receiptKeyCerts()) ?? [], now: now())
        let entries = chain.entries + got.hops
        let next = got.hops.isEmpty ? state : try Self.verify(entries, now: now(), keys: keys)
        let nextVersion = next.body["version"]?.safeInt ?? 0
        if nextVersion == version, let h = got.head, h.version == version, h.stateHash != next.stateHash { throw CredentialSessionError("auth-state-fork") }
        guard let entry = AuthState.credentialIn(next.body, credId, now: now()), entry["recordHash"]?.string == credentialRecord.recordHashHex else {
            throw CredentialSessionError("credential-revoked")
        }
        let receipt = HeadReceiptStore.record(got.receipt, accountId: accountId, now: now(), keys: keys)
            ?? HeadReceiptStore.interim(head: got.head, accountId: accountId, version: nextVersion, stateHash: next.stateHash, now: now(), keys: keys)
        chain.hops += got.hops.compactMap { try? CanonicalJson.canonicalJson($0) }
        chain.receipt = HeadReceiptStore.newest(receipt, chain.receipt)
        state = next
        permissions = entry["permissions"]?.array?.compactMap(\.string) ?? []
        return chain
    }

    /// Entries the box holds beyond this phone's chain (`/api/rescue/history`), verified hop by hop on top of it. False, and
    /// nothing kept, when they would not verify, move the head back or remove this credential.
    @discardableResult
    public func follow(_ entries: [JSONValue], now: Int64) -> Bool {
        guard let next = try? Self.verify(chain.entries + entries, now: now, keys: []) else { return false }
        if (next.body["version"]?.safeInt ?? 0) < version { return false }
        guard let entry = AuthState.credentialIn(next.body, credId, now: now), entry["recordHash"]?.string == credentialRecord.recordHashHex else { return false }
        chain.hops += entries.compactMap { try? CanonicalJson.canonicalJson($0) }
        state = next
        permissions = entry["permissions"]?.array?.compactMap(\.string) ?? []
        return true
    }

    /// After this device published `hops` itself (an approval): the verified head, and the answer's receipt (or the
    /// interim when `.com`'s head is exactly that head and no receipt key is certified).
    func adopt(published hops: [JSONValue], head: (version: Int64, stateHash: String)?, receipt: JSONValue?, now: Int64, keys: [HeadReceipt.ReceiptKey]) throws {
        let next = try Self.verify(chain.entries + hops, now: now, keys: keys)
        let v = next.body["version"]?.safeInt ?? 0
        let r = HeadReceiptStore.record(receipt, accountId: accountId, now: now, keys: keys)
            ?? HeadReceiptStore.interim(head: head, accountId: accountId, version: v, stateHash: next.stateHash, now: now, keys: keys)
        chain.hops += hops.compactMap { try? CanonicalJson.canonicalJson($0) }
        chain.receipt = HeadReceiptStore.newest(r, chain.receipt)
        state = next
        if let e = AuthState.credentialIn(next.body, credId, now: now) { permissions = e["permissions"]?.array?.compactMap(\.string) ?? [] }
    }

    /// The enrolment secrets this credential received, re-verified against its own chain (§31.5) and opened with its
    /// kemBackup seed.
    public func openEnrolSecrets(kemBackupSeed: [UInt8], now: Int64) throws -> [String: [UInt8]] {
        guard let text = chain.enrolSecrets, let stored = JSONValue.parse(text),
              let version = stored["version"]?.safeInt, let approver = stored["approver"]?.string else { return [:] }
        var at: AuthState.State?
        var prev: AuthState.State?
        _ = try? AuthState.effectiveHead(chain.entries, now: now, holder: .client, onState: { s in
            if s.body["version"]?.safeInt == version { at = s } else if at == nil { prev = s }
        })
        guard let at, let prev, let rh = prev.body["credentials"]?.array?.first(where: { $0["id"]?.string == approver })?["recordHash"]?.string,
              let rec = prev.records[rh], let ed = rec["edPub"]?.string, let ml = rec["mldsaPub"]?.string,
              let edB = PqBin.unhex(ed), let mlB = PqBin.unhex(ml) else { throw CredentialSessionError("enrol-mismatch") }
        do {
            return try EnrolmentV3.openStored(stored, accountId: accountId, credId: credId, version: version, stateHash: at.stateHash,
                                              umkEpoch: at.body["umkEpoch"]?.safeInt ?? 0, approver: (approver, edB, mlB), kemBackupSeed: kemBackupSeed)
        } catch let e as EnrolError {
            throw CredentialSessionError(e.code)
        }
    }
}
