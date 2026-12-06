import Foundation

/// The account's display name, device names and this device's push token as credential commands
/// (docs/architecture-v2/pq-suites.md §28.1.1, §29.5 `com.profile-write`, `com.device-label`, `com.push-token`; Q01
/// P15). The name and labels are sealed here under keys from the directory key this credential holds
/// (`use:directory`); `.com` keeps ciphertext. Swift port of the webapp's `lib/credentialDirectory.js`.
public struct CredentialDirectory {
    public struct Device: Equatable, Sendable {
        public let credId: String
        public let kind: String
        public let permissions: [String]
        public let custody: String
        /// Nil when no name is kept or this credential holds no directory key.
        public let displayName: String?
        public let isCurrent: Bool
        /// An admin wrote the entry's own label in a `change` (§28.1.1): it wins over the device's own name.
        public var managed: Bool = false
        /// The level of the person the credential belongs to ("admin" | "member"; nil for a share): what a widening may add.
        public var personLevel: String? = nil
    }

    public let session: CredentialSession
    public let client: AuthStateClient
    public let signer: () async throws -> CredentialSigner
    /// The named sub-root this device holds (`SubRootError` `needs-approval` without it).
    public let subRoot: (String) async throws -> [UInt8]
    /// This admin phone's own UMK and SRK by name (`umk`, `srk`), for a widening to `admin` (§34.5); nil elsewhere.
    public var rootSecret: ((String) async throws -> [UInt8])?
    public var now: () -> Int64

    public init(session: CredentialSession, client: AuthStateClient, signer: @escaping () async throws -> CredentialSigner,
                subRoot: @escaping (String) async throws -> [UInt8], now: @escaping () -> Int64 = { Int64(Date().timeIntervalSince1970 * 1000) }) {
        self.session = session; self.client = client; self.signer = signer; self.subRoot = subRoot; self.now = now
    }

    private func token() async throws -> String {
        try await session.readToken(client: client, signer: signer, now: now)
    }

    private func command(_ op: String, _ payload: [String: JSONValue]) async throws -> JSONValue {
        try await session.signCommand(op: op, payload: payload, now: now, signer: signer, client: client).wire
    }

    /// `.com`'s permission refusal reads like the session's own: needs approval on an admin device.
    private func mapped<T>(_ op: String, _ body: () async throws -> T) async throws -> T {
        do { return try await body() } catch let e as AuthStateClient.Refused where e.code == "permission-denied" {
            throw CredentialSessionError("needs-admin-device", op: op)
        }
    }

    /// The display name (nil when none is set or this credential holds no directory key) and its revision.
    public func readDisplayName() async throws -> (displayName: String?, revision: Int64) {
        guard let p = try await client.profile(accountId: session.accountId, token: try await token()) else { return (nil, 0) }
        let revision = p["revision"]?.safeInt ?? 0
        guard let nonce = p["nonceHex"]?.string, let ct = p["ciphertextHex"]?.string, let dir = try? await subRoot(SubRoots.directoryKey) else {
            return (nil, revision)
        }
        let name = try? SubRoots.openProfile(dir, accountId: session.accountId, revision: revision, keyVersion: p["keyVersion"]?.safeInt ?? 0,
                                             ciphertext: AccountMetadataCiphertext(nonceHex: nonce, ciphertextHex: ct))
        return (name, revision)
    }

    /// Seals and writes the display name (`com.profile-write`: needs `order:lifecycle` and `use:directory`). Returns the
    /// new revision.
    @discardableResult
    public func writeDisplayName(_ displayName: String, revision: Int64) async throws -> Int64 {
        let op = "com.profile-write"
        if session.actionState(op: op, now: now()) == .needsApproval { throw CredentialSessionError("needs-admin-device", op: op) }
        let dir = try await subRoot(SubRoots.directoryKey)
        let next = max(revision, 0) + 1
        let e = try SubRoots.sealProfile(dir, accountId: session.accountId, displayName: displayName, revision: next)
        let payload: [String: JSONValue] = [
            "revision": .number(Double(next)), "keyVersion": .number(Double(SubRoots.profileKeyVersion)),
            "profileDigest": .string(try SubRoots.profileDigest(nonceHex: e.nonceHex, ciphertextHex: e.ciphertextHex)),
        ]
        try await mapped(op) {
            try await client.writeProfile(accountId: session.accountId, command: try await command(op, payload), nonceHex: e.nonceHex, ciphertextHex: e.ciphertextHex)
        }
        return next
    }

    /// Seals and keeps this credential's own device name (`com.device-label`, `use:directory`).
    public func writeOwnDeviceLabel(_ name: String) async throws {
        let op = "com.device-label"
        let dir = try await subRoot(SubRoots.directoryKey)
        let label = try SubRoots.sealCredentialLabel(dir, accountId: session.accountId, credId: session.credId, name: name)
        try await mapped(op) {
            try await client.writeDeviceLabel(accountId: session.accountId, command: try await command(op, ["labelDigest": .string(try SubRoots.labelDigest(label))]), label: label)
        }
    }

    /// The account's credentials from the session's verified head, each with its name: the entry's own label (an admin
    /// wrote it) first, else the label the credential keeps at `.com`; nil without the directory key.
    public func devices() async -> [Device] {
        let t = now()
        let entries = (session.state.body["credentials"]?.array ?? []).filter { e in
            e["id"]?.string.flatMap { AuthState.credentialIn(session.state.body, $0, now: t) } != nil
        }
        let dir = try? await subRoot(SubRoots.directoryKey)
        var kept: [String: String] = [:]
        if dir != nil, let tok = try? await token() { kept = (try? await client.deviceLabels(accountId: session.accountId, token: tok)) ?? [:] }
        func open(_ credId: String, _ label: String?) -> String? {
            guard let dir, let label else { return nil }
            return try? SubRoots.openCredentialLabel(dir, accountId: session.accountId, credId: credId, label: label)
        }
        let people = session.state.body["people"]?.array ?? []
        return entries.compactMap { e in
            guard let id = e["id"]?.string else { return nil }
            return Device(credId: id, kind: e["kind"]?.string ?? "", permissions: e["permissions"]?.array?.compactMap(\.string) ?? [],
                          custody: e["custody"]?.string ?? "", displayName: open(id, e["label"]?.string) ?? open(id, kept[id]),
                          isCurrent: id == session.credId, managed: e["label"]?.string != nil,
                          personLevel: e["person"]?.string.flatMap { pid in people.first(where: { $0["id"]?.string == pid })?["level"]?.string })
        }
    }

    /// What a revoke / permissions / label edit wants: `.label` takes a plain name (sealed here) or nil to clear.
    public enum EditRequest: Equatable, Sendable {
        case revoke(credId: String)
        case permissions(credId: String, keep: [String])
        case label(credId: String, name: String?)
        /// This credential leaves the account (§28.3 self-removal): any device, admin or not, signs it itself.
        case removeSelf
    }

    /// Removes, narrows or names a credential (§33.1, Q01 P28): an admin-signed `change` on a fresh head, published by
    /// compare-and-set (a lost race re-fetches the head and signs the same intent again, three tries). Returns the
    /// revoked credential's report (what it may still hold, the rotation advice) and the new version; `persist` keeps
    /// the chain.
    @discardableResult
    public func edit(_ request: EditRequest, persist: (CredentialChainRecord) async -> Void = { _ in }) async throws -> (report: Revocation.Report?, version: Int64) {
        if request != .removeSelf && !session.isAdmin { throw CredentialSessionError("needs-admin-device") }
        var label: String?
        if case .label(let id, let name?) = request {
            label = try SubRoots.sealCredentialLabel(try await subRoot(SubRoots.directoryKey), accountId: session.accountId, credId: id, name: name)
        }
        var report: Revocation.Report?
        var widened: (credId: String, names: [String])?
        for attempt in 1...3 {
            _ = try await session.refresh(client: client, signer: signer, now: now)
            guard session.isFresh(now: now()) else { throw CredentialSessionError("auth-state-stale") }
            await persist(session.chain)
            let creds = session.state.body["credentials"]?.array ?? []
            let edit: Revocation.Edit
            switch request {
            case .revoke(let id): edit = .revoke(credId: id)
            case .permissions(let id, let keep): edit = .permissions(credId: id, permissions: keep)
            case .label(let id, _): edit = .label(credId: id, label: label)
            case .removeSelf: edit = .revoke(credId: session.credId)
            }
            if case .revoke(let id) = request, let e = creds.first(where: { $0["id"]?.string == id }) {
                report = Revocation.report(kind: e["kind"]?.string ?? "", custody: e["custody"]?.string ?? "", permissions: e["permissions"]?.array?.compactMap(\.string) ?? [])
            }
            if case .permissions(let id, let keep) = request, let e = creds.first(where: { $0["id"]?.string == id }) {
                let names = Revocation.widenedSecrets(kind: e["kind"]?.string ?? "", before: e["permissions"]?.array?.compactMap(\.string) ?? [], after: keep)
                widened = names.isEmpty ? nil : (id, names)
            }
            let next = try Revocation.credentialEdit(creds, edit)
            let change = try AuthStateHops.credentialChange(prev: session.state, signer: try await signer(), signerCredId: session.credId, credentials: next, now: now())
            _ = try AuthState.verifyHop(session.state, change, records: session.state.records, now: now())
            do {
                let posted = try await client.postHops(accountId: session.accountId, hops: [change])
                let keys = HeadReceiptStore.keys(from: (try? await client.receiptKeyCerts()) ?? [], now: now())
                try session.adopt(published: [change], head: posted.head, receipt: posted.receipt, now: now(), keys: keys)
                await persist(session.chain)
                if let w = widened { try await deliverGrant(credId: w.credId, names: w.names) }
                return (report, session.version)
            } catch let e as AuthStateClient.Refused where e.code == "auth-state-conflict" && attempt < 3 {
                continue
            }
        }
        throw CredentialSessionError("auth-state-conflict")
    }

    /// After a widening `change` this device signed (P28 follow-up, §33.1): seals the secrets the new permissions allow
    /// to the credential's backup KEM key and deposits them at `.com` (`flagship/grant-delivery/v1`). The secrets come
    /// from this admin phone's own sub-roots (`subRoot`: the purpose sub-roots, the wallet key, and on an admin phone
    /// `umk`/`srk`).
    func deliverGrant(credId: String, names: [String]) async throws {
        guard let e = session.state.body["credentials"]?.array?.first(where: { $0["id"]?.string == credId }),
              let rh = e["recordHash"]?.string, let recJson = session.state.records[rh] else { throw CredentialSessionError("signer-unknown") }
        let record = try EnrolmentV3.record(recJson)
        var secrets: [String: [UInt8]] = [:]
        for n in names {
            if n == "umk" || n == "srk" {
                guard let rootSecret else { throw CredentialSessionError("needs-admin-device") }
                secrets[n] = try await rootSecret(n)
            } else {
                secrets[n] = try await subRoot(n)
            }
        }
        defer { for k in secrets.keys { PqBin.zero(&secrets[k]!) } }
        let delivery = try EnrolmentV3.grantDelivery(state: session.state, approver: try await signer(), credId: credId, record: record, names: names, secrets: secrets)
        try await client.postGrantDelivery(accountId: session.accountId, delivery: delivery)
    }

    /// Registers (or drops) this device's push token for its own credential (`com.push-token`).
    @discardableResult
    public func setPushToken(change: String = "register", platform: String, providerToken: String, pushKeyHex: String?) async throws -> String? {
        var payload: [String: JSONValue] = [
            "change": .string(change), "platform": .string(platform), "tokenDigest": .string(try SubRoots.pushTokenDigest(providerToken)),
        ]
        if change == "register" {
            guard let k = pushKeyHex, CanonicalJson.isLowerHex(k, bytes: PushSeal.publicKeyBytes) else { throw SubRootError("bad-encoding") }
            payload["pushKey"] = .string(k)
        }
        let op = "com.push-token"
        return try await mapped(op) {
            try await client.pushToken(accountId: session.accountId, command: try await command(op, payload), providerToken: providerToken)
        }
    }
}
