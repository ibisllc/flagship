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
    }

    public let session: CredentialSession
    public let client: AuthStateClient
    public let signer: () async throws -> CredentialSigner
    /// The named sub-root this device holds (`SubRootError` `needs-approval` without it).
    public let subRoot: (String) async throws -> [UInt8]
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
        return entries.compactMap { e in
            guard let id = e["id"]?.string else { return nil }
            return Device(credId: id, kind: e["kind"]?.string ?? "", permissions: e["permissions"]?.array?.compactMap(\.string) ?? [],
                          custody: e["custody"]?.string ?? "", displayName: open(id, e["label"]?.string) ?? open(id, kept[id]),
                          isCurrent: id == session.credId)
        }
    }

    /// Registers (or drops) this device's push token for its own credential (`com.push-token`).
    public func setPushToken(change: String = "register", platform: String, providerToken: String, pushKeyHex: String?) async throws {
        var payload: [String: JSONValue] = [
            "change": .string(change), "platform": .string(platform), "tokenDigest": .string(try SubRoots.pushTokenDigest(providerToken)),
        ]
        if change == "register" {
            guard let k = pushKeyHex, CanonicalJson.isLowerHex(k, bytes: 32) else { throw SubRootError("bad-encoding") }
            payload["pushKey"] = .string(k)
        }
        let op = "com.push-token"
        try await mapped(op) {
            try await client.pushToken(accountId: session.accountId, command: try await command(op, payload), providerToken: providerToken)
        }
    }
}
