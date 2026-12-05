import Foundation

/// Revocation as a `change` (docs/architecture-v2/pq-suites.md §33.1 R2, owner decisions O-1 and O-11; Q01 P28). Swift
/// port of `packages/protocol/src/revocation.ts`; `test-vectors/revocation` pins both.
///
/// Removing a credential, narrowing its permissions or naming it is an admin-signed `change`: `credentialEdit` builds
/// the next `credentials`, `AuthStateHops.credentialChange` signs the body, and the shared `verifyHop` runs before
/// publishing. A credential that never held the UMK needs no account-wide rotation (re-review finding 7);
/// `report` says what it was delivered, what ends each copy and the rotation advice.
public enum Revocation {
    public struct Failure: Error, Equatable, CustomStringConvertible {
        public let code: String
        public init(_ code: String) { self.code = code }
        public var description: String { "revocation: \(code)" }
    }

    public enum Edit: Equatable, Sendable {
        case revoke(credId: String)
        case permissions(credId: String, permissions: [String])
        /// nil clears the entry's label (its own name shows again).
        case label(credId: String, label: String?)

        public var credId: String {
            switch self {
            case .revoke(let id), .permissions(let id, _), .label(let id, _): return id
            }
        }
    }

    private static func sortById(_ xs: [JSONValue]) -> [JSONValue] {
        xs.sorted { CanonicalJson.utf16Less($0["id"]?.string ?? "", $1["id"]?.string ?? "") }
    }

    /// The `credentials` of the next `change` after `edit`; `signer-unknown`, `bad-encoding`, `no-admin-left` refused.
    public static func credentialEdit(_ credentials: [JSONValue], _ edit: Edit) throws -> [JSONValue] {
        guard credentials.contains(where: { $0["id"]?.string == edit.credId }) else { throw Failure("signer-unknown") }
        var next: [JSONValue]
        switch edit {
        case .revoke(let id):
            next = credentials.filter { $0["id"]?.string != id }
        case .permissions(let id, let permissions):
            let perms = Array(Set(permissions)).sorted { CanonicalJson.utf16Less($0, $1) }
            guard !perms.isEmpty, perms.allSatisfy({ AuthState.parsePermission($0) != nil }) else { throw Failure("bad-encoding") }
            next = credentials.map { c in
                guard c["id"]?.string == id, var o = c.object else { return c }
                o["permissions"] = .array(perms.map { .string($0) })
                return .object(o)
            }
        case .label(let id, let label):
            if let l = label, !(CanonicalJson.isLowerHex(l) && !l.isEmpty && l.count % 2 == 0) { throw Failure("bad-encoding") }
            next = credentials.map { c in
                guard c["id"]?.string == id, var o = c.object else { return c }
                o["label"] = nil
                if let l = label { o["label"] = .string(l) }
                return .object(o)
            }
        }
        guard next.contains(where: { $0["permissions"]?.array?.contains(.string("admin")) == true }) else { throw Failure("no-admin-left") }
        return sortById(next)
    }

    /// The credential ids in `prev` and gone from `next`, sorted.
    public static func revoked(prev: [JSONValue], next: [JSONValue]) -> [String] {
        let kept = Set(next.compactMap { $0["id"]?.string })
        return prev.compactMap { $0["id"]?.string }.filter { !kept.contains($0) }.sorted { CanonicalJson.utf16Less($0, $1) }
    }

    public struct Item: Equatable, Sendable {
        public let item: String
        public let action: String
    }

    public struct Report: Equatable, Sendable {
        /// "required" | "recommended" | "offered" | "none".
        public let rotation: String
        public let items: [Item]
    }

    private static let useItems: [(String, String)] = [
        ("use:apps", "visitor-root"), ("use:directory", "directory-key"), ("use:household", "household-key"),
        ("use:calls", "thread-seed-root"), ("use:vault", "vault-root"),
    ]

    public static func heldUmk(kind: String, permissions: [String]) -> Bool {
        permissions.contains("admin") && (kind == "phone" || kind == "key-surface")
    }

    /// What the revoked credential was delivered (§34.5), what ends each copy, and the UMK-rotation advice (O-1).
    public static func report(kind: String, custody: String, permissions: [String], compromise: Bool = false) -> Report {
        var items: [Item] = []
        let umk = heldUmk(kind: kind, permissions: permissions)
        if umk { items += [Item(item: "umk", action: "umk-rotate"), Item(item: "srk", action: "umk-rotate")] }
        let delivers = kind != "watch" && kind != "share"
        if delivers { for (perm, item) in useItems where umk || permissions.contains(perm) { items.append(Item(item: item, action: "umk-rotate")) } }
        if delivers && (umk || permissions.contains("wallet")) { items.append(Item(item: "wallet-key", action: "wallet-reissue")) }
        let names = permissions.compactMap { AuthState.parsePermission($0)?.name }
        if names.contains(where: { $0 == "unlock" || $0 == "lease" }) { items.append(Item(item: "unlock-wraps", action: "automatic")) }
        if names.contains("backup-open") { items.append(Item(item: "backup-wraps", action: "later-backups-only")) }
        var rotation = "none"
        if umk { rotation = compromise || custody == "software" ? "required" : "recommended" }
        else if items.contains(where: { $0.action == "umk-rotate" }) { rotation = compromise ? "recommended" : "offered" }
        return Report(rotation: rotation, items: items)
    }

    /// §28.4 kind limits for one permission of an entry of `kind` whose person has `level` (`servers`: a share's): what
    /// the permission editor offers when an admin widens (P28 follow-up).
    public static func permissionAllowed(kind: String, level: String?, permission: String, servers: [String] = []) -> Bool {
        guard let q = AuthState.parsePermission(permission) else { return false }
        if kind == "share" {
            if q.name == "unlock" { return q.server != "*" && servers.contains(q.server ?? "") }
            return ["order:apps", "order:members", "order:lifecycle"].contains(q.name)
        }
        if kind == "watch" { return q.name == "unlock" }
        if kind == "browser" && (q.name == "admin" || q.name == "restore-unlock") { return false }
        if q.name == "admin" { return (kind == "phone" || kind == "key-surface") && level == "admin" }
        return true
    }

    /// The secrets a permission change newly allows the entry (§34.5), sorted: what the approver delivers.
    public static func widenedSecrets(kind: String, before: [String], after: [String]) -> [String] {
        let had = Set(EnrolmentV3.secretsAllowed(kind: kind, permissions: before))
        return EnrolmentV3.secretsAllowed(kind: kind, permissions: after).filter { !had.contains($0) }
    }

    /// O-11 (§30.7 R2): the servers whose unattended lease `credId` re-deposits on `body` (the effective head, with a
    /// fresh receipt: the caller's check): `unlockMode: "lease"` and the credential holds `lease:<serverId>`.
    public static func unattendedRedeposits(body: JSONValue, credId: String, now: Int64) -> [String] {
        guard let c = body["credentials"]?.array?.first(where: { $0["id"]?.string == credId }) else { return [] }
        if let exp = c["expiresAt"]?.safeInt, now > exp { return [] }
        let perms = Set(c["permissions"]?.array?.compactMap(\.string) ?? [])
        return (body["servers"]?.array ?? []).compactMap { s -> String? in
            guard let id = s["serverId"]?.string, s["unlockMode"]?.string == "lease", perms.contains("lease:\(id)") else { return nil }
            return id
        }.sorted { CanonicalJson.utf16Less($0, $1) }
    }
}

extension AuthStateHops {
    /// A `change` on `prev` whose only difference is `credentials` (§33.1), signed by this device's admin credential.
    public static func credentialChange(prev: AuthState.State, signer: CredentialSigner, signerCredId: String, credentials: [JSONValue], now: Int64) throws -> JSONValue {
        guard var body = prev.body.object else { throw CredentialSessionError("bad-encoding") }
        let prevVersion = prev.body["version"]?.safeInt ?? 0
        let prevIssued = prev.body["issuedAt"]?.safeInt ?? 0
        body["version"] = .int(prevVersion + 1)
        body["prevHash"] = .string(prev.stateHash)
        body["transition"] = "change"
        body["issuedAt"] = .int(max(now, prevIssued + 1))
        body["credentials"] = .array(credentials)
        let b = JSONValue.object(body)
        let s = try Credential.sign(signer, purpose: AuthState.tagAuthState, payload: try CanonicalJson.canonicalJsonBytes(b))
        guard s.cred == signerCredId else { throw CredentialSessionError("signer-unknown") }
        return ["body": b, "sigs": [["role": "credential", "cred": .string(s.cred), "ed": .string(s.ed), "mldsa": .string(s.mldsa)]], "records": []]
    }
}
