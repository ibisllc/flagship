import Foundation

// Live app sync (docs/app-sync-and-failover.md §2, §3 and §7): the owner's
// switch for one app, and each server's own state. The order names no server:
// the app's leader is the master and every other server with the app keeps a
// copy. The phone signs it with the sensitive-order key, as the app-copy order
// next door, and sends it to every server that has the app.
//
// MIRRORS: packages/protocol/src/appSync.ts
//          packages/protocol/test-vectors/app-sync/vectors.json (every case
//          runs in AppSyncVectorTests)

/// `flagship/app-sync/v1|<serviceId>|<on|off>|<issuedAt>`.
public struct AppSyncOrder: Codable, Equatable, Sendable {
    public static let canonicalTag = "flagship/app-sync/v1"

    public struct Invalid: Error, Equatable, Sendable {
        public let reason: String
    }

    /// The installed service, `<creator>--<slug>`.
    public let serviceId: String
    public let enabled: Bool
    /// Unix ms.
    public let issuedAt: Int64

    public init(serviceId: String, enabled: Bool, issuedAt: Int64) {
        self.serviceId = serviceId
        self.enabled = enabled
        self.issuedAt = issuedAt
    }

    /// Throws `Invalid` for any order the box would refuse to read.
    public func canonicalBytes() throws -> Data {
        guard !serviceId.isEmpty else { throw Invalid(reason: "empty serviceId") }
        for u in serviceId.unicodeScalars where u.value == 0x7C || u.value <= 0x1F || u.value == 0x7F {
            throw Invalid(reason: "bad character in serviceId")
        }
        guard issuedAt >= 0, issuedAt <= 9_007_199_254_740_991 else { throw Invalid(reason: "bad issuedAt") }
        return Data([Self.canonicalTag, serviceId, enabled ? "on" : "off", String(issuedAt)]
            .joined(separator: "|").utf8)
    }
}

/// `POST /api/screens/app-sync/order` body. `pqSignature` rides along only
/// when the account has a strict server, as with the other admin orders.
public struct AppSyncOrderRequest: Codable, Equatable, Sendable {
    public let order: AppSyncOrder
    /// Ed25519 over `order.canonicalBytes()`, 128 lowercase hex.
    public let signature: String
    public var pqSignature: PqSignatureWire?

    public init(order: AppSyncOrder, signature: String, pqSignature: PqSignatureWire? = nil) {
        self.order = order
        self.signature = signature
        self.pqSignature = pqSignature
    }

    private enum CodingKeys: String, CodingKey { case order, signature, pqSignature }
    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(order, forKey: .order)
        try c.encode(signature, forKey: .signature)
        try c.encodeIfPresent(pqSignature, forKey: .pqSignature)
    }
}

/// One server's own state of a synced app (`GET /api/screens/app-sync/status/<id>`,
/// and the order's 200 answer, also when the switch is held back).
public struct AppSyncView: Codable, Equatable, Sendable {
    public enum Role: String, Codable, Sendable {
        case off, primary, standby, cloning, demoting
    }

    /// Who set the switch: the owner's order, the app's own definition, or nobody.
    public enum Source: String, Codable, Sendable {
        case owner, app, none
    }

    public let serviceId: String
    /// The switch in force on this server (false while held back).
    public let on: Bool
    public let source: Source
    /// Why the switch is held back (the plan, the shared database), in the box's words.
    public let blocked: String?
    /// The owner's newest order this server holds; 0 when none.
    public let orderIssuedAt: Int64
    /// The other servers that have the app, as this server knows them.
    public let members: [String]
    public let role: Role
    public let term: Int64
    /// The server this one follows (itself when primary); nil when unknown.
    public let primary: String?
    /// A standby has its first full copy.
    public let cloned: Bool
    public let lastError: String?
    public let changedAt: Int64?

    public init(serviceId: String, on: Bool, source: Source = .owner, blocked: String? = nil, orderIssuedAt: Int64 = 0,
                members: [String] = [], role: Role, term: Int64 = 0, primary: String? = nil, cloned: Bool = false,
                lastError: String? = nil, changedAt: Int64? = nil) {
        self.serviceId = serviceId
        self.on = on
        self.source = source
        self.blocked = blocked
        self.orderIssuedAt = orderIssuedAt
        self.members = members
        self.role = role
        self.term = term
        self.primary = primary
        self.cloned = cloned
        self.lastError = lastError
        self.changedAt = changedAt
    }

    /// What the switch asks for, whether or not it is held back.
    public var wanted: Bool { on || blocked != nil }

    private enum CodingKeys: String, CodingKey {
        case serviceId, on, source, blocked, orderIssuedAt, members, role, term, primary, cloned, lastError, changedAt
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        serviceId = try c.decode(String.self, forKey: .serviceId)
        on = (try? c.decodeIfPresent(Bool.self, forKey: .on)) ?? false
        source = (try? c.decodeIfPresent(String.self, forKey: .source)).flatMap(Source.init(rawValue:)) ?? .none
        let why = try? c.decodeIfPresent(String.self, forKey: .blocked)
        blocked = (why?.isEmpty == false) ? why : nil
        orderIssuedAt = AppDbNumber.int64(c, .orderIssuedAt) ?? 0
        members = (try? c.decodeIfPresent([String].self, forKey: .members)) ?? []
        role = (try? c.decodeIfPresent(String.self, forKey: .role)).flatMap(Role.init(rawValue:)) ?? .off
        term = AppDbNumber.int64(c, .term) ?? 0
        primary = try? c.decodeIfPresent(String.self, forKey: .primary)
        cloned = (try? c.decodeIfPresent(Bool.self, forKey: .cloned)) ?? false
        let err = try? c.decodeIfPresent(String.self, forKey: .lastError)
        lastError = (err?.isEmpty == false) ? err : nil
        changedAt = AppDbNumber.int64(c, .changedAt)
    }
}

/// `GET /api/screens/app-sync/status`: every synced app on the box.
public struct AppSyncStatusList: Codable, Equatable, Sendable {
    public let apps: [AppSyncView]
    public init(apps: [AppSyncView]) { self.apps = apps }

    private enum CodingKeys: String, CodingKey { case apps }
    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        apps = (try? c.decodeIfPresent([AppSyncView].self, forKey: .apps)) ?? []
    }
}
