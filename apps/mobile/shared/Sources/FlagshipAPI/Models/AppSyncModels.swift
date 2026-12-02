import Foundation

// Live app sync (docs/app-sync-and-failover.md §3 and §7): the owner's order
// to keep an app's data live on several servers, and each server's own state.
// The phone signs the order with the sensitive-order key, as the app-copy
// order next door, and sends it to every server it names.
//
// MIRRORS: packages/protocol/src/appSync.ts
//          packages/protocol/test-vectors/app-sync/vectors.json (every case
//          runs in AppSyncVectorTests)

/// `flagship/app-sync/v1|<serviceId>|<on|off>|<servers, comma list, preferred primary first>|<issuedAt>`.
public struct AppSyncOrder: Codable, Equatable, Sendable {
    public static let canonicalTag = "flagship/app-sync/v1"
    /// A sync names a primary and at least one standby, and at most this many servers.
    public static let maxServers = 8

    public struct Invalid: Error, Equatable, Sendable {
        public let reason: String
    }

    /// The installed service, `<creator>--<slug>`.
    public let serviceId: String
    public let enabled: Bool
    /// Server FQDNs, preferred primary first; distinct.
    public let servers: [String]
    /// Unix ms.
    public let issuedAt: Int64

    public init(serviceId: String, enabled: Bool, servers: [String], issuedAt: Int64) {
        self.serviceId = serviceId
        self.enabled = enabled
        self.servers = servers
        self.issuedAt = issuedAt
    }

    /// Throws `Invalid` for any order the box would refuse to read.
    public func canonicalBytes() throws -> Data {
        guard !serviceId.isEmpty else { throw Invalid(reason: "empty serviceId") }
        for u in serviceId.unicodeScalars where u.value == 0x7C || u.value <= 0x1F || u.value == 0x7F {
            throw Invalid(reason: "bad character in serviceId")
        }
        guard (2...Self.maxServers).contains(servers.count) else {
            throw Invalid(reason: "name 2 to \(Self.maxServers) servers")
        }
        for s in servers where !Self.isFqdn(s) { throw Invalid(reason: "bad server \(s)") }
        guard Set(servers).count == servers.count else { throw Invalid(reason: "a server is named twice") }
        guard issuedAt >= 0, issuedAt <= 9_007_199_254_740_991 else { throw Invalid(reason: "bad issuedAt") }
        return Data([Self.canonicalTag, serviceId, enabled ? "on" : "off", servers.joined(separator: ","), String(issuedAt)]
            .joined(separator: "|").utf8)
    }

    /// `^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`
    static func isFqdn(_ s: String) -> Bool {
        let labels = s.split(separator: ".", omittingEmptySubsequences: false)
        guard labels.count >= 2 else { return false }
        for l in labels {
            guard (1...63).contains(l.count), l.first != "-", l.last != "-" else { return false }
            for u in l.unicodeScalars {
                let ok = (u.value >= 0x61 && u.value <= 0x7A) || (u.value >= 0x30 && u.value <= 0x39) || u.value == 0x2D
                if !ok { return false }
            }
        }
        return true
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
/// and the order's 200 answer).
public struct AppSyncView: Codable, Equatable, Sendable {
    public enum Role: String, Codable, Sendable {
        case off, primary, standby, cloning, demoting
    }

    public let serviceId: String
    public let enabled: Bool
    public let servers: [String]
    public let orderIssuedAt: Int64
    public let role: Role
    public let term: Int64
    /// The server this one follows (itself when primary); nil when unknown.
    public let primary: String?
    /// A standby has its first full copy.
    public let cloned: Bool
    public let lastError: String?
    public let changedAt: Int64?

    public init(serviceId: String, enabled: Bool, servers: [String], orderIssuedAt: Int64, role: Role,
                term: Int64 = 0, primary: String? = nil, cloned: Bool = false, lastError: String? = nil,
                changedAt: Int64? = nil) {
        self.serviceId = serviceId
        self.enabled = enabled
        self.servers = servers
        self.orderIssuedAt = orderIssuedAt
        self.role = role
        self.term = term
        self.primary = primary
        self.cloned = cloned
        self.lastError = lastError
        self.changedAt = changedAt
    }

    private enum CodingKeys: String, CodingKey {
        case serviceId, enabled, servers, orderIssuedAt, role, term, primary, cloned, lastError, changedAt
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        serviceId = try c.decode(String.self, forKey: .serviceId)
        enabled = (try? c.decodeIfPresent(Bool.self, forKey: .enabled)) ?? false
        servers = (try? c.decodeIfPresent([String].self, forKey: .servers)) ?? []
        orderIssuedAt = AppDbNumber.int64(c, .orderIssuedAt) ?? 0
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
