import Foundation
import FlagshipAPI

/// `.com`'s authorization-state routes as a credential uses them (docs/architecture-v2/pq-suites.md §28.11, §29.5
/// `com.read-token`, §26.7): mint a read token with a signed command, read the chain after a version, publish hops by
/// compare-and-set, and fetch the certified receipt keys. Bodies are JSON values; every check is the caller's
/// (`.com` can withhold, never rewrite). The transport is injectable for tests and the mock gym.
public struct AuthStateClient: Sendable {
    public struct Refused: Error, Equatable, CustomStringConvertible {
        public let code: String
        public let status: Int
        public var description: String { "auth-state-client: \(code) (\(status))" }
    }

    public typealias Transport = @Sendable (URLRequest) async throws -> (Data, HTTPURLResponse)

    public let baseUrl: @Sendable () -> URL
    public let transport: Transport

    public init(baseUrl: @escaping @Sendable () -> URL = { Endpoints.controlBaseUrl }, transport: Transport? = nil) {
        self.baseUrl = baseUrl
        self.transport = transport ?? { req in
            let (data, resp) = try await URLSession.shared.gatedData(for: req)
            guard let http = resp as? HTTPURLResponse else { throw Refused(code: "bad-response", status: 0) }
            return (data, http)
        }
    }

    private func url(_ path: String) -> URL { baseUrl().appendingPathComponent(path) }

    private func call(_ method: String, _ path: String, query: String? = nil, body: JSONValue? = nil, bearer: String? = nil) async throws -> JSONValue {
        var u = url(path)
        if let query, var c = URLComponents(url: u, resolvingAgainstBaseURL: false) {
            c.percentEncodedQuery = query
            u = c.url ?? u
        }
        var req = URLRequest(url: u)
        req.httpMethod = method
        req.cachePolicy = .reloadIgnoringLocalCacheData
        if let bearer { req.setValue("Bearer \(bearer)", forHTTPHeaderField: "authorization") }
        if let body {
            req.setValue("application/json", forHTTPHeaderField: "content-type")
            req.httpBody = Data(try CanonicalJson.canonicalJsonBytes(body))
        }
        let (data, http) = try await transport(req)
        let parsed = JSONValue.parse(utf8: [UInt8](data)) ?? .null
        guard (200..<300).contains(http.statusCode) else {
            throw Refused(code: parsed["code"]?.string ?? "http-\(http.statusCode)", status: http.statusCode)
        }
        return parsed
    }

    private func accountPath(_ accountId: String, _ rest: String) -> String {
        "api/accounts/\(accountId)/\(rest)"
    }

    /// `POST /api/accounts/<id>/read-token` with a `com.read-token` command: `{ token, expiresAt, username }`.
    public func readToken(accountId: String, command: JSONValue) async throws -> (token: String, expiresAt: Int64, username: String?) {
        let b = try await call("POST", accountPath(accountId, "read-token"), body: ["command": command])
        guard let t = b["token"]?.string else { throw Refused(code: "read-token-refused", status: 200) }
        return (t, b["expiresAt"]?.safeInt ?? 0, b["username"]?.string)
    }

    /// `GET /api/accounts/<id>/auth-state?after=<version>` (read token): the entries above `after`, the head and the
    /// receipt `.com` signed for it (null while no receipt key is configured).
    public func chain(accountId: String, after: Int64, token: String) async throws -> (head: (version: Int64, stateHash: String)?, hops: [JSONValue], receipt: JSONValue?) {
        let b = try await call("GET", accountPath(accountId, "auth-state"), query: "after=\(after)", bearer: token)
        let head = b["head"].flatMap { h -> (Int64, String)? in
            guard let v = h["version"]?.safeInt, let s = h["stateHash"]?.string else { return nil }
            return (v, s)
        }
        return (head, b["hops"]?.array ?? [], b["receipt"].flatMap { $0.isNull ? nil : $0 })
    }

    /// `POST /api/accounts/<id>/auth-state { hops }`: compare-and-set on `.com`'s head (`409 auth-state-conflict` when
    /// another hop won). The answer's head and receipt.
    public func postHops(accountId: String, hops: [JSONValue]) async throws -> (head: (version: Int64, stateHash: String)?, receipt: JSONValue?) {
        let b = try await call("POST", accountPath(accountId, "auth-state"), body: ["hops": .array(hops)])
        let head = b["head"].flatMap { h -> (Int64, String)? in
            guard let v = h["version"]?.safeInt, let s = h["stateHash"]?.string else { return nil }
            return (v, s)
        }
        return (head, b["receipt"].flatMap { $0.isNull ? nil : $0 })
    }

    /// `GET /api/accounts/<id>/profile` (read token): the sealed display name, or nil when none is set.
    public func profile(accountId: String, token: String) async throws -> JSONValue? {
        let p = try await call("GET", accountPath(accountId, "profile"), bearer: token)["profile"]
        return p.flatMap { $0.isNull ? nil : $0 }
    }

    /// `POST /api/accounts/<id>/profile { command (com.profile-write), profile: { nonceHex, ciphertextHex } }`.
    public func writeProfile(accountId: String, command: JSONValue, nonceHex: String, ciphertextHex: String) async throws {
        _ = try await call("POST", accountPath(accountId, "profile"),
                           body: ["command": command, "profile": ["nonceHex": .string(nonceHex), "ciphertextHex": .string(ciphertextHex)]])
    }

    /// `POST /api/accounts/<id>/device-label { command (com.device-label), label }`: the signer's own label.
    public func writeDeviceLabel(accountId: String, command: JSONValue, label: String) async throws {
        _ = try await call("POST", accountPath(accountId, "device-label"), body: ["command": command, "label": .string(label)])
    }

    /// `GET /api/accounts/<id>/device-labels` (read token): `{ <credId>: <label hex> }`.
    public func deviceLabels(accountId: String, token: String) async throws -> [String: String] {
        let o = try await call("GET", accountPath(accountId, "device-labels"), bearer: token)["labels"]?.object ?? [:]
        return o.compactMapValues(\.string)
    }

    /// `POST /api/accounts/<id>/push-token { command (com.push-token), providerToken }`.
    public func pushToken(accountId: String, command: JSONValue, providerToken: String) async throws -> String? {
        try await call("POST", accountPath(accountId, "push-token"), body: ["command": command, "providerToken": .string(providerToken)])["tokenId"]?.string
    }

    /// `POST /api/accounts/<id>/deliveries`: a grant delivery after a widening (pq-suites §33.1, P28 follow-up).
    public func postGrantDelivery(accountId: String, delivery: JSONValue) async throws {
        _ = try await call("POST", accountPath(accountId, "deliveries"), body: delivery)
    }

    /// `GET /api/accounts/<id>/deliveries?cred=` (read token): `{ grants, umk, migrations }` for one credential.
    public func deliveries(accountId: String, credId: String, token: String) async throws -> JSONValue {
        try await call("GET", accountPath(accountId, "deliveries"), query: "cred=\(credId)", bearer: token)
    }

    /// `GET /api/receipt-keys`: the receipt-key certificates (`[]` while none is certified).
    public func receiptKeyCerts() async throws -> [JSONValue] {
        try await call("GET", "api/receipt-keys")["certs"]?.array ?? []
    }
}
