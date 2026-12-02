import Foundation

// Cloudflare as a DNS host for a custom domain (docs/app-sync-and-failover.md
// §6a): a thin, fixed mapping of a `DnsDiff` onto Cloudflare's documented v4
// DNS records API. The token is the one the owner pasted on this device; it
// goes to api.cloudflare.com only, never to Flagship's services, and is never
// stored or logged.
//
// It finds the zone (`GET /zones?name=`), lists the records at the plan's names
// (`GET /zones/:id/dns_records?name=`) and applies create (`POST`) and update
// (`PATCH /zones/:id/dns_records/:id`) lines in order. Nothing is deleted,
// nothing is retried: the first answer that isn't a success stops the run with
// Cloudflare's own error text.
//
// MIRRORS: packages/protocol/src/dnsCloudflare.ts (CloudflareDnsTests)

/// One HTTP exchange. The real one is `CloudflareHTTPSession`; tests pass a fake.
public protocol CloudflareHTTP: Sendable {
    func send(method: String, url: URL, headers: [String: String], body: Data?) async throws -> (status: Int, body: Data)
}

/// A plain, ephemeral session for api.cloudflare.com: no cookies, no cache, no
/// credential store, and none of the account's or a box's credentials. It never
/// talks to a box, so it has no box pin.
public struct CloudflareHTTPSession: CloudflareHTTP {
    private let session: URLSession

    public init() {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.httpCookieStorage = nil
        cfg.httpShouldSetCookies = false
        cfg.urlCache = nil
        cfg.urlCredentialStorage = nil
        cfg.requestCachePolicy = .reloadIgnoringLocalCacheData
        cfg.timeoutIntervalForRequest = 30
        session = URLSession(configuration: cfg)
    }

    public func send(method: String, url: URL, headers: [String: String], body: Data?) async throws -> (status: Int, body: Data) {
        guard url.scheme == "https", url.host?.lowercased() == CloudflareDns.apiHost else {
            throw CloudflareDnsError(code: .unexpectedAnswer, message: String(localized: "This request isn't for Cloudflare's API."))
        }
        var req = URLRequest(url: url)
        req.httpMethod = method
        req.httpShouldHandleCookies = false
        for (k, v) in headers { req.setValue(v, forHTTPHeaderField: k) }
        req.httpBody = body
        let (data, resp) = try await session.data(for: req)
        return ((resp as? HTTPURLResponse)?.statusCode ?? 0, data)
    }
}

public struct CloudflareDnsError: Error, Equatable, Sendable {
    public enum Code: String, Sendable {
        case cloudflare
        case zoneNotFound = "zone-not-found"
        case conflicts
        case unexpectedAnswer = "unexpected-answer"
    }
    public let code: Code
    /// Cloudflare's own error text (or what was unexpected). Never the token.
    public let message: String
    public let status: Int

    public init(code: Code, message: String, status: Int = 0) {
        self.code = code
        self.message = message
        self.status = status
    }
}

public struct CloudflareDns: Sendable {
    public static let apiHost = "api.cloudflare.com"
    public static let apiBase = "https://api.cloudflare.com/client/v4"
    /// Where the owner makes a token (Edit zone DNS, one zone).
    public static let tokensUrl = "https://dash.cloudflare.com/profile/api-tokens"

    private let token: String
    private let http: any CloudflareHTTP
    private let baseUrl: String

    public init(token: String, http: any CloudflareHTTP = CloudflareHTTPSession(), baseUrl: String = CloudflareDns.apiBase) {
        self.token = token.trimmingCharacters(in: .whitespacesAndNewlines)
        self.http = http
        var b = baseUrl
        while b.hasSuffix("/") { b.removeLast() }
        self.baseUrl = b
    }

    public struct Zone: Equatable, Sendable {
        public let id: String
        public let name: String
    }

    // MARK: Calls

    private func call(_ method: String, _ path: String, body: [String: Any]? = nil) async throws -> [String: Any] {
        guard let url = URL(string: baseUrl + path) else {
            throw CloudflareDnsError(code: .unexpectedAnswer, message: String(localized: "bad URL"))
        }
        var headers = ["authorization": "Bearer \(token)"]
        var data: Data?
        if let body {
            headers["content-type"] = "application/json"
            data = try JSONSerialization.data(withJSONObject: body, options: [.sortedKeys])
        }
        let (status, raw) = try await http.send(method: method, url: url, headers: headers, body: data)
        let env = (try? JSONSerialization.jsonObject(with: raw)) as? [String: Any]
        guard (200..<300).contains(status), env?["success"] as? Bool == true, let env else {
            throw CloudflareDnsError(code: .cloudflare, message: Self.errorText(env, status: status), status: status)
        }
        return env
    }

    static func errorText(_ env: [String: Any]?, status: Int) -> String {
        let errs = env?["errors"] as? [[String: Any]] ?? []
        let parts: [String] = errs.compactMap { e in
            guard let m = e["message"] as? String, !m.isEmpty else { return nil }
            if let c = e["code"] as? NSNumber, !(e["code"] is Bool) { return "\(c.intValue): \(m)" }
            return m
        }
        return parts.isEmpty ? String(localized: "HTTP \(String(status))") : parts.joined(separator: "; ")
    }

    private static func q(_ s: String) -> String {
        var allowed = CharacterSet.alphanumerics
        allowed.insert(charactersIn: "-._~")
        return s.addingPercentEncoding(withAllowedCharacters: allowed) ?? s
    }

    /// The zone holding `domain`: the domain itself, else the nearest parent that isn't a public suffix.
    public func findZone(_ domain: String) async throws -> Zone {
        let labels = DnsSetup.trimDot(domain.lowercased()).split(separator: ".").map(String.init)
        for i in 0..<max(0, labels.count - 1) {
            let name = labels[i...].joined(separator: ".")
            if DnsSetup.isPublicSuffix(name) { break }
            let env = try await call("GET", "/zones?name=\(Self.q(name))")
            guard let result = env["result"] as? [[String: Any]] else {
                throw CloudflareDnsError(code: .unexpectedAnswer, message: "zones: no result list")
            }
            if let hit = result.first(where: { ($0["id"] as? String) != nil && ($0["name"] as? String)?.lowercased() == name }),
               let id = hit["id"] as? String {
                return Zone(id: id, name: name)
            }
        }
        throw CloudflareDnsError(code: .zoneNotFound, message: domain)
    }

    static func toRecord(_ r: [String: Any]) -> DnsRecord? {
        guard let id = r["id"] as? String, let type = r["type"] as? String, let name = r["name"] as? String else { return nil }
        var content = r["content"] as? String ?? ""
        if type == "CAA", let d = r["data"] as? [String: Any], let tag = d["tag"] as? String, let value = d["value"] as? String {
            let flags = (d["flags"] as? NSNumber)?.intValue ?? 0
            content = "\(flags) \(tag) \"\(value)\""
        }
        return DnsRecord(type: type, name: DnsSetup.trimDot(name.lowercased()), content: content, id: id,
                         proxied: (r["proxied"] as? Bool) == true ? true : nil)
    }

    /// Every record Cloudflare holds at each of `names` (exact names).
    public func listRecords(zoneId: String, names: [String]) async throws -> [DnsRecord] {
        var out: [DnsRecord] = []
        var seen = Set<String>()
        for name in names.map({ $0.lowercased() }) where seen.insert(name).inserted {
            var page = 1
            while true {
                let env = try await call("GET", "/zones/\(Self.q(zoneId))/dns_records?name=\(Self.q(name))&per_page=100&page=\(page)")
                guard let result = env["result"] as? [[String: Any]] else {
                    throw CloudflareDnsError(code: .unexpectedAnswer, message: "dns_records: no result list")
                }
                for r in result {
                    guard let rec = Self.toRecord(r) else {
                        throw CloudflareDnsError(code: .unexpectedAnswer, message: "dns_records: a record without id, type or name")
                    }
                    out.append(rec)
                }
                let pages = ((env["result_info"] as? [String: Any])?["total_pages"] as? NSNumber)?.intValue ?? 1
                if page >= pages { break }
                page += 1
            }
        }
        return out
    }

    /// The body Cloudflare takes for one of the plan's records: never proxied, automatic TTL.
    public static func recordBody(_ r: DnsRecord) throws -> [String: Any] {
        if r.type == "CAA" {
            let c = r.content.trimmingCharacters(in: .whitespacesAndNewlines)
            guard let m = c.wholeMatch(of: #/(\d+)\s+(\S+)\s+"([^"]*)"/#), let flags = Int(m.1) else {
                throw CloudflareDnsError(code: .unexpectedAnswer, message: "CAA content: \(r.content)")
            }
            return ["type": "CAA", "name": r.name, "ttl": 1, "data": ["flags": flags, "tag": String(m.2), "value": String(m.3)]]
        }
        return ["type": r.type, "name": r.name, "content": r.content, "ttl": 1, "proxied": false]
    }

    /// The zone and the diff for a plan, read from Cloudflare.
    public func diffPlan(_ plan: DnsPlan) async throws -> (zone: Zone, existing: [DnsRecord], diff: DnsDiff) {
        let zone = try await findZone(plan.domain)
        let existing = try await listRecords(zoneId: zone.id, names: [plan.www, plan.domain])
        return (zone, existing, DnsSetup.diff(plan, existing: existing))
    }

    /// Apply a diff's create and update lines, in that order, one call each. Refuses a diff with conflicts and an
    /// update without Cloudflare's record id; stops at the first refusal (what was applied before it stays).
    @discardableResult
    public func applyDiff(zoneId: String, _ diff: DnsDiff) async throws -> (created: [DnsRecord], updated: [DnsRecord]) {
        if !diff.conflict.isEmpty {
            throw CloudflareDnsError(code: .conflicts,
                                     message: diff.conflict.map { "\($0.record.name) \($0.record.type)" }.joined(separator: ", "))
        }
        for u in diff.update where (u.from.id ?? "").isEmpty {
            throw CloudflareDnsError(code: .unexpectedAnswer, message: "no record id for \(u.from.name) \(u.from.type)")
        }
        var created: [DnsRecord] = []
        var updated: [DnsRecord] = []
        let zone = Self.q(zoneId)
        for r in diff.create {
            let env = try await call("POST", "/zones/\(zone)/dns_records", body: try Self.recordBody(r))
            created.append((env["result"] as? [String: Any]).flatMap(Self.toRecord) ?? r)
        }
        for u in diff.update {
            let env = try await call("PATCH", "/zones/\(zone)/dns_records/\(Self.q(u.from.id!))", body: try Self.recordBody(u.to))
            updated.append((env["result"] as? [String: Any]).flatMap(Self.toRecord) ?? u.to)
        }
        return (created, updated)
    }
}
