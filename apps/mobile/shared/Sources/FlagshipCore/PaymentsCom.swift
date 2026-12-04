import Foundation
import FlagshipAPI

/// `.com`'s payment routes (packages/control-plane/src/blindVouchers.ts, docs/payments-privacy-and-rails.md "As built").
/// Codes only come back; the apps write the sentences.
public struct PaymentsComError: Error, Equatable, Sendable {
    public let status: Int
    public let code: String
    /// A `version-conflict` 409: the stored sealed wallet to merge.
    public var stored: JSONValue?
    /// A `voucher-spent` 409: the nullifiers that were already spent.
    public var spent: [String] = []
    /// A `bad-voucher` 400: the nullifier of the voucher that didn't verify.
    public var nullifier: String?
    /// A spend's refusal: how it travelled (the relay answered, or it went direct and why).
    public var path: PrivatePath?
    /// A `wrong-count` 409 from `paid-issue`: the units the payment bought.
    public var units: Int64?
    /// An org spend's refusal: `org-seats-below-live` names the live seats, `org-seats` the allowed range.
    public var liveSeats: Int64?
    public var minSeats: Int64?
    public var maxSeats: Int64?
    /// A `quote-changed` 409: the price now (`unitMs` for a plan, `blockGb` / `blockUnits` for overage).
    public var unitMs: Int64?
    public var blockGb: Int64?
    public var blockUnits: Int64?

    public init(status: Int, code: String, stored: JSONValue? = nil, spent: [String] = [], nullifier: String? = nil, units: Int64? = nil) {
        self.status = status; self.code = code; self.stored = stored; self.spent = spent; self.nullifier = nullifier; self.units = units
    }

    static func from(status: Int, data: Data) -> PaymentsComError {
        let v = JSONValue.parse(utf8: Array(data))
        var e = PaymentsComError(status: status, code: v?["code"]?.string ?? (status == 0 ? "network" : "http-\(status)"), stored: v?["wallet"],
                                 spent: (v?["spent"]?.array ?? []).compactMap(\.string), nullifier: v?["nullifier"]?.string, units: v?["units"]?.safeInt)
        e.liveSeats = v?["liveSeats"]?.safeInt
        e.minSeats = v?["min"]?.safeInt
        e.maxSeats = v?["max"]?.safeInt
        e.unitMs = v?["unitMs"]?.safeInt
        e.blockGb = v?["blockGb"]?.safeInt
        e.blockUnits = v?["blockUnits"]?.safeInt
        return e
    }
}

/// What `POST /api/vouchers/paid-issue` signed: the key, one blind signature per blinded request (same order), and the
/// units the payment bought.
public struct PaidIssueResult: Equatable, Sendable {
    public var k: String
    public var sigs: [String]
    public var units: Int64
    public init(k: String, sigs: [String], units: Int64) { self.k = k; self.sigs = sigs; self.units = units }
}

/// What a spend did: how many vouchers bought something, which were spent before, and the plan's new end (plans) or
/// this month's prepaid egress (overage).
public struct VoucherRedeemResult: Equatable, Sendable {
    public var credited: Int64
    public var spent: [String]
    public var paidUntil: Int64?
    public var topUpBytes: Int64?
    /// How it travelled: through a private relay, or directly (and why).
    public var path: PrivatePath?
    public init(credited: Int64, spent: [String], paidUntil: Int64? = nil, topUpBytes: Int64? = nil, path: PrivatePath? = nil) {
        self.credited = credited; self.spent = spent; self.paidUntil = paidUntil; self.topUpBytes = topUpBytes; self.path = path
    }
}

/// What a spend adds to its body (docs/payments-privacy-and-rails.md "Client contract": `op`, `quote`, `auth`): the
/// operation id (32 lowercase hex, kept until `.com` answers, so a retry after a lost reply spends nothing more), the
/// price the wallet agreed to and its cap, and a read token when the spend converts the account's running plan.
public struct RedeemOptions: Equatable, Sendable {
    public var op: String
    public var quote: JSONValue?
    public var auth: String?
    public init(op: String, quote: JSONValue? = nil, auth: String? = nil) { self.op = op; self.quote = quote; self.auth = auth }

    /// A random operation id.
    public static func newOp() -> String { PqBin.hex(PqBin.random(16)) }
}

/// How a spend reaches `.com` (docs/outbound-proxy.md "Failure handling"): the relays to try, in order, and whether it
/// may go directly (marked `x-flagship-relay-fallback`) once every relay failed. A relay outage costs privacy or time,
/// never the plan.
public struct SpendRoute: Sendable {
    public var config: OhttpPublicConfig
    public var mayGoDirect: @Sendable (String) -> Bool
    /// The relays failed recently and rest until their retry time: skip them, with this reason.
    public var skipRelaysReason: String?
    public init(config: OhttpPublicConfig, skipRelaysReason: String? = nil, mayGoDirect: @escaping @Sendable (String) -> Bool) {
        self.config = config; self.skipRelaysReason = skipRelaysReason; self.mayGoDirect = mayGoDirect
    }
    /// No relay, direct allowed (tests and tools).
    public static let direct = SpendRoute(config: .empty, mayGoDirect: { _ in true })
}

/// The account's plan, from its signed feature rights (`GET /api/users/<u>/feature-rights`, FeatureRights.swift).
public struct AccountPlanState: Equatable, Sendable {
    public var tier: String
    public var paidUntil: Int64
    public init(tier: String, paidUntil: Int64) { self.tier = tier; self.paidUntil = paidUntil }
    /// From a verified rights document: Pro is `hobby`, Pro Max `maker`, anything else Free.
    public init(rights d: FeatureRights.Document) {
        let tier = d.plan == "pro" ? "hobby" : d.plan == "pro-max" ? "maker" : "free"
        self.init(tier: tier, paidUntil: tier == "free" ? 0 : d.paidThrough)
    }
    public var plan: PaidPlan? { PaidPlan.ofTier(tier) }
    public static let free = AccountPlanState(tier: "free", paidUntil: 0)
}

/// This month's public egress (`GET /api/users/<u>/allowance`): top-ups included in `quotaBytes`.
public struct AccountAllowance: Equatable, Sendable {
    public var tier: String
    public var usedBytes: Int64
    public var quotaBytes: Int64
    public var remainingBytes: Int64
    public init(tier: String, usedBytes: Int64, quotaBytes: Int64, remainingBytes: Int64) {
        self.tier = tier; self.usedBytes = usedBytes; self.quotaBytes = quotaBytes; self.remainingBytes = remainingBytes
    }
}

public protocol PaymentsComClient: Sendable {
    /// `GET /api/payments/config` (public).
    func paymentsInfo() async throws -> PaymentsInfo
    /// `GET /api/accounts/<u>/voucher-wallet` (read token); nil when none is stored.
    func wallet(username: String) async throws -> JSONValue?
    /// `PUT` with `version` = stored + 1 (device headers); 409 `version-conflict` carries the stored blob.
    func putWallet(username: String, sealed: JSONValue, device: VoiciDeviceSigner) async throws
    /// `POST /api/vouchers/redeem`: no credential and no cookie, by design (anyone may pay anyone's bill), through the
    /// private relays in `route`. Throws `RelayUnavailableError` when every relay failed and `route` keeps it from
    /// going directly.
    func redeem(username: String, for what: String, vouchers: [Voucher], route: SpendRoute) async throws -> VoucherRedeemResult
    /// `POST /api/vouchers/test-issue` (the gym only): blind signatures for `blinded`.
    func testIssue(keyId: String, blinded: [String]) async throws -> [String]
    /// `POST /api/vouchers/paid-issue`: blind signatures for a store payment (`rail` "apple" with `proof` {"jws"}).
    /// No credential, cookie or device header: the payment is the only thing that authorizes it. Idempotent for the
    /// same payment and the same blinded set.
    func paidIssue(rail: String, proof: JSONValue, keyId: String, blinded: [String]) async throws -> PaidIssueResult
    func plan(username: String) async throws -> AccountPlanState
    func allowance(username: String) async throws -> AccountAllowance
    /// The same spend naming its operation, the agreed quote and, for a conversion, a read token.
    func redeem(username: String, for what: String, vouchers: [Voucher], route: SpendRoute, options: RedeemOptions) async throws -> VoucherRedeemResult
    /// The account's signed rights (`GET /api/users/<u>/feature-rights`, read token), verified and held on this device
    /// (FeatureRights.swift); nil where this client reads no rights (the stand-ins).
    func accountRights(username: String) async -> FeatureRightsHolder.Loaded?
    /// `GET /api/rights/policy` (public, unsigned): the plan cards and a pending reduction; nil when it can't be read.
    func rightsPolicy() async -> RightsPolicyServed?
    /// `POST /api/vouchers/redeem` with a body that names a vault, never an account (`{v, vault, for: "vault" |
    /// "vault-included", blocks?, vouchers}`, docs/plans-and-backup-offer.md §10.4), through the private relays in `route`.
    func redeemVault(_ body: JSONValue, route: SpendRoute) async throws -> JSONValue?
}

extension PaymentsComClient {
    public func redeemVault(_ body: JSONValue, route: SpendRoute) async throws -> JSONValue? {
        throw PaymentsComError(status: 404, code: "vault-off")
    }

    public func redeem(username: String, for what: String, vouchers: [Voucher], route: SpendRoute, options: RedeemOptions) async throws -> VoucherRedeemResult {
        try await redeem(username: username, for: what, vouchers: vouchers, route: route)
    }

    public func accountRights(username: String) async -> FeatureRightsHolder.Loaded? { nil }

    public func rightsPolicy() async -> RightsPolicyServed? { nil }

    /// A spend with no relay (tests and tools).
    public func redeem(username: String, for what: String, vouchers: [Voucher]) async throws -> VoucherRedeemResult {
        try await redeem(username: username, for: what, vouchers: vouchers, route: .direct)
    }

    static func redeemBody(username: String, for what: String, vouchers: [Voucher], options: RedeemOptions? = nil) throws -> [UInt8] {
        var o: [String: JSONValue] = ["v": 1, "username": .string(username.lowercased()), "for": .string(what), "vouchers": .array(vouchers.map(\.json))]
        if let options {
            o["op"] = .string(options.op)
            if let q = options.quote { o["quote"] = q }
            if let a = options.auth { o["auth"] = .string(a) }
        }
        return Array(try CanonicalJson.canonicalJson(.object(o)).utf8)
    }

    static func redeemResult(_ v: JSONValue?, path: PrivatePath?) -> VoucherRedeemResult {
        VoucherRedeemResult(credited: v?["credited"]?.time ?? 0, spent: (v?["spent"]?.array ?? []).compactMap(\.string),
                            paidUntil: v?["paidUntil"]?.time, topUpBytes: v?["topUpBytes"]?.time, path: path)
    }
}

public final class LivePaymentsComClient: PaymentsComClient, @unchecked Sendable {
    private let session: URLSession
    private let base: URL
    private let readTokens: (any AccountReadTokenSource)?
    /// The CA keys this device checked against the maintainer chain (`TrustChecker.authorizedCaKeys`); with them, the
    /// community relay list is verified and this device's pick goes first (docs/outbound-proxy.md "Community relays").
    private let caKeys: (@Sendable () async -> [String])?
    private let relaySeed: @Sendable () -> String?
    /// The CA keys and holder bindings the signed rights verify under (`TrustChecker.rightsTrust`).
    private let rightsTrust: (@Sendable () async -> FeatureRights.Trust?)?

    public init(session: URLSession = .shared, base: URL = Endpoints.controlBaseUrl, readTokens: (any AccountReadTokenSource)?,
                caKeys: (@Sendable () async -> [String])? = nil, relaySeed: @escaping @Sendable () -> String? = { OhttpCommunity.deviceSeed() },
                rightsTrust: (@Sendable () async -> FeatureRights.Trust?)? = nil) {
        self.rightsTrust = rightsTrust
        self.session = session
        self.base = base
        self.readTokens = readTokens
        self.caKeys = caKeys
        self.relaySeed = relaySeed
    }

    private func request(_ method: String, _ path: String, _ body: JSONValue?, headers: [String: String] = [:]) throws -> URLRequest {
        var r = URLRequest(url: URL(string: base.absoluteString.trimmingCharacters(in: CharacterSet(charactersIn: "/")) + path)!, timeoutInterval: 20)
        r.httpMethod = method
        r.cachePolicy = .reloadIgnoringLocalCacheData
        if let body {
            r.setValue("application/json", forHTTPHeaderField: "content-type")
            r.httpBody = Data(try CanonicalJson.canonicalJson(body).utf8)
        }
        for (k, v) in headers { r.setValue(v, forHTTPHeaderField: k) }
        return r
    }

    private static func seg(_ s: String) -> String { s.lowercased().addingPercentEncoding(withAllowedCharacters: .alphanumerics.union(CharacterSet(charactersIn: "-"))) ?? s }

    @discardableResult
    private func call(_ r: URLRequest) async throws -> JSONValue? {
        let (data, res) = try await session.gatedData(for: r)
        let status = (res as? HTTPURLResponse)?.statusCode ?? 0
        guard (200..<300).contains(status) else { throw PaymentsComError.from(status: status, data: data) }
        return data.isEmpty ? nil : JSONValue.parse(utf8: Array(data))
    }

    private func read(_ r: URLRequest, username: String) async throws -> JSONValue? {
        let (data, status) = try await sendAccountRead(r, username: username, tokens: readTokens) { try await self.session.gatedData(for: $0) }
        if status == 404 { return nil }
        guard (200..<300).contains(status) else { throw PaymentsComError.from(status: status, data: data) }
        return JSONValue.parse(utf8: Array(data))
    }

    public func paymentsInfo() async throws -> PaymentsInfo {
        var info = PaymentsInfo.parse(try await call(try request("GET", "/api/payments/config", nil)))
        if info.ohttp.community != nil, let caKeys {
            info.ohttp.communityRelays = OhttpCommunity.relayUrls(
                info.ohttp, caKeys: await caKeys(), seedHex: relaySeed(), now: Int64(Date().timeIntervalSince1970 * 1000),
                controlApex: Endpoints.controlHost)
        }
        return info
    }

    public func wallet(username: String) async throws -> JSONValue? {
        try await read(try request("GET", "/api/accounts/\(Self.seg(username))/voucher-wallet", nil), username: username)
    }

    public func putWallet(username: String, sealed: JSONValue, device: VoiciDeviceSigner) async throws {
        let path = "/api/accounts/\(Self.seg(username))/voucher-wallet"
        guard let a = await device("PUT", path) else { throw PaymentsComError(status: 0, code: "no-device-key") }
        try await call(try request("PUT", path, sealed, headers: [
            "x-flagship-device-id": a.deviceId, "x-flagship-device-pub": a.signerPubHex, "x-flagship-request-id": a.requestId,
            "x-flagship-issued-at": String(a.issuedAt), "x-flagship-signature": a.signatureHex,
        ]))
    }

    public func redeem(username: String, for what: String, vouchers: [Voucher], route: SpendRoute) async throws -> VoucherRedeemResult {
        try await redeem(username: username, for: what, vouchers: vouchers, route: route, options: RedeemOptions(op: RedeemOptions.newOp()))
    }

    public func redeem(username: String, for what: String, vouchers: [Voucher], route: SpendRoute, options: RedeemOptions) async throws -> VoucherRedeemResult {
        let url = URL(string: base.absoluteString.trimmingCharacters(in: CharacterSet(charactersIn: "/")) + "/api/vouchers/redeem")!
        let session = self.session
        // Nothing that names the caller: no cookie, no authorization header; through the relay `.com` sees no address.
        // (A conversion's read token rides in the body, as `.com` asks, and only then.)
        let res = try await OhttpClient.send(
            url: url, method: "POST", headers: [("content-type", "application/json")],
            body: try Self.redeemBody(username: username, for: what, vouchers: vouchers, options: options),
            config: route.config, timeout: 15, mayGoDirect: route.mayGoDirect, transport: { r in
            let (data, response) = try await session.gatedData(for: r)
            let http = response as? HTTPURLResponse
            return (http?.statusCode ?? 0, http?.value(forHTTPHeaderField: "content-type"), Array(data))
        }, skipRelaysReason: route.skipRelaysReason)
        guard (200..<300).contains(res.status) else {
            var e = PaymentsComError.from(status: res.status, data: Data(res.body))
            e.path = res.path
            throw e
        }
        return Self.redeemResult(res.body.isEmpty ? nil : JSONValue.parse(utf8: res.body), path: res.path)
    }

    public func redeemVault(_ body: JSONValue, route: SpendRoute) async throws -> JSONValue? {
        let url = URL(string: base.absoluteString.trimmingCharacters(in: CharacterSet(charactersIn: "/")) + "/api/vouchers/redeem")!
        let session = self.session
        let res = try await OhttpClient.send(
            url: url, method: "POST", headers: [("content-type", "application/json")],
            body: Array(try CanonicalJson.canonicalJson(body).utf8),
            config: route.config, timeout: 15, mayGoDirect: route.mayGoDirect, transport: { r in
            let (data, response) = try await session.gatedData(for: r)
            let http = response as? HTTPURLResponse
            return (http?.statusCode ?? 0, http?.value(forHTTPHeaderField: "content-type"), Array(data))
        }, skipRelaysReason: route.skipRelaysReason)
        guard (200..<300).contains(res.status) else {
            var e = PaymentsComError.from(status: res.status, data: Data(res.body))
            e.path = res.path
            throw e
        }
        return res.body.isEmpty ? nil : JSONValue.parse(utf8: res.body)
    }

    public func testIssue(keyId: String, blinded: [String]) async throws -> [String] {
        let v = try await call(try request("POST", "/api/vouchers/test-issue", ["k": .string(keyId), "blinded": .array(blinded.map { .string($0) })]))
        return (v?["sigs"]?.array ?? []).compactMap(\.string)
    }

    public func paidIssue(rail: String, proof: JSONValue, keyId: String, blinded: [String]) async throws -> PaidIssueResult {
        var r = try request("POST", "/api/vouchers/paid-issue", ["v": 1, "rail": .string(rail), "proof": proof, "k": .string(keyId),
                                                                    "blinded": .array(blinded.map { .string($0) })])
        r.timeoutInterval = 45
        r.httpShouldHandleCookies = false
        let v = try await call(r)
        return PaidIssueResult(k: v?["k"]?.string ?? "", sigs: (v?["sigs"]?.array ?? []).compactMap(\.string), units: v?["units"]?.safeInt ?? 0)
    }

    /// The plan from the account's signed feature rights, verified on this device (FeatureRights.swift); throws
    /// `rights-unknown` / `rights-update` while no document in date can be read (never Free on a guess).
    public func plan(username: String) async throws -> AccountPlanState {
        let now = Int64(Date().timeIntervalSince1970 * 1000)
        guard let loaded = await accountRights(username: username) else { throw PaymentsComError(status: 0, code: "rights-unknown") }
        switch loaded.status(now: now) {
        case .known(let d, _): return AccountPlanState(rights: d)
        case .update: throw PaymentsComError(status: 0, code: "rights-update")
        default: throw PaymentsComError(status: 0, code: "rights-unknown")
        }
    }

    public func accountRights(username: String) async -> FeatureRightsHolder.Loaded? {
        let now = Int64(Date().timeIntervalSince1970 * 1000)
        return await FeatureRightsHolder.shared.load(kind: "account", id: username, now: now, trust: { await self.rightsTrust?() },
                                                     fetch: { await self.featureRightsBody(username: username) })
    }

    private func featureRightsBody(username: String) async -> (status: Int, body: Any?)? {
        guard let r = try? request("GET", "/api/users/\(Self.seg(username))/feature-rights", nil),
              let (data, status) = try? await sendAccountRead(r, username: username, tokens: readTokens, send: { try await self.session.gatedData(for: $0) }) else { return nil }
        return (status, try? JSONSerialization.jsonObject(with: data))
    }

    public func rightsPolicy() async -> RightsPolicyServed? {
        guard let r = try? request("GET", "/api/rights/policy", nil), let (data, res) = try? await session.gatedData(for: r),
              ((res as? HTTPURLResponse)?.statusCode ?? 0) == 200, let o = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else { return nil }
        return RightsPolicyServed.parse(o)
    }

    public func allowance(username: String) async throws -> AccountAllowance {
        let v = try await read(try request("GET", "/api/users/\(Self.seg(username))/allowance", nil), username: username)
        return AccountAllowance(tier: v?["tier"]?.string ?? "free", usedBytes: v?["usedBytes"]?.time ?? 0, quotaBytes: v?["quotaBytes"]?.time ?? 0,
                                remainingBytes: v?["remainingBytes"]?.time ?? 0)
    }
}

/// `GET /api/rights/policy` (public, unsigned, display only): each plan's rights for the plan cards, and a published
/// reduction still waiting for its activation.
public struct RightsPolicyServed: Equatable, Sendable {
    public var revision: Int64
    public var plans: [String: [String: FeatureRights.Value]]
    /// A newer policy format this build can't read: show "update the app".
    public var unsupported: Bool

    public static func parse(_ o: [String: Any]) -> RightsPolicyServed? {
        guard let rev = FeatureRights.nat(o["revision"]) else { return nil }
        guard let p = o["policy"] as? [String: Any], FeatureRights.nat(p["v"]) == 1, let plans = p["plans"] as? [String: Any] else {
            return RightsPolicyServed(revision: rev, plans: [:], unsupported: true)
        }
        var out: [String: [String: FeatureRights.Value]] = [:]
        for (plan, raw) in plans {
            guard let r = raw as? [String: Any] else { continue }
            var m: [String: FeatureRights.Value] = [:]
            for (id, v) in r where FeatureRights.known[id] != nil { if let x = FeatureRights.value(v) { m[id] = x } }
            out[plan] = m
        }
        return RightsPolicyServed(revision: rev, plans: out, unsupported: false)
    }
}
