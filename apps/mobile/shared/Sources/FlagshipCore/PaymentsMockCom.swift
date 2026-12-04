#if DEBUG
import Foundation
import Security
import FlagshipAPI

/// Gym and unit tests only: an in-memory `.com` for the payment routes, with the same checks and refusal codes as
/// packages/control-plane/src/blindVouchers.ts. Its signing key is a fresh RSA-2048 key in the Security framework,
/// which signs blind with a raw private-key operation.
public final class MockPaymentsComClient: PaymentsComClient, @unchecked Sendable {
    private let lock = NSLock()
    public var config = PaymentsConfig.defaults
    public var testIssueOn = true
    public var rails = PaymentRails(stripe: false, apple: true, google: true)
    /// Payments refunded at the store (by payment id: the Apple `transactionId`).
    public var refunded: Set<String> = []
    /// The next `paid-issue` calls refuse with these codes, one each (tests: `payment-unpaid`, `rail-unreachable`…).
    public var paidIssueFailures: [String] = []
    /// Every signed paid issue: the payment id and how many vouchers.
    public private(set) var paidIssues: [(payment: String, count: Int)] = []
    private var paidSets: [String: (set: String, sigs: [String])] = [:]
    public var wallets: [String: JSONValue] = [:]
    public private(set) var nullifiers: Set<String> = []
    public var plans: [String: AccountPlanState] = [:]
    public var usedBytes: [String: Int64] = [:]
    public private(set) var topUps: [String: Int64] = [:]
    public private(set) var redeems: [(username: String, what: String, count: Int)] = []
    /// Refuse every call with this code (the network is down: "network").
    public var failAll: String?
    /// The relays `paymentsInfo` lists (default: one third-party relay under the vectors' gateway key).
    public var ohttp = OhttpPublicConfig(
        keyConfigHex: "07002036dedf3ad3da392abb9d76a42b926584935422de695e9b941ea4fa5193c7cd37000400010001",
        relays: [OhttpRelayEntry(url: "https://relay.example.net/flagship", operator: "Example Relay Co", interim: false)])
    /// The relay doesn't answer: spends fail over (or wait) with `relay-unreachable`.
    public var relayDown = false
    /// How each spend travelled.
    public private(set) var paths: [PrivatePath] = []
    public var now: () -> Int64 = { Int64(Date().timeIntervalSince1970 * 1000) }
    /// `.com` has Flagship Vault open: the config names its included-space key (this mock's own key).
    public var vaultOpen = false
    /// Every vault spend's body (`{v, vault, for, blocks?, vouchers}`).
    public private(set) var vaultRedeems: [JSONValue] = []
    /// What each account spend named (op, quote, auth), in order.
    public private(set) var redeemOptions: [RedeemOptions] = []
    private var opReplies: [String: VoucherRedeemResult] = [:]
    /// The next spend commits and then its reply is lost (a network error reaches the app).
    public var loseNextReply = false

    private static let signer: (priv: SecKey, key: VoucherPublicKey)? = {
        let attrs: [String: Any] = [kSecAttrKeyType as String: kSecAttrKeyTypeRSA, kSecAttrKeySizeInBits as String: 2048]
        guard let priv = SecKeyCreateRandomKey(attrs as CFDictionary, nil), let pub = SecKeyCopyPublicKey(priv),
              let der = SecKeyCopyExternalRepresentation(pub, nil) as Data?, let (n, e) = rsaPublicNumbers(Array(der)) else { return nil }
        let nHex = CanonicalJson.hex(n), eHex = CanonicalJson.hex(e)
        return (priv, VoucherPublicKey(keyId: Vouchers.keyId(nHex: nHex, eHex: eHex), nHex: nHex, eHex: eHex))
    }()

    /// n and e of a PKCS#1 RSAPublicKey, leading zero bytes stripped.
    static func rsaPublicNumbers(_ der: [UInt8]) -> ([UInt8], [UInt8])? {
        var i = 0
        func length() -> Int? {
            guard i < der.count else { return nil }
            let b = Int(der[i]); i += 1
            if b < 0x80 { return b }
            let count = b & 0x7f
            var n = 0
            for _ in 0..<count { guard i < der.count else { return nil }; n = n << 8 | Int(der[i]); i += 1 }
            return n
        }
        func integer() -> [UInt8]? {
            guard i < der.count, der[i] == 0x02 else { return nil }
            i += 1
            guard let len = length(), i + len <= der.count else { return nil }
            var v = Array(der[i..<(i + len)])
            i += len
            while v.count > 1, v[0] == 0 { v.removeFirst() }
            return v
        }
        guard der.first == 0x30 else { return nil }
        i = 1
        guard length() != nil, let n = integer(), let e = integer() else { return nil }
        return (n, e)
    }

    public static var key: VoucherPublicKey? { signer?.key }

    public init() {}

    private func locked<T>(_ f: () throws -> T) rethrows -> T { lock.lock(); defer { lock.unlock() }; return try f() }
    private func failIfAsked() throws { if let c = failAll { throw PaymentsComError(status: 0, code: c) } }

    /// Sign blinded requests directly (gym seeding).
    public func sign(_ blinded: [String]) throws -> [String] {
        guard let s = Self.signer else { throw PaymentsComError(status: 503, code: "no-key") }
        return try blinded.map { b in
            guard let bytes = CanonicalJson.b64Decode(b),
                  let out = SecKeyCreateDecryptedData(s.priv, .rsaEncryptionRaw, Data(bytes) as CFData, nil) as Data? else {
                throw PaymentsComError(status: 400, code: "malformed")
            }
            return CanonicalJson.b64Encode(Array(out))
        }
    }

    /// `n` ready vouchers (gym seeding).
    public func makeVouchers(_ n: Int) throws -> [Voucher] {
        guard let key = Self.key else { return [] }
        let reqs = try (0..<n).map { _ in try Vouchers.newRequest(key: key) }
        let sigs = try sign(reqs.map(\.blinded))
        return try zip(reqs, sigs).map { try Vouchers.finalize(key: key, pending: $0.pending, blindSig: $1) }
    }

    public func paymentsInfo() async throws -> PaymentsInfo {
        try failIfAsked()
        let keys = Self.key.map { [PublishedVoucherKey(key: $0, issueUntil: 0, acceptUntil: 0, issuing: true)] } ?? []
        return locked {
            PaymentsInfo(config: config, keys: keys, testIssue: testIssueOn, rails: rails, ohttp: ohttp,
                         vaultIncludedKeys: vaultOpen ? Self.key.map { [$0] } ?? [] : nil)
        }
    }

    public func wallet(username: String) async throws -> JSONValue? {
        try failIfAsked()
        return locked { wallets[username.lowercased()] }
    }

    public func putWallet(username: String, sealed: JSONValue, device: VoiciDeviceSigner) async throws {
        try failIfAsked()
        let u = username.lowercased()
        guard await device("PUT", "/api/accounts/\(u)/voucher-wallet") != nil else { throw PaymentsComError(status: 403, code: "forbidden") }
        try locked {
            let stored = wallets[u]
            guard let v = sealed["version"]?.time, v == VoucherWalletSync.version(stored) + 1 else {
                throw PaymentsComError(status: 409, code: "version-conflict", stored: stored)
            }
            wallets[u] = sealed
        }
    }

    public func testIssue(keyId: String, blinded: [String]) async throws -> [String] {
        try failIfAsked()
        guard testIssueOn else { throw PaymentsComError(status: 404, code: "issue-off") }
        guard keyId == Self.key?.keyId else { throw PaymentsComError(status: 409, code: "no-key") }
        guard !blinded.isEmpty else { throw PaymentsComError(status: 400, code: "malformed") }
        guard blinded.count <= min(30, Int(config.maxPerRequest)) else { throw PaymentsComError(status: 400, code: "too-many") }
        return try sign(blinded)
    }

    /// The payload of a compact JWS, read without checking its signature (the mock trusts StoreKit's local result;
    /// the real `.com` checks the chain to Apple's root).
    public static func jwsPayload(_ jws: String) -> JSONValue? {
        let parts = jws.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 3 else { return nil }
        var b64 = parts[1].replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        while b64.count % 4 != 0 { b64 += "=" }
        guard let data = Data(base64Encoded: b64) else { return nil }
        return JSONValue.parse(utf8: Array(data))
    }

    /// An unsigned JWS carrying a transaction (gym purchases).
    public static func fakeJws(transactionId: String, productId: String, quantity: Int = 1) -> String {
        func b64u(_ s: String) -> String {
            Data(s.utf8).base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_")
                .replacingOccurrences(of: "=", with: "")
        }
        let body = (try? CanonicalJson.canonicalJson(["transactionId": .string(transactionId), "productId": .string(productId),
                                                      "quantity": .number(Double(quantity)), "type": "Consumable"])) ?? "{}"
        return "\(b64u("{\"alg\":\"none\"}")).\(b64u(body)).mock"
    }

    public func paidIssue(rail: String, proof: JSONValue, keyId: String, blinded: [String]) async throws -> PaidIssueResult {
        try failIfAsked()
        return try locked {
            if !paidIssueFailures.isEmpty {
                let code = paidIssueFailures.removeFirst()
                throw PaymentsComError(status: code == "rail-unreachable" ? 502 : code == "payment-unpaid" ? 402 : 409, code: code)
            }
            guard rail == "apple" || rail == "google" || rail == "stripe" else { throw PaymentsComError(status: 400, code: "malformed") }
            guard rail == "apple" ? rails.apple : rail == "google" ? rails.google : rails.stripe else { throw PaymentsComError(status: 404, code: "rail-off") }
            guard !blinded.isEmpty else { throw PaymentsComError(status: 400, code: "malformed") }
            guard blinded.count <= 200 else { throw PaymentsComError(status: 400, code: "too-many") }
            guard keyId == Self.key?.keyId else { throw PaymentsComError(status: 409, code: "no-key") }
            guard rail == "apple", let jws = proof["jws"]?.string, let t = Self.jwsPayload(jws),
                  let payment = t["transactionId"]?.string ?? t["transactionId"]?.safeInt.map(String.init),
                  let product = t["productId"]?.string else { throw PaymentsComError(status: 400, code: "payment-invalid") }
            guard t["revocationDate"] == nil, !refunded.contains(payment) else { throw PaymentsComError(status: 409, code: "payment-refunded") }
            guard let pack = config.packs.first(where: { VoucherProducts.productId(units: $0) == product }) else {
                throw PaymentsComError(status: 400, code: "payment-invalid")
            }
            let units = pack * max(1, t["quantity"]?.safeInt ?? 1)
            let set = CanonicalJson.sha256Hex(keyId + "|" + blinded.joined(separator: "|"))
            if let prior = paidSets[payment] {
                guard prior.set == set else { throw PaymentsComError(status: 409, code: "payment-used") }
                return PaidIssueResult(k: keyId, sigs: prior.sigs, units: units)
            }
            guard blinded.count == Int(units) else { throw PaymentsComError(status: 409, code: "wrong-count", units: units) }
            let sigs = try sign(blinded)
            paidSets[payment] = (set, sigs)
            paidIssues.append((payment, sigs.count))
            return PaidIssueResult(k: keyId, sigs: sigs, units: units)
        }
    }

    private func current(_ u: String, now: Int64) -> AccountPlanState {
        guard let p = plans[u], p.plan != nil, p.paidUntil + config.graceHours * 3_600_000 >= now else { return .free }
        return p
    }

    /// planEndAfterSpend in blindVouchers.ts.
    static func planEnd(_ cfg: PaymentsConfig, current: AccountPlanState?, plan: PaidPlan, n: Int64, now: Int64) -> Int64 {
        let unit = cfg.unitMs(plan)
        var base = now
        if let c = current, let cp = c.plan, c.paidUntil > 0, c.paidUntil + cfg.graceHours * 3_600_000 >= now {
            if cp == plan { base = c.paidUntil } else if c.paidUntil > now {
                base = now + Int64((Double(c.paidUntil - now) * Double(unit) / Double(cfg.unitMs(cp))).rounded(.down))
            }
        }
        return base + n * unit
    }

    public func redeem(username: String, for what: String, vouchers: [Voucher], route: SpendRoute) async throws -> VoucherRedeemResult {
        let path: PrivatePath
        if route.skipRelaysReason == nil, route.config.keyConfig != nil, let relay = route.config.relays.first, !relayDown {
            path = .relay(url: relay.url)
        } else {
            let reason = route.skipRelaysReason ?? (route.config.keyConfig == nil || route.config.relays.isEmpty ? "unconfigured" : "relay-unreachable")
            guard reason == "unconfigured" || route.mayGoDirect(reason) else { throw RelayUnavailableError(reason: reason) }
            path = .direct(reason: reason)
        }
        locked { paths.append(path) }
        do {
            var r = try redeemNow(username: username, for: what, vouchers: vouchers)
            r.path = path
            return r
        } catch var e as PaymentsComError {
            e.path = path
            throw e
        }
    }

    /// blindVouchers.ts redeemForAccount's op and quote rules: a retried op gets its stored reply and spends nothing
    /// more; a quote the price no longer meets is refused before anything is spent.
    public func redeem(username: String, for what: String, vouchers: [Voucher], route: SpendRoute, options: RedeemOptions) async throws -> VoucherRedeemResult {
        let prior: VoucherRedeemResult? = locked {
            redeemOptions.append(options)
            return opReplies[options.op]
        }
        if let prior { return prior }
        if let plan = PaidPlan(rawValue: what), let q = options.quote?["unitMs"]?.safeInt, config.unitMs(plan) < q {
            var e = PaymentsComError(status: 409, code: "quote-changed")
            e.unitMs = config.unitMs(plan)
            throw e
        }
        let r = try await redeem(username: username, for: what, vouchers: vouchers, route: route)
        let lose: Bool = locked {
            opReplies[options.op] = r
            defer { loseNextReply = false }
            return loseNextReply
        }
        if lose { throw URLError(.networkConnectionLost) }
        return r
    }

    public func redeemVault(_ body: JSONValue, route: SpendRoute) async throws -> JSONValue? {
        try failIfAsked()
        guard vaultOpen else { throw PaymentsComError(status: 404, code: "vault-off") }
        let vouchers: [Voucher] = (body["vouchers"]?.array ?? []).compactMap { v in
            guard let k = v["k"]?.string, let p = v["p"]?.string, let n = v["n"]?.string, let s = v["s"]?.string else { return nil }
            return Voucher(k: k, p: p, n: n, s: s)
        }
        return try locked {
            guard body["username"] == nil, body["vault"]?.string != nil, !vouchers.isEmpty else { throw PaymentsComError(status: 400, code: "malformed") }
            for v in vouchers {
                guard let key = Self.key, Vouchers.verify(key: key, voucher: v) else { throw PaymentsComError(status: 400, code: "bad-voucher", nullifier: Vouchers.nullifier(v)) }
            }
            let all = vouchers.map(Vouchers.nullifier)
            let fresh = all.filter { !nullifiers.contains($0) }
            guard !fresh.isEmpty else { throw PaymentsComError(status: 409, code: "voucher-spent", spent: all) }
            nullifiers.formUnion(fresh)
            vaultRedeems.append(body)
            return ["ok": true, "credited": .number(Double(fresh.count))]
        }
    }

    private func redeemNow(username: String, for what: String, vouchers: [Voucher]) throws -> VoucherRedeemResult {
        try failIfAsked()
        let u = username.lowercased(), now = self.now()
        return try locked {
            guard !vouchers.isEmpty, what == "overage" || PaidPlan(rawValue: what) != nil else { throw PaymentsComError(status: 400, code: "malformed") }
            guard vouchers.count <= Int(config.maxPerRequest) else { throw PaymentsComError(status: 400, code: "too-many") }
            var seen = Set<String>()
            for v in vouchers {
                let nf = Vouchers.nullifier(v)
                guard let key = Self.key, Vouchers.verify(key: key, voucher: v) else { throw PaymentsComError(status: 400, code: "bad-voucher", nullifier: nf) }
                guard seen.insert(nf).inserted else { throw PaymentsComError(status: 400, code: "malformed") }
            }
            let rec = plans[u]
            let active = rec?.plan != nil && (rec?.paidUntil ?? 0) + config.graceHours * 3_600_000 >= now
            if what == "overage" {
                guard active else { throw PaymentsComError(status: 409, code: "overage-needs-plan") }
                guard vouchers.count == Int(config.overage.blockUnits) else { throw PaymentsComError(status: 400, code: "overage-block-size") }
            } else if Self.planEnd(config, current: rec, plan: PaidPlan(rawValue: what)!, n: 0, now: now) - now > config.maxAheadDays * 86_400_000 {
                throw PaymentsComError(status: 409, code: "plan-paid-ahead")
            }
            let all = vouchers.map(Vouchers.nullifier)
            let spent = all.filter { nullifiers.contains($0) }
            let fresh = all.filter { !nullifiers.contains($0) }
            if what == "overage" {
                guard spent.isEmpty else { throw PaymentsComError(status: 409, code: "voucher-spent", spent: spent) }
                nullifiers.formUnion(fresh)
                topUps[u, default: 0] += config.overage.blockGb * 1_073_741_824
                redeems.append((u, what, fresh.count))
                return VoucherRedeemResult(credited: Int64(fresh.count), spent: [], topUpBytes: topUps[u])
            }
            guard !fresh.isEmpty else { throw PaymentsComError(status: 409, code: "voucher-spent", spent: spent) }
            nullifiers.formUnion(fresh)
            let plan = PaidPlan(rawValue: what)!
            let end = Self.planEnd(config, current: rec, plan: plan, n: Int64(fresh.count), now: now)
            plans[u] = AccountPlanState(tier: plan == .pro ? "hobby" : "maker", paidUntil: end)
            redeems.append((u, what, fresh.count))
            return VoucherRedeemResult(credited: Int64(fresh.count), spent: spent, paidUntil: end)
        }
    }

    public func plan(username: String) async throws -> AccountPlanState {
        try failIfAsked()
        let now = self.now()
        return locked {
            let u = username.lowercased()
            let c = current(u, now: now)
            return c.plan == nil ? .free : c
        }
    }

    public func allowance(username: String) async throws -> AccountAllowance {
        try failIfAsked()
        let now = self.now()
        return locked {
            let u = username.lowercased()
            let c = current(u, now: now)
            let gb: Int64 = 1_073_741_824
            let included = (c.plan.map { config.plan($0).includedGb } ?? 25) * gb
            let quota = included + (c.plan == nil ? 0 : topUps[u] ?? 0)
            let used = usedBytes[u] ?? 0
            return AccountAllowance(tier: c.tier, usedBytes: used, quotaBytes: quota, remainingBytes: max(0, quota - used))
        }
    }
}
#endif
