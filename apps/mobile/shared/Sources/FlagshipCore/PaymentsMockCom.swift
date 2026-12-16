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
        keyConfigHex: "07647a0c135f1f9c6563107a32986e274b022dd629ca709a41c27235405ab298755e5c1ce28539b5c3744eea77d680b2ff82b9feca3301021cbfb982e702916a2980ea75b6218c7e7e673b7726599de536e391c9d995af7c281a0d51be4fa01945e69e5db48194642e0f183e9b09cfada0a8e705b8c597357828ab5562a797c6438354096851a7781acbbd06081fda17a6ca75941408f5a91cdc1252649952c996a48466063c7095ada16a1d019d507947ed85ae24084f5ccb128af338702b43af1b1da991424e219cfc2c1f447c71182b0cbca946426c55bb6a6e3f6883d2892f3e7ba2f0dc3a5b8486551bc248e84be8a4b2851517b6b78e61957b5b2c183af2cf05d3518bb750d1318aced674deb42821075bae69a69bf496fe8b66d898cdc10a78af5650352b162451cdb276ab3ed8203c80b52ed43082a154256ba0e54bc1721b19d652298ab40b10c0ac791bbac0396c2b77823a686a54cc183186c46681556e77c2fcb530caa289a6e03b34477ef29216eb40125689c1187bb0ad8c41cbab5bb7bb6515b321088298d162161c657ecf56426bfc9919d90db923b9b12a698e3c0d36ba35a4b873a42bb83834698c7081e37a056c9c7f00026d312a98431994dafa11150b7f92b79e528501632a368877aabdb848f879a9e46043cf113e17d0ae98cb634e785503f7655d017752d81efd756b705509f6295d641787bbc5090cc04d8b54721109a5d2ea5ffdb41463b08c571a0f40607f577a6cff58806fa58f6164c2be982d4a7c2517fb3df19b491219a63bcb0ad0599bfd19431847c11cfa9e866237a718378111222368017bd651323b1fd6f86166eac977a55123b6361a86ae18f52576b599455460664a4913b694647924c0e86b71f65b3170a3cc3a04be30849573042f4b3cd81c8b7e6a7aaf05c3726244cd152d60183dbf9676df3400057160aeb79a3c3cb0a36aa456716167120700a8449e3410ff0a77d30653d587322cfb2ffd03cd652a8038933626b831aaf5b0e80615781badd50abcefbc308f738f1c0422e84a5ab9b96b3d4c567e69ca17b15fb3aa2dddf3a4a60975db7468b380a06b0573915b87ec51782c87055c019a6c754df86b775628275f4647a24a8845905f04906bdf8490c1899ad62cba839c2f2767beefdc24d41c83f0b7a004b1449aaa184ceacb17903aab8b9881aa196855c2ef161644f0477e4b69725c2b2b40288606c7d8b68793a13b10c9277e2b2d4426c03d4748b95c5386b90ec538b945193f864742d35916f60563a8f518e7c09655da4208e4494c18640a669ae9da7c9c08acc304cfc57350d8b85019c0582893897720727a6c338706ba45c26678a7170865a8ea84b50b036e537055e6c3807a38986c034a15d97a1448706c81cb437654fd8971db15819ff86172011ee6058fbc634b82486cbc54c2816581a2817732e420d6322cd275660865662e68c24c1bcde813c34547b4fa70651d92834f85937c3209b766bb2527b5b517b838e6534441c7f2a825d4a68c9312039956c8d87c688fd4453077cd425493310612e4b9a260274e46a18f5afaaa18b72cd5f4504dc4bc8e2406fc50037b6519f271679171431f053983d1831c3064a8a1510789a65e5364e51844030ae7e0f748d435a0f66493620dfa6961b2ad71953609484215a98e41176b825912cff912152b4436f63921b17bc0b9ad6208ca08ed71000400010001",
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
