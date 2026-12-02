import Foundation
import FlagshipAPI

/// Pro and Pro Max (`.com` tiers hobby and maker).
public enum PaidPlan: String, CaseIterable, Sendable, Codable {
    case pro
    case proMax = "pro-max"

    /// The plan of a `.com` tier, nil for free.
    public static func ofTier(_ tier: String) -> PaidPlan? { tier == "hobby" ? .pro : tier == "maker" ? .proMax : nil }
}

/// Every payment number, as `.com` serves them at `GET /api/payments/config`. Swift twin of
/// packages/protocol/src/paymentsConfig.ts; the defaults are pinned by test-vectors/vouchers/ `defaultConfig`.
public struct PaymentsConfig: Equatable, Sendable, Codable {
    public struct Plan: Equatable, Sendable, Codable { public var unitsPerMonth: Int64; public var includedGb: Int64 }
    public struct Overage: Equatable, Sendable, Codable {
        public var blockUnits: Int64; public var blockGb: Int64; public var defaultCapUnits: Int64; public var maxCapUnits: Int64; public var buyBelowGb: Int64
    }
    public struct Trickle: Equatable, Sendable, Codable { public var lowWaterDays: Int64; public var highWaterDays: Int64 }
    /// The Business plan for orgs (docs/plans-and-backup-offer.md §3): seats paid from the org's own wallet.
    public struct Business: Equatable, Sendable, Codable {
        public var unitsPerSeatMonth: Int64
        public var minSeats: Int64
        public var maxSeats: Int64
        public var egressGbPerSeat: Int64
        public var trialSeats: Int64
        public var trialDays: Int64
        public var batchMinUnits: Int64
        public var batchMaxUnits: Int64
    }

    public var unitUsd: Int64
    public var monthDays: Int64
    public var pro: Plan
    public var proMax: Plan
    public var overage: Overage
    public var graceHours: Int64
    public var maxAheadDays: Int64
    public var trickle: Trickle
    public var activationDelayMaxHours: Int64
    public var packs: [Int64]
    public var maxPerRequest: Int64
    public var business: Business

    public static let defaults = PaymentsConfig(
        unitUsd: 1, monthDays: 30,
        pro: Plan(unitsPerMonth: 10, includedGb: 250), proMax: Plan(unitsPerMonth: 20, includedGb: 500),
        overage: Overage(blockUnits: 5, blockGb: 100, defaultCapUnits: 10, maxCapUnits: 100, buyBelowGb: 10),
        graceHours: 72, maxAheadDays: 35, trickle: Trickle(lowWaterDays: 3, highWaterDays: 10),
        activationDelayMaxHours: 24, packs: [10, 30, 120], maxPerRequest: 30,
        business: Business(unitsPerSeatMonth: 6, minSeats: 3, maxSeats: 10_000, egressGbPerSeat: 100, trialSeats: 10, trialDays: 30,
                           batchMinUnits: 100, batchMaxUnits: 5000))

    public func plan(_ p: PaidPlan) -> Plan { p == .pro ? pro : proMax }

    static let dayMs: Int64 = 86_400_000

    /// How long one voucher keeps `plan` running (Pro 3 days, Pro Max 36 hours by default).
    public func unitMs(_ p: PaidPlan) -> Int64 { (monthDays * Self.dayMs) / plan(p).unitsPerMonth }

    /// How long one voucher keeps an org of `seats` paid seats on Business (3 seats: 40 hours).
    public func orgSeatUnitMs(_ seats: Int64) -> Int64 { (monthDays * Self.dayMs) / (orgBilledSeats(seats) * business.unitsPerSeatMonth) }

    /// Business never bills fewer seats than this, whatever the config says (owner, 2026-12-01).
    public static let businessMinSeatsFloor: Int64 = 3

    /// The seats an org is billed for: never fewer than the minimum.
    public func orgBilledSeats(_ seats: Int64) -> Int64 { max(seats, business.minSeats, Self.businessMinSeatsFloor) }

    /// Vouchers a month of Business costs for `seats` seats.
    public func orgMonthlyUnits(_ seats: Int64) -> Int64 { orgBilledSeats(seats) * business.unitsPerSeatMonth }

    /// A seat count an org may pay for: a whole number from `minSeats` to `maxSeats`.
    public func isOrgSeatCount(_ seats: Int64) -> Bool { seats >= business.minSeats && seats <= business.maxSeats }

    /// The served config; any missing or invalid field keeps the default (the server already merged its overrides).
    public static func parse(_ v: JSONValue?) -> PaymentsConfig {
        let d = defaults
        guard let o = v?.object else { return d }
        func num(_ x: JSONValue?, _ fallback: Int64) -> Int64 { x?.safeInt.flatMap { $0 > 0 ? $0 : nil } ?? fallback }
        func plan(_ x: JSONValue?, _ f: Plan) -> Plan { Plan(unitsPerMonth: num(x?["unitsPerMonth"], f.unitsPerMonth), includedGb: num(x?["includedGb"], f.includedGb)) }
        let ov = o["overage"], tr = o["trickle"], bz = o["business"], db = d.business
        let packs = o["packs"]?.array?.compactMap { $0.safeInt }.filter { $0 > 0 }
        var c = PaymentsConfig(
            unitUsd: num(o["unitUsd"], d.unitUsd), monthDays: num(o["monthDays"], d.monthDays),
            pro: plan(o["plans"]?["pro"], d.pro), proMax: plan(o["plans"]?["pro-max"], d.proMax),
            overage: Overage(blockUnits: num(ov?["blockUnits"], d.overage.blockUnits), blockGb: num(ov?["blockGb"], d.overage.blockGb),
                             defaultCapUnits: num(ov?["defaultCapUnits"], d.overage.defaultCapUnits),
                             maxCapUnits: num(ov?["maxCapUnits"], d.overage.maxCapUnits), buyBelowGb: num(ov?["buyBelowGb"], d.overage.buyBelowGb)),
            graceHours: num(o["graceHours"], d.graceHours), maxAheadDays: num(o["maxAheadDays"], d.maxAheadDays),
            trickle: Trickle(lowWaterDays: num(tr?["lowWaterDays"], d.trickle.lowWaterDays), highWaterDays: num(tr?["highWaterDays"], d.trickle.highWaterDays)),
            activationDelayMaxHours: num(o["activationDelayMaxHours"], d.activationDelayMaxHours),
            packs: (packs?.isEmpty == false ? packs! : d.packs).sorted(), maxPerRequest: num(o["maxPerRequest"], d.maxPerRequest),
            business: Business(unitsPerSeatMonth: num(bz?["unitsPerSeatMonth"], db.unitsPerSeatMonth), minSeats: max(Self.businessMinSeatsFloor, num(bz?["minSeats"], db.minSeats)),
                               maxSeats: num(bz?["maxSeats"], db.maxSeats), egressGbPerSeat: num(bz?["egressGbPerSeat"], db.egressGbPerSeat),
                               trialSeats: num(bz?["trialSeats"], db.trialSeats), trialDays: num(bz?["trialDays"], db.trialDays),
                               batchMinUnits: num(bz?["batchMinUnits"], db.batchMinUnits), batchMaxUnits: num(bz?["batchMaxUnits"], db.batchMaxUnits)))
        if c.business.maxSeats < c.business.minSeats || c.business.batchMaxUnits < c.business.batchMinUnits { c.business = db }
        if c.trickle.highWaterDays <= c.trickle.lowWaterDays { c.trickle = d.trickle }
        return c
    }
}

/// One voucher signing key as `.com` publishes it.
public struct PublishedVoucherKey: Equatable, Sendable, Codable {
    public var key: VoucherPublicKey
    public var issueUntil: Int64
    public var acceptUntil: Int64
    public var issuing: Bool
}

/// Which rails sell vouchers on this `.com` (`rails` in `GET /api/payments/config`); absent means none.
public struct PaymentRails: Equatable, Sendable {
    public var stripe: Bool
    public var apple: Bool
    public var google: Bool
    public init(stripe: Bool = false, apple: Bool = false, google: Bool = false) { self.stripe = stripe; self.apple = apple; self.google = google }
    public static let off = PaymentRails()
}

/// One voucher pack as the stores sell it: `units` $1 vouchers under one product id.
public struct VoucherProduct: Equatable, Sendable {
    public var units: Int64
    public var productId: String
    public init(units: Int64, productId: String) { self.units = units; self.productId = productId }
}

/// Store product ids (`voucherPackProductId` / `voucherPackUnits` in the TS port): the same on both stores.
public enum VoucherProducts {
    public static let prefix = "com.flagshipserver.app.vouchers."

    public static func productId(units: Int64) -> String { "\(prefix)\(units)" }

    /// The pack size a product id sells, nil when it isn't one of ours.
    public static func units(productId: String) -> Int64? {
        guard productId.hasPrefix(prefix) else { return nil }
        let rest = productId.dropFirst(prefix.count)
        guard !rest.isEmpty, rest.count <= 6, rest.allSatisfy({ $0.isASCII && $0.isNumber }), rest.first != "0", let n = Int64(rest), n > 0 else { return nil }
        return n
    }
}

/// `GET /api/payments/config`: the numbers, the keys still accepted (each checked: its id must match its numbers),
/// whether this `.com` gives free test vouchers (the gym only), and the private relays spends go through (`ohttp`).
public struct PaymentsInfo: Equatable, Sendable {
    public var config: PaymentsConfig
    public var keys: [PublishedVoucherKey]
    public var testIssue: Bool
    public var rails: PaymentRails
    /// One per pack (served, else derived from `config.packs`).
    public var products: [VoucherProduct]
    public var ohttp: OhttpPublicConfig
    /// Flagship Vault's numbers (`config.vault`), and its included-space keys while `.com` has the vault open (nil: off).
    public var vault: VaultNumbers = .defaults
    public var vaultIncludedKeys: [VoucherPublicKey]?
    public var vaultOpen: Bool { vaultIncludedKeys != nil }
    public init(config: PaymentsConfig, keys: [PublishedVoucherKey], testIssue: Bool, rails: PaymentRails = .off, products: [VoucherProduct]? = nil,
                ohttp: OhttpPublicConfig = .empty, vault: VaultNumbers = .defaults, vaultIncludedKeys: [VoucherPublicKey]? = nil) {
        self.config = config; self.keys = keys; self.testIssue = testIssue; self.rails = rails; self.ohttp = ohttp
        self.vault = vault; self.vaultIncludedKeys = vaultIncludedKeys
        self.products = products ?? config.packs.map { VoucherProduct(units: $0, productId: VoucherProducts.productId(units: $0)) }
    }

    /// `controlApex` drops relays on our own or Cloudflare's names (`isForbiddenRelayHost`).
    public static func parse(_ v: JSONValue?, controlApex: String = Endpoints.controlHost) -> PaymentsInfo {
        let keys: [PublishedVoucherKey] = (v?["keys"]?.array ?? []).compactMap { k in
            guard let id = k["keyId"]?.string, let n = k["nHex"]?.string, let e = k["eHex"]?.string else { return nil }
            let key = VoucherPublicKey(keyId: id, nHex: n, eHex: e)
            guard Vouchers.isUsableKey(key) else { return nil }
            return PublishedVoucherKey(key: key, issueUntil: k["issueUntil"]?.time ?? 0, acceptUntil: k["acceptUntil"]?.time ?? 0,
                                       issuing: k["issuing"] == .bool(true))
        }
        let r = v?["rails"]
        let rails = PaymentRails(stripe: r?["stripe"] == .bool(true), apple: r?["apple"] == .bool(true), google: r?["google"] == .bool(true))
        let served: [VoucherProduct]? = v?["products"]?.array.map { list in
            list.compactMap { p in
                guard let units = p["units"]?.safeInt, units > 0, let id = p["productId"]?.string, VoucherProducts.units(productId: id) == units else { return nil }
                return VoucherProduct(units: units, productId: id)
            }
        }
        // `.com` names the vault's included-space keys only while Flagship Vault is open (vaultRoutes.ts).
        let vaultKeys: [VoucherPublicKey]? = v?["vault"]?["includedKeys"]?.array.map { list in
            list.compactMap { k in
                guard let id = k["keyId"]?.string, let n = k["nHex"]?.string, let e = k["eHex"]?.string else { return nil }
                let key = VoucherPublicKey(keyId: id, nHex: n, eHex: e)
                return Vouchers.isUsableKey(key) ? key : nil
            }
        }
        return PaymentsInfo(config: PaymentsConfig.parse(v?["config"]), keys: keys, testIssue: v?["testIssue"] == .bool(true), rails: rails,
                            products: served?.isEmpty == false ? served : nil,
                            ohttp: OhttpPrivacy.parseConfig(v?["ohttp"], controlApex: controlApex),
                            vault: VaultNumbers.parse(v?["config"]?["vault"]), vaultIncludedKeys: vaultKeys)
    }

    /// The key new vouchers are made under.
    public var issuingKey: VoucherPublicKey? { keys.first(where: { $0.issuing })?.key }
    public func key(_ id: String) -> VoucherPublicKey? { keys.first(where: { $0.key.keyId == id })?.key }
    /// The pack size of one of our product ids (served list first).
    public func units(productId: String) -> Int64? { products.first(where: { $0.productId == productId })?.units ?? VoucherProducts.units(productId: productId) }
}

/// Flagship Vault space (packages/protocol/src/paymentsConfig.ts `vault`): 50 GB blocks, included with a plan or bought.
public struct VaultNumbers: Equatable, Sendable {
    public var blockGb: Int64 = 50
    public var blockUnits: Int64 = 1
    public var tbBlocks: Int64 = 20
    public var tbBlockUnits: Int64 = 12
    public var includedPro: Int64 = 1
    public var includedProMax: Int64 = 4
    public var maxBlocks: Int64 = 2000
    public var readOnlyDays: Int64 = 30
    public var deleteAfterDays: Int64 = 60
    public static let defaults = VaultNumbers()

    /// Units a month for `blocks` blocks: every full TB at the TB price, the rest per block, capped at the TB price.
    public func unitsPerMonth(_ blocks: Int64) -> Int64 {
        guard blocks > 0 else { return 0 }
        return (blocks / tbBlocks) * tbBlockUnits + min((blocks % tbBlocks) * blockUnits, tbBlockUnits)
    }

    public func included(_ plan: PaidPlan?) -> Int64 {
        switch plan {
        case .pro?: return includedPro
        case .proMax?: return includedProMax
        case nil: return 0
        }
    }

    /// A served block, trusted only for well-formed numbers (anything else keeps the default).
    public static func parse(_ v: JSONValue?) -> VaultNumbers {
        let d = VaultNumbers.defaults
        func n(_ x: JSONValue?, _ def: Int64, min lo: Int64 = 1, max hi: Int64) -> Int64 {
            guard let i = x?.safeInt, i >= lo, i <= hi else { return def }
            return i
        }
        var out = VaultNumbers(
            blockGb: n(v?["blockGb"], d.blockGb, max: 10_000), blockUnits: n(v?["blockUnits"], d.blockUnits, max: 1000),
            tbBlocks: n(v?["tbBlocks"], d.tbBlocks, max: 10_000), tbBlockUnits: n(v?["tbBlockUnits"], d.tbBlockUnits, max: 100_000),
            includedPro: n(v?["includedBlocks"]?["pro"], d.includedPro, min: 0, max: 10_000),
            includedProMax: n(v?["includedBlocks"]?["pro-max"], d.includedProMax, min: 0, max: 10_000),
            maxBlocks: n(v?["maxBlocks"], d.maxBlocks, max: 1_000_000), readOnlyDays: n(v?["readOnlyDays"], d.readOnlyDays, max: 365),
            deleteAfterDays: n(v?["deleteAfterDays"], d.deleteAfterDays, max: 3650))
        if out.deleteAfterDays < out.readOnlyDays { out = d }
        return out
    }
}
