import Foundation
import Security

/// The phone's side of payments (docs/payments-privacy-and-rails.md "As built"): it holds the account's vouchers,
/// syncs them sealed with the account's other devices (like the call hours: compare-and-set, merge on a conflict),
/// and spends them a voucher at a time ahead of need (the trickle) and in overage blocks within the owner's cap.
///
/// Only an admin device with the account key at hand spends; every other device reads the plan. Spending sends the
/// vouchers alone: no device key, read token or cookie goes with them, so `.com` can't tie a spend to a device, and
/// the nullifier it keeps names no account. Background work never prompts: without the key it simply waits.
@MainActor
public final class VoucherWalletEngine {
    public struct Context {
        public var username: String
        public var isAdmin: Bool
        /// The UMK seed if this session holds it (never prompts).
        public var umk: () -> [UInt8]?
        public var device: VoiciDeviceSigner?
        public init(username: String, isAdmin: Bool, umk: @escaping () -> [UInt8]?, device: VoiciDeviceSigner?) {
            self.username = username; self.isAdmin = isAdmin; self.umk = umk; self.device = device
        }
    }

    public let client: any PaymentsComClient
    public var context: Context
    public private(set) var info: PaymentsInfo?
    public private(set) var wallet: VoucherWallet?
    public private(set) var planState: AccountPlanState = .free
    public private(set) var allowance: AccountAllowance?
    /// The account's signed rights as this device verified them (nil where the client reads none: the stand-ins).
    public private(set) var rights: FeatureRightsHolder.Loaded?
    /// The public rights policy for the plan cards (unsigned, display only).
    public private(set) var rightsPolicy: RightsPolicyServed?
    /// False while the plan can't be checked: nothing is spent on a guess, and the screens never show Free for it.
    public private(set) var planKnown = false
    /// The last refusal or failure code, for the screen to explain.
    public private(set) var lastError: String?
    private var version: Int64 = 0
    private let defaults: UserDefaults
    public var now: () -> Int64 = { Int64(Date().timeIntervalSince1970 * 1000) }
    public var random: () -> Double = VoucherWalletEngine.secureRandom

    public init(client: any PaymentsComClient, context: Context, defaults: UserDefaults = .standard) {
        self.client = client
        self.context = context
        self.defaults = defaults
    }

    /// A uniform number in [0, 1) from the system's secure random source.
    nonisolated public static func secureRandom() -> Double {
        var x: UInt64 = 0
        if SecRandomCopyBytes(kSecRandomDefault, 8, &x) != errSecSuccess { x = UInt64.random(in: 0...UInt64.max) }
        return Double(x >> 11) / Double(1 << 53)
    }

    public var config: PaymentsConfig { info?.config ?? .defaults }
    public var balance: Int { wallet?.balance ?? 0 }
    public var canSpend: Bool { context.isAdmin && context.umk() != nil && context.device != nil }

    private var u: String { context.username.lowercased() }
    private var localKey: String { "flagship.payments.wallet.\(u)" }
    private var nextKey: String { "flagship.payments.nextSpendAt.\(u)" }
    private var relayFailuresKey: String { "flagship.payments.relayFailures.\(u)" }
    private var relayRetryKey: String { "flagship.payments.relayRetryAt.\(u)" }
    private var relayReasonKey: String { "flagship.payments.relayReason.\(u)" }
    private var lastDirectKey: String { "flagship.payments.lastDirect.\(u)" }
    private var unsyncedKey: String { "flagship.payments.unsynced.\(u)" }
    private var agreedKey: String { "flagship.payments.agreed.\(u)" }
    private var priceChangeKey: String { "flagship.payments.priceChange.\(u)" }
    private func opKey(_ scope: String) -> String { "flagship.payments.op.\(scope)" }
    /// The voucher keys `.com` served last (public data), so a voucher link is checked with no network call.
    static let knownKeysKey = "flagship.payments.voucherKeys"

    var nextSpendAt: Int64 {
        get { Int64(defaults.double(forKey: nextKey)) }
        set { defaults.set(Double(newValue), forKey: nextKey) }
    }

    /// Spends skipped in a row because every relay failed and the spend couldn't go directly; reset by a relay success.
    public internal(set) var relayFailures: Int {
        get { defaults.integer(forKey: relayFailuresKey) }
        set { defaults.set(newValue, forKey: relayFailuresKey) }
    }
    /// The tick doesn't try the relay again before this (`relayRetryAfterMs`).
    public internal(set) var relayRetryAt: Int64 {
        get { Int64(defaults.double(forKey: relayRetryKey)) }
        set { defaults.set(Double(newValue), forKey: relayRetryKey) }
    }
    /// Why the relay failed last (for a direct spend while it rests).
    var relayReason: String? {
        get { defaults.string(forKey: relayReasonKey) }
        set { defaults.set(newValue, forKey: relayReasonKey) }
    }
    /// The last spend went directly because the relay failed (not `unconfigured`); cleared by a relay success.
    public internal(set) var lastDirectReason: String? {
        get { defaults.string(forKey: lastDirectKey) }
        set { defaults.set(newValue, forKey: lastDirectKey) }
    }

    /// The Plan screen's privacy line, in the order the screens agree on.
    public var spendPrivacy: SpendPrivacy {
        let relays = info?.ohttp.relays ?? []
        if relayFailures > 0, !relays.isEmpty { return .relayWaiting }
        if lastDirectReason != nil { return .wentDirect }
        guard let first = relays.first else { return .noRelay }
        return first.interim ? .interimRelay : .thirdPartyRelay(operator: first.operator)
    }

    // MARK: reading

    /// The numbers, the plan, this month's egress, and the wallet (this device's copy merged with the synced one).
    public func refresh() async {
        guard !u.isEmpty else { return }
        lastError = nil
        do {
            let fresh = try await client.paymentsInfo()
            info = fresh
            rememberKeys(fresh.keys.map(\.key))
            rightsPolicy = await client.rightsPolicy()
            if let loaded = await client.accountRights(username: u) {
                rights = loaded
                if case .known(let d, _) = loaded.status(now: now()) {
                    planState = AccountPlanState(rights: d)
                    planKnown = true
                } else {
                    planKnown = false
                }
            } else {
                planState = try await client.plan(username: u)
                planKnown = true
            }
            allowance = try? await client.allowance(username: u)
        } catch let e as PaymentsComError {
            lastError = e.code
        } catch {
            lastError = "network"
        }
        await loadWallet()
        // Vouchers a link added while offline were kept only here: send them now.
        if defaults.bool(forKey: unsyncedKey), let w = wallet, canSpend, await save(w) { defaults.removeObject(forKey: unsyncedKey) }
    }

    private func loadWallet() async {
        guard let umk = context.umk() else { return }
        let key = VoucherWalletSync.deriveKey(umk: umk)
        var mine = localCopy(key: key)
        if let blob = try? await client.wallet(username: u) {
            version = VoucherWalletSync.version(blob)
            if let remote = VoucherWalletSync.open(key: key, blob: blob) {
                mine = mine.map { VoucherWalletSync.merge(local: $0, remote: remote) } ?? remote
            }
        }
        let w = mine ?? .empty(overageCapUnits: config.overage.defaultCapUnits)
        wallet = w
        storeLocal(w, key: key)
    }

    private func localCopy(key: [UInt8]) -> VoucherWallet? {
        guard let text = defaults.string(forKey: localKey), let blob = JSONValue.parse(text) else { return nil }
        return VoucherWalletSync.open(key: key, blob: blob)
    }

    private func storeLocal(_ w: VoucherWallet, key: [UInt8]) {
        guard let sealed = try? VoucherWalletSync.seal(key: key, version: max(1, version), wallet: w),
              let text = try? CanonicalJson.canonicalJson(sealed) else { return }
        defaults.set(text, forKey: localKey)
    }

    /// Forget this device's copy (sign-out, wipe).
    public func forgetLocal() {
        for k in [localKey, nextKey, relayFailuresKey, relayRetryKey, relayReasonKey, lastDirectKey, unsyncedKey, agreedKey, priceChangeKey] { defaults.removeObject(forKey: k) }
        wallet = nil
    }

    // MARK: writing

    /// Seal and put the wallet with compare-and-set; on a conflict merge the stored one in and try again.
    @discardableResult
    public func save(_ w: VoucherWallet) async -> Bool {
        guard let umk = context.umk(), let device = context.device else { return false }
        let key = VoucherWalletSync.deriveKey(umk: umk)
        var mine = w
        wallet = mine
        storeLocal(mine, key: key)
        for _ in 0..<4 {
            do {
                let sealed = try VoucherWalletSync.seal(key: key, version: version + 1, wallet: mine)
                try await client.putWallet(username: u, sealed: sealed, device: device)
                version += 1
                wallet = mine
                storeLocal(mine, key: key)
                return true
            } catch let e as PaymentsComError where e.code == "version-conflict" {
                version = VoucherWalletSync.version(e.stored)
                if let remote = VoucherWalletSync.open(key: key, blob: e.stored) { mine = VoucherWalletSync.merge(local: mine, remote: remote) }
            } catch let e as PaymentsComError {
                lastError = e.code
                return false
            } catch {
                lastError = "network"
                return false
            }
        }
        return false
    }

    /// Change the owner's settings (plan, auto-pay, overage cap, delayed start), synced at once.
    @discardableResult
    public func updateSettings(_ change: (inout VoucherWalletSettings) -> Void) async -> Bool {
        guard var w = wallet, canSpend else { return false }
        var s = w.settings
        change(&s)
        s.updatedAt = max(now(), w.settings.updatedAt + 1)
        w.settings = s
        return await save(w)
    }

    /// Choose a plan (nil: Free, nothing more is spent). With `delayStart` the first spend waits a random time up to
    /// `activationDelayMaxHours`; otherwise the next tick spends at once.
    @discardableResult
    public func choosePlan(_ plan: PaidPlan?, delayStart: Bool) async -> Bool {
        let t = now()
        let delayMs = Int64((random() * Double(config.activationDelayMaxHours * 3_600_000)).rounded(.down))
        let ok = await updateSettings { s in
            s.plan = plan
            s.delayStart = delayStart
            s.startAt = plan != nil && delayStart ? t + delayMs : 0
        }
        if ok { nextSpendAt = 0; await tick(interactive: true) }
        return ok
    }

    // MARK: spending

    /// One round of automatic spending: the trickle for the chosen plan, then an overage block if one is due.
    /// `interactive`: the owner just chose a plan and waits, so the plan spend may always go directly if the relay fails.
    public func tick(interactive: Bool = false) async {
        guard canSpend, info != nil, planKnown, let w0 = wallet, w0.settings.autoPay else { return }
        let cfg = config
        let t = now()
        // A spend sent before and never answered (a lost reply, a restart) goes again first under its op: `.com`
        // answers with the stored reply if it went through, so nothing is paid twice.
        for what in [w0.settings.plan?.rawValue, "overage"].compactMap({ $0 }) {
            if let vs = unansweredSpend("account:\(u):\(what)") { await send(what, vs, kind: interactive ? .interactive : .trickle, retry: false) }
        }
        guard let w = wallet else { return }
        if let plan = w.settings.plan {
            let ahead = VoucherSpending.planAheadMs(cfg, plan: plan, paid: .init(plan: planState.plan, paidUntil: planState.paidUntil), now: t)
            let step = VoucherSpending.trickleStep(.init(
                now: t, enabled: true, balance: Int64(w.balance), aheadMs: ahead, startAt: w.settings.startAt, nextSpendAt: nextSpendAt,
                unitMs: cfg.unitMs(plan), lowWaterMs: cfg.trickle.lowWaterDays * 86_400_000, highWaterMs: cfg.trickle.highWaterDays * 86_400_000,
                maxPerRequest: cfg.maxPerRequest), rand: random())
            nextSpendAt = step.nextSpendAt
            // A raise the served numbers already show waits for the owner, as one `.com` refused would.
            if step.spend > 0, cfg.unitMs(plan) < agreedUnitMs(plan), pendingPriceChange == nil {
                pendingPriceChange = PriceChange(what: plan.rawValue, unitMs: cfg.unitMs(plan), blockGb: nil, blockUnits: nil)
            }
            if step.spend > 0, pendingPriceChange?.what != plan.rawValue {
                await spend(plan.rawValue, Int(step.spend), kind: interactive ? .interactive : .trickle, retry: true)
            }
        }
        if let a = allowance, planState.plan != nil, let w2 = wallet {
            let period = VoucherSpending.overagePeriod(t)
            let spentUnits = w2.overage.period == period ? w2.overage.units : 0
            let due = VoucherSpending.overageStep(.init(
                paid: true, remainingBytes: a.remainingBytes, buyBelowBytes: cfg.overage.buyBelowGb * 1_073_741_824,
                capUnits: w2.settings.overageCapUnits, spentUnits: spentUnits, blockUnits: cfg.overage.blockUnits, balance: Int64(w2.balance)))
            let agreed = agreedOverage()
            if due, cfg.overage.blockGb < agreed.blockGb || cfg.overage.blockUnits > agreed.blockUnits, pendingPriceChange == nil {
                pendingPriceChange = PriceChange(what: "overage", unitMs: nil, blockGb: cfg.overage.blockGb, blockUnits: cfg.overage.blockUnits)
            }
            if due, pendingPriceChange?.what != "overage" { await spend("overage", Int(cfg.overage.blockUnits), kind: .overage, retry: true) }
        }
    }

    /// The relays and the fallback rule for one spend (docs/outbound-proxy.md "Failure handling"): after a relay failure
    /// the tick rests the relay until `relayRetryAt`; the owner's own choice tries it again at once.
    /// Nil while the relay rests and this spend may not go directly: it waits, untried.
    private func route(_ kind: PrivateSpendKind) -> SpendRoute? {
        let lapse = OhttpPrivacy.planLapseInMs(paidUntil: planState.paidUntil, graceMs: config.graceHours * 3_600_000, now: now())
        let resting = kind != .interactive && now() < relayRetryAt && relayFailures > 0
        if resting, !OhttpPrivacy.spendMayGoDirect(kind, lapseInMs: lapse) { return nil }
        return SpendRoute(config: info?.ohttp ?? .empty, skipRelaysReason: resting ? (relayReason ?? "relay-unreachable") : nil) { _ in
            OhttpPrivacy.spendMayGoDirect(kind, lapseInMs: lapse)
        }
    }

    private func noteRelay(_ path: PrivatePath?) {
        switch path {
        case .relay?:
            relayFailures = 0; relayRetryAt = 0; relayReason = nil; lastDirectReason = nil
        case .direct(let reason)?:
            if reason != "unconfigured" { lastDirectReason = reason }
        case nil:
            break
        }
    }

    private func spend(_ what: String, _ n: Int, kind: PrivateSpendKind, retry: Bool) async {
        guard let w = wallet else { return }
        let vs = VoucherWalletSync.take(w, n)
        guard vs.count == n || (what != "overage" && !vs.isEmpty) else { return }
        await send(what, vs, kind: kind, retry: retry)
    }

    /// One spend of exactly `vs`, under the op kept for them (`.com`'s stored reply answers a retry), with the agreed
    /// quote and its cap and, for a conversion of the running plan, a read token.
    private func send(_ what: String, _ vs: [Voucher], kind: PrivateSpendKind, retry: Bool) async {
        guard var w = wallet, let route = route(kind) else { return }
        let scope = "account:\(u):\(what)"
        let op = spendOp(scope, vs)
        var quote: JSONValue?
        var auth: String?
        if what == "overage" {
            let a = agreedOverage()
            quote = ["blockGb": .number(Double(a.blockGb)), "blockUnits": .number(Double(a.blockUnits))]
        } else if let plan = PaidPlan(rawValue: what) {
            // The cap: never more plan time than these vouchers buy now, plus a day of clock slack.
            let cap = Self.planEndAfterSpend(config, current: planState, plan: plan, n: Int64(vs.count), now: now()) + 86_400_000
            quote = ["unitMs": .number(Double(agreedUnitMs(plan))), "maxPaidUntil": .number(Double(cap))]
            if let cur = planState.plan, cur != plan, planState.paidUntil > now() { auth = await conversionToken?(u) }
        }
        do {
            let r = try await client.redeem(username: u, for: what, vouchers: vs, route: route, options: RedeemOptions(op: op, quote: quote, auth: auth))
            clearSpendOp(scope)
            noteRelay(r.path)
            w = VoucherWalletSync.markSpent(w, vs.map(Vouchers.nullifier))
            if what == "overage" {
                let period = VoucherSpending.overagePeriod(now())
                let before = w.overage.period == period ? w.overage.units : 0
                w.overage = .init(period: period, units: before + Int64(vs.count))
            }
            if let end = r.paidUntil, let plan = PaidPlan(rawValue: what) {
                planState = AccountPlanState(tier: plan == .pro ? "hobby" : "maker", paidUntil: end)
            }
            await save(w)
            if what == "overage" { allowance = try? await client.allowance(username: u) }
        } catch let e as RelayUnavailableError {
            // Not an error to the owner: the spend waits and tries again; the plan's grace covers the wait. Nothing
            // left the phone, so there is no reply to lose: the op goes too.
            clearSpendOp(scope)
            relayFailures += 1
            relayReason = e.reason
            relayRetryAt = now() + OhttpPrivacy.relayRetryAfterMs(relayFailures)
        } catch let e as PaymentsComError {
            noteRelay(e.path)
            // `.com` answered (a busy spend goes again under the same op).
            if e.status != 0, e.code != "spend-busy", e.code != "rate-limited" { clearSpendOp(scope) }
            switch e.code {
            case "voucher-spent":
                await save(VoucherWalletSync.markSpent(w, e.spent))
                if retry { await spend(what, vs.count, kind: kind, retry: false) }
            case "bad-voucher":
                if let nf = e.nullifier { await save(VoucherWalletSync.markSpent(w, [nf])) }
            case "plan-paid-ahead", "over-spending-cap", "op-mismatch", "spend-busy":
                break
            case "quote-changed":
                pendingPriceChange = PriceChange(what: what, unitMs: e.unitMs, blockGb: e.blockGb, blockUnits: e.blockUnits)
            default:
                lastError = e.code
            }
        } catch {
            // A lost reply: the op stays, and the same vouchers go again under it.
            lastError = "network"
        }
    }

    // MARK: retry-safe spends and the agreed price

    /// The op for a spend of exactly these vouchers in `scope`: the one kept for an unanswered spend of the same
    /// vouchers (also across a restart), else a new one, kept until `.com` answers.
    func spendOp(_ scope: String, _ vs: [Voucher]) -> String {
        let nullifiers = vs.map(Vouchers.nullifier).sorted().joined(separator: ",")
        if let held = defaults.string(forKey: opKey(scope)), let bar = held.firstIndex(of: "|"),
           String(held[held.index(after: bar)...]) == nullifiers { return String(held[..<bar]) }
        let op = RedeemOptions.newOp()
        defaults.set("\(op)|\(nullifiers)", forKey: opKey(scope))
        return op
    }

    func clearSpendOp(_ scope: String) { defaults.removeObject(forKey: opKey(scope)) }

    /// The plan's end after `n` units (blindVouchers.ts planEndAfterSpend).
    nonisolated static func planEndAfterSpend(_ cfg: PaymentsConfig, current: AccountPlanState, plan: PaidPlan, n: Int64, now: Int64) -> Int64 {
        let unit = cfg.unitMs(plan)
        var base = now
        if let cp = current.plan, current.paidUntil > 0, current.paidUntil + cfg.graceHours * 3_600_000 >= now {
            if cp == plan { base = current.paidUntil } else if current.paidUntil > now {
                base = now + Int64((Double(current.paidUntil - now) * Double(unit) / Double(cfg.unitMs(cp))).rounded(.down))
            }
        }
        return base + n * unit
    }

    /// The vouchers of a spend that was sent and never answered, still in the wallet, or nil.
    func unansweredSpend(_ scope: String) -> [Voucher]? {
        guard let held = defaults.string(forKey: opKey(scope)), let bar = held.firstIndex(of: "|"), let w = wallet else { return nil }
        let want = Set(held[held.index(after: bar)...].split(separator: ",").map(String.init))
        guard !want.isEmpty else { return nil }
        let vs = w.vouchers.filter { want.contains(Vouchers.nullifier($0)) }
        return vs.count == want.count ? vs : nil
    }

    /// A raised price the owner hasn't accepted (from `.com`'s `quote-changed`, or seen in the served numbers).
    public struct PriceChange: Codable, Equatable, Sendable {
        public var what: String
        public var unitMs: Int64?
        public var blockGb: Int64?
        public var blockUnits: Int64?
    }

    public internal(set) var pendingPriceChange: PriceChange? {
        get { defaults.data(forKey: priceChangeKey).flatMap { try? JSONDecoder().decode(PriceChange.self, from: $0) } }
        set {
            if let newValue, let d = try? JSONEncoder().encode(newValue) { defaults.set(d, forKey: priceChangeKey) } else { defaults.removeObject(forKey: priceChangeKey) }
        }
    }

    private struct Agreed: Codable { var plans: [String: Int64] = [:]; var blockGb: Int64?; var blockUnits: Int64? }

    private var agreed: Agreed {
        get { defaults.data(forKey: agreedKey).flatMap { try? JSONDecoder().decode(Agreed.self, from: $0) } ?? Agreed() }
        set { if let d = try? JSONEncoder().encode(newValue) { defaults.set(d, forKey: agreedKey) } }
    }

    /// The unit length this device last agreed to for `plan` (the current one when it never did).
    func agreedUnitMs(_ plan: PaidPlan) -> Int64 {
        if let u = agreed.plans[plan.rawValue], u > 0 { return u }
        var a = agreed
        a.plans[plan.rawValue] = config.unitMs(plan)
        agreed = a
        return config.unitMs(plan)
    }

    func agreedOverage() -> (blockGb: Int64, blockUnits: Int64) {
        if let g = agreed.blockGb, let u = agreed.blockUnits { return (g, u) }
        var a = agreed
        a.blockGb = config.overage.blockGb
        a.blockUnits = config.overage.blockUnits
        agreed = a
        return (config.overage.blockGb, config.overage.blockUnits)
    }

    /// The owner accepts the new price: it becomes the agreed one, and the plan's spending goes on at once.
    public func acceptPriceChange() async {
        guard let p = pendingPriceChange else { return }
        var a = agreed
        if p.what == "overage" {
            a.blockGb = p.blockGb ?? config.overage.blockGb
            a.blockUnits = p.blockUnits ?? config.overage.blockUnits
        } else if let u = p.unitMs {
            a.plans[p.what] = u
        }
        agreed = a
        pendingPriceChange = nil
        await tick(interactive: true)
    }

    /// A fresh account read token for a spend that converts the running plan (`auth`); set by the app.
    public var conversionToken: (@Sendable (String) async -> String?)?

    // MARK: bought vouchers

    /// Vouchers a store rail just signed: added to the wallet and saved (compare-and-set, merged on a conflict).
    /// True only once `.com` holds the sealed wallet with them, so the store purchase may be finished.
    @discardableResult
    public func addBought(_ vouchers: [Voucher]) async -> Bool {
        guard canSpend, !vouchers.isEmpty else { return false }
        if wallet == nil { await loadWallet() }
        guard let w = wallet else { return false }
        return await save(VoucherWalletSync.add(w, vouchers))
    }

    // MARK: paying something else (the account rename)

    /// `n` vouchers to pay with, still in the wallet until `markSpent` (nil when the wallet holds fewer).
    public func takeVouchers(_ n: Int) -> [Voucher]? {
        guard let w = wallet, w.balance >= n else { return nil }
        return VoucherWalletSync.take(w, n)
    }

    /// Drop spent vouchers and save.
    @discardableResult
    public func markSpent(_ nullifiers: [String]) async -> Bool {
        guard !nullifiers.isEmpty else { return true }
        if wallet == nil { await loadWallet() }
        guard let w = wallet else { return false }
        return await save(VoucherWalletSync.markSpent(w, nullifiers))
    }

    // MARK: Flagship Vault (docs/plans-and-backup-offer.md §10.4)

    /// `units` vouchers for `blocks` 50 GB blocks of the vault `vaultId`, through the private relay, naming only the
    /// vault (an owner's choice that may not go directly, like the overage). Nil once spent, else the refusal code
    /// (`not-enough-vouchers`, `relay-waiting`, or `.com`'s).
    public func spendForVault(vaultId: String, blocks: Int64, units: Int) async -> String? {
        guard canSpend, let w = wallet else { return "no-device-key" }
        guard units > 0, w.balance >= units else { return "not-enough-vouchers" }
        let vs = VoucherWalletSync.take(w, units)
        guard let route = route(.overage) else { return "relay-waiting" }
        let scope = "vault:\(vaultId):vault"
        let body: JSONValue = ["v": 1, "vault": .string(vaultId), "for": "vault", "blocks": .number(Double(blocks)), "vouchers": .array(vs.map(\.json)),
                               "op": .string(spendOp(scope, vs))]
        do {
            _ = try await client.redeemVault(body, route: route)
            clearSpendOp(scope)
            await save(VoucherWalletSync.markSpent(w, vs.map(Vouchers.nullifier)))
            return nil
        } catch let e as RelayUnavailableError {
            relayFailures += 1
            relayReason = e.reason
            relayRetryAt = now() + OhttpPrivacy.relayRetryAfterMs(relayFailures)
            return "relay-waiting"
        } catch let e as PaymentsComError {
            noteRelay(e.path)
            if e.status != 0, e.code != "spend-busy" { clearSpendOp(scope) }
            if e.code == "voucher-spent" { await save(VoucherWalletSync.markSpent(w, e.spent)) }
            if e.code == "bad-voucher", let nf = e.nullifier { await save(VoucherWalletSync.markSpent(w, [nf])) }
            return e.code
        } catch {
            return "network"
        }
    }

    /// This month's included vault tokens through the private relay (they never touch the wallet).
    public func redeemVaultIncluded(_ body: JSONValue) async throws {
        guard let route = route(.overage) else { throw RelayUnavailableError(reason: relayReason ?? "relay-unreachable") }
        _ = try await client.redeemVault(body, route: route)
    }

    // MARK: vouchers from a link (docs/anonymous-vouchers.md "Voucher links")

    /// The keys a voucher link is checked against: the ones served now and every one remembered from earlier answers.
    public var knownVoucherKeys: [VoucherPublicKey] {
        var out = info?.keys.map(\.key) ?? []
        if let text = defaults.string(forKey: Self.knownKeysKey), let data = text.data(using: .utf8),
           let saved = try? JSONDecoder().decode([VoucherPublicKey].self, from: data) {
            for k in saved where Vouchers.isUsableKey(k) && !out.contains(where: { $0.keyId == k.keyId }) { out.append(k) }
        }
        return out
    }

    func rememberKeys(_ keys: [VoucherPublicKey]) {
        var all = keys.filter(Vouchers.isUsableKey)
        for k in knownVoucherKeys where !all.contains(where: { $0.keyId == k.keyId }) { all.append(k) }
        if let data = try? JSONEncoder().encode(Array(all.prefix(16))) { defaults.set(String(decoding: data, as: UTF8.self), forKey: Self.knownKeysKey) }
    }

    /// What a voucher link would add, from this device alone (the wallet copy kept here, the keys remembered here).
    /// Nil when this device can't hold the wallet (not an admin device, or the account key isn't at hand).
    public func planLinkImport(_ vouchers: [Voucher]) -> VoucherLink.ImportPlan? {
        guard canSpend, let umk = context.umk() else { return nil }
        let w = wallet ?? localCopy(key: VoucherWalletSync.deriveKey(umk: umk)) ?? .empty(overageCapUnits: config.overage.defaultCapUnits)
        return VoucherLink.planImport(wallet: w, vouchers: vouchers, keys: knownVoucherKeys)
    }

    /// Adds a link's planned vouchers. The sealed copy on this device is written first, so this works offline; the
    /// synced copy follows now if `.com` answers, else at the next refresh. A spend still goes later, through the trickle.
    @discardableResult
    public func addFromLink(_ plan: VoucherLink.ImportPlan) async -> Bool {
        guard canSpend, plan.outcome == .add, !plan.add.isEmpty, let umk = context.umk() else { return false }
        let key = VoucherWalletSync.deriveKey(umk: umk)
        let base = wallet ?? localCopy(key: key) ?? .empty(overageCapUnits: config.overage.defaultCapUnits)
        let next = VoucherWalletSync.add(base, plan.add)
        wallet = next
        storeLocal(next, key: key)
        defaults.set(true, forKey: unsyncedKey)
        if await save(next) { defaults.removeObject(forKey: unsyncedKey) }
        return true
    }

    // MARK: the gym's free test vouchers

    /// Only when `.com` offers them (the gym): `count` vouchers made here, signed blind, unblinded and kept.
    @discardableResult
    public func addTestVouchers(_ count: Int = 30) async -> Bool {
        guard canSpend, let info, info.testIssue, let key = info.issuingKey, let w = wallet else { return false }
        do {
            let reqs = try (0..<count).map { _ in try Vouchers.newRequest(key: key) }
            let sigs = try await client.testIssue(keyId: key.keyId, blinded: reqs.map(\.blinded))
            guard sigs.count == reqs.count else { lastError = "malformed"; return false }
            let vs = try zip(reqs, sigs).map { try Vouchers.finalize(key: key, pending: $0.pending, blindSig: $1) }
            return await save(VoucherWalletSync.add(w, vs))
        } catch let e as PaymentsComError {
            lastError = e.code
        } catch {
            lastError = "malformed"
        }
        return false
    }
}

/// The one privacy line under the plan (the same sentences on every app).
public enum SpendPrivacy: Equatable, Sendable {
    /// The relay is failing and spends wait.
    case relayWaiting
    /// The last spend went straight to Flagship because the relay failed.
    case wentDirect
    case thirdPartyRelay(operator: String)
    case interimRelay
    case noRelay
}
