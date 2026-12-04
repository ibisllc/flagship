import SwiftUI
import FlagshipAPI
import FlagshipCore

/// Settings → Plan (docs/payments-privacy-and-rails.md "As built"): the plan and its time left, the account's data usage
/// this month (read from `.com`, so it shows with no server paired), the balance in round dollars, the plan choice, auto-pay with an optional random start, the monthly limit for extra traffic, and the
/// packs on sale through the App Store (in-app purchase only: no other way to buy is named here). The phone holds the balance and pays a little at a time, ahead of need.
///
/// App Store 3.1.1: no code field, QR scan or file import for vouchers here, ever.
public struct PlanScreen: View {
    @Environment(\.colorScheme) private var scheme
    @State private var center: PaymentsCenter
    @State private var delayStart = false
    @State private var error: String?
    @State private var lists: SeparateListsWarningViewModel?
    @State private var vault: VaultPlanModel?
    private let gate: (String) async -> Bool

    /// `gate` asks for Face ID (or the device passcode) before a spend the owner starts; true to go ahead.
    /// `lists` reads the warning before Pro ends while apps keep a separate access list on each server.
    public init(center: PaymentsCenter = .shared, lists: SeparateListsWarningViewModel? = nil,
                gate: @escaping (String) async -> Bool) {
        _center = State(initialValue: center)
        _lists = State(initialValue: lists)
        self.gate = gate
    }

    private var cfg: PaymentsConfig { center.config }
    private var rowBg: Color { FSColors.scheme(scheme).surface }
    private var now: Int64 { center.now() }

    public var body: some View {
        List {
            if let warning = lists?.separateListsWarning {
                Section {
                    Label(warning, systemImage: "exclamationmark.triangle.fill")
                        .font(.footnote)
                        .accessibilityIdentifier("plan-separate-lists-warning")
                }
                .listRowBackground(rowBg)
            }
            statusSection.listRowBackground(rowBg)
            if let st = center.rightsStatus, let p = st.pendingChange(now: now) { reductionSection(p).listRowBackground(rowBg) }
            if let change = center.pendingPriceChange { priceChangeSection(change).listRowBackground(rowBg) }
            usageSection.listRowBackground(rowBg)
            if center.isAdmin && center.hasKey {
                chooseSection.listRowBackground(rowBg)
                autoPaySection.listRowBackground(rowBg)
                overageSection.listRowBackground(rowBg)
            } else {
                Section {
                    Group {
                        if center.isAdmin {
                            Text("Unlock Flagship to see and change your plan.")
                        } else {
                            Text("Only an admin device of this account can change the plan or spend the balance.")
                        }
                    }
                    .accessibilityIdentifier("plan-read-only")
                }
                .listRowBackground(rowBg)
            }
            if center.vaultOpen, let vault { vaultSection(vault).listRowBackground(rowBg) }
            buySection.listRowBackground(rowBg)
            OrgPlanLinksSection().listRowBackground(rowBg)
            if let error {
                Section { Text(error).foregroundStyle(.red).accessibilityIdentifier("plan-error") }
            }
        }
        .scrollContentBackground(.hidden)
        .background(FSColors.scheme(scheme).bg.ignoresSafeArea())
        .navigationTitle("Plan")
        .navigationBarTitleDisplayMode(.inline)
        .refreshable { await center.refreshAndTick() }
        .task {
            async let warning: Void = lists?.load() ?? ()
            await center.refreshAndTick()
            if center.vaultOpen, let service = VaultService.shared {
                let m = vault ?? VaultPlanModel(service: service, payments: center)
                vault = m
                await m.load()
            }
            await warning
            delayStart = center.wallet?.settings.delayStart ?? false
            show(center.lastError)
        }
        .overlay { if center.isLoading && center.info == nil { ProgressView() } }
    }

    private func show(_ code: String?) { error = code.map(PlanDisplay.error) }

    // MARK: sections

    private var statusSection: some View {
        Section {
            if let st = center.rightsStatus, let line = RightsText.stateLine(st) {
                // Never Free for a plan this device can't check: say so.
                LabeledContent("Plan", value: "—").accessibilityIdentifier("plan-current")
                Text(line).font(.footnote).foregroundStyle(.secondary).accessibilityIdentifier("plan-rights-state")
            } else {
                LabeledContent("Plan", value: PlanDisplay.planName(center.planState.plan))
                    .accessibilityIdentifier("plan-current")
            }
            if let st = center.rightsStatus, st.inGrace(now: now), let line = RightsText.paidLine(st, now: now) {
                Text(line).font(.footnote).accessibilityIdentifier("plan-kept-until")
            } else if let days = PlanDisplay.daysLeft(center.planState, now: now) {
                LabeledContent("Paid until", value: Self.date(center.planState.paidUntil))
                    .accessibilityIdentifier("plan-paid-until")
                LabeledContent("Days left", value: "\(days)")
            }
            if center.hasKey {
                LabeledContent("Balance", value: PlanDisplay.dollars(center.balanceUnits, cfg))
                    .accessibilityIdentifier("plan-balance")
                if let plan = center.chosenPlan ?? center.planState.plan {
                    let months = VoucherSpending.monthsOfPlan(cfg, plan: plan, balance: center.balanceUnits)
                    Text("Months of \(PlanDisplay.planName(plan)) your balance pays for: \(months)")
                        .font(.footnote).foregroundStyle(.secondary)
                        .accessibilityIdentifier("plan-months")
                }
                if let w = center.wallet, w.settings.plan != nil, w.settings.startAt > now {
                    Text("Starts by \(Self.dateTime(w.settings.startAt)).")
                        .font(.footnote).foregroundStyle(.secondary)
                        .accessibilityIdentifier("plan-starts-by")
                }
                if center.chosenPlan != nil, center.balanceUnits == 0 {
                    Text("Your balance is empty, so your plan isn't renewed. Your servers keep working on Free.")
                        .font(.footnote).foregroundStyle(.secondary)
                }
            }
            if let d = center.rightsStatus?.document {
                VStack(alignment: .leading, spacing: 2) {
                    ForEach(RightsText.accountOrder.filter { d.rights[$0] != nil }, id: \.self) { id in
                        Text(RightsText.line(id, d.rights[id], vaultBlockGb: center.info?.vault.blockGb ?? 50)).font(.footnote)
                    }
                }
                .accessibilityElement(children: .combine)
                .accessibilityIdentifier("plan-rights")
            }
            Text(PlanDisplay.privacyLine(center.spendPrivacy))
                .font(.footnote).foregroundStyle(.secondary)
                .accessibilityIdentifier("plan-privacy")
        } footer: {
            Text("Your phone pays a little at a time, a few days ahead of need. A payment can't be linked to the purchase that paid for it.")
        }
    }

    /// The account's data this month, counted by `.com` for the whole account (0 MB when nothing was sent).
    @ViewBuilder
    private var usageSection: some View {
        if let a = center.allowance {
            Section {
                VStack(alignment: .leading, spacing: FS.space.s2) {
                    Text("\(Self.dataAmount(a.usedBytes)) of \(Self.dataAmount(a.quotaBytes)) used this month")
                    ProgressView(value: Self.usedFraction(a))
                }
                .accessibilityElement(children: .combine)
                .accessibilityIdentifier("plan-usage")
            } header: {
                Text("Data usage")
            } footer: {
                Text("All data your account sent through Flagship's relays this month.")
            }
        } else if !center.isLoading {
            Section {
                Text("Data usage can't be read right now. Try again later.")
                    .foregroundStyle(.secondary)
                    .accessibilityIdentifier("plan-usage-unavailable")
            } header: {
                Text("Data usage")
            }
        }
    }

    /// A plan card's rights from the public policy (never hard-coded): data, live sync, cluster backup, custom domains.
    private func cardDetail(_ plan: String) -> String {
        guard let r = center.rightsPolicy?.plans[plan] else { return "" }
        return ["egress.monthly-bytes", "sync.apps", "cluster-backup.servers", "custom-domains.count"]
            .filter { r[$0] != nil }.map { RightsText.line($0, r[$0]) }.joined(separator: " · ")
    }

    private var chooseSection: some View {
        Section {
            planRow(nil, price: PlanDisplay.dollars(0, cfg), detail: cardDetail("free"))
            planRow(.pro, price: PlanDisplay.dollars(cfg.pro.unitsPerMonth, cfg), detail: cardDetail("pro"))
            planRow(.proMax, price: PlanDisplay.dollars(cfg.proMax.unitsPerMonth, cfg), detail: cardDetail("pro-max"))
            Toggle(isOn: $delayStart) {
                Text("Start at a random time in the next \(cfg.activationDelayMaxHours) hours")
            }
            .accessibilityIdentifier("plan-delay-start")
        } header: {
            Text("Choose a plan")
        } footer: {
            Text("Starting at a random time makes it harder to tell that a purchase and an upgrade belong together.")
        }
    }

    private func planRow(_ plan: PaidPlan?, price: String, detail: String) -> some View {
        let selected = center.chosenPlan == plan
        return Button {
            guard !selected else { return }
            Task { await choose(plan) }
        } label: {
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text(PlanDisplay.planName(plan)).foregroundStyle(.primary)
                    if !detail.isEmpty { Text(detail).font(.footnote).foregroundStyle(.secondary) }
                }
                Spacer()
                Text(plan == nil ? price : String(localized: "\(price) a month")).foregroundStyle(.secondary)
                if selected { Image(systemName: "checkmark").fontWeight(.semibold).foregroundStyle(FSColors.scheme(scheme).primaryFill) }
            }
        }
        .disabled(center.isWorking)
        .accessibilityIdentifier("plan-choose-\(plan?.rawValue ?? "free")")
        .accessibilityAddTraits(selected ? .isSelected : [])
    }

    // MARK: rights notices

    private func reductionSection(_ p: FeatureRights.PendingChange) -> some View {
        let n = RightsText.reduction(p, vaultBlockGb: center.info?.vault.blockGb ?? 50)
        return Section {
            Label(n.title, systemImage: "calendar.badge.exclamationmark").font(.footnote)
            ForEach(n.lines, id: \.self) { Text($0).font(.footnote).foregroundStyle(.secondary) }
        }
        .accessibilityIdentifier("plan-rights-reduction")
    }

    private func priceChangeSection(_ c: VoucherWalletEngine.PriceChange) -> some View {
        Section {
            Text(PlanDisplay.priceChanged(c, cfg)).font(.footnote).accessibilityIdentifier("plan-price-changed")
            if center.isAdmin && center.hasKey {
                Button("Pay the new price") {
                    Task {
                        guard await gate(String(localized: "Pay the new price?")) else { return }
                        if !(await center.acceptPriceChange()) { show(center.lastError ?? "failed") }
                    }
                }
                .disabled(center.isWorking)
                .accessibilityIdentifier("plan-accept-price")
            }
        }
    }

    // MARK: Flagship Vault

    private func vaultSection(_ m: VaultPlanModel) -> some View {
        let v = center.info?.vault ?? .defaults
        let editable = center.isAdmin && center.hasKey && !center.isWorking && !m.busy
        return Section {
            if m.loadError == "vault-not-found" {
                Text(VaultText.error("vault-not-found")).accessibilityIdentifier("plan-vault-none")
            } else if m.loadError == "locked" {
                Text(VaultText.error("locked")).accessibilityIdentifier("plan-vault-locked")
            } else if let view = m.view {
                let lines = VaultText.planLines(view, blockGb: v.blockGb, now: now)
                VStack(alignment: .leading, spacing: 2) {
                    ForEach(lines, id: \.self) { Text($0).font(.footnote) }
                }
                .accessibilityElement(children: .combine)
                .accessibilityIdentifier("plan-vault-status")
                // The included space is the signed right when known (the vault issues from it), else the served numbers.
                let included: Int64 = {
                    if case .limit(let n)? = center.rightsStatus?.document?.rights["vault.included-blocks"] { return n }
                    return v.included(center.planState.plan)
                }()
                if included > 0 {
                    if view.includedUntil > now {
                        Text("This month's included space is in place.").font(.footnote).accessibilityIdentifier("plan-vault-included")
                    } else {
                        Button("Add this month's included \(String(included * v.blockGb)) GB") {
                            Task { await m.claim(v, plan: center.planState.plan, includedKeys: center.info?.vaultIncludedKeys ?? []) }
                        }
                        .disabled(!editable)
                        .accessibilityIdentifier("plan-vault-claim")
                    }
                }
                Picker("Vault space", selection: Binding(get: { m.blocks }, set: { m.blocks = $0 })) {
                    ForEach(VaultPlanModel.blockChoices, id: \.self) { b in Text("\(String(b * v.blockGb)) GB").tag(b) }
                }
                .disabled(!editable)
                .accessibilityIdentifier("plan-vault-blocks")
                Picker("For", selection: Binding(get: { m.months }, set: { m.months = $0 })) {
                    ForEach(VaultPlanModel.monthChoices, id: \.self) { n in Text(VaultText.months(n)).tag(n) }
                }
                .disabled(!editable)
                .accessibilityIdentifier("plan-vault-months")
                Button("Add vault space") {
                    Task {
                        guard await gate(String(localized: "Add vault space?")) else { return }
                        await m.buy(v)
                    }
                }
                .disabled(!editable)
                .accessibilityIdentifier("plan-vault-pay")
                Text("\(PlanDisplay.dollars(Int64(m.units(v)), cfg)) from your prepaid balance").font(.footnote).foregroundStyle(.secondary)
            } else {
                Text("The vault can't be read right now. Try again later.").accessibilityIdentifier("plan-vault-unavailable")
            }
            if let n = m.notice {
                Text(n).font(.footnote).foregroundStyle(m.noticeOk ? Color.secondary : Color.red).accessibilityIdentifier("plan-vault-notice")
            }
        } header: {
            Text("Flagship Vault")
        } footer: {
            Text("Paid through the private relay, naming only the vault, never your account.")
        }
    }

    private func choose(_ plan: PaidPlan?) async {
        error = nil
        if center.needsBiometric(choosing: plan, delayStart: delayStart) {
            guard await gate(String(localized: "Start paying for your plan")) else { return }
        }
        let ok = await center.choosePlan(plan, delayStart: delayStart)
        if !ok { show(center.lastError ?? "failed") } else { show(center.lastError) }
    }

    private var autoPaySection: some View {
        Section {
            Toggle(isOn: Binding(get: { center.wallet?.settings.autoPay ?? true }, set: { on in
                Task { if !(await center.setAutoPay(on)) { show(center.lastError ?? "failed") } }
            })) {
                Text("Pay automatically")
            }
            .accessibilityIdentifier("plan-auto-pay")
        } footer: {
            Text("Off: nothing is spent and your plan ends when its paid time runs out.")
        }
    }

    private var overageSection: some View {
        let choices = PlanDisplay.capChoices(cfg)
        let cap = center.wallet?.settings.overageCapUnits ?? cfg.overage.defaultCapUnits
        let idx = choices.firstIndex(of: cap) ?? 0
        return Section {
            Stepper(value: Binding(get: { idx }, set: { i in
                let units = choices[max(0, min(choices.count - 1, i))]
                Task { if !(await center.setOverageCap(units)) { show(center.lastError ?? "failed") } }
            }), in: 0...max(0, choices.count - 1)) {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Monthly limit: \(PlanDisplay.dollars(cap, cfg))")
                    Text("Up to \(PlanDisplay.capGb(cap, cfg)) GB more traffic").font(.footnote).foregroundStyle(.secondary)
                }
            }
            .accessibilityIdentifier("plan-overage-cap")
            .disabled(center.isWorking)
            if let w = center.wallet, w.overage.period == VoucherSpending.overagePeriod(now), w.overage.units > 0 {
                Text("Spent on extra traffic this month: \(PlanDisplay.dollars(w.overage.units, cfg))")
                    .font(.footnote).foregroundStyle(.secondary)
            }
        } header: {
            Text("Extra traffic")
        } footer: {
            Text("Past your plan's traffic, your phone buys \(cfg.overage.blockGb) GB for \(PlanDisplay.dollars(cfg.overage.blockUnits, cfg)) at a time, up to this limit. Past it your servers are slowed, never cut off.")
        }
    }

    private var buySection: some View {
        let shop = center.shop
        let packs = center.canSpend ? (shop?.products ?? []) : []
        return Section {
            ForEach(packs) { pack in
                Button {
                    Task { await center.buy(units: pack.units) }
                } label: {
                    HStack {
                        Text(PlanDisplay.dollars(pack.units, cfg)).foregroundStyle(.primary)
                        Spacer()
                        if shop?.phase == VoucherShop.Phase.buying(pack.units) {
                            ProgressView()
                        } else {
                            Text(pack.product.displayPrice).foregroundStyle(.secondary)
                        }
                    }
                }
                .disabled(center.isWorking || shop?.phase != VoucherShop.Phase.idle)
                .accessibilityIdentifier("plan-pack-\(pack.units)")
            }
            if shop?.phase == VoucherShop.Phase.delivering {
                HStack {
                    ProgressView()
                    Text("Adding your purchase to your balance…").foregroundStyle(.secondary)
                }
                .accessibilityIdentifier("plan-shop-delivering")
            }
            if let o = shop?.outcome {
                Text(PlanDisplay.shopOutcome(o.code, units: o.units, cfg))
                    .foregroundStyle(o.code == "added" || o.code == "purchase-pending" ? Color.secondary : Color.red)
                    .accessibilityIdentifier(o.code == "added" ? "plan-shop-added" : "plan-shop-error")
            }
            if center.info?.testIssue == true, center.canSpend {
                Button("Add $30 of test credit") {
                    Task { if !(await center.addTestVouchers()) { show(center.lastError ?? "failed") } }
                }
                .disabled(center.isWorking)
                .accessibilityIdentifier("plan-add-test")
            }
        } header: {
            Text("Add to your balance")
        } footer: {
            if packs.isEmpty {
                Text("Buying isn't available here yet.")
            } else {
                Text("Paid through the App Store.")
            }
        }
    }

    /// A data amount in MB under 1 GB, else GB, binary units, in the locale's words ("0 MB" when nothing was sent).
    static func dataAmount(_ bytes: Int64) -> String {
        let f = ByteCountFormatter()
        f.countStyle = .memory
        f.allowedUnits = bytes < 1_073_741_824 ? [.useMB] : [.useGB]
        f.allowsNonnumericFormatting = false
        f.includesActualByteCount = false
        return f.string(fromByteCount: max(0, bytes))
    }

    static func usedFraction(_ a: AccountAllowance) -> Double {
        a.quotaBytes > 0 ? min(1, max(0, Double(a.usedBytes) / Double(a.quotaBytes))) : 0
    }

    static func date(_ ms: Int64) -> String { Date(timeIntervalSince1970: TimeInterval(ms) / 1000).formatted(date: .abbreviated, time: .omitted) }
    static func dateTime(_ ms: Int64) -> String { Date(timeIntervalSince1970: TimeInterval(ms) / 1000).formatted(date: .abbreviated, time: .shortened) }
}
