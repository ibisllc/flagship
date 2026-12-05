import Foundation
import Observation
import FlagshipAPI
import FlagshipCore

/// What the Plan page's vault section needs from the payments side (PaymentsCenter in the app; fakes in tests).
@MainActor
public protocol VaultPayments: AnyObject {
    func vaultRootIfCached() -> [UInt8]?
    var account: String { get }
    /// Nil once spent, else the refusal code.
    func spendForVault(vaultId: String, blocks: Int64, units: Int) async -> String?
    func redeemVaultIncluded(_ body: JSONValue) async throws
}

extension PaymentsCenter: VaultPayments {}

/// Settings → Plan → Flagship Vault (docs/plans-and-backup-offer.md §10.4), the port of the webapp's Plan section: the
/// vault's space and dates from `.com`, blocks bought from the prepaid balance through the private relay (naming only
/// the vault), and the plan's monthly included space claimed as blind tokens. Shown only while `.com` has the vault
/// open. MIRRORS Android's VaultPlanViewModel.
@Observable
@MainActor
public final class VaultPlanModel {
    public static let blockChoices: [Int64] = [1, 2, 4, 10, 20, 40]
    public static let monthChoices = [1, 3, 6, 12]

    public private(set) var view: VaultView?
    /// `vault-not-found` (no server set the vault up yet), `locked`, or another code when it couldn't be read.
    public private(set) var loadError: String?
    public private(set) var busy = false
    public private(set) var notice: String?
    public private(set) var noticeOk = true
    public var blocks: Int64 = 1
    public var months = 1

    private let service: VaultService
    private let payments: any VaultPayments

    public init(service: VaultService, payments: any VaultPayments) {
        self.service = service
        self.payments = payments
    }

    public func load() async {
        guard let umk = payments.vaultRootIfCached() else {
            view = nil
            loadError = "locked"
            return
        }
        do {
            let v = try await service.status(umk: umk)
            if view == nil, v.paidBlocks > 0 { blocks = v.paidBlocks }
            view = v
            loadError = nil
        } catch let e as VaultError {
            view = nil
            loadError = e.code
        } catch {
            view = nil
            loadError = "failed"
        }
    }

    public func units(_ v: VaultNumbers) -> Int { Int(v.unitsPerMonth(blocks)) * months }

    /// Pay for `blocks` blocks over `months` months (the caller asked for Face ID first).
    public func buy(_ v: VaultNumbers) async {
        guard let umk = payments.vaultRootIfCached(), let keys = try? FlagshipVault.keys(umk: umk) else { return say(VaultText.error("locked"), false) }
        busy = true
        notice = nil
        let code = await payments.spendForVault(vaultId: keys.vaultId, blocks: blocks, units: units(v))
        busy = false
        if let code { say(VaultText.error(code), false) } else { say(String(localized: "Vault space added."), true) }
        await load()
    }

    /// This month's included space for `plan`.
    public func claim(_ v: VaultNumbers, plan: PaidPlan?, includedKeys: [VoucherPublicKey]) async {
        guard let umk = payments.vaultRootIfCached() else { return say(VaultText.error("locked"), false) }
        busy = true
        notice = nil
        do {
            let p = payments
            try await service.claimIncluded(umk: umk, username: payments.account, blocks: Int(v.included(plan)), includedKeys: includedKeys) { body in
                try await p.redeemVaultIncluded(body)
            }
            say(String(localized: "This month's included vault space is added."), true)
        } catch let e as VaultError {
            say(VaultText.error(e.code), false)
        } catch let e as PaymentsComError {
            say(VaultText.error(e.code), false)
        } catch is RelayUnavailableError {
            say(VaultText.error("relay-waiting"), false)
        } catch {
            say(VaultText.error("failed"), false)
        }
        busy = false
        await load()
    }

    private func say(_ s: String, _ ok: Bool) {
        notice = s
        noticeOk = ok
    }
}
