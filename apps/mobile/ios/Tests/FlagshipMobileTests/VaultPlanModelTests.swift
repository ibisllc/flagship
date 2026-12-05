import XCTest
import Flagship
import FlagshipAPI
import FlagshipCore
@testable import FlagshipUI

/// Plan → Flagship Vault against the mock `.com` (vault.ts's checks; included-space tokens blind-signed with the mock
/// payments key) and a fake wallet. Mirrors Android's VaultPlanViewModelTest.
@MainActor
final class VaultPlanModelTests: XCTestCase {
    private let umk = [UInt8](repeating: 0x2a, count: 32)

    private final class Wallet: VaultPayments {
        var umk: [UInt8]?
        var balance = 30
        var spends: [(String, Int64, Int)] = []
        var redeemed: [JSONValue] = []
        var refuse: String?
        init(umk: [UInt8]?) { self.umk = umk }
        func vaultRootIfCached() -> [UInt8]? { umk }
        var account: String { "plucky-avocet" }
        func spendForVault(vaultId: String, blocks: Int64, units: Int) async -> String? {
            if let refuse { return refuse }
            guard units <= balance else { return "not-enough-vouchers" }
            balance -= units
            spends.append((vaultId, blocks, units))
            return nil
        }
        func redeemVaultIncluded(_ body: JSONValue) async throws { redeemed.append(body) }
    }

    private func opened() async throws -> MockVaultComClient {
        let com = MockVaultComClient()
        let keys = try FlagshipVault.keys(umk: umk)
        try await VaultService(com: com).openFor(keys, slot: String(repeating: "22", count: 16), writerPub: String(repeating: "ab", count: 32))
        return com
    }

    func testReadsTheVaultAndSaysWhenNoServerOpenedIt() async throws {
        let m = VaultPlanModel(service: VaultService(com: MockVaultComClient()), payments: Wallet(umk: umk))
        await m.load()
        XCTAssertEqual(m.loadError, "vault-not-found")
        XCTAssertEqual(VaultText.error("vault-not-found"), "Turn the vault on in a server's backup settings first.")
        let com = try await opened()
        com.view = VaultView(capacityBytes: 50 << 30, usedBytes: 1 << 30, paidBlocks: 1, paidUntil: 1_900_000_000_000)
        let ok = VaultPlanModel(service: VaultService(com: com), payments: Wallet(umk: umk))
        await ok.load()
        XCTAssertNil(ok.loadError)
        XCTAssertEqual(ok.view?.paidBlocks, 1)
        let lines = VaultText.planLines(try XCTUnwrap(ok.view), blockGb: 50, now: 0)
        XCTAssertEqual(lines.count, 2)
        XCTAssertTrue(lines.last?.hasPrefix("50 GB paid until") == true)
        let locked = VaultPlanModel(service: VaultService(com: com), payments: Wallet(umk: nil))
        await locked.load()
        XCTAssertEqual(locked.loadError, "locked")
    }

    func testBuysBlocksForTheMonthsChosen() async throws {
        let w = Wallet(umk: umk)
        let m = VaultPlanModel(service: VaultService(com: try await opened()), payments: w)
        m.blocks = 20
        m.months = 2
        XCTAssertEqual(m.units(.defaults), 24)
        await m.buy(.defaults)
        XCTAssertEqual(w.spends.first?.0, try FlagshipVault.keys(umk: umk).vaultId)
        XCTAssertEqual(w.spends.first?.1, 20)
        XCTAssertEqual(w.spends.first?.2, 24)
        XCTAssertTrue(m.noticeOk)
        m.blocks = 40
        m.months = 12
        await m.buy(.defaults)
        XCTAssertFalse(m.noticeOk)
        XCTAssertEqual(m.notice, "Your prepaid balance is too small for that.")
    }

    func testClaimsTheIncludedSpaceAsBlindTokensNamingOnlyTheVault() async throws {
        let w = Wallet(umk: umk)
        let com = try await opened()
        let m = VaultPlanModel(service: VaultService(com: com), payments: w)
        let key = try XCTUnwrap(MockPaymentsComClient.key)
        await m.claim(.defaults, plan: .proMax, includedKeys: [key])
        XCTAssertEqual(com.includedAsks, ["plucky-avocet"])
        let body = try XCTUnwrap(w.redeemed.first)
        XCTAssertEqual(body["vault"]?.string, try FlagshipVault.keys(umk: umk).vaultId)
        XCTAssertEqual(body["for"]?.string, "vault-included")
        XCTAssertEqual(body["vouchers"]?.array?.count, 4)
        XCTAssertNil(body["username"])
        XCTAssertTrue(m.noticeOk)
        await m.claim(.defaults, plan: nil, includedKeys: [key])
        XCTAssertEqual(m.notice, "Your plan has no vault space included.")
    }
}
