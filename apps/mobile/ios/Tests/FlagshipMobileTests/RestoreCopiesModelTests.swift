import XCTest
import Flagship
import FlagshipAPI
import FlagshipCore
@testable import FlagshipUI

/// Restore from backup → From my other servers / From Flagship Vault: the copies are found, the one picked is fetched
/// into a file for the ordinary import. Mirrors Android's RestoreCopiesViewModelTest.
@MainActor
final class RestoreCopiesModelTests: XCTestCase {
    private let umk = [UInt8](repeating: 9, count: 32)

    private func dir() -> URL {
        FileManager.default.temporaryDirectory.appendingPathComponent("rcm-\(UUID().uuidString)", isDirectory: true)
    }

    func testFindsTheCopiesTheServersKeepAndFetchesOneInParts() async throws {
        let home2 = MockScreensClient()
        home2.simulatedLatency = 0
        let bytes = Data((0..<(5 * 1024 * 1024)).map { UInt8($0 % 251) })
        let id = String(repeating: "ab", count: 16)
        home2.clusterHeldCopies = [ClusterHeldCopy(source: "home.harry.flagship.services", archiveId: id, createdAt: 10, bytes: Int64(bytes.count))]
        home2.clusterHeldBytes["home.harry.flagship.services/\(id)"] = bytes
        let m = RestoreCopiesModel(vault: false, servers: { ["home2.harry.flagship.services"] }, clients: .shared(home2), service: nil,
                                   umk: { [] }, directory: dir())
        await m.load()
        let c = try XCTUnwrap(m.copies?.first)
        XCTAssertEqual(m.label(c), "home, kept on home2")
        let fetched = await m.fetch(c)
        let url = try XCTUnwrap(fetched)
        XCTAssertEqual(try Data(contentsOf: url), bytes)
        XCTAssertNil(m.fetching)
    }

    func testListsTheVaultsCopiesByServerAndFetchesThePresignedOne() async throws {
        let com = MockVaultComClient()
        let keys = try FlagshipVault.keys(umk: umk)
        let service = VaultService(com: com)
        try await service.openFor(keys, slot: "s", writerPub: "w")
        let slot = FlagshipVault.slot(umk: umk, serverDomain: "home.harry.flagship.services")
        com.objects = [(slot, String(repeating: "cc", count: 16), 3, 7)]
        final class Seen: @unchecked Sendable { var urls: [URL] = [] }
        let seen = Seen()
        let m = RestoreCopiesModel(vault: true, servers: { ["home.harry.flagship.services"] }, clients: .shared(MockScreensClient()), service: service,
                                   umk: { [UInt8](repeating: 9, count: 32) },
                                   fetchURL: { url, into, progress in
                                       seen.urls.append(url)
                                       try Data([1, 2, 3]).write(to: into)
                                       progress(3)
                                   },
                                   directory: dir())
        await m.load()
        let c = try XCTUnwrap(m.copies?.first)
        XCTAssertEqual(m.label(c), "home")
        let fetched = await m.fetch(c)
        let url = try XCTUnwrap(fetched)
        XCTAssertEqual(try Data(contentsOf: url), Data([1, 2, 3]))
        XCTAssertEqual(seen.urls, [com.downloadURL])
        com.refuse = "vault-held"
        await m.load()
        XCTAssertEqual(m.error, "Your vault is not paid. Pay for it to restore from it again.")
    }
}
