import XCTest
import CryptoKit
@testable import Flagship
@testable import FlagshipAPI
@testable import FlagshipCore
@testable import FlagshipUI

/// Key-file sign-in follow-ups (webapp a63fc0a8e..adf51ba8b, Android 88287c023): the re-pair objection's bytes, the
/// admin-root match, which pending re-pair is this phone's own takeover, its Cancel and Finish, and Cancel on the
/// recovery countdown. Mirrors Android's KeyfileSignInTest and KeyfileTakeoverViewModelTest.
@MainActor
final class KeyfileTakeoverTests: XCTestCase {
    private let umk = SymmetricKey(data: Data((1...32).map { UInt8($0) }))
    private let rootSeed = Data((0..<32).map { UInt8(0x40 + $0) })

    override func tearDown() async throws {
        Keystore.wipe()
        try? Keystore.setPendingIrkRotationVersion(nil)
        try await super.tearDown()
    }

    // MARK: - KeyfileSignIn

    func test_objectionBytesAreTheProtocolsCanonicalForm() {
        // packages/protocol/src/recovery.ts canonicalRePairObject: tag|username|hex(newIrkPub)|issuedAt (Android same).
        XCTAssertEqual(
            String(decoding: RePairObject.canonicalBytes(username: "kestrel", newIrkPubHex: String(repeating: "AB", count: 32),
                                                         issuedAt: 1_700_000_000_000), as: UTF8.self),
            "flagship/re-pair-object/v1|kestrel|\(String(repeating: "ab", count: 32))|1700000000000")
        XCTAssertNotEqual(RePairObject.canonicalTag, RePairComplete.canonicalTag, "the tag alone separates cancel from finish")
    }

    func test_objectionIsSignedByTheKeyTheRequestWouldInstall() throws {
        let k = Curve25519.Signing.PrivateKey()
        let o = try KeyfileSignIn.objection(username: "kestrel", key: k, issuedAt: 5)
        XCTAssertEqual(o.request.newIrkPub, HexUtil.encode(k.publicKey.rawRepresentation).lowercased())
        XCTAssertTrue(k.publicKey.isValidSignature(try XCTUnwrap(HexUtil.decode(o.signature)),
                                                   for: RePairObject.canonicalBytes(username: "kestrel", newIrkPubHex: o.request.newIrkPub, issuedAt: 5)))
    }

    func test_adminRootMatchesTheAccountsServedRoot_andThePinWhenThereIsOne() throws {
        let pub = HexUtil.encode(try Curve25519.Signing.PrivateKey(rawRepresentation: rootSeed).publicKey.rawRepresentation).lowercased()
        XCTAssertEqual(KeyfileSignIn.matchingAdminRoot(seed: rootSeed, accountAdminRootPub: pub.uppercased(), localPin: nil)?.pubHex, pub)
        XCTAssertNotNil(KeyfileSignIn.matchingAdminRoot(seed: rootSeed, accountAdminRootPub: pub, localPin: pub))
        XCTAssertNil(KeyfileSignIn.matchingAdminRoot(seed: rootSeed, accountAdminRootPub: String(repeating: "ab", count: 32), localPin: nil))
        XCTAssertNil(KeyfileSignIn.matchingAdminRoot(seed: rootSeed, accountAdminRootPub: nil, localPin: nil))
        XCTAssertNil(KeyfileSignIn.matchingAdminRoot(seed: rootSeed, accountAdminRootPub: "none", localPin: nil))
        XCTAssertNil(KeyfileSignIn.matchingAdminRoot(seed: rootSeed, accountAdminRootPub: pub, localPin: String(repeating: "cd", count: 32)))
        XCTAssertNil(KeyfileSignIn.matchingAdminRoot(seed: nil, accountAdminRootPub: pub, localPin: nil))
        XCTAssertNil(KeyfileSignIn.matchingAdminRoot(seed: Data(count: 16), accountAdminRootPub: pub, localPin: nil))
    }

    private func row(_ newPub: String, objectedAt: Int64? = nil) -> PendingRePairInfo {
        PendingRePairInfo(newIrkPub: newPub, oldIrkPub: String(repeating: "00", count: 32), initiatedAt: 1, completesAt: 2,
                          objectedAt: objectedAt)
    }

    func test_aPendingRowThisAccountKeyWouldInstall_isOwn() throws {
        let v2 = try IrkLineage.key(umk: umk, scheme: .ios, version: 2).pubHex
        XCTAssertEqual(KeyfileSignIn.ownTakeover(username: "kestrel", umk: umk, pending: row(v2.uppercased()), localPendingVersion: nil),
                       KeyfileSignIn.OwnTakeover(username: "kestrel", version: 2, newIrkPubHex: v2.lowercased(), completesAt: 2))
    }

    func test_objected_otherKeys_otherSchemes_andThisPhonesOwnReplace_areNotOwn() throws {
        let v2 = try IrkLineage.key(umk: umk, scheme: .ios, version: 2).pubHex
        XCTAssertNil(KeyfileSignIn.ownTakeover(username: "kestrel", umk: umk, pending: row(v2, objectedAt: 5), localPendingVersion: nil))
        XCTAssertNil(KeyfileSignIn.ownTakeover(username: "kestrel", umk: umk, pending: nil, localPendingVersion: nil))
        XCTAssertNil(KeyfileSignIn.ownTakeover(username: "kestrel", umk: SymmetricKey(data: Data(repeating: 9, count: 32)),
                                               pending: row(v2), localPendingVersion: nil))
        XCTAssertNil(KeyfileSignIn.ownTakeover(username: "kestrel", umk: umk,
                                               pending: row(try IrkLineage.key(umk: umk, scheme: .web, version: 2).pubHex),
                                               localPendingVersion: nil))
        XCTAssertNil(KeyfileSignIn.ownTakeover(username: "kestrel", umk: umk, pending: row(v2), localPendingVersion: 2),
                     "a Replace this phone runs keeps its own banner")
    }

    // MARK: - KeyfileTakeoverViewModel

    private func pendingServer(_ newPub: String) -> MockFlagshipServerClient {
        let s = MockFlagshipServerClient()
        s.simulatedLatency = 0
        s.pendingRePairByUser["kestrel"] = row(newPub)
        return s
    }

    private func takeoverVM(_ server: MockFlagshipServerClient, version: Int = 2) throws -> KeyfileTakeoverViewModel {
        let key = try IrkLineage.key(umk: umk, scheme: .ios, version: version)
        let vm = KeyfileTakeoverViewModel(server: server,
                                          takeover: .init(username: "kestrel", version: version, newIrkPubHex: key.pubHex.lowercased(), completesAt: 2),
                                          now: { 1_700_000_000_000 })
        let umk = self.umk
        vm.newKey = { v, _ in try IrkLineage.key(umk: umk, scheme: .ios, version: v).privateKey }
        return vm
    }

    func test_cancel_signsTheObjectionWithTheNewKey_andTheRowCanNeverComplete() async throws {
        let v2 = try IrkLineage.key(umk: umk, scheme: .ios, version: 2)
        let server = pendingServer(v2.pubHex)
        let vm = try takeoverVM(server)
        var adopted: Int?
        vm.adoptInstalled = { adopted = $0 }

        await vm.cancel()

        XCTAssertEqual(vm.phase, .cancelled)
        let sent = try XCTUnwrap(server.lastRePairObject)
        XCTAssertEqual(sent.body.request.newIrkPub, v2.pubHex.lowercased())
        XCTAssertEqual(sent.body.request.issuedAt, 1_700_000_000_000)
        XCTAssertEqual(server.pendingRePairByUser["kestrel"]?.objectedAt, 1_700_000_000_000)
        XCTAssertNil(adopted, "a cancel keeps this phone's key: it stays signed in")
        XCTAssertNil(server.lastRePairComplete)
    }

    func test_cancel_whenNothingIsPendingAnyMore_isCancelled() async throws {
        let v2 = try IrkLineage.key(umk: umk, scheme: .ios, version: 2)
        let server = pendingServer(v2.pubHex)
        server.pendingRePairByUser = [:]
        let vm = try takeoverVM(server)
        await vm.cancel()
        XCTAssertEqual(vm.phase, .cancelled)
    }

    func test_cancel_neverSignsForAKeyOtherThanTheRows() async throws {
        let v2 = try IrkLineage.key(umk: umk, scheme: .ios, version: 2)
        let server = pendingServer(v2.pubHex)
        let vm = try takeoverVM(server)
        vm.newKey = { _, _ in Curve25519.Signing.PrivateKey() }
        await vm.cancel()
        guard case .failed = vm.phase else { return XCTFail("expected .failed, got \(vm.phase)") }
        XCTAssertNil(server.lastRePairObject, "nothing is signed or sent")
    }

    func test_finish_signsTheCompletion_andAdoptsTheInstalledKey() async throws {
        let v2 = try IrkLineage.key(umk: umk, scheme: .ios, version: 2)
        let server = pendingServer(v2.pubHex)
        let vm = try takeoverVM(server)
        var adopted: Int?
        vm.adoptInstalled = { adopted = $0 }
        await vm.finish()
        XCTAssertEqual(vm.phase, .finished)
        let sent = try XCTUnwrap(server.lastRePairComplete)
        XCTAssertTrue(v2.privateKey.publicKey.isValidSignature(
            try XCTUnwrap(HexUtil.decode(sent.body.signature)),
            for: RePairComplete.canonicalBytes(username: "kestrel", newIrkPubHex: sent.body.request.newIrkPub, issuedAt: 1_700_000_000_000)))
        XCTAssertEqual(adopted, 2)
    }

    // MARK: - Trusted devices

    func test_settings_findsThisPhonesOwnTakeover() async throws {
        let v2 = try IrkLineage.key(umk: umk, scheme: .ios, version: 2)
        let server = pendingServer(v2.pubHex)
        let screens = MockScreensClient()
        screens.simulatedLatency = 0
        let vm = SettingsViewModel(client: screens, server: server, username: { "kestrel" })
        let umk = self.umk
        vm.ownTakeover = { user, snap in
            KeyfileSignIn.ownTakeover(username: user, umk: umk, pending: snap?.pending, localPendingVersion: nil)
        }
        await vm.loadPendingRePair()
        XCTAssertEqual(vm.keyfileTakeover?.version, 2)
        server.pendingRePairByUser = [:]
        await vm.loadPendingRePair()
        XCTAssertNil(vm.keyfileTakeover)
    }

    // MARK: - The push

    func test_deviceSignedInPushOpensTrustedDevices() {
        XCTAssertEqual(PushNotifications.link(forPush: ["kind": "device-signed-in"]), .accountDevices)
        XCTAssertEqual(PushNotifications.link(forPush: ["aps": ["category": "device-signed-in"]]), .accountDevices)
    }
}
