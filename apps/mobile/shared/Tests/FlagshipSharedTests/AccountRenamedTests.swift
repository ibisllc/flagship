import XCTest
import CryptoKit
@testable import FlagshipAPI
@testable import FlagshipCore

/// "My account was renamed" (AccountRenamed.swift): the question signed for the old name, the answer, and the move.
@MainActor
final class AccountRenamedTests: XCTestCase {
    private let device = "0123456789abcdef0123456789abcdef"
    private let key = try! Curve25519.Signing.PrivateKey(rawRepresentation: Data(repeating: 7, count: 32))

    private final class Recorder: AccountRenamed.Ops {
        var log: [String] = []
        var stored: Curve25519.Signing.PrivateKey?
        init(stored: Curve25519.Signing.PrivateKey? = nil) { self.stored = stored }
        func moveSlot(_ old: String, _ new: String) { log.append("move \(old) \(new)") }
        func storedKey(account: String, deviceId: String) -> Curve25519.Signing.PrivateKey? { stored }
        func storeKey(_ key: Curve25519.Signing.PrivateKey, account: String, deviceId: String) { log.append("keep \(account)") }
        func renamed(_ old: String, _ new: String) { log.append("renamed \(old) \(new)") }
        func movePqState(_ old: String, _ new: String) { log.append("pq \(old) \(new)") }
    }

    func testTheQuestionIsTheDirectoryRequestSignedForTheOldName() throws {
        let h = try AccountRenamed.headers(old: "Brave-Otter", deviceId: device, key: key, now: 1_790_000_000_000, requestId: String(repeating: "ab", count: 16))
        let pub = HexUtil.encode(key.publicKey.rawRepresentation)
        XCTAssertEqual(h["x-flagship-device-pub"], pub)
        let bytes = AccountMetadata.canonicalDirectoryRequest(
            accountId: "brave-otter", deviceId: device, signerPubHex: pub, method: "GET",
            path: "/api/accounts/brave-otter/renamed", requestId: String(repeating: "ab", count: 16), issuedAt: 1_790_000_000_000)
        XCTAssertTrue(key.publicKey.isValidSignature(HexUtil.decode(h["x-flagship-signature"]!)!, for: bytes))
    }

    func testARenamedAccountMovesToItsNewName() async {
        let ops = Recorder()
        var asked: String?
        let moved = await AccountRenamed.follow(old: "brave-otter", deviceId: device, key: key, ops: ops) { path, _ in
            asked = path
            return (200, Data(#"{"renamed":true,"oldUsername":"brave-otter","username":"alice","names":["brave-otter","alice"]}"#.utf8))
        }
        XCTAssertTrue(moved)
        XCTAssertEqual(asked, "/api/accounts/brave-otter/renamed")
        // The key `.com` knows (derived from the old name) is kept under the new profile.
        XCTAssertEqual(ops.log, ["move brave-otter alice", "keep alice", "pq brave-otter alice", "renamed brave-otter alice"])
    }

    func testAStoredKeyMovesWithTheSlot() {
        let ops = Recorder(stored: key)
        AccountRenamed.adopt(old: "brave-otter", new: "alice", deviceId: device, key: key, ops: ops)
        XCTAssertEqual(ops.log, ["move brave-otter alice", "pq brave-otter alice", "renamed brave-otter alice"])
    }

    func testADeletedAccountStaysGone() async {
        for (status, body) in [
            (404, #"{"error":"account-not-found","code":"account-not-found"}"#),
            (200, #"{"renamed":true,"username":"brave-otter"}"#),
            (200, #"{"renamed":true,"username":"Not A Name"}"#),
            (200, "not json"),
        ] {
            let ops = Recorder()
            let moved = await AccountRenamed.follow(old: "brave-otter", deviceId: device, key: key, ops: ops) { _, _ in (status, Data(body.utf8)) }
            XCTAssertFalse(moved)
            XCTAssertEqual(ops.log, [])
        }
        let ops = Recorder()
        let moved = await AccountRenamed.follow(old: "brave-otter", deviceId: device, key: key, ops: ops) { _, _ in throw URLError(.notConnectedToInternet) }
        XCTAssertFalse(moved)
    }

    func testTheQuestionIsNeverAnsweredLocallyAsGone() {
        XCTAssertNil(AccountGoneRegistry.accountName(in: URL(string: "https://flagshipserver.com/api/accounts/brave-otter/renamed")))
        XCTAssertEqual(AccountGoneRegistry.accountName(in: URL(string: "https://flagshipserver.com/api/accounts/brave-otter/read-token")), "brave-otter")
    }

    /// The rename orders the app signs match packages/protocol/test-vectors/name-change (bytes and signatures).
    func testNameChangeVectors() throws {
        typealias S = VoiciVectorSupport
        let v = try S.load("packages/protocol/test-vectors/name-change/vectors.json", from: #filePath)
        let pub = try Curve25519.Signing.PublicKey(rawRepresentation: Data(S.h(v["authorityPubHex"])))
        for c in S.a(v["nameChanges"]) {
            let r = c["request"]
            let bytes = NameChangeEnvelope.canonicalBytes(aidPubHex: S.s(r?["aidPubHex"]), oldUsername: S.s(r?["oldUsername"]),
                                                          newUsername: S.s(r?["newUsername"]), issuedAt: S.i(r?["issuedAt"]))
            XCTAssertEqual(String(decoding: bytes, as: UTF8.self), S.s(c["canonical"]))
            XCTAssertTrue(pub.isValidSignature(Data(S.h(c["signatureHex"])), for: bytes))
        }
    }

    func testRenamedServerNamesMatchTheBox() throws {
        typealias S = VoiciVectorSupport
        let v = try S.load("packages/protocol/test-vectors/name-change/vectors.json", from: #filePath)
        for c in S.a(v["renamedDomains"]) {
            XCTAssertEqual(
                AccountRenamed.renamedServerDomain(S.s(c["serverDomain"]), old: S.s(c["oldUsername"]), new: S.s(c["newUsername"]), apex: S.s(v["apex"])),
                S.optS(c["expected"]))
        }
    }

    private final class PinCarryRecorder: AccountRenamed.Ops {
        let pins: ServerKeyPins
        init(pins: ServerKeyPins) { self.pins = pins }
        func moveSlot(_ old: String, _ new: String) {}
        func storedKey(account: String, deviceId: String) -> Curve25519.Signing.PrivateKey? { nil }
        func storeKey(_ key: Curve25519.Signing.PrivateKey, account: String, deviceId: String) {}
        func renamed(_ old: String, _ new: String) {}
        struct Pins: AccountRenamed.ServerRecords {
            let pins: ServerKeyPins
            func domains() -> [String] { pins.domains() }
            func carry(from: String, to: String) { pins.carry(from: from, to: to) }
        }
        func serverRecords() -> [any AccountRenamed.ServerRecords] { [Pins(pins: pins)] }
    }

    func testTheServersKeyPinsFollowToTheNewNames() {
        let pins = ServerKeyPins.volatile()
        let a = Data(repeating: 0xaa, count: 32), b = Data(repeating: 0xbb, count: 32), c = Data(repeating: 0xcc, count: 32)
        pins.pin(a, for: "home.brave-otter.flagship.services")
        pins.pin(b, for: "home.bob.flagship.services")
        pins.pin(b, for: "cabin.brave-otter.flagship.services")
        pins.pin(c, for: "cabin.alice.flagship.services")
        AccountRenamed.adopt(old: "brave-otter", new: "alice", deviceId: device, key: key, ops: PinCarryRecorder(pins: pins))
        XCTAssertEqual(pins.check(a, for: "home.alice.flagship.services"), .matches)
        // The old name keeps it for a start-up request sent before the box moved; a pin already there stays.
        XCTAssertEqual(pins.check(a, for: "home.brave-otter.flagship.services"), .matches)
        XCTAssertEqual(pins.check(c, for: "cabin.alice.flagship.services"), .matches)
        XCTAssertNil(pins.record("home.alice.flagship.services".replacingOccurrences(of: "home", with: "bob")))
    }

    func testTheSessionsFollowToTheNewNames() async {
        let store = SessionStore(defaults: UserDefaults(suiteName: "rename.sessions.\(UUID().uuidString)")!)
        await store.setSessionToken("tok", forPodId: "pod-home.brave-otter.flagship.services")
        await store.setSessionToken("other", forPodId: "pod-home.bob.flagship.services")
        await AccountRenamed.carrySessions(old: "brave-otter", new: "alice", apex: "flagship.services", store: store)
        let moved = await store.sessionToken(forPodId: "pod-home.alice.flagship.services")
        let left = await store.sessionToken(forPodId: "pod-home.brave-otter.flagship.services")
        let other = await store.sessionToken(forPodId: "pod-home.bob.flagship.services")
        XCTAssertEqual(moved, "tok")
        XCTAssertNil(left)
        XCTAssertEqual(other, "other")
    }
}
