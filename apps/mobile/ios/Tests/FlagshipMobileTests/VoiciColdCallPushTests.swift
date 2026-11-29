#if os(iOS)
import XCTest
import CallKit
import CryptoKit
@testable import FlagshipAPI
@testable import FlagshipCore
@testable import FlagshipUI

/// A VoIP push that launched a killed app (no screen, nothing restored): it is reported to CallKit first, every time,
/// and the locked call key answers when "Answer calls while Flagship is locked" is on; without it, "Unlock to answer".
/// Mirrors Android ColdCallPushTest.
@MainActor
final class VoiciColdCallPushTests: XCTestCase {
    final class Recorder: VoiciCallReporting {
        var events: [String] = []
        var refuse: Error?
        func reportIncoming(id: UUID, update: CXCallUpdate, completion: @escaping (Error?) -> Void) {
            events.append("incoming:\(update.localizedCallerName ?? "")")
            completion(refuse)
        }
        func reportEnded(id: UUID, reason: CXCallEndedReason) { events.append("ended:\(reason.rawValue)") }
    }

    private let deviceId = String(repeating: "d1", count: 16)
    private let callId = String(repeating: "ab", count: 16)

    private func callKey() throws -> VoiciCallKey {
        let seed: [UInt8] = Array(repeating: 7, count: 32)
        let priv = P256.Signing.PrivateKey()
        let pub = CanonicalJson.hex(Array(priv.publicKey.x963Representation))
        let proof = try VoiciCalls.signCallKeyBinding(username: "alice", deviceId: deviceId, callKeyPub: pub, createdAt: 1, ownerSignSeed: seed)
        return VoiciCallKeyStore.key(username: "alice", deviceId: deviceId, pageId: String(repeating: "cd", count: 16),
                                     ownerSignPub: CanonicalJson.hex(try CanonicalJson.ed25519PublicKey(seed: seed)),
                                     secret: priv.rawRepresentation, enclave: false, pubHex: pub, proof: proof)
    }

    private func push(callId: String? = nil) -> [AnyHashable: Any] {
        ["flagship-call": ["kind": "voici-call", "callId": callId ?? self.callId, "room": "room.example", "sealed": "AAAA",
                           "issuedAt": String(Int64(Date().timeIntervalSince1970 * 1000))]]
    }

    /// A fresh center is the cold start: no CallKit provider of its own, no Messages, no screen.
    private func coldCenter(key: VoiciCallKey?) -> (VoiciCallCenter, Recorder, () -> [VoiciCallSession], () -> Int) {
        let c = VoiciCallCenter()
        let r = Recorder()
        var sessions: [VoiciCallSession] = []
        var routes = 0
        c.reporterOverride = r
        c.ownerHours = { nil }
        c.mediaFactory = { StubCallMediaEngine() }
        c.unlockedCallKeys = { nil }
        c.lockedCallKey = { key }
        c.connectSession = { sessions.append($0) }
        c.holdRoute = { routes += 1 }
        return (c, r, { sessions }, { routes })
    }

    private func deliver(_ c: VoiciCallCenter, _ info: [AnyHashable: Any]) async {
        await withCheckedContinuation { (done: CheckedContinuation<Void, Never>) in
            c.receiveCallPush(info) { done.resume() }
        }
    }

    func test_aColdPushIsReportedAndTheCallKeyJoinsTheRoom() async throws {
        let (c, r, sessions, routes) = coldCenter(key: try callKey())
        await deliver(c, push())
        XCTAssertEqual(r.events, ["incoming:" + String(localized: "Someone on voi.ci")], "reported to CallKit, never ended")
        XCTAssertEqual(c.phase, .ringing, "no Unlock to answer: the call key answers")
        XCTAssertEqual(sessions().map(\.push.callId), [callId])
        XCTAssertEqual(routes(), 1, "the bare name is held for the call's media")
        XCTAssertEqual(PhoneRouteController.callIdentity?.user, "alice")
        XCTAssertEqual(PhoneRouteController.callIdentity?.deviceId, deviceId)
    }

    func test_aColdPushWithoutTheCallKeyIsReportedAndWaitsForTheUnlock() async {
        let (c, r, sessions, _) = coldCenter(key: nil)
        await deliver(c, push())
        XCTAssertEqual(r.events.count, 1)
        XCTAssertTrue(r.events[0].hasPrefix("incoming:"))
        XCTAssertEqual(c.phase, .needsUnlock)
        XCTAssertTrue(sessions().isEmpty)
    }

    func test_aMalformedOrSecondPushIsStillReportedThenEnded() async throws {
        let (c, r, _, _) = coldCenter(key: try callKey())
        await deliver(c, ["flagship-call": ["kind": "voici-call", "callId": "nope"]])
        XCTAssertEqual(r.events, ["incoming:" + String(localized: "Someone on voi.ci"), "ended:\(CXCallEndedReason.failed.rawValue)"])
        r.events = []
        await deliver(c, push())
        await deliver(c, push(callId: String(repeating: "ef", count: 16)))
        XCTAssertEqual(r.events.count, 3, "the second call is reported, then ended as busy")
        XCTAssertEqual(r.events.last, "ended:\(CXCallEndedReason.failed.rawValue)")
    }

    /// No CallKit (the China mainland storefront, or not known yet): nothing is reported and the push completes.
    func test_withoutCallKitNothingIsReported() async throws {
        let c = VoiciCallCenter()
        c.lockedCallKey = { nil }
        await deliver(c, push())
        XCTAssertEqual(c.phase, .idle)
    }

    /// The read token for the route's grants: the signed-in account, else the call ringing on a cold launch.
    func test_theReadTokenFollowsTheCallOnAColdLaunch() {
        let call = (user: "Alice", deviceId: deviceId)
        XCTAssertEqual(AccountReadCredentials.identity(signedIn: "bob", deviceId: "dev", duringCall: call).user, "bob")
        let cold = AccountReadCredentials.identity(signedIn: nil, deviceId: nil, duringCall: call)
        XCTAssertEqual(cold.user, "alice")
        XCTAssertEqual(cold.deviceId, deviceId)
        XCTAssertNil(AccountReadCredentials.identity(signedIn: nil, deviceId: nil, duringCall: nil).user)
    }
}
#endif
