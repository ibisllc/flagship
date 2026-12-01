import XCTest
import Flagship
import FlagshipAPI
@testable import FlagshipCore
@testable import FlagshipUI

/// Home reads the recovery record once per session (2026-12-01: two GETs on every Home appearance helped
/// lock an owner out behind `.com`'s rate limit), and "Add a profile" keeps the current profile.
@MainActor
final class RecoveryStatusAndAddProfileTests: XCTestCase {

    func test_recoveryStatus_isReadOncePerSession_andSharedByConcurrentCallers() async throws {
        let server = MockFlagshipServerClient()
        server.cloudRecoveryByUser["alice"] = true
        let cache = RecoveryStatusCache()
        async let a = cache.state(username: "alice", client: server)
        async let b = cache.state(username: "Alice", client: server)
        let (first, second) = try await (a, b)
        let third = try await cache.state(username: "alice", client: server)
        XCTAssertNotNil(first)
        XCTAssertEqual(first, second)
        XCTAssertEqual(first, third)
        XCTAssertEqual(server.recoveryRecordStateCalls, 1)
        XCTAssertEqual(cache.known(username: "alice"), first)
    }

    func test_recoveryStatus_noRecordIsCachedToo() async throws {
        let server = MockFlagshipServerClient()
        let cache = RecoveryStatusCache()
        let first = try await cache.state(username: "bob", client: server)
        let second = try await cache.state(username: "bob", client: server)
        XCTAssertNil(first)
        XCTAssertNil(second)
        XCTAssertEqual(server.recoveryRecordStateCalls, 1)
        XCTAssertNil(cache.known(username: "bob"))
    }

    func test_recoveryStatus_failedReadIsNotKept_andInvalidateReadsAgain() async throws {
        let server = MockFlagshipServerClient()
        server.cloudRecoveryByUser["carol"] = true
        server.shouldFail = true
        let cache = RecoveryStatusCache()
        do {
            _ = try await cache.state(username: "carol", client: server)
            XCTFail("expected the simulated failure")
        } catch {}
        server.shouldFail = false
        let again = try await cache.state(username: "carol", client: server)
        XCTAssertNotNil(again)
        cache.invalidate(username: "carol")
        _ = try await cache.state(username: "carol", client: server)
        XCTAssertEqual(server.recoveryRecordStateCalls, 2)
    }

    func test_signOut_forgetsTheSessionsRecoveryStatus() async throws {
        let server = MockFlagshipServerClient()
        server.cloudRecoveryByUser["dave"] = true
        _ = try await RecoveryStatusCache.shared.state(username: "dave", client: server)
        XCTAssertNotNil(RecoveryStatusCache.shared.known(username: "dave"))
        let app = AppState()
        app.completeOnboarding(username: "dave", pods: [])
        app.signOut()
        XCTAssertNil(RecoveryStatusCache.shared.known(username: "dave"))
    }

    func test_gatedFetch_usesTheStateHomeAlreadyRead() async throws {
        let server = MockFlagshipServerClient()
        server.cloudRecoveryByUser["erin"] = true
        let cache = RecoveryStatusCache.shared
        cache.invalidate(username: "erin")
        _ = try await cache.state(username: "erin", client: server)
        let secrets = try RecoveryDerivation.derivePassphraseSecrets("correct horse battery", "erin")
        _ = try? await RecoveryGatedFetch.run(client: server, webAuthn: MockWebAuthnProvider(), username: "erin", secrets: secrets)
        XCTAssertEqual(server.recoveryRecordStateCalls, 1)
        cache.invalidate(username: "erin")
    }

    func test_addProfile_keepsTheCurrentProfile_andMakesTheNewOneActive() {
        let app = AppState()
        app.completeOnboarding(username: "harry", pods: [PodInfo(podId: "a", name: "A", fqdn: "a.harry.flagship.services")])
        app.deviceCapability = DeviceCapabilityBlock(deviceId: "11111111111111111111111111111111", devicePubKey: String(repeating: "22", count: 32), scopes: [], grantId: "g", expiresAt: 0, signature: String(repeating: "33", count: 64))
        let added = OnboardingFlow.signedInProfile(app, username: "jay-family")
        XCTAssertNil(added.deviceCapability)
        XCTAssertNotEqual(added.deviceId, "11111111111111111111111111111111")
        app.addProfile(added, setActive: true)
        XCTAssertEqual(app.profiles.map(\.cloudName).sorted(), ["harry", "jay-family"])
        XCTAssertEqual(app.activeProfileCloudName, "jay-family")
        XCTAssertEqual(app.currentUser, "jay-family")
        XCTAssertTrue(app.isPaired)
        XCTAssertNil(app.deviceCapability)
        XCTAssertTrue(app.pods.isEmpty)
        app.setActiveProfile("harry")
        XCTAssertEqual(app.currentUser, "harry")
    }
}
