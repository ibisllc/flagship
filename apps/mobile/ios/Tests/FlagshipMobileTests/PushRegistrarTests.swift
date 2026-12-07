import XCTest
import CryptoKit
@testable import Flagship
@testable import FlagshipAPI
@testable import FlagshipCore
@testable import FlagshipUI

@MainActor
final class PushRegistrarTests: XCTestCase {
    private let deviceId = "00112233445566778899aabbccddeeff"

    private func pairedState(username: String = "harry") -> AppState {
        let profile = Profile(cloudName: username, accountId: username, deviceId: deviceId)
        return AppState(
            isPaired: true,
            currentUser: username,
            profiles: [profile],
            activeProfileCloudName: username
        )
    }

    override func setUp() async throws {
        try await super.setUp()
        // Each test runs against a freshly-wiped keystore so the
        // X25519 push key + UMK get re-generated rather than leaking
        // state across tests.
        Keystore.wipe()
        try await Keystore.generateUMK(reason: "test")
    }

    func test_handle_signsCanonicalBytes_postsRequest_savesTokenId() async throws {
        let state = pairedState()
        let mock = MockFlagshipServerClient()
        mock.simulatedLatency = 0
        let registrar = PushRegistrar(appState: state, client: mock)

        let rawToken = Data(repeating: 0xAB, count: 32)
        await registrar.handle(deviceToken: rawToken)

        // 1) Registration landed.
        XCTAssertNil(registrar.lastError)
        XCTAssertNotNil(registrar.lastRegisteredTokenId)
        XCTAssertEqual(mock.registeredPushTokens.count, 1)

        // 2) Token id persisted to keychain (or in-memory fallback).
        XCTAssertEqual(Keystore.pushTokenId(), registrar.lastRegisteredTokenId)

        // 3) The signature in the stored claim verifies under the IRK
        //    over canonical bytes — the most important invariant since
        //    .com will reject anything that doesn't.
        let inner = mock.registeredPushTokens.values.first!
        XCTAssertEqual(inner.username, "harry")
        XCTAssertEqual(inner.platform, "apns")
        XCTAssertEqual(inner.pushX25519Pub.count, 2 * PushSeal.publicKeyBytes)
        XCTAssertEqual(inner.providerToken, HexUtil.encode(rawToken))
        let irk = try await Keystore.deriveIRK(reason: "test")
        let bytes = PushTokenRegister.canonicalBytes(
            username: inner.username,
            deviceId: inner.deviceId,
            platform: inner.platform,
            providerToken: inner.providerToken,
            pushX25519PubHex: inner.pushX25519Pub,
            issuedAt: inner.issuedAt
        )
        let sig = try irk.signature(for: bytes)
        XCTAssertTrue(irk.publicKey.isValidSignature(sig, for: bytes))
    }

    func test_handle_skipsWhenNoUsername() async throws {
        let state = AppState(isPaired: false, currentUser: nil, pods: [])
        let mock = MockFlagshipServerClient()
        mock.simulatedLatency = 0
        let registrar = PushRegistrar(appState: state, client: mock)
        await registrar.handle(deviceToken: Data([1, 2, 3]))
        XCTAssertNil(registrar.lastRegisteredTokenId)
        XCTAssertEqual(mock.registeredPushTokens.count, 0)
    }

    func test_handle_skipsOnEmptyToken() async throws {
        let state = pairedState()
        let mock = MockFlagshipServerClient()
        mock.simulatedLatency = 0
        let registrar = PushRegistrar(appState: state, client: mock)
        await registrar.handle(deviceToken: nil)
        await registrar.handle(deviceToken: Data())
        XCTAssertEqual(mock.registeredPushTokens.count, 0)
    }

    func test_pushSealKey_isStableAcrossCalls() throws {
        let a = try Keystore.loadOrCreatePushSealSeed()
        let b = try Keystore.loadOrCreatePushSealSeed()
        XCTAssertEqual(a, b)
        XCTAssertEqual(try PushSeal.publicKey(seed: a).count, PushSeal.publicKeyBytes)
    }

    func test_revoke_deletesTokenIdAndWipesKeychain() async throws {
        let state = pairedState()
        let mock = MockFlagshipServerClient()
        mock.simulatedLatency = 0
        let registrar = PushRegistrar(appState: state, client: mock)

        // 1) Register a token so there's something to revoke.
        await registrar.handle(deviceToken: Data(repeating: 0x33, count: 32))
        let id = registrar.lastRegisteredTokenId
        XCTAssertNotNil(id)
        XCTAssertEqual(mock.registeredPushTokens.count, 1)
        XCTAssertEqual(Keystore.pushTokenId(), id)

        // 2) Revoke clears both server-side + Keychain.
        await registrar.revoke()
        XCTAssertEqual(mock.registeredPushTokens.count, 0)
        XCTAssertNil(Keystore.pushTokenId())
        XCTAssertNil(registrar.lastRegisteredTokenId)
    }

    func test_switchedOff_ignoresTokens_thenRegistersTheNextOneWhenOn() async {
        let state = pairedState()
        let mock = MockFlagshipServerClient()
        mock.simulatedLatency = 0
        var on = false
        let registrar = PushRegistrar(appState: state, client: mock, isEnabled: { on })
        await registrar.handle(deviceToken: Data(repeating: 0x44, count: 32))
        XCTAssertEqual(mock.registeredPushTokens.count, 0)
        XCTAssertFalse(registrar.isRegistered)

        // On again: APNs hands over a fresh token, which registers.
        on = true
        let fresh = Data(repeating: 0x55, count: 32)
        await registrar.handle(deviceToken: fresh)
        XCTAssertEqual(mock.registeredPushTokens.values.first?.providerToken, HexUtil.encode(fresh))
        XCTAssertTrue(registrar.isRegistered)

        on = false
        let dropped = await registrar.unregister()
        XCTAssertTrue(dropped)
        XCTAssertEqual(mock.registeredPushTokens.count, 0)
        XCTAssertFalse(registrar.isRegistered)
    }

    func test_revoke_isNoOpWhenNothingRegistered() async {
        let state = pairedState()
        let mock = MockFlagshipServerClient()
        mock.simulatedLatency = 0
        let registrar = PushRegistrar(appState: state, client: mock)
        await registrar.revoke()
        XCTAssertNil(registrar.lastRegisteredTokenId)
        XCTAssertNil(Keystore.pushTokenId())
    }
    func test_registrationCompletionCannotOverwriteNewlySelectedProfile() async throws {
        Keystore.setActiveProfile("personal")
        Keystore.wipe()
        try await Keystore.generateUMK(reason: "test")
        defer {
            Keystore.setActiveProfile("personal"); Keystore.wipe()
            Keystore.setActiveProfile("work"); Keystore.wipe()
            Keystore.setActiveProfile(nil); Keystore.wipe()
        }
        let mock = MockFlagshipServerClient()
        mock.simulatedLatency = 0.2
        let registrar = PushRegistrar(appState: pairedState(username: "personal"), client: mock, credentialDirectory: { nil })
        let registration = Task { await registrar.handle(deviceToken: Data(repeating: 0x77, count: 32)) }
        for _ in 0..<1000 {
            if Keystore.pushSealSeed(profile: "personal") != nil { break }
            await Task.yield()
        }
        XCTAssertNotNil(Keystore.pushSealSeed(profile: "personal"))
        Keystore.setActiveProfile("work")
        try Keystore.setPushTokenId("work-registration")
        await registration.value
        XCTAssertEqual(Keystore.pushTokenId(), "work-registration")
        XCTAssertNil(registrar.lastRegisteredTokenId)
        XCTAssertNil(registrar.lastError)
        XCTAssertNil(Keystore.pushSealSeed(profile: "work"))
    }

    func test_credentialDirectoryRefusesKeysAfterProfileSwitch() async throws {
        Keystore.setActiveProfile("directory-personal")
        Keystore.wipe()
        defer {
            Keystore.setActiveProfile("directory-personal"); Keystore.wipe()
            Keystore.setActiveProfile(nil); Keystore.wipe()
        }
        let mock = MockFlagshipServerClient()
        mock.simulatedLatency = 0
        let vm = OpenAccountViewModel(username: "directory-personal", server: mock)
        await vm.openAccount()
        let directory = try XCTUnwrap(PhoneCredentialStore.shared.directory(reason: "test"))
        Keystore.setActiveProfile("directory-work")
        do {
            _ = try await directory.signer()
            XCTFail("a captured session must not sign with another profile")
        } catch let error as CredentialError {
            XCTAssertEqual(error.code, "profile-changed")
        }
        do {
            _ = try await directory.subRoot(SubRoots.directoryKey)
            XCTFail("a captured session must not read another profile's roots")
        } catch let error as CredentialError {
            XCTAssertEqual(error.code, "profile-changed")
        }
    }

}
