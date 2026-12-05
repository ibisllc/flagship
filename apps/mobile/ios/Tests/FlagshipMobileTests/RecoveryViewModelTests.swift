import XCTest
import CryptoKit
@testable import FlagshipAPI
@testable import FlagshipUI
@testable import FlagshipCore
@testable import Flagship

/// End-to-end coverage of the native WebAuthn-PRF cloud-recovery flow
/// (Tasks #2 + #4) against the Mock server + Mock authenticator:
///   - enroll ships a HEX credentialId and the passkey, nothing derived from the passphrase,
///   - the gated fetch round-trips the wrapped UMK back on the passkey alone,
///   - recover re-derives, PRF-unwraps the ORIGINAL UMK, and restores the #28
///     escrowed ACME account key,
///   - a wrong passphrase fails the unwrap on the device ("That passphrase didn't match"),
///   - the admin's code check asks for the code before any passkey sheet, and a record from
///     before the passkey check is never fetched.
@MainActor
final class RecoveryViewModelTests: XCTestCase {

    override func setUp() async throws {
        try await super.setUp()
        Keystore.wipe()
    }

    override func tearDown() async throws {
        Keystore.wipe()
        try await super.tearDown()
    }

    private let username = "demo1234"
    private let passphrase = "correct horse battery staple"

    private func makeVM(
        _ server: MockFlagshipServerClient,
        user: String? = nil
    ) -> RecoveryViewModel {
        RecoveryViewModel(
            client: server,
            webAuthn: MockWebAuthnProvider(),
            username: { [user] in user }
        )
    }

    // MARK: - #2 credentialId is HEX on the wire

    func test_enroll_credentialIdIsLowercaseHex() async throws {
        try await Keystore.generateUMK(reason: "test")
        let server = MockFlagshipServerClient()
        server.simulatedLatency = 0
        let vm = makeVM(server, user: username)

        await vm.setup(umkSeed: try await Keystore.currentUMK(reason: "t"), passphrase: passphrase)

        guard case .registered(let credId) = vm.phase else {
            return XCTFail("expected .registered, got \(vm.phase)")
        }
        // The Worker validates ^[0-9a-fA-F]{16,512}$ — assert hex + even length.
        XCTAssertGreaterThanOrEqual(credId.count, 16)
        XCTAssertEqual(credId.count % 2, 0)
        XCTAssertTrue(credId.allSatisfy { $0.isHexDigit }, "credentialId must be hex: \(credId)")
        XCTAssertEqual(credId, credId.lowercased())
    }

    /// `credentialIdHex` passes already-hex ids through (lower-cased) and
    /// UTF-8→hex encodes a non-hex dev stand-in id deterministically.
    func test_credentialIdHex_normalizesBothForms() {
        // Already hex → lower-cased pass-through.
        XCTAssertEqual(RecoveryViewModel.credentialIdHex("AABBCCDD"), "aabbccdd")
        // Non-hex stand-in → UTF-8 hex.
        XCTAssertEqual(
            RecoveryViewModel.credentialIdHex("platform-xyz"),
            Data("platform-xyz".utf8).map { String(format: "%02x", $0) }.joined()
        )
    }

    // MARK: - Enroll: the passkey, and nothing derived from the passphrase

    func test_enroll_signsAV3RecordWithThePasskeyAndTheFetchNeedsOnlyThePasskey() async throws {
        try await Keystore.generateUMK(reason: "test")
        let server = MockFlagshipServerClient()
        server.simulatedLatency = 0
        let vm = makeVM(server, user: username)

        await vm.setup(umkSeed: try await Keystore.currentUMK(reason: "t"), passphrase: passphrase)
        guard case .registered = vm.phase else { return XCTFail("expected .registered, got \(vm.phase)") }

        XCTAssertTrue(server.recoveryRecordHoldsPasskey(username: username), "The write named the passkey.")
        let state = try await server.recoveryRecordState(username: username)
        XCTAssertEqual(state?.passkeyRequired, true)
        XCTAssertNil(state?.passkeyMissing)
        // The gated fetch is the passkey's assertion alone: nothing derived from the passphrase is sent.
        let fetched = try await server.fetchChecked(username: username)
        XCTAssertFalse(fetched.wrappedUmk.isEmpty)
        XCTAssertEqual(fetched.passkeyChecked, true)
        let claim = try XCTUnwrap(fetched.signed?.claim)
        XCTAssertTrue(String(decoding: try claim.canonicalBytes(), as: UTF8.self).hasPrefix("flagship/recovery-record/v3|"))
    }

    /// `.com` can't tell a wrong passphrase (it holds nothing derived from it): the passkey's PRF over the
    /// salt the wrong passphrase selects fails the AES-GCM unwrap on the device, with the existing sentence.
    func test_recover_wrongPassphrase_failsTheUnwrapOnTheDevice() async throws {
        try await Keystore.generateUMK(reason: "test")
        let server = MockFlagshipServerClient()
        server.simulatedLatency = 0
        await makeVM(server, user: username).setup(umkSeed: try await Keystore.currentUMK(reason: "t"), passphrase: passphrase)

        Keystore.wipe()
        let vm = makeVM(server, user: nil)
        let recovered = await vm.recover(username: username, passphrase: "totally wrong passphrase")
        XCTAssertNil(recovered)
        guard case .failed(let msg) = vm.phase else { return XCTFail("expected .failed, got \(vm.phase)") }
        XCTAssertEqual(msg, RecoveryPasskeyCopy.wrongPassphrase)
        XCTAssertEqual(server.recoveryFetchPasskeys.count, 1, "The fetch went out once, on the passkey alone.")
        XCTAssertFalse(vm.needsRecoveryCode)
    }

    // MARK: - Full enroll → gated-fetch → unwrap round-trip (+ #28 ACME)

    func test_roundTrip_enrollThenRecover_recoversOriginalUmkAndAcmeKey() async throws {
        // Device A: generate a UMK + an ACME account key, then enroll.
        try await Keystore.generateUMK(reason: "device-A")
        let originalUmk = try await Keystore.currentUMK(reason: "device-A")
        let originalUmkBytes = originalUmk.withUnsafeBytes { Data($0) }
        let acmeBefore = try Keystore.loadOrCreateAcmeAccountKey()
        let acmeIdBefore = AcmeAccountKey.accountKeyId(publicKey: acmeBefore.publicKey)

        let server = MockFlagshipServerClient()
        server.simulatedLatency = 0
        let enrollVM = makeVM(server, user: username)
        await enrollVM.setup(umkSeed: originalUmk, passphrase: passphrase)
        guard case .registered = enrollVM.phase else {
            return XCTFail("enroll failed: \(enrollVM.phase)")
        }

        // Device B: a fresh device (wipe local keystore). Recover from the
        // username + passphrase ALONE — no local UMK.
        Keystore.wipe()
        let recoverVM = makeVM(server, user: nil)
        let recovered = await recoverVM.recover(username: username, passphrase: passphrase)

        guard case .recovered = recoverVM.phase else {
            return XCTFail("recover failed: \(recoverVM.phase)")
        }
        let recoveredBytes = try XCTUnwrap(recovered).withUnsafeBytes { Data($0) }
        XCTAssertEqual(recoveredBytes, originalUmkBytes, "recovered UMK must equal the original")

        // #28 — the escrowed ACME account key was imported on the recovering
        // device, so it loads with the SAME accountKeyId.
        let acmeAfter = try Keystore.loadOrCreateAcmeAccountKey()
        XCTAssertEqual(AcmeAccountKey.accountKeyId(publicKey: acmeAfter.publicKey), acmeIdBefore,
                       "the #28 escrowed ACME account key must be restored on recovery")
    }

    func test_recover_caseInsensitiveUsername_roundTrips() async throws {
        try await Keystore.generateUMK(reason: "device-A")
        let originalUmk = try await Keystore.currentUMK(reason: "device-A")
        let originalBytes = originalUmk.withUnsafeBytes { Data($0) }

        let server = MockFlagshipServerClient()
        server.simulatedLatency = 0
        // Enroll under a MIXED-case username.
        await makeVM(server, user: "Demo1234").setup(umkSeed: originalUmk, passphrase: passphrase)

        Keystore.wipe()
        // Recover typing the username in a DIFFERENT case — lower-casing in
        // both the derivation + the Mock row key makes it match.
        let recovered = await makeVM(server, user: nil).recover(username: "DEMO1234", passphrase: passphrase)
        let recoveredBytes = try XCTUnwrap(recovered).withUnsafeBytes { Data($0) }
        XCTAssertEqual(recoveredBytes, originalBytes)
    }

    // MARK: - Recovery Phase B: rotated-key detection

    /// The fetch surfaces the account's currently registered IRK; the VM
    /// captures it and `recoveredKeyMatchesRegistered` decides instant-pair
    /// (key unchanged) vs re-pair (key rotated).
    func test_phaseB_capturesRegisteredIrkAndComparesForRotation() async throws {
        try await Keystore.generateUMK(reason: "device-A")
        let umk = try await Keystore.currentUMK(reason: "device-A")
        let irk = try await Keystore.deriveIRK(reason: "device-A")
        let irkPubHex = HexUtil.encode(irk.publicKey.rawRepresentation)

        let server = MockFlagshipServerClient()
        server.simulatedLatency = 0
        // Register the account IRK (the Worker's usernames-row analog).
        try await server.claimUsername(UsernameClaimRequest(
            request: .init(username: username, irkPub: irkPubHex, issuedAt: 1),
            signature: "00"
        ))
        await makeVM(server, user: username).setup(umkSeed: umk, passphrase: passphrase)

        Keystore.wipe()
        let vm = makeVM(server, user: nil)
        _ = await vm.recover(username: username, passphrase: passphrase)
        guard case .recovered = vm.phase else { return XCTFail("recover failed: \(vm.phase)") }

        // The registered IRK was captured from the fetch.
        XCTAssertEqual(vm.registeredIrkPubHex?.lowercased(), irkPubHex.lowercased())
        // Recovered key == registered ⇒ instant path.
        XCTAssertTrue(vm.recoveredKeyMatchesRegistered(recoveredIrkPubHex: irkPubHex))
        // A different (rotated) key ⇒ re-pair path.
        XCTAssertFalse(vm.recoveredKeyMatchesRegistered(
            recoveredIrkPubHex: String(repeating: "ab", count: 32)))
    }

    /// A pre-Phase-B Worker (or a never-claimed account) returns no registered
    /// IRK — the client stays on the instant path rather than force a re-pair.
    func test_phaseB_noRegisteredKey_staysOnInstantPath() {
        let vm = makeVM(MockFlagshipServerClient(), user: nil)
        XCTAssertNil(vm.registeredIrkPubHex)
        XCTAssertTrue(vm.recoveredKeyMatchesRegistered(recoveredIrkPubHex: "aabbccdd"))
    }

    // MARK: - The admin's code check

    /// With the code check on, recovery stops for the code BEFORE the passphrase work and any passkey
    /// sheet, then runs with it and sends it beside the assertion.
    func test_recover_codeCheckOn_asksForTheCodeFirstThenSendsIt() async throws {
        try await Keystore.generateUMK(reason: "device-A")
        let originalBytes = try await Keystore.currentUMK(reason: "device-A").withUnsafeBytes { Data($0) }
        let server = MockFlagshipServerClient()
        server.simulatedLatency = 0
        await makeVM(server, user: username).setup(umkSeed: try await Keystore.currentUMK(reason: "t"), passphrase: passphrase)
        server.recoveryTotpSecretByUser[username] = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
        RecoveryStatusCache.shared.invalidate(username: username)

        Keystore.wipe()
        let webAuthn = MockWebAuthnProvider()
        let vm = RecoveryViewModel(client: server, webAuthn: webAuthn)
        let first = await vm.recover(username: username, passphrase: passphrase)
        XCTAssertNil(first)
        guard case .failed(let msg) = vm.phase else { return XCTFail("expected .failed, got \(vm.phase)") }
        XCTAssertEqual(msg, RecoveryPasskeyCopy.codeNeeded)
        XCTAssertTrue(vm.needsRecoveryCode)
        XCTAssertTrue(webAuthn.signedChallenges.isEmpty, "No passkey sheet before the code.")
        XCTAssertTrue(server.recoveryFetchPasskeys.isEmpty, "Nothing was fetched.")

        // A wrong code: `.com` refuses it with its sentence, and the field stays.
        let second = await vm.recover(username: username, passphrase: passphrase, totpCode: "000000")
        XCTAssertNil(second)
        guard case .failed(let wrong) = vm.phase else { return XCTFail("expected .failed") }
        XCTAssertEqual(wrong, RecoveryPasskeyCopy.message(forCode: "recovery-totp-invalid"))
        XCTAssertTrue(vm.needsRecoveryCode)

        let recovered = await vm.recover(username: username, passphrase: passphrase, totpCode: "123456")
        XCTAssertEqual(try XCTUnwrap(recovered).withUnsafeBytes { Data($0) }, originalBytes)
        XCTAssertEqual(server.recoveryFetchTotpCodes.last, "123456")
        XCTAssertFalse(vm.needsRecoveryCode)
    }

    /// Without the check on, no code is sent even when one was typed.
    func test_recover_codeCheckOff_sendsNoCode() async throws {
        try await Keystore.generateUMK(reason: "device-A")
        let server = MockFlagshipServerClient()
        server.simulatedLatency = 0
        await makeVM(server, user: username).setup(umkSeed: try await Keystore.currentUMK(reason: "t"), passphrase: passphrase)
        Keystore.wipe()
        _ = await makeVM(server, user: nil).recover(username: username, passphrase: passphrase, totpCode: "123456")
        XCTAssertEqual(server.recoveryFetchTotpCodes, [nil])
    }

    // MARK: - A record from before the passkey check

    func test_recover_recordFromBeforeThePasskeyCheck_saysSetUpAgainAndFetchesNothing() async throws {
        let server = MockFlagshipServerClient()
        server.simulatedLatency = 0
        server.seedRecoveryRecord(username: username, credentialId: "aabbccdd00112233",
                                  wrappedUmk: Data(repeating: 7, count: 60).base64EncodedString(), passkey: false)
        RecoveryStatusCache.shared.invalidate(username: username)
        let webAuthn = MockWebAuthnProvider()
        let vm = RecoveryViewModel(client: server, webAuthn: webAuthn)
        let recovered = await vm.recover(username: username, passphrase: passphrase)
        XCTAssertNil(recovered)
        guard case .failed(let msg) = vm.phase else { return XCTFail("expected .failed, got \(vm.phase)") }
        XCTAssertEqual(msg, RecoveryPasskeyCopy.setUpAgain)
        XCTAssertTrue(webAuthn.signedChallenges.isEmpty)
        XCTAssertTrue(server.recoveryFetchPasskeys.isEmpty)
    }
}
