import Foundation
import Observation
import CryptoKit
import Flagship
import FlagshipAPI
import FlagshipCore

/// Phase 3b — ADMIN side of cross-device QR pairing
/// (collaborators, no shared iCloud). Backs Settings → Devices → Add
/// device.
///
/// Flow:
///   1. `start()` — mint an ephemeral X25519 keypair + a relay session
///      id, derive the SAS/AEAD material seam, and publish a pairing QR
///      that encodes a UNIVERSAL LINK
///      `https://flagshipserver.com/join?sid=…&pk=<adminPubB64u>`.
///   2. Open the relay as the originator and AWAIT the incoming device's
///      sealed fresh-device-pubkey hello.
///   3. On hello, derive + show the 6-digit SAS; the admin verifies it
///      matches the incoming screen and taps "Confirm codes match".
///   4. Build a `DeviceAdmit{ username:<thisAccount>, newDevicePubHex,
///      issuedAt }`, sign it with the account's CURRENT IRK
///      (`Keystore.deriveIRK`), AEAD-seal `{ umkSeedHex, admit, admitSig }`
///      and DELIVER it over the relay.
///
/// SAFEGUARDS (admin side): a 90s single-use session TTL; the QR is
/// blanked under screen capture + the session is invalidated on
/// screenshot (driven by the view via `invalidate()`); a prominent risk
/// warning lives in the screen copy. See docs/login-and-account-redesign.md
/// "Safeguards (required for Phase 3b)".
@MainActor
@Observable
public final class AddDeviceViewModel {

    /// Single-use pairing session TTL (seconds). A leaked still of the
    /// QR is useless once this elapses.
    public static let sessionTtlSeconds: TimeInterval = 90

    public enum Phase: Equatable, Sendable {
        /// QR is showing; waiting for the incoming device to connect +
        /// push its device pubkey.
        case waitingForDevice(qrUrl: String)
        /// The incoming device connected; show the SAS. `gateExpired`
        /// flips true after a 600ms anti-double-tap gate so the
        /// "Confirm codes match" button can't be reflexively tapped.
        case confirmMatch(qrUrl: String, matchCode: String, gateExpired: Bool)
        /// Sealing + delivering the UMK bundle to the incoming device.
        case admitting
        /// The incoming device received the bundle. Done.
        case admitted(deviceDisplayNameHint: String?)
        /// Recoverable failure; the screen offers a retry.
        case failed(String)
        /// The session was invalidated (screenshot / TTL / cancel).
        case invalidated(String)
    }

    public private(set) var phase: Phase = .failed(String(localized: "Not started"))

    /// D-4 — the assurance-gated "Also make this device an admin" toggle.
    /// Default OFF. Bound by `AddDeviceScreen`, and offered ONLY here (the
    /// synchronous, admin-initiated, SAS-confirmed ceremony — join stories
    /// 1–2). It is NEVER surfaced on the async approve-a-request path
    /// (`JoinAccountViewModel` incoming / secret-request approvals — story 3),
    /// which has no `AddDeviceViewModel` and thus no toggle at all: the gate
    /// is STRUCTURAL. When ON (and this device holds the master root), the
    /// admin root signs a grant with the `admin` scope to the new device's own
    /// key; the root itself is never sealed into the bundle.
    public var promoteNewDeviceToAdmin: Bool = false

    /// True iff THIS device currently holds the admin master root — only such
    /// a device signs an admin grant (§8.2). The screen hides / greys the
    /// promote toggle when false.
    public let canPromoteToAdmin: Bool

    private let account: String
    private let relay: any PairingRelayClient
    /// Seam so tests can supply the account IRK without piercing the
    /// Secure Enclave. Defaults to `Keystore.deriveIRK` (the account's
    /// CURRENT IRK — the vouch authority).
    private let deriveIRK: @MainActor (String) async throws -> Curve25519.Signing.PrivateKey
    /// Seam so tests can supply the UMK seed (the bundle payload)
    /// without piercing the Secure Enclave. Defaults to reading the
    /// active profile's UMK from the Keystore.
    private let currentUMKHex: @MainActor (String) async throws -> String
    /// Seam so tests can supply the ADMIN MASTER ROOT private seed (lowercased
    /// hex) without piercing the Secure Enclave, to sign the new device's grant.
    /// Called whenever `canPromoteToAdmin`. Defaults to unsealing the active profile's
    /// admin root (`Keystore.adminRootKey`) and hex-encoding its raw seed.
    private let adminRootSeedHex: @MainActor (String) async throws -> String
    private let adminSigner: @MainActor (String) async throws -> Curve25519.Signing.PrivateKey?

    private var ephemeralSk: Curve25519.KeyAgreement.PrivateKey?
    private var aeadKey: SymmetricKey?
    /// Device pairing v2: the incoming device's X25519 handshake key and its X-Wing pairing key.
    private var incomingHandshakePub: Data?
    private var incomingKemPub: [UInt8]?
    private var sid: String?
    private var incomingDevicePubHex: String?
    private var incomingDeviceId: String?
    private var ttlTask: Task<Void, Never>?

    public init(
        account: String,
        relay: any PairingRelayClient,
        deriveIRK: @escaping @MainActor (String) async throws -> Curve25519.Signing.PrivateKey = { reason in
            try await Keystore.deriveIRK(reason: reason)
        },
        currentUMKHex: @escaping @MainActor (String) async throws -> String = { reason in
            let umk = try await Keystore.currentUMK(reason: reason)
            return HexUtil.encode(umk.withUnsafeBytes { Data($0) })
        },
        canPromoteToAdmin: Bool = Keystore.hasAdminRoot,
        adminRootSeedHex: @escaping @MainActor (String) async throws -> String = { reason in
            let key = try await Keystore.adminRootKey(reason: reason)
            return HexUtil.encode(key.rawRepresentation)
        },
        adminSigner: @escaping @MainActor (String) async throws -> Curve25519.Signing.PrivateKey? = { reason in
            Keystore.isAdminDevice ? try await Keystore.adminSigningKey(reason: reason) : nil
        }
    ) {
        self.adminSigner = adminSigner
        self.account = account
        self.relay = relay
        self.deriveIRK = deriveIRK
        self.currentUMKHex = currentUMKHex
        self.canPromoteToAdmin = canPromoteToAdmin
        self.adminRootSeedHex = adminRootSeedHex
    }

    /// Mint the session + show the QR, then await the incoming device.
    ///
    /// The admin mints an ephemeral X25519 keypair and a relay session
    /// id, shows the QR (its public key + sid), then opens the relay and
    /// AWAITS the incoming device's fresh device pubkey. The SAS + AEAD
    /// key are symmetric in `X25519(adminSk, incomingPk)`, so they're
    /// derived only once the incoming pubkey arrives — and the SAME key
    /// then seals the UMK bundle back. The bundle is sealed ONLY after
    /// the human confirms the SAS.
    public func start() async {
        let sk = Curve25519.KeyAgreement.PrivateKey()
        let session = SerialGen.random()
        ephemeralSk = sk
        sid = session
        let qr = PairingQr.joinUrl(sid: session, adminEphemeralPub: sk.publicKey.rawRepresentation)
        phase = .waitingForDevice(qrUrl: qr)
        startTtl()

        do {
            let devicePubRaw = try await relay.adminAwaitDevicePubkey(
                sid: session,
                adminPrivateKey: sk
            )
            let helloLen = DevicePairingPq.helloKeyLen
            guard devicePubRaw.count == helloLen + 48,
                  let hello = try? DevicePairingPq.splitHelloKey(Data(devicePubRaw.prefix(helloLen)))
            else {
                phase = .failed(String(localized: "The other device sent an invalid key."))
                return
            }
            let deviceSigningPublicKey = Data(devicePubRaw.dropFirst(helloLen).prefix(32))
            let deviceIdBytes = Data(devicePubRaw.suffix(16))
            // Derive the real shared material against the incoming device's hello key (v2: the code
            // commits to its X-Wing pairing key) — the SAS the human compares + the AEAD seal key.
            let material = try DevicePairingPq.material(privateKey: sk, peerX25519: hello.x25519, kemPublicKey: hello.kem)
            aeadKey = material.aeadKey
            incomingHandshakePub = hello.x25519
            incomingKemPub = hello.kem
            incomingDevicePubHex = HexUtil.encode(deviceSigningPublicKey)
            incomingDeviceId = HexUtil.encode(deviceIdBytes)
            phase = .confirmMatch(qrUrl: qr, matchCode: material.matchCode, gateExpired: false)
            // 600ms anti-double-tap gate.
            Task { [weak self] in
                try? await Task.sleep(nanoseconds: 600_000_000)
                guard let self else { return }
                if case .confirmMatch(let q, let m, _) = self.phase {
                    self.phase = .confirmMatch(qrUrl: q, matchCode: m, gateExpired: true)
                }
            }
        } catch PairingRelayError.unavailable {
            phase = .failed(PairingRelayError.addDeviceUnavailable)
        } catch is PairingRelayError {
            if case .invalidated = phase { return }
            phase = .failed(String(localized: "Pairing didn't complete. Show a new code and try again."))
        } catch {
            phase = .failed(HumanError.humanize(error))
        }
    }

    /// The admin verified the SAS visually and tapped "Confirm codes
    /// match". Builds + signs the DeviceAdmit, seals the bundle, and
    /// delivers it. No-op until the anti-double-tap gate has elapsed.
    public func confirmMatch() async {
        guard case .confirmMatch(_, _, true) = phase,
              let sid, let aeadKey, let devicePubHex = incomingDevicePubHex,
              let deviceId = incomingDeviceId, let adminSk = ephemeralSk,
              let incomingHandshake = incomingHandshakePub, let incomingKem = incomingKemPub
        else { return }
        phase = .admitting
        do {
            let issuedAt = Int64(Date().timeIntervalSince1970 * 1000)
            let admit = DeviceAdmit(
                username: account,
                deviceId: deviceId,
                newDevicePubHex: devicePubHex,
                issuedAt: issuedAt
            )
            let irk = try await deriveIRK(String(localized: "Add a device to your Flagship account"))
            // An admin vouches for the admit (the admin root, or an admin by grant's own device key); the account key
            // only where the account pins no admin root (docs/account-key-rotation.md).
            let admitSigner = (try? await adminSigner(String(localized: "Add a device to your Flagship account"))) ?? irk
            let admitSig = try admit.sign(with: admitSigner)
            let umkHex = try await currentUMKHex(String(localized: "Share your account key with the new device"))

            // Promote-at-add by grant (docs/account-key-rotation.md): the admin root signs a grant with the
            // `admin` scope to the new device's OWN key; the root itself never leaves this device. A member's grant
            // is signed by the root too, so `.com` holds no grant the account key alone could have made.
            var root: Curve25519.Signing.PrivateKey?
            if canPromoteToAdmin, let seed = HexUtil.decode(try await adminRootSeedHex(String(localized: "Add a device to your Flagship account"))) {
                root = try Curve25519.Signing.PrivateKey(rawRepresentation: seed)
            }
            let grantId = UUID().uuidString.lowercased()
            let promoted = promoteNewDeviceToAdmin && root != nil
            let scopes = promoted
                ? DeviceCapabilityGrantEnvelope.deviceScopeOrder
                : DeviceCapabilityGrantEnvelope.memberScopes
            let expiresAt = issuedAt + 90 * 24 * 3_600_000
            let grantEnvelope = DeviceCapabilityGrantEnvelope(
                grantId: grantId,
                username: account,
                deviceId: deviceId,
                devicePubKeyHex: devicePubHex,
                scopes: scopes,
                issuedAt: issuedAt,
                expiresAt: expiresAt
            )
            let grantSigner = root ?? irk
            let grantSignature = try grantSigner.signature(for: grantEnvelope.canonicalBytes())
            let grantPq = await QuantumSafetyService.grantCompanion(
                grantEnvelope, rootKey: grantSigner, role: root != nil ? .adminRoot : .accountIrk, username: account)

            let bundle = PairingBundle(
                umkSeedHex: umkHex,
                admit: .init(
                    username: account,
                    deviceId: deviceId,
                    newDevicePubHex: devicePubHex,
                    issuedAt: issuedAt
                ),
                admitSig: HexUtil.encode(admitSig),
                irkPubHex: HexUtil.encode(irk.publicKey.rawRepresentation),
                grant: .init(
                    grantId: grantId,
                    username: account,
                    deviceId: deviceId,
                    devicePubHex: devicePubHex,
                    scopes: scopes,
                    issuedAt: issuedAt,
                    expiresAt: expiresAt,
                    signerRoot: root != nil ? "admin-root" : "membership"
                ),
                grantSignature: HexUtil.encode(Data(grantSignature)),
                grantPqSignature: grantPq,
                adminRootPubHex: root.map { HexUtil.encode($0.publicKey.rawRepresentation) }
                    ?? (Keystore.hasAdminGrant ? Keystore.accountKeyAdminRootPin() : nil),
                admitSignerPubHex: HexUtil.encode(admitSigner.publicKey.rawRepresentation)
            )
            let payload = try bundle.encoded()
            // The account root is hybrid-sealed (X-Wing) to the new device's pairing key, inside the leg key.
            let inner = try DevicePairingPq.sealBundle(
                kemPublicKey: incomingKem,
                adminX25519: adminSk.publicKey.rawRepresentation,
                incomingX25519: incomingHandshake,
                deviceIdHex: deviceId,
                bundle: payload,
                issuedAt: UInt64(issuedAt)
            )
            let sealed = try QrRelay.seal(payload: inner, with: aeadKey)
            try await relay.adminDeliverBundle(
                sid: sid,
                ciphertextBase64Url: sealed.ciphertextBase64Url,
                nonceBase64Url: sealed.nonceBase64Url
            )
            ttlTask?.cancel()
            phase = .admitted(deviceDisplayNameHint: nil)
            await relay.close()
        } catch {
            phase = .failed(String(localized: "Couldn't add the device. \(HumanError.humanize(error))"))
        }
    }

    /// Safeguard #1 — invalidate the pairing session (screenshot taken,
    /// TTL elapsed, or the user backed out). Tears down the relay so a
    /// leaked QR still can't complete a pairing.
    public func invalidate(reason: String = String(localized: "For your security this pairing code was cancelled. Start again to add a device.")) {
        ttlTask?.cancel()
        // Don't clobber a successful admit.
        if case .admitted = phase { return }
        phase = .invalidated(reason)
        Task { await relay.close() }
    }

    public func cancel() async {
        ttlTask?.cancel()
        await relay.close()
    }

    private func startTtl() {
        ttlTask?.cancel()
        ttlTask = Task { [weak self] in
            try? await Task.sleep(nanoseconds: UInt64(Self.sessionTtlSeconds * 1_000_000_000))
            guard let self, !Task.isCancelled else { return }
            switch self.phase {
            case .admitted, .invalidated, .admitting:
                return
            default:
                self.invalidate(reason: String(localized: "This pairing code expired. Start again to add a device."))
            }
        }
    }

    /// Test surface — drive the SAS-confirm gate without the 600ms wait.
    func _forceGateExpiredForTests() {
        if case .confirmMatch(let q, let m, _) = phase {
            phase = .confirmMatch(qrUrl: q, matchCode: m, gateExpired: true)
        }
    }
}
