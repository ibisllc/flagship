import Foundation
import CryptoKit
import Flagship
import FlagshipAPI
import FlagshipCore

/// Which device of the account this phone is, after a recovery or any unlock whose device id `.com` never confirmed
/// (docs/multi-device.md "A recovered device"). The account's live devices come from `GET /api/users/:u/device-grants`
/// under a read token the account key mints. In order:
///
/// 1. the current id is a live device whose key this phone holds: keep it;
/// 2. a live device whose key this phone holds (stored here) or derives (only for an id this phone has evidence
///    for: the id it kept at sign-out, or one its PQ device keys name): adopt that id;
/// 3. the id kept at sign-out is still live but its key is gone: the admin root gives it a new key (same scopes);
/// 4. otherwise register the current id as a member device.
///
/// Whatever it settles on is saved, so a later cold start keeps that id and never registers yet another device.
/// A derived key alone never adopts another id: a member device that never moved off its derived key would match
/// too, and two phones would share one entry.
@MainActor
public enum RecoveredDeviceAdoption {

    public enum Outcome: Equatable, Sendable {
        /// The saved id was confirmed before; nothing was read.
        case alreadyConfirmed
        case kept(String)
        case adopted(String)
        case reclaimed(String)
        case registered(String)
        /// The device list or the registration couldn't be had; the next unlock tries again.
        case unavailable
    }

    public struct LiveDevice: Equatable, Sendable {
        public let deviceId: String
        public let devicePubHex: String
        public let scopes: [String]
    }

    public struct Deps {
        public var confirmedId: () -> String?
        public var formerId: () -> String?
        /// Other ids this phone has local evidence for (its PQ device keys name them).
        public var localIds: () -> [String] = { [] }
        public var grants: () async -> Any?
        public var storedKeyPub: (String) -> String?
        public var derivedKeyPub: (String) -> String?
        /// Gives the kept id's entry a new key under the admin root; false without one.
        public var reclaim: (_ deviceId: String, _ oldPubHex: String, _ scopes: [String]) async -> Bool
        public var register: (String) async -> AccountKeyRotationService.SelfRegistration
        /// Makes `id` this profile's device id and saves it.
        public var adopt: (String) -> Void
        /// Remembers `id` as confirmed and drops the id kept at sign-out.
        public var confirm: (String) -> Void
        public var now: () -> Int64

        public init(confirmedId: @escaping () -> String?, formerId: @escaping () -> String?,
                    localIds: @escaping () -> [String] = { [] }, grants: @escaping () async -> Any?,
                    storedKeyPub: @escaping (String) -> String?, derivedKeyPub: @escaping (String) -> String?,
                    reclaim: @escaping (String, String, [String]) async -> Bool,
                    register: @escaping (String) async -> AccountKeyRotationService.SelfRegistration,
                    adopt: @escaping (String) -> Void, confirm: @escaping (String) -> Void,
                    now: @escaping () -> Int64 = { Int64(Date().timeIntervalSince1970 * 1000) }) {
            self.confirmedId = confirmedId; self.formerId = formerId; self.localIds = localIds; self.grants = grants
            self.storedKeyPub = storedKeyPub; self.derivedKeyPub = derivedKeyPub; self.reclaim = reclaim
            self.register = register; self.adopt = adopt; self.confirm = confirm; self.now = now
        }
    }

    public static func run(account: String, currentId: String, deps: Deps) async -> Outcome {
        let current = currentId.lowercased()
        if let c = deps.confirmedId(), c.lowercased() == current { return .alreadyConfirmed }
        guard let body = await deps.grants() else { return .unavailable }
        let live = liveDevices(body, account: account, now: deps.now())
        let former = deps.formerId()?.lowercased()
        let local = Set(deps.localIds().map { $0.lowercased() } + [current] + (former.map { [$0] } ?? []))
        func ours(_ d: LiveDevice) -> Bool {
            if deps.storedKeyPub(d.deviceId)?.lowercased() == d.devicePubHex { return true }
            guard local.contains(d.deviceId) else { return false }
            return deps.derivedKeyPub(d.deviceId)?.lowercased() == d.devicePubHex
        }
        func settle(_ id: String) { deps.adopt(id); deps.confirm(id) }
        if live.contains(where: { $0.deviceId == current && ours($0) }) {
            settle(current)
            return .kept(current)
        }
        if let d = live.first(where: ours) {
            settle(d.deviceId)
            return .adopted(d.deviceId)
        }
        if let former, let d = live.first(where: { $0.deviceId == former }),
           await deps.reclaim(d.deviceId, d.devicePubHex, d.scopes) {
            settle(d.deviceId)
            return .reclaimed(d.deviceId)
        }
        switch await deps.register(current) {
        case .registered, .present:
            settle(current)
            return .registered(current)
        case .failed:
            return .unavailable
        }
    }

    /// The live (unrevoked, unexpired) devices in a `/device-grants` body, one per device with its grants' scopes merged,
    /// in a stable order.
    public static func liveDevices(_ body: Any?, account: String, now: Int64) -> [LiveDevice] {
        let listed = ((body as? [String: Any])?["grants"] as? [Any]) ?? []
        let user = account.lowercased()
        var byId: [String: (pub: String, scopes: Set<String>)] = [:]
        for raw in listed {
            guard let g = raw as? [String: Any], (g["username"] as? String)?.lowercased() == user,
                  let id = (g["deviceId"] as? String)?.lowercased(), AccountMetadata.isDeviceId(id),
                  let pub = (g["devicePubHex"] as? String)?.lowercased(), pub.utf8.count == 64, pub.allSatisfy(\.isHexDigit),
                  let exp = g["expiresAt"] as? NSNumber, exp.int64Value > now,
                  g["revokedAt"] == nil || g["revokedAt"] is NSNull else { continue }
            let scopes = ((g["scopes"] as? [Any]) ?? []).compactMap { $0 as? String }
            if let have = byId[id] {
                guard have.pub == pub else { continue }
                byId[id] = (pub, have.scopes.union(scopes))
            } else {
                byId[id] = (pub, Set(scopes))
            }
        }
        return byId.keys.sorted().map { id in
            let v = byId[id]!
            return LiveDevice(deviceId: id, devicePubHex: v.pub,
                              scopes: DeviceCapabilityGrantEnvelope.deviceScopeOrder.filter { v.scopes.contains($0) })
        }
    }

    // MARK: - Live wiring

    private static let confirmedKeyPrefix = "flagship.device-id-confirmed."

    public static func live(server: any FlagshipServerClient, state: AppState, username: String, umk: Data,
                            adminRoot: @escaping () async -> Curve25519.Signing.PrivateKey?,
                            defaults: UserDefaults = .standard) -> Deps {
        let u = username.lowercased()
        return Deps(
            confirmedId: { defaults.string(forKey: confirmedKeyPrefix + u) },
            formerId: { Keystore.formerAccountDeviceId(accountId: u) },
            localIds: { PqKeyStore.shared.deviceSubjects().map(\.id) },
            grants: { await deviceGrants(username: u) },
            storedKeyPub: { id in
                Keystore.storedAccountDeviceSigningKey(accountId: u, deviceId: id).map { HexUtil.encode($0.publicKey.rawRepresentation) }
            },
            derivedKeyPub: { id in
                (try? AccountMetadata.deriveAccountDeviceKey(umk: umk, accountId: u, deviceId: id))
                    .map { HexUtil.encode($0.publicKey.rawRepresentation) }
            },
            reclaim: { id, oldPub, scopes in
                guard let adminRoot = await adminRoot() else { return false }
                return await AccountKeyRotationService.reclaimFormerDevice(server: server, username: u, deviceId: id, oldPubHex: oldPub,
                                                                           scopes: scopes, adminRoot: adminRoot)
            },
            register: { id in
                await AccountKeyRotationService.registerSelfIfMissing(server: server, username: u, deviceId: id, umk: umk)
            },
            adopt: { id in
                guard state.currentUser?.lowercased() == u else { return }
                state.adoptRegisteredDeviceId(id)
            },
            confirm: { id in
                defaults.set(id, forKey: confirmedKeyPrefix + u)
                Keystore.clearFormerAccountDeviceId(accountId: u)
            }
        )
    }

    /// The account's device book, read with a token the account key (IRK) mints: a device that isn't registered yet
    /// can't mint one with its own key.
    static func deviceGrants(username u: String) async -> Any? {
        guard let irk = Keystore.sessionIRKIfCached(),
              let credential = AccountReadCredentials(storedDeviceKey: { _, _ in nil }, sessionUMK: { nil }, sessionIRK: { irk })
                .credentials(username: u, deviceId: "").first,
              let token = try? await LiveAccountReadTokenMinter().mintAccountReadToken(username: u, credential: credential).token,
              let path = u.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed)
        else { return nil }
        var req = URLRequest(url: Endpoints.controlBaseUrl.appendingPathComponent("api/users/\(path)/device-grants"), timeoutInterval: 15)
        req.cachePolicy = .reloadIgnoringLocalCacheData
        req.setValue("Bearer \(token)", forHTTPHeaderField: "authorization")
        guard let (data, res) = try? await URLSession.shared.gatedData(for: req), (res as? HTTPURLResponse)?.statusCode == 200 else { return nil }
        return try? JSONSerialization.jsonObject(with: data)
    }
}
