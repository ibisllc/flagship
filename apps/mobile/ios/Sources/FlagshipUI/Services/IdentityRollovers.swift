import Foundation
import CryptoKit
import Flagship
import FlagshipAPI
import FlagshipCore

/// After an account-key change (docs/account-key-rotation.md "Other owners' servers"): this phone moves its shares
/// and the apps it joined on other people's servers to the new account key's keys, and "Shared with me" to the new
/// key's list. Runs after a change this phone made or took, then at each check until every one moved. The pure part
/// is `IdentityRollover` (FlagshipCore); this wires the Keychain and the network.
@MainActor
public enum IdentityRollovers {
    nonisolated static let store = IdentityRollover.DoneStore()

    /// A change this phone made: its moves go at the next check (it holds the session then).
    nonisolated static func markPending(toEpoch: Int64) {
        store.save(toEpoch: toEpoch, done: [], total: 0)
    }

    /// The progress card's count while some wait, else nil.
    nonisolated public static func progress() -> IdentityRollover.Progress? { store.progress() }

    private struct LiveIO: IdentityRollover.IO {
        let server: any FlagshipServerClient
        let username: String
        let deviceId: String
        let flow: ServerShareMemberFlow
        let client: ServerShareClient
        let deviceKey: Curve25519.Signing.PrivateKey

        func inbox(umk: Data) async throws -> [SharedServerEntry] { try await flow.inbox(seed: umk) }
        func saveInbox(umk: Data, entry: SharedServerEntry) async throws { try await flow.saveInboxEntry(entry, seed: umk) }
        func deleteInbox(umk: Data, entryId: String) async throws { try await flow.deleteInboxEntry(entryId, seed: umk) }
        func attest(keyPubHex: String) async -> [String: Any]? {
            let path = "/api/accounts/\(username)/devices/\(deviceId)/rollover-key-attestation"
            let at = Int64(Date().timeIntervalSince1970 * 1000)
            guard let msg = try? IdentityRollover.canonicalAttestationRequest(username: username, deviceId: deviceId, keyPubHex: keyPubHex, issuedAt: at),
                  let sig = try? deviceKey.signature(for: msg),
                  let auth = try? await MainActor.run(body: {
                      try AccountKeyRotationService.authorization(deviceKey, username: username, deviceId: deviceId, method: "POST", path: path)
                  })
            else { return nil }
            let body: [String: Any] = ["request": ["username": username, "deviceId": deviceId, "keyPubHex": keyPubHex, "issuedAt": at],
                                       "signature": HexUtil.encode(Data(sig))]
            let answer = try? await server.accountKeyJson(method: "POST", path: path, authorization: auth, body: body)
            return answer?["attestation"] as? [String: Any]
        }
        func post(host: String, path: String, body: [String: Any]) async -> (Int, String?) {
            await client.boxPostJSON(serverDomain: host, path: path, body: body)
        }
        func joinedApps() -> [(host: String, appRef: String)] { InviteOwnerStore().joinedApps() }
        func dataApex() -> String { Endpoints.dataApex }
        func now() -> Int64 { Int64(Date().timeIntervalSince1970 * 1000) }
    }

    /// One pass: nothing to do unless a change is pending (`toEpoch` names one this phone just took).
    @discardableResult
    public static func run(server: any FlagshipServerClient, username: String, deviceId: String, toEpoch: Int64? = nil,
                           reason: String) async -> IdentityRollover.Progress? {
        let u = username.lowercased()
        guard let epoch = toEpoch ?? store.pending(), let umk = Keystore.sessionUMKIfCached(),
              let key = AccountKeyRotationService.deviceKey(username: u, deviceId: deviceId) else { return nil }
        var retired: [Data] = []
        for r in Keystore.retiredUmks().sorted(by: { $0.epoch > $1.epoch }) {
            if let k = try? await Keystore.retiredUmk(epoch: r.epoch, reason: reason) { retired.append(Data(k)) }
        }
        guard !retired.isEmpty else { return nil }
        let client = ServerShareServices.client
        let io = LiveIO(server: server, username: u, deviceId: deviceId,
                        flow: ServerShareMemberFlow(client: client, umkSeed: ServerShareServices.umkSeed),
                        client: client, deviceKey: key)
        return await IdentityRollover.run(newUmk: umk, retired: retired, toEpoch: epoch, io: io, store: store)
    }
}
