import Foundation
import CryptoKit
import Flagship
import FlagshipAPI
import FlagshipCore

/// What the servers hold from the old account key, replaced after a change (docs/account-key-rotation.md
/// "Servers"). Mirrors the webapp's lib/serverRekeys.js and Android ServerRekeys.kt.
///
/// - The gossip key (CGK) and each server's workload key (SWK) come from the account key. The phone that
///   changed it sends each server both, derived from the new account key, sealed to the server and signed by
///   the admin root (with its hybrid half when the phone holds one), through `.com`'s re-key lane, which keeps
///   them for a server that is off. They wait in an outbox until `.com` took them.
/// - The disk key's copy on `.com` was sealed to the old account key: it is opened with that key and sealed
///   again to the new one, under `flagship/luks-rekey-confirm/v1` signed by the new key.
/// - The change ends every session a server held: each kept device pairs itself again under the new account
///   key, with the session token it already has.
public enum ServerRekeys {
    public struct Deps: @unchecked Sendable {
        public let mailbox: any SecretMailboxClient
        public let sessions: any SessionStoring
        public init(mailbox: any SecretMailboxClient, sessions: any SessionStoring) { self.mailbox = mailbox; self.sessions = sessions }
    }

    /// Set by the shell (AccountKeyRotationBar); nil on a mock run.
    nonisolated(unsafe) public static var deps: Deps?

    struct Target { let serverDomain: String; let boxPub: [UInt8] }

    private static let outboxKey = "flagship.serverRekeys.v1"
    private static let resealKey = "flagship.diskKeyReseal.v1"

    /// The live servers with a key this device pinned (nothing is sealed to an unpinned key).
    static func targets(username: String) async -> [Target] {
        guard let pods = try? await deps?.mailbox.fetchPods(username: username.lowercased()).pods else { return [] }
        let pins = ServerKeyPins()
        return pods.filter { $0.revokedAt == nil }.compactMap { p in
            let d = p.serverDomain.lowercased()
            guard let pin = pins.pinnedStk(d), pin.count == 32 else { return nil }
            return Target(serverDomain: d, boxPub: Array(pin))
        }
    }

    /// Both re-keys per server for the hop to `toEpoch`; `adminRoot` is the root the servers pin after it.
    static func build(targets: [Target], toEpoch: Int64, oldUmk: [UInt8], newUmk: [UInt8], issuedAt: Int64,
                      adminRoot: Curve25519.Signing.PrivateKey, hybrid: AccountKeyRotation.HybridSigner?) throws -> [[String: Any]] {
        guard let cgk = CloudGossip.deriveCGK(umkSeed: Data(newUmk)) else { return [] }
        let sign: AccountKeyRotation.Signer = { Array(try adminRoot.signature(for: Data($0))) }
        var out: [[String: Any]] = []
        for t in targets {
            guard let oldSwk = ServerKeys.deriveSwk(umkSeed: Data(oldUmk), serverId: t.serverDomain),
                  let newSwk = ServerKeys.deriveSwk(umkSeed: Data(newUmk), serverId: t.serverDomain) else { continue }
            out.append(["serverDomain": t.serverDomain, "carrier": try AccountKeyRotation.cgkRekeyCarrier(
                serverDomain: t.serverDomain, toEpoch: toEpoch, cgk: Array(cgk), boxIdentityPub: t.boxPub, issuedAt: issuedAt,
                adminRoot: sign, hybrid: hybrid)])
            out.append(["serverDomain": t.serverDomain, "carrier": try AccountKeyRotation.swkRekeyCarrier(
                serverDomain: t.serverDomain, toEpoch: toEpoch, oldSwk: Array(oldSwk), newSwk: Array(newSwk), boxIdentityPub: t.boxPub,
                issuedAt: issuedAt, adminRoot: sign, hybrid: hybrid)])
        }
        return out
    }

    static func outbox() -> [[String: Any]] {
        guard let data = UserDefaults.standard.data(forKey: outboxKey),
              let list = try? JSONSerialization.jsonObject(with: data) as? [[String: Any]] else { return [] }
        return list
    }

    static func setOutbox(_ items: [[String: Any]]) {
        if items.isEmpty { UserDefaults.standard.removeObject(forKey: outboxKey); return }
        if let data = try? JSONSerialization.data(withJSONObject: items) { UserDefaults.standard.set(data, forKey: outboxKey) }
    }

    /// Posts what waits; `.com` keeping it or refusing it (stale, not this account's) empties its slot.
    public static func flush(server: any FlagshipServerClient) async {
        let items = outbox()
        guard !items.isEmpty else { return }
        var left: [[String: Any]] = []
        for item in items {
            guard let domain = item["serverDomain"] as? String, let carrier = item["carrier"] as? [String: Any],
                  let body = try? JSONSerialization.data(withJSONObject: ["deposit": carrier]) else { continue }
            let path = "/api/server/\(domain.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? domain)/rekey-deposit"
            let status = (try? await server.accountKeyCall(method: "POST", path: path, authorization: nil, body: body))?.status ?? 0
            if !((200..<300).contains(status) || status == 400 || status == 403 || status == 409) { left.append(item) }
        }
        setOutbox(left)
    }

    /// The `.com` body that seals the disk key again: opened with `oldIrk`, sealed to `newIrk`, confirmed by it.
    /// Nil when the copy does not open with the old key (already sealed again, or not this account's).
    static func resealBody(serverDomain: String, sealedOnFile: Data, oldIrk: Curve25519.Signing.PrivateKey,
                           newIrk: Curve25519.Signing.PrivateKey, toEpoch: Int64, issuedAt: Int64) throws -> [String: Any]? {
        guard let diskKey = try? SecretSeal.openWithEd25519Seed(blob: sealedOnFile, recipientEd25519Seed: oldIrk.rawRepresentation) else { return nil }
        let again = try SecretSeal.sealForEd25519Recipient(plaintext: diskKey, recipientEd25519Pub: newIrk.publicKey.rawRepresentation)
        let digest = HexUtil.encode(Data(SHA256.hash(data: again)))
        let d = serverDomain.lowercased()
        let canonical = try AccountKeyRotation.canonicalLuksRekeyConfirm(serverDomain: d, toEpoch: toEpoch, sealedKeyDigestHex: digest, issuedAt: issuedAt)
        return [
            "confirm": ["serverDomain": d, "toEpoch": toEpoch, "sealedKeyDigestHex": digest, "issuedAt": issuedAt] as [String: Any],
            "sealedKey": HexUtil.encode(again),
            "signatureHex": HexUtil.encode(try newIrk.signature(for: Data(canonical))),
        ]
    }

    struct Change: Codable { let oldIrkPubHex: String; let newIrkPubHex: String; let newIrkScheme: String; let toEpoch: Int64 }

    /// Seals each server's disk key again to the new account key; returns the servers still to do.
    static func resealDiskKeys(server: any FlagshipServerClient, username: String, oldUmk: [UInt8], newUmk: [UInt8], change: Change) async throws -> [String] {
        guard let mailbox = deps?.mailbox else { return [] }
        guard let old = IrkLineage.findRegistered(umk: SymmetricKey(data: Data(oldUmk)), registeredPubHex: change.oldIrkPubHex),
              let scheme = IrkLineage.Scheme(rawValue: change.newIrkScheme) else { throw AccountKeyRotation.Failure("umk-mismatch") }
        let new = try IrkLineage.key(umk: SymmetricKey(data: Data(newUmk)), scheme: scheme, version: 1)
        guard new.pubHex == change.newIrkPubHex.lowercased() else { throw AccountKeyRotation.Failure("umk-mismatch") }
        var failed: [String] = []
        for t in await targets(username: username) {
            do {
                guard let onFile = try? await mailbox.fetchSealedLuksKey(serverDomain: t.serverDomain, username: username.lowercased()),
                      let sealed = HexUtil.decode(onFile.sealedKey) else { continue }
                guard let body = try resealBody(serverDomain: t.serverDomain, sealedOnFile: sealed, oldIrk: old.privateKey, newIrk: new.privateKey,
                                                toEpoch: change.toEpoch, issuedAt: Int64(Date().timeIntervalSince1970 * 1000)) else { continue }
                let path = "/api/server/\(t.serverDomain)/sealed-luks-key/rekey"
                let status = try await server.accountKeyCall(method: "POST", path: path, authorization: nil,
                                                             body: try JSONSerialization.data(withJSONObject: body)).status
                if !(200..<300).contains(status) && status != 409 { failed.append(t.serverDomain) }
            } catch {
                failed.append(t.serverDomain)
            }
        }
        return failed
    }

    /// After a change this device made: the servers' re-keys to `.com`, the disk keys sealed again, this device paired again.
    static func afterRotation(server: any FlagshipServerClient, username: String, oldUmk: [UInt8], newUmk: [UInt8], change: Change,
                              items: [[String: Any]]) async {
        setOutbox(outbox() + items)
        await flush(server: server)
        let failed = try? await resealDiskKeys(server: server, username: username, oldUmk: oldUmk, newUmk: newUmk, change: change)
        if failed == nil || !(failed ?? []).isEmpty {
            UserDefaults.standard.set(try? JSONEncoder().encode(change), forKey: resealKey)
        } else {
            UserDefaults.standard.removeObject(forKey: resealKey)
        }
        await repairSessions(username: username)
    }

    /// A reseal that did not finish, done with the retired account key of that change (within this unlock).
    public static func retryDiskReseal(server: any FlagshipServerClient, username: String, reason: String) async {
        guard let data = UserDefaults.standard.data(forKey: resealKey), let change = try? JSONDecoder().decode(Change.self, from: data),
              let umk = Keystore.sessionUMKIfCached() else { return }
        for r in Keystore.retiredUmks() {
            guard let old = try? await Keystore.retiredUmk(epoch: r.epoch, reason: reason) else { continue }
            if let failed = try? await resealDiskKeys(server: server, username: username, oldUmk: old, newUmk: [UInt8](umk), change: change), failed.isEmpty {
                UserDefaults.standard.removeObject(forKey: resealKey)
                return
            }
        }
    }

    /// This device pairs itself again with every server it had a session on, under the token it holds.
    public static func repairSessions(username: String, reason: String = String(localized: "Get your new account key")) async {
        guard let deps else { return }
        let u = username.lowercased()
        guard let irk = try? await Keystore.deriveIRK(reason: reason) else { return }
        for t in await targets(username: u) {
            guard let token = await deps.sessions.sessionToken(forPodId: PodInfo.podId(forFqdn: t.serverDomain)) else { continue }
            do {
                let order = try CreateTimePairing.build(username: u, serverDomain: t.serverDomain, irk: irk, token: token)
                let body = try PairingOrderDeposit.buildDeposit(username: u, serverDomain: t.serverDomain, pairingOrderJson: order.pairingOrderJson,
                                                                boxIdentityPub: Data(t.boxPub), irk: irk)
                try await deps.mailbox.depositPairing(serverDomain: t.serverDomain, body: body)
            } catch {
                continue
            }
        }
    }
}
