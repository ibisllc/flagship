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
/// - The disk key is not touched here: `.com`'s disk-key backup is never read by a phone (pq-suites.md §31.2), and
///   keyd seals a new one at `umk-rotate` (§33.2). A disk re-key (`flagship/disk-rekey/v1`) is built only for a
///   passphrase the caller hands in.
/// - The change ends every session a server held: each kept device pairs itself again under the new account
///   key, with the session token it already has.
/// - A re-key lost on the way (the app closed after `.com` took the change, before the outbox held them) is
///   rebuilt from what each server still reports due (`resendDue`).
public enum ServerRekeys {
    public struct Deps: @unchecked Sendable {
        public let mailbox: any SecretMailboxClient
        public let sessions: any SessionStoring
        public init(mailbox: any SecretMailboxClient, sessions: any SessionStoring) { self.mailbox = mailbox; self.sessions = sessions }
    }

    /// Set by the shell (AccountKeyRotationBar); nil on a mock run.
    nonisolated(unsafe) public static var deps: Deps?

    struct Target { let serverDomain: String; let boxPub: [UInt8]; let boxKemPub: [UInt8]? }

    private static let outboxKey = "flagship.serverRekeys.v1"

    /// The live servers with a key this device pinned (nothing is sealed to an unpinned key), with the receive key
    /// verified under it when `.com` has one (pq-suites.md §23). Re-keys go only to a server with a receive key; one
    /// without keeps reporting them due (`resendDue`).
    static func targets(username: String) async -> [Target] {
        guard let mailbox = deps?.mailbox, let pods = try? await mailbox.fetchPods(username: username.lowercased()).pods else { return [] }
        let pins = ServerKeyPins()
        var out: [Target] = []
        for p in pods where p.revokedAt == nil {
            let d = p.serverDomain.lowercased()
            guard let pin = pins.pinnedStk(d), pin.count == 32 else { continue }
            let kem = try? await BoxKem.fetchVerified(serverDomain: d, stkPub: pin,
                                                      fetchBinding: { try await mailbox.fetchBoxPqKeyBinding(serverDomain: d) },
                                                      fetchKem: { try await mailbox.fetchBoxKem(serverDomain: d) })
            out.append(Target(serverDomain: d, boxPub: Array(pin), boxKemPub: kem))
        }
        return out
    }

    /// The re-keys per server for the hop to `toEpoch`; `adminRoot` is the root the servers pin after it. `families`
    /// limits them (a resend builds only what a server reports due); a disk re-key needs the server's passphrase in
    /// `diskKeys` and the new account key `newIrk`; an SWK one needs `oldUmk`.
    static func build(targets: [Target], toEpoch: Int64, oldUmk: [UInt8]?, newUmk: [UInt8], issuedAt: Int64,
                      adminRoot: Curve25519.Signing.PrivateKey, hybrid: AccountKeyRotation.HybridSigner?,
                      families: [String: Set<String>]? = nil, diskKeys: [String: [UInt8]] = [:],
                      newIrk: Curve25519.Signing.PrivateKey? = nil) throws -> [[String: Any]] {
        guard let cgk = CloudGossip.deriveCGK(umkSeed: Data(newUmk)) else { return [] }
        let sign: AccountKeyRotation.Signer = { Array(try adminRoot.signature(for: Data($0))) }
        var out: [[String: Any]] = []
        for t in targets {
            guard let boxKemPub = t.boxKemPub else { continue }
            let want = families?[t.serverDomain] ?? ["cgk", "swk", "disk"]
            if want.contains("cgk") {
                out.append(["serverDomain": t.serverDomain, "carrier": try AccountKeyRotation.cgkRekeyCarrier(
                    serverDomain: t.serverDomain, toEpoch: toEpoch, cgk: Array(cgk), boxKemPub: boxKemPub, issuedAt: issuedAt,
                    adminRoot: sign, hybrid: hybrid)])
            }
            if want.contains("swk"), let oldUmk,
               let oldSwk = ServerKeys.deriveSwk(umkSeed: Data(oldUmk), serverId: t.serverDomain),
               let newSwk = ServerKeys.deriveSwk(umkSeed: Data(newUmk), serverId: t.serverDomain) {
                out.append(["serverDomain": t.serverDomain, "carrier": try AccountKeyRotation.swkRekeyCarrier(
                    serverDomain: t.serverDomain, toEpoch: toEpoch, oldSwk: Array(oldSwk), newSwk: Array(newSwk), boxKemPub: boxKemPub,
                    issuedAt: issuedAt, adminRoot: sign, hybrid: hybrid)])
            }
            if want.contains("disk"), let diskKey = diskKeys[t.serverDomain], let newIrk {
                out.append(["serverDomain": t.serverDomain, "carrier": try AccountKeyRotation.diskRekeyCarrier(
                    serverDomain: t.serverDomain, toEpoch: toEpoch, diskKey: diskKey, boxKemPub: boxKemPub, issuedAt: issuedAt,
                    adminRoot: sign, newIrk: { Array(try newIrk.signature(for: Data($0))) }, hybrid: hybrid)])
            }
        }
        return out
    }

    /// The servers with nothing waiting in the outbox that verified the change to `keyEpoch` and still list re-keys
    /// as due, with those families.
    static func dueFamilies(statuses: [String: AccountKeyBoxStatus], keyEpoch: Int64) -> [String: Set<String>] {
        let waiting = Set(outbox().compactMap { ($0["serverDomain"] as? String)?.lowercased() })
        var out: [String: Set<String>] = [:]
        for (domain, st) in statuses where st.trustedEpoch == keyEpoch && !st.rekeyDue.isEmpty && !waiting.contains(domain.lowercased()) {
            out[domain.lowercased()] = Set(st.rekeyDue)
        }
        return out
    }

    /// Rebuilds and sends again what each server still reports due (docs/account-key-rotation.md "Servers"). Only an
    /// admin device: each re-key needs the bare admin root (`adminRoot`). The SWK one names the key the server holds,
    /// from the account key this change retired. No disk re-key: the phone never reads `.com`'s disk-key backup.
    /// Returns the servers it sent to.
    @discardableResult
    public static func resendDue(server: any FlagshipServerClient, username: String, statuses: [String: AccountKeyBoxStatus], keyEpoch: Int64,
                                 adminRoot: Curve25519.Signing.PrivateKey, reason: String) async -> [String] {
        let due = dueFamilies(statuses: statuses, keyEpoch: keyEpoch)
        guard !due.isEmpty, let umk = Keystore.sessionUMKIfCached() else { return [] }
        let targets = await targets(username: username).filter { due[$0.serverDomain] != nil }
        guard !targets.isEmpty else { return [] }
        var retired: [[UInt8]] = []
        for r in Keystore.retiredUmks().sorted(by: { $0.epoch > $1.epoch }) {
            if let k = try? await Keystore.retiredUmk(epoch: r.epoch, reason: reason) { retired.append(k) }
        }
        let hybrid: AccountKeyRotation.HybridSigner? = QuantumSafetyService.anyStrict(username: username)
            ? await QuantumSafetyService.boundSigner(role: .adminRoot, username: username.lowercased(), edKey: adminRoot)
            : nil
        guard let items = try? build(targets: targets, toEpoch: keyEpoch, oldUmk: retired.first, newUmk: [UInt8](umk),
                                     issuedAt: Int64(Date().timeIntervalSince1970 * 1000), adminRoot: adminRoot, hybrid: hybrid,
                                     families: due), !items.isEmpty else { return [] }
        setOutbox(outbox() + items)
        await flush(server: server)
        return Array(Set(items.compactMap { $0["serverDomain"] as? String })).sorted()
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

    /// After a change this device made: the servers' re-keys to `.com`, this device paired again.
    static func afterRotation(server: any FlagshipServerClient, username: String, items: [[String: Any]]) async {
        setOutbox(outbox() + items)
        await flush(server: server)
        await repairSessions(username: username)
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
