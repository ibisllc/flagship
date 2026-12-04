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
/// - The disk's keyslot: a removed device may have kept the disk passphrase, so each server with a copy on `.com`
///   is sent the passphrase it opens with now (`flagship/disk-rekey/v1`, sealed to it, signed by the admin root,
///   confirmed by the new account key); the server adds a fresh one and kills the old.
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
    private static let resealKey = "flagship.diskKeyReseal.v1"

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

    /// The disk passphrase `.com` keeps for `serverDomain`: the hybrid copy (pq-suites.md §24) opened with the account
    /// receive key of the first of `umks` that opens it, a pre-0.5 copy with the first of `irks`; nil when there is no
    /// copy (an unencrypted server) or none does.
    static func diskKeyOnFile(serverDomain: String, username: String, irks: [Curve25519.Signing.PrivateKey], umks: [[UInt8]] = []) async -> [UInt8]? {
        guard let mailbox = deps?.mailbox,
              let onFile = try? await mailbox.fetchSealedLuksKey(serverDomain: serverDomain, username: username.lowercased()),
              let sealed = HexUtil.decode(onFile.sealedKey) else { return nil }
        if DiskDeposit.isHybrid([UInt8](sealed)) {
            for umk in umks {
                if let seed = try? DiskDeposit.accountKemSeed(umk: umk),
                   let key = try? DiskDeposit.open(kemSeed: seed, serverDomain: serverDomain, sealed: [UInt8](sealed)) { return key }
            }
            return nil
        }
        for irk in irks {
            if let key = try? SecretSeal.openWithEd25519Seed(blob: sealed, recipientEd25519Seed: irk.rawRepresentation) { return [UInt8](key) }
        }
        return nil
    }

    /// Every account key `umk` makes, in each scheme (a retired key's public half is not kept here).
    static func allIrks(umk: [UInt8]) -> [Curve25519.Signing.PrivateKey] {
        IrkLineage.Scheme.allCases.flatMap { scheme in (1...4).compactMap { try? IrkLineage.key(umk: SymmetricKey(data: Data(umk)), scheme: scheme, version: $0).privateKey } }
    }

    /// Each target's passphrase from `.com`'s copy, opened with `irks` (the old key before the copy is sealed again).
    static func diskKeys(targets: [Target], username: String, irks: [Curve25519.Signing.PrivateKey], umks: [[UInt8]] = []) async -> [String: [UInt8]] {
        var out: [String: [UInt8]] = [:]
        for t in targets {
            if let k = await diskKeyOnFile(serverDomain: t.serverDomain, username: username, irks: irks, umks: umks) { out[t.serverDomain] = k }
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
    /// from the account key this change retired; the disk one reads `.com`'s copy with the new key or a retired one.
    /// Returns the servers it sent to.
    @discardableResult
    public static func resendDue(server: any FlagshipServerClient, username: String, statuses: [String: AccountKeyBoxStatus], keyEpoch: Int64,
                                 adminRoot: Curve25519.Signing.PrivateKey, reason: String) async -> [String] {
        let due = dueFamilies(statuses: statuses, keyEpoch: keyEpoch)
        guard !due.isEmpty, let umk = Keystore.sessionUMKIfCached() else { return [] }
        let targets = await targets(username: username).filter { due[$0.serverDomain] != nil }
        guard !targets.isEmpty else { return [] }
        let newIrk = try? await Keystore.deriveIRK(reason: reason)
        var retired: [[UInt8]] = []
        for r in Keystore.retiredUmks().sorted(by: { $0.epoch > $1.epoch }) {
            if let k = try? await Keystore.retiredUmk(epoch: r.epoch, reason: reason) { retired.append(k) }
        }
        let irks = [newIrk].compactMap { $0 } + retired.flatMap { allIrks(umk: $0) }
        let disk = await diskKeys(targets: targets.filter { due[$0.serverDomain]?.contains("disk") == true }, username: username, irks: irks,
                                  umks: [[UInt8](umk)] + retired)
        let hybrid: AccountKeyRotation.HybridSigner? = QuantumSafetyService.anyStrict(username: username)
            ? await QuantumSafetyService.boundSigner(role: .adminRoot, username: username.lowercased(), edKey: adminRoot)
            : nil
        guard let items = try? build(targets: targets, toEpoch: keyEpoch, oldUmk: retired.first, newUmk: [UInt8](umk),
                                     issuedAt: Int64(Date().timeIntervalSince1970 * 1000), adminRoot: adminRoot, hybrid: hybrid,
                                     families: due, diskKeys: disk, newIrk: newIrk), !items.isEmpty else { return [] }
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

    /// The `.com` body that seals the disk key again: opened with `oldIrk`, sealed to `newIrk`, confirmed by it.
    /// Nil when the copy does not open with the old key (already sealed again, or not this account's).
    static func resealBody(serverDomain: String, sealedOnFile: Data, oldIrk: Curve25519.Signing.PrivateKey, oldUmk: [UInt8],
                           newIrk: Curve25519.Signing.PrivateKey, newUmk: [UInt8], toEpoch: Int64, issuedAt: Int64) throws -> [String: Any]? {
        // Opened with the old account root (hybrid, pq-suites.md §24) or the old account key (a pre-0.5 copy); a copy
        // already under the new account root is left alone.
        let onFile = [UInt8](sealedOnFile)
        let diskKey: [UInt8]
        if DiskDeposit.isHybrid(onFile) {
            if (try? DiskDeposit.open(kemSeed: try DiskDeposit.accountKemSeed(umk: newUmk), serverDomain: serverDomain, sealed: onFile)) != nil { return nil }
            guard let k = try? DiskDeposit.open(kemSeed: try DiskDeposit.accountKemSeed(umk: oldUmk), serverDomain: serverDomain, sealed: onFile) else { return nil }
            diskKey = k
        } else {
            guard let k = try? SecretSeal.openWithEd25519Seed(blob: sealedOnFile, recipientEd25519Seed: oldIrk.rawRepresentation) else { return nil }
            diskKey = [UInt8](k)
        }
        let again = Data(try DiskDeposit.seal(accountKemPub: try DiskDeposit.accountKemPublicKey(kemSeed: try DiskDeposit.accountKemSeed(umk: newUmk)),
                                              serverDomain: serverDomain, diskKey: diskKey, issuedAt: issuedAt))
        let digest = HexUtil.encode(Data(SHA256.hash(data: again)))
        let d = serverDomain.lowercased()
        let canonical = try AccountKeyRotation.canonicalLuksRekeyConfirm(serverDomain: d, toEpoch: toEpoch, sealedKeyDigestHex: digest, issuedAt: issuedAt)
        return [
            "confirm": ["serverDomain": d, "toEpoch": toEpoch, "sealedKeyDigestHex": digest, "issuedAt": issuedAt] as [String: Any],
            "sealedKey": HexUtil.encode(again),
            "signatureHex": HexUtil.encode(try newIrk.signature(for: Data(canonical))),
            // The copy it opened: a server that replaced it since (a new keyslot) keeps its own.
            "replacesDigestHex": HexUtil.encode(Data(SHA256.hash(data: sealedOnFile))),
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
        // The new account receive key goes to `.com` under the new account key first (pq-suites.md §24).
        let kemBody = try DiskDeposit.bindingJson(username: username, kemSeed: try DiskDeposit.accountKemSeed(umk: newUmk), irk: new.privateKey,
                                                  issuedAt: Int64(Date().timeIntervalSince1970 * 1000))
        let kemPath = "/api/accounts/\(username.lowercased().addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? username)/account-kem"
        let kemStatus = try await server.accountKeyCall(method: "PUT", path: kemPath, authorization: nil, body: kemBody).status
        guard (200..<300).contains(kemStatus) else { throw AccountKeyRotation.Failure("account-kem") }
        var failed: [String] = []
        for t in await targets(username: username) {
            do {
                guard let onFile = try? await mailbox.fetchSealedLuksKey(serverDomain: t.serverDomain, username: username.lowercased()),
                      let sealed = HexUtil.decode(onFile.sealedKey) else { continue }
                guard let body = try resealBody(serverDomain: t.serverDomain, sealedOnFile: sealed, oldIrk: old.privateKey, oldUmk: oldUmk,
                                                newIrk: new.privateKey, newUmk: newUmk,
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
