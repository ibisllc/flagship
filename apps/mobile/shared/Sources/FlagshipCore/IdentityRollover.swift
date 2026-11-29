import Foundation
import CryptoKit
import FlagshipAPI

/// Identity rollovers after an account-key change (docs/account-key-rotation.md "Other owners' servers"). Mirrors
/// `packages/protocol/src/identityRollover.ts` byte for byte (`test-vectors/identity-rollover`, asserted by
/// `IdentityRolloverVectorTests`), the webapp's `lib/identityRollover.js` and Android `IdentityRollover.kt`.
///
/// This account's identity on servers other people run comes from the account key: a member key on each server
/// shared with it, and an id for each app it joined. A removed device still computes the old ones, so after a change
/// each device moves every relationship it knows of to the key the new account key gives, signed by the old key, the
/// new key and a rollover key derived for that relationship alone, which `.com` attests for a device current after
/// the change. Nothing ties two moves together. "Shared with me" is sealed under the account key, so it moves first.
public enum IdentityRollover {
    public static let tagShareMemberRollover = "flagship/server-share-member-rollover/v1"
    public static let tagAppAidRollover = "flagship/app-aid-rollover/v1"
    public static let tagAttestationRequest = "flagship/rollover-key-attestation-request/v1"
    static let infoRolloverKey = "flagship/identity-rollover-key/v1"

    public enum Failure: Error, Equatable { case invalid(String) }

    public struct ShareMove: Equatable, Sendable {
        public let serverDomain: String, shareId: String, oldMemberPubHex: String, newMemberPubHex: String, rolloverKeyPubHex: String
        public let issuedAt: Int64
        public init(serverDomain: String, shareId: String, oldMemberPubHex: String, newMemberPubHex: String, rolloverKeyPubHex: String, issuedAt: Int64) {
            self.serverDomain = serverDomain; self.shareId = shareId; self.oldMemberPubHex = oldMemberPubHex
            self.newMemberPubHex = newMemberPubHex; self.rolloverKeyPubHex = rolloverKeyPubHex; self.issuedAt = issuedAt
        }
    }

    public struct AppMove: Equatable, Sendable {
        public let accountZone: String, appRef: String, oldAidPubHex: String, newAidPubHex: String, rolloverKeyPubHex: String
        public let issuedAt: Int64
        public init(accountZone: String, appRef: String, oldAidPubHex: String, newAidPubHex: String, rolloverKeyPubHex: String, issuedAt: Int64) {
            self.accountZone = accountZone; self.appRef = appRef; self.oldAidPubHex = oldAidPubHex
            self.newAidPubHex = newAidPubHex; self.rolloverKeyPubHex = rolloverKeyPubHex; self.issuedAt = issuedAt
        }
    }

    private static func matches(_ s: String, _ re: String) -> Bool { s.range(of: re, options: .regularExpression) != nil }
    private static let hex32 = "^[0-9a-f]{32}$"
    private static let hex64 = "^[0-9a-f]{64}$"
    private static let label = "[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?"
    private static var domain: String { "^(?=.{3,253}$)\(label)(\\.\(label))+$" }
    private static let appRef = "^[a-z0-9]([a-z0-9-]{0,126}[a-z0-9])?$"

    private static func need(_ ok: Bool, _ what: String) throws { if !ok { throw Failure.invalid(what) } }

    private static func checkKeys(_ old: String, _ new: String, _ rk: String) throws {
        for k in [old, new, rk] { try need(matches(k, hex64), "a key must be 64 lowercase hex") }
        try need(old != new, "the new key is the old key")
        try need(rk != old && rk != new, "the rollover key is one of the keys it moves")
    }

    public static func canonical(_ m: ShareMove) throws -> Data {
        try need(matches(m.serverDomain, domain), "bad serverDomain")
        try need(matches(m.shareId, hex32), "shareId must be 32 lowercase hex")
        try checkKeys(m.oldMemberPubHex, m.newMemberPubHex, m.rolloverKeyPubHex)
        try need(m.issuedAt >= 0, "bad issuedAt")
        return Data([tagShareMemberRollover, m.serverDomain, m.shareId, m.oldMemberPubHex, m.newMemberPubHex, m.rolloverKeyPubHex, String(m.issuedAt)].joined(separator: "|").utf8)
    }

    public static func canonical(_ m: AppMove) throws -> Data {
        try need(matches(m.accountZone, domain), "bad accountZone")
        try need(matches(m.appRef, appRef), "bad appRef")
        try checkKeys(m.oldAidPubHex, m.newAidPubHex, m.rolloverKeyPubHex)
        try need(m.issuedAt >= 0, "bad issuedAt")
        return Data([tagAppAidRollover, m.accountZone, m.appRef, m.oldAidPubHex, m.newAidPubHex, m.rolloverKeyPubHex, String(m.issuedAt)].joined(separator: "|").utf8)
    }

    public static func canonicalAttestationRequest(username: String, deviceId: String, keyPubHex: String, issuedAt: Int64) throws -> Data {
        try need(!username.isEmpty && !matches(username, "[|\\u0000-\\u001f\\u007f]"), "bad username")
        try need(matches(deviceId, hex32), "deviceId must be 32 lowercase hex")
        try need(matches(keyPubHex, hex64), "keyPubHex must be 64 lowercase hex")
        try need(issuedAt >= 0, "bad issuedAt")
        return Data([tagAttestationRequest, username, deviceId, keyPubHex, String(issuedAt)].joined(separator: "|").utf8)
    }

    /// The rollover key's seed for one share, under the new account key.
    public static func shareRolloverSeed(newUmk: Data, serverDomain: String, shareId: String) throws -> Data {
        try need(newUmk.count == 32 && matches(serverDomain, domain) && matches(shareId, hex32), "bad share")
        return ServerShare.hk(newUmk, "\(infoRolloverKey)|share|\(serverDomain)|\(shareId)")
    }

    /// The rollover key's seed for one app on one hosting account.
    public static func appRolloverSeed(newUmk: Data, accountZone: String, appRef ref: String) throws -> Data {
        try need(newUmk.count == 32 && matches(accountZone, domain) && matches(ref, appRef), "bad app")
        return ServerShare.hk(newUmk, "\(infoRolloverKey)|app|\(accountZone)|\(ref)")
    }

    public static func pubHex(_ seed: Data) throws -> String {
        HexUtil.encode(try Curve25519.Signing.PrivateKey(rawRepresentation: seed).publicKey.rawRepresentation)
    }

    private static func signed(_ fields: [String: Any], _ bytes: Data, _ old: Data, _ new: Data, _ rk: Data, _ attestation: [String: Any]) throws -> [String: Any] {
        func sig(_ seed: Data) throws -> String { HexUtil.encode(try Curve25519.Signing.PrivateKey(rawRepresentation: seed).signature(for: bytes)) }
        return ["rollover": fields, "oldSignature": try sig(old), "newSignature": try sig(new), "rolloverSignature": try sig(rk), "attestation": attestation]
    }

    public static func sign(_ m: ShareMove, oldSeed: Data, newSeed: Data, rolloverSeed: Data, attestation: [String: Any]) throws -> [String: Any] {
        let fields: [String: Any] = ["serverDomain": m.serverDomain, "shareId": m.shareId, "oldMemberPubHex": m.oldMemberPubHex,
                                     "newMemberPubHex": m.newMemberPubHex, "rolloverKeyPubHex": m.rolloverKeyPubHex, "issuedAt": m.issuedAt]
        return try signed(fields, try canonical(m), oldSeed, newSeed, rolloverSeed, attestation)
    }

    public static func sign(_ m: AppMove, oldSeed: Data, newSeed: Data, rolloverSeed: Data, attestation: [String: Any]) throws -> [String: Any] {
        let fields: [String: Any] = ["accountZone": m.accountZone, "appRef": m.appRef, "oldAidPubHex": m.oldAidPubHex,
                                     "newAidPubHex": m.newAidPubHex, "rolloverKeyPubHex": m.rolloverKeyPubHex, "issuedAt": m.issuedAt]
        return try signed(fields, try canonical(m), oldSeed, newSeed, rolloverSeed, attestation)
    }

    /// The moves of a co-manager's member key that lead from `from` to `to`, each signed by its old, new and rollover
    /// key; nil when they don't link the two. The owner's phone seals the start-up copy again to `to` with them (the
    /// shared server took each move only with `.com`'s word on its rollover key).
    public static func shareMovesLinking(serverDomain: String, shareId: String, rollovers: [ShareJSON], from: String, to: String) -> [ShareJSON]? {
        guard !rollovers.isEmpty, rollovers.count <= 16 else { return nil }
        var chain: [ShareJSON] = []
        var at = from
        for m in rollovers {
            guard let f = m["rollover"], f["shareId"]?.string == shareId, f["serverDomain"]?.string?.lowercased() == serverDomain.lowercased(),
                  f["oldMemberPubHex"]?.string == at else { continue }
            guard let next = f["newMemberPubHex"]?.string, let rk = f["rolloverKeyPubHex"]?.string, let issuedAt = f["issuedAt"]?.int,
                  let domain = f["serverDomain"]?.string,
                  let bytes = try? canonical(ShareMove(serverDomain: domain, shareId: shareId, oldMemberPubHex: at, newMemberPubHex: next,
                                                       rolloverKeyPubHex: rk, issuedAt: issuedAt))
            else { return nil }
            for (sigKey, pub) in [("oldSignature", at), ("newSignature", next), ("rolloverSignature", rk)] {
                guard let sig = m[sigKey]?.string.flatMap(HexUtil.decode), let pubData = HexUtil.decode(pub),
                      let key = try? Curve25519.Signing.PublicKey(rawRepresentation: pubData),
                      key.isValidSignature(sig, for: bytes)
                else { return nil }
            }
            chain.append(m)
            at = next
            if at == to { return chain }
        }
        return nil
    }

    // MARK: The run

    /// What the run needs from the phone and the network (the app wires the real ones; tests a fake).
    public protocol IO: Sendable {
        func inbox(umk: Data) async throws -> [SharedServerEntry]
        func saveInbox(umk: Data, entry: SharedServerEntry) async throws
        func deleteInbox(umk: Data, entryId: String) async throws
        /// `.com`'s attestation of `keyPubHex` for this device (the JSON object), or nil.
        func attest(keyPubHex: String) async -> [String: Any]?
        /// POST `body` to `https://<host><path>`: the status (0 when unreachable) and the refusal code.
        func post(host: String, path: String, body: [String: Any]) async -> (Int, String?)
        /// The apps this phone joined: box name and app id.
        func joinedApps() -> [(host: String, appRef: String)]
        func dataApex() -> String
        func now() -> Int64
    }

    public struct Progress: Equatable, Sendable { public let moved: Int; public let total: Int }

    /// Which moves are done for the newest change (UserDefaults: box names and app ids only).
    public struct DoneStore: @unchecked Sendable {
        let defaults: UserDefaults
        static let key = "flagship.identityRollovers.v1"
        public init(defaults: UserDefaults = .standard) { self.defaults = defaults }
        private var record: [String: Any]? { defaults.dictionary(forKey: Self.key) }
        public func done(toEpoch: Int64) -> Set<String> {
            guard let r = record, (r["toEpoch"] as? NSNumber)?.int64Value == toEpoch else { return [] }
            return Set(r["done"] as? [String] ?? [])
        }
        public func save(toEpoch: Int64, done: Set<String>, total: Int) {
            defaults.set(["toEpoch": NSNumber(value: toEpoch), "done": Array(done).sorted(), "total": total], forKey: Self.key)
        }
        /// The change whose moves have not all gone yet, or nil.
        public func pending() -> Int64? {
            guard let r = record, let e = (r["toEpoch"] as? NSNumber)?.int64Value else { return nil }
            let total = r["total"] as? Int ?? 0
            return total == 0 || done(toEpoch: e).count < total ? e : nil
        }
        public func progress() -> Progress? {
            guard let r = record, let e = (r["toEpoch"] as? NSNumber)?.int64Value, let total = r["total"] as? Int, total > 0 else { return nil }
            return Progress(moved: done(toEpoch: e).count, total: total)
        }
    }

    private static func tookIt(_ r: (Int, String?)) -> Bool { r.0 == 200 || (r.0 == 409 && r.1 == "already-moved") || r.0 == 410 }
    private static func notThisKey(_ r: (Int, String?)) -> Bool {
        (r.0 == 403 && r.1 == "not-this-share") || (r.0 == 404 && (r.1 == "not-a-member" || r.1 == "not-shared"))
    }

    private enum Work {
        case share(host: String, shareId: String)
        case app(host: String, zone: String, appRef: String)
        var id: String {
            switch self {
            case let .share(_, s): return "share:\(s)"
            case let .app(_, z, r): return "app:\(z)|\(r)"
            }
        }
    }

    /// Move every relationship this phone knows of. `retired` are the account keys the current one replaced, newest
    /// first. Safe to run again: the keys are derived, so a resend is the same move.
    public static func run(newUmk: Data, retired: [Data], toEpoch: Int64, io: any IO, store: DoneStore) async -> Progress {
        guard !retired.isEmpty else { return Progress(moved: 0, total: 0) }
        var have: [String: SharedServerEntry] = [:]
        for e in (try? await io.inbox(umk: newUmk)) ?? [] { have[e.shareId] = e }
        for old in retired {
            for e in (try? await io.inbox(umk: old)) ?? [] {
                if have[e.shareId] == nil {
                    guard (try? await io.saveInbox(umk: newUmk, entry: e)) != nil else { continue }
                    have[e.shareId] = e
                }
                try? await io.deleteInbox(umk: old, entryId: e.entryId)
            }
        }
        var work: [Work] = []
        for e in have.values.sorted(by: { $0.shareId < $1.shareId }) {
            let host = e.serverDomain.lowercased()
            if matches(e.shareId, hex32), matches(host, domain) { work.append(.share(host: host, shareId: e.shareId)) }
        }
        for a in io.joinedApps() {
            guard let zone = ServiceInvite.appAccountZone(serverId: a.host, dataApex: io.dataApex()), matches(a.appRef, appRef) else { continue }
            work.append(.app(host: a.host.lowercased(), zone: zone, appRef: a.appRef))
        }
        var seen = Set<String>()
        work = work.filter { seen.insert($0.id).inserted }
        var done = store.done(toEpoch: toEpoch)
        for w in work where !done.contains(w.id) {
            guard let pair = try? seeds(w, umk: newUmk), let rkPub = try? pubHex(pair.1),
                  let attestation = await io.attest(keyPubHex: rkPub)
            else { continue }
            let (newSeed, rkSeed) = pair
            for (i, old) in retired.enumerated() {
                guard let res = try? await send(w, old: old, newSeed: newSeed, rkSeed: rkSeed, attestation: attestation, io: io) else { break }
                if tookIt(res) { done.insert(w.id); break }
                if !notThisKey(res) { break }
                // No retired key is the one it knows: nothing of this account's is there to move.
                if i == retired.count - 1 { done.insert(w.id) }
            }
        }
        store.save(toEpoch: toEpoch, done: done, total: work.count)
        return Progress(moved: done.count, total: work.count)
    }

    private static func memberSeed(_ w: Work, umk: Data) throws -> Data {
        switch w {
        case let .share(_, shareId): return try ServerShare.deriveShareMemberKey(umkSeed: umk, shareId: shareId).rawRepresentation
        case let .app(_, zone, ref):
            guard let s = ServiceInvite.deriveAppAccountIdSeed(umkSeed: umk, accountZone: zone, appRef: ref) else { throw Failure.invalid("bad app") }
            return s
        }
    }

    private static func seeds(_ w: Work, umk: Data) throws -> (Data, Data) {
        switch w {
        case let .share(host, shareId): return (try memberSeed(w, umk: umk), try shareRolloverSeed(newUmk: umk, serverDomain: host, shareId: shareId))
        case let .app(_, zone, ref): return (try memberSeed(w, umk: umk), try appRolloverSeed(newUmk: umk, accountZone: zone, appRef: ref))
        }
    }

    private static func send(_ w: Work, old: Data, newSeed: Data, rkSeed: Data, attestation: [String: Any], io: any IO) async throws -> (Int, String?) {
        let oldSeed = try memberSeed(w, umk: old)
        switch w {
        case let .share(host, shareId):
            let m = ShareMove(serverDomain: host, shareId: shareId, oldMemberPubHex: try pubHex(oldSeed), newMemberPubHex: try pubHex(newSeed),
                              rolloverKeyPubHex: try pubHex(rkSeed), issuedAt: io.now())
            return await io.post(host: host, path: "/api/shares/rollover", body: ["rollover": try sign(m, oldSeed: oldSeed, newSeed: newSeed, rolloverSeed: rkSeed, attestation: attestation)])
        case let .app(host, zone, ref):
            let m = AppMove(accountZone: zone, appRef: ref, oldAidPubHex: try pubHex(oldSeed), newAidPubHex: try pubHex(newSeed),
                            rolloverKeyPubHex: try pubHex(rkSeed), issuedAt: io.now())
            return await io.post(host: host, path: "/api/service-access/aid-rollover", body: ["rollover": try sign(m, oldSeed: oldSeed, newSeed: newSeed, rolloverSeed: rkSeed, attestation: attestation)])
        }
    }
}
