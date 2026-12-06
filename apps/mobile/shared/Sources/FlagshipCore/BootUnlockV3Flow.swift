import Foundation
import FlagshipAPI

/// This phone's side of a start-up unlock (pq-suites.md §30.4-§30.9; Q01 P19): list the account's pending requests,
/// check each under the boot key the server's STK vouches for (the STK the account's own chain names, bound by its
/// server id), answer one with a reply this credential signs (the share S comes from the credential's own unlock wrap),
/// and keep an unattended-start lease (O-11) deposited while the server's mode is `lease`. Swift counterpart of the
/// webapp's `lib/bootUnlockV3Flow.js` and Android's `BootUnlockV3Flow.kt`. Nothing here holds the account key: every
/// signature is this credential's, and a credential without the permission is refused before any key is opened.
public final class BootUnlockV3Flow: @unchecked Sendable {
    /// A refusal with the §30 code or a flow code (`needs-unlock-permission`, `share-stale`, ...) and its sentence.
    public struct Refused: Error, LocalizedError, Equatable {
        public let code: String
        public let sentence: String
        public var errorDescription: String? { sentence }
        public init(code: String, sentence: String) { self.code = code; self.sentence = sentence }
    }

    /// A pending request that verified under the boot key the chain's STK vouches for.
    public struct Pending: Equatable, Sendable, Identifiable {
        public let serverDomain: String
        public let serverId: String
        public let stkEd: String
        public let unlockMode: String?
        public let request: BootUnlockV3.Request
        public var id: String { "\(serverDomain)#\(request.nonce)" }
    }

    /// What a deposited lease was made for, to deposit again when the projection moves or little time is left.
    public struct LeaseMark: Equatable, Sendable {
        public let authVersion: Int64
        public let shareGen: Int64
        public let expiresAt: Int64
        public init(authVersion: Int64, shareGen: Int64, expiresAt: Int64) {
            self.authVersion = authVersion; self.shareGen = shareGen; self.expiresAt = expiresAt
        }
    }

    public protocol LeaseMarks: AnyObject, Sendable {
        func get(_ serverId: String) -> LeaseMark?
        func put(_ serverId: String, _ mark: LeaseMark)
    }

    public final class InMemoryLeaseMarks: LeaseMarks, @unchecked Sendable {
        private let lock = NSLock()
        private var m: [String: LeaseMark] = [:]
        public init() {}
        public func get(_ serverId: String) -> LeaseMark? { lock.lock(); defer { lock.unlock() }; return m[serverId] }
        public func put(_ serverId: String, _ mark: LeaseMark) { lock.lock(); m[serverId] = mark; lock.unlock() }
    }

    /// An unattended lease lasts this long before it is deposited again.
    public static let leaseTtlMs: Int64 = 7 * 86_400_000
    /// ...and is deposited again when less than this is left.
    public static let leaseRenewMs: Int64 = 86_400_000

    private let mailbox: any SecretMailboxClient
    private let session: () throws -> CredentialSession?
    /// This credential's signer for one operation (the biometric prompt when its wrap key's window is closed).
    private let signer: (String) async throws -> CredentialSigner
    /// This credential's unlock KEM seed, to open its own wrap.
    private let unlockSeed: (String) async throws -> [UInt8]
    private let client: AuthStateClient
    private let persist: (CredentialChainRecord) -> Void
    private let marks: any LeaseMarks
    private let now: () -> Int64
    private let random16: () -> [UInt8]
    /// The box's boot material for a server entry and boot key; the default checks `.com`'s copy under the chain's STK.
    private let material: ((JSONValue, String) async throws -> BootUnlockV2.Material?)?
    /// Whether this credential's keys open without a prompt now (background work never asks: it waits).
    private let isOpen: () -> Bool
    private let reason: String

    public init(
        mailbox: any SecretMailboxClient,
        session: @escaping () throws -> CredentialSession?,
        signer: @escaping (String) async throws -> CredentialSigner,
        unlockSeed: @escaping (String) async throws -> [UInt8],
        client: AuthStateClient = AuthStateClient(),
        persist: @escaping (CredentialChainRecord) -> Void = { _ in },
        marks: any LeaseMarks = InMemoryLeaseMarks(),
        now: @escaping () -> Int64 = { Int64(Date().timeIntervalSince1970 * 1000) },
        random16: @escaping () -> [UInt8] = BootUnlockV3Flow.randomBytes16,
        material: ((JSONValue, String) async throws -> BootUnlockV2.Material?)? = nil,
        isOpen: @escaping () -> Bool = { true }
    ) {
        self.mailbox = mailbox; self.session = session; self.signer = signer; self.unlockSeed = unlockSeed; self.client = client
        self.persist = persist; self.marks = marks; self.now = now; self.random16 = random16; self.material = material; self.isOpen = isOpen
        self.reason = String(localized: "Approve your server's boot secret")
    }

    public static func randomBytes16() -> [UInt8] { PqBin.random(16) }

    /// The head's entry for `serverDomain` (the verified chain names every server's id, domain and STK).
    public static func serverEntry(_ s: CredentialSession, _ serverDomain: String) -> JSONValue? {
        s.state.body["servers"]?.array?.first { $0["domain"]?.string?.lowercased() == serverDomain.lowercased() }
    }

    private func refused(_ code: String, _ sentence: String) -> Refused { Refused(code: code, sentence: sentence) }
    private var needsPermission: Refused { refused("needs-unlock-permission", String(localized: "This device isn't allowed to do that. Ask an admin device.")) }

    private func requireSession() throws -> CredentialSession {
        guard let s = try? session() else { throw refused("no-credential", String(localized: "Sign in to approve this server.")) }
        return s
    }

    private func mayUnlock(_ s: CredentialSession, _ serverId: String) -> Bool { s.holds("unlock:\(serverId)") || s.holds("unlock:*") }

    /// The box's boot material, checked under the chain's STK: the STK's hybrid binding must give the chain's server id.
    private func bootMaterial(_ entry: JSONValue, _ bootPubHex: String) async throws -> BootUnlockV2.Material? {
        if let material { return try await material(entry, bootPubHex) }
        guard let domain = entry["domain"]?.string, let stkEd = entry["stkEd"]?.string?.lowercased(),
              let binding = try await mailbox.fetchBootKeyBinding(serverDomain: domain), let pqText = binding.pqJSON,
              let pq = try? JSONSerialization.jsonObject(with: Data(pqText.utf8)),
              let stkData = try await mailbox.fetchBoxPqKeyBinding(serverDomain: domain),
              let stkWire = try? JSONSerialization.jsonObject(with: stkData) else { return nil }
        let stk = try PqTrust.verifyPqKeyBinding(stkWire, PqBindingExpectation(role: "box-stk", subjectId: domain, ed25519PubHex: stkEd, now: now()))
        guard BootUnlockV3.sigKeyId(stk.hybridPublicKey) == entry["serverId"]?.string else { return nil }
        return try BootUnlockV2.verifyMaterial(pq, serverDomain: domain, bootPubHex: bootPubHex, stkBinding: stk, now: now())
    }

    /// Best effort: bring the head up to date before judging what it lists (a failure keeps the head this phone has).
    private func refreshed(_ s: CredentialSession) async -> CredentialSession {
        do {
            _ = try await s.refresh(client: client, signer: { try await self.signer(self.reason) }, now: now)
            persist(s.chain)
        } catch {}
        return s
    }

    /// The pending requests for the account, each verified under the boot key `.com` serves for it (checked against the STK
    /// the account's own chain names). Requests that fail any check are left out.
    public func pendingRequests() async throws -> [Pending] {
        let s = try requireSession()
        let token = try await s.readToken(client: client, signer: { try await self.signer(self.reason) }, now: now)
        guard let name = s.chain.username else { throw refused("no-credential", String(localized: "Sign in to approve this server.")) }
        let body = try await mailbox.fetchBootRequestsV3(username: name, readToken: token)
        let rows = JSONValue.parse(utf8: [UInt8](body))?["requests"]?.array ?? []
        var out: [Pending] = []
        for row in rows {
            guard let domain = row["serverDomain"]?.string, let entry = Self.serverEntry(s, domain),
                  entry["serverId"]?.string == row["serverId"]?.string, let wire = row["request"], let bootPub = wire["bootPubHex"]?.string,
                  let material = try? await bootMaterial(entry, bootPub),
                  let verified = try? BootUnlockV3.verifyRequest(wire, bootHybridPublicKey: material.bootHybridPublicKey, now: now()),
                  let d = entry["domain"]?.string, let id = entry["serverId"]?.string, let stk = entry["stkEd"]?.string else { continue }
            out.append(Pending(serverDomain: d, serverId: id, stkEd: stk, unlockMode: entry["unlockMode"]?.string, request: verified))
        }
        return out
    }

    /// This credential's share S for a server (its own unlock wrap, read with a signed `com.unlock-wraps-read`).
    private func readShare(_ s: CredentialSession, _ serverId: String) async throws -> BootUnlockV3.OpenedWrap {
        let cmd = try await s.signCommand(op: "com.unlock-wraps-read", serverId: "*", payload: ["server": .string(serverId)], now: now,
                                          signer: { try await self.signer(self.reason) })
        let reply = try await mailbox.readUnlockWrap(accountId: s.accountId, command: Data(try CanonicalJson.canonicalJsonBytes(cmd.wire)))
        let wrap = JSONValue.parse(utf8: [UInt8](reply))?["wrap"]
        var seed = try await unlockSeed(reason)
        defer { PqBin.zero(&seed) }
        return try BootUnlockV3.openUnlockWrap(kemUnlockSeed: seed, wire: wrap, accountId: s.accountId, serverId: serverId, credId: s.credId)
    }

    private func signWith(_ sg: CredentialSigner) -> BootUnlockV3.Sign { { purpose, payload in try Credential.sign(sg, purpose: purpose, payload: payload) } }

    /// Answers the live request for `serverDomain` (§30.5): the reply carries S for the request's generation, signed by this credential.
    @discardableResult
    public func respond(serverDomain: String) async throws -> Pending {
        let s = await refreshed(try requireSession())
        let live = try await pendingRequests()
            .filter { $0.serverDomain.lowercased() == serverDomain.lowercased() && now() < $0.request.expiresAt }
            .max { $0.request.issuedAt < $1.request.issuedAt }
        guard let live else { throw refused("no-pending-request", String(localized: "Your box stopped waiting. Power-cycle it (unplug, plug back in) and it'll ask again.")) }
        try await respond(s, live)
        return live
    }

    /// Answers `req` (a request `pendingRequests` verified).
    public func respond(_ req: Pending) async throws {
        try await respond(await refreshed(try requireSession()), req)
    }

    private func respond(_ s: CredentialSession, _ req: Pending) async throws {
        guard Self.serverEntry(s, req.serverDomain)?["serverId"]?.string == req.serverId else {
            throw refused("wrong-server", String(localized: "This isn't one of your servers."))
        }
        guard mayUnlock(s, req.serverId) else { throw needsPermission }
        var opened = try await readShare(s, req.serverId)
        defer { PqBin.zero(&opened.share) }
        if opened.wrap.shareGen != req.request.shareGen {
            throw refused("share-stale", String(localized: "This server's start-up key changed. Wait a moment and try again."))
        }
        let sg = try await signer(reason)
        let reply = try BootUnlockV3.buildReply(kind: "unlock", accountId: s.accountId, serverId: req.serverId, request: req.request, signer: s.credId,
                                                secret: opened.share, issuedAt: now(), sign: signWith(sg))
        let body: JSONValue = .object(["serverId": .string(req.serverId), "nonce": .string(req.request.nonce), "reply": reply])
        try await mailbox.postBootReplyV3(body: Data(try CanonicalJson.canonicalJsonBytes(body)))
        if req.unlockMode == "lease" {
            // an approval never fails because its lease could not be deposited: the next tick tries again
            _ = try? await ensureLeaseDeposited(serverDomain: req.serverDomain)
        }
    }

    /// O-11: while the server's `unlockMode` is `lease` and this credential holds `lease:<server>`, keeps one lease at `.com`
    /// for the current head and share generation. A lease is made again when the head's version or the share generation
    /// moved (the box refuses a lease that names another projection) or when under a day is left. Returns `"deposited"`,
    /// `"current"` or `"not-applicable"`.
    @discardableResult
    public func ensureLeaseDeposited(serverDomain: String) async throws -> String {
        let s = try requireSession()
        guard let entry = Self.serverEntry(s, serverDomain), let serverId = entry["serverId"]?.string else { return "not-applicable" }
        guard entry["unlockMode"]?.string == "lease", s.holds("lease:\(serverId)"), mayUnlock(s, serverId) else { return "not-applicable" }
        let t = now()
        let head = s.state
        guard let version = head.body["version"]?.safeInt else { return "not-applicable" }
        let mark = marks.get(serverId)
        var opened = try await readShare(s, serverId)
        defer { PqBin.zero(&opened.share) }
        if let mark, mark.authVersion == version, mark.shareGen == opened.wrap.shareGen, mark.expiresAt - t > Self.leaseRenewMs { return "current" }
        let noKey = refused("box-has-no-v3", String(localized: "This server hasn't published its start-up key yet."))
        guard let bootPub = try await mailbox.fetchBootKeyBinding(serverDomain: serverDomain)?.binding.bootPubHex,
              let material = try await bootMaterial(entry, bootPub) else { throw noKey }
        let leaseId = PqBin.hex(random16())
        let sg = try await signer(reason)
        let lease = try BootUnlockV3.sealLease(accountId: s.accountId, serverId: serverId, leaseKemPub: material.leaseKemPublicKey, leaseId: leaseId,
                                               shareGen: opened.wrap.shareGen, credId: s.credId, authVersion: version, projHash: head.stateHash,
                                               share: opened.share, issuedAt: t, expiresAt: t + Self.leaseTtlMs, maxUses: BootUnlockV3.leaseMaxUses,
                                               sign: signWith(sg))
        try await mailbox.putBootLeaseV4(serverDomain: serverDomain, body: Data(try CanonicalJson.canonicalJsonBytes(.object(["lease": lease]))))
        marks.put(serverId, LeaseMark(authVersion: version, shareGen: opened.wrap.shareGen, expiresAt: t + Self.leaseTtlMs))
        return "deposited"
    }

    /// Deposits again for every `lease`-mode server of the session (after a head refresh or on the renewal tick). Quiet by
    /// default: while the credential is not open it does nothing, so no prompt appears for background work.
    @discardableResult
    public func tickLeaseDeposits(quiet: Bool = true) async throws -> [String: String] {
        if quiet && !isOpen() { return [:] }
        let s = await refreshed(try requireSession())
        var out: [String: String] = [:]
        for e in s.state.body["servers"]?.array ?? [] {
            guard e["unlockMode"]?.string == "lease", let domain = e["domain"]?.string else { continue }
            do {
                out[domain] = try await ensureLeaseDeposited(serverDomain: domain)
            } catch let r as Refused {
                out[domain] = r.code
            } catch {
                out[domain] = "failed"
            }
        }
        return out
    }
}
