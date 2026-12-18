import Foundation
import FlagshipAPI

/// Owner orders to a box as `flagship/command/v1` commands (docs/architecture-v2/pq-suites.md §29; Q01 P29/P31). The
/// phone signs with its own credential and hands the command to the box (`POST /api/commands`) or to `.com`'s box
/// command lane, which keeps it for a box that is offline and for the orders every server of the account reads
/// (`server.order`, `server.self-delete`). Swift counterpart of the webapp's `lib/boxCommand.js`.

/// Where a command goes.
public enum BoxCommandDelivery: Sendable, Equatable {
    /// Straight to the box; an unreachable box is an error (an order that only makes sense now).
    case box
    /// Straight to the box, else into the lane (an order that may wait for the box).
    case boxThenLane
    /// Into the lane (an account-wide order, or one for a box that may be gone).
    case lane
}

public enum BoxCommandRoute: String, Sendable, Equatable { case box, lane }

/// One order the phone wants a box (or the account) to run.
public struct BoxCommandRequest: Sendable {
    public var op: String
    /// The server's domain; nil for an account-wide op (`server.order`, `server.self-delete`).
    public var serverDomain: String?
    public var payload: [String: JSONValue]
    public var delivery: BoxCommandDelivery
    /// What Face ID / the passcode says if the credential is not open yet.
    public var reason: String
    /// Beside the command, hex (`server.umk-migrate`'s sealed passphrase).
    public var attachment: String?
    /// Run before anything is signed: a fresh biometric for an order that asks one every time.
    public var confirm: (@Sendable () async throws -> Void)?

    public init(op: String, serverDomain: String? = nil, payload: [String: JSONValue] = [:], delivery: BoxCommandDelivery = .boxThenLane,
                reason: String, attachment: String? = nil, confirm: (@Sendable () async throws -> Void)? = nil) {
        self.op = op; self.serverDomain = serverDomain; self.payload = payload; self.delivery = delivery; self.reason = reason
        self.attachment = attachment; self.confirm = confirm
    }
}

public struct BoxCommandAnswer: Sendable, Equatable {
    public let via: BoxCommandRoute
    /// The signed command as it went out (its `issuedAt` is the order's time).
    public let command: JSONValue
    /// The box's answer `{ ok, op, state, outcome }`, or the lane's `{ ok, expiresAt }`.
    public let body: JSONValue
    public init(via: BoxCommandRoute, command: JSONValue, body: JSONValue) { self.via = via; self.command = command; self.body = body }

    public var issuedAt: Int64 { command["issuedAt"]?.safeInt ?? 0 }
    public var outcome: JSONValue? { body["outcome"].flatMap { $0.isNull ? nil : $0 } }
}

/// A refusal of a command: the box's or `.com`'s answer, or this phone's own check before signing.
public struct BoxCommandRefusal: Error, LocalizedError, Equatable, CustomStringConvertible {
    public let code: String
    /// The HTTP status (0 when the phone refused before sending).
    public let status: Int
    /// The box's own sentence, for the codes that carry one.
    public let detail: String?

    public init(code: String, status: Int = 0, detail: String? = nil) { self.code = code; self.status = status; self.detail = detail }

    public var description: String { "box-command: \(code) (\(status))" }
    public var errorDescription: String? { Self.sentence(code: code, detail: detail) }

    /// Codes whose `detail` is the box's sentence for the person (how much space, what to do instead).
    static let boxSentence: Set<String> = ["over-backup-limit", "peer-backup-not-available", "backup-busy", "no-keys", "debug-refused", "debug-stale"]

    /// An answer that means "try again": a state the box or `.com` is still waiting for.
    public var isStale: Bool { code == "auth-state-stale" || code == "auth-state-unknown" }

    public static func sentence(code: String, detail: String?) -> String {
        if boxSentence.contains(code), let d = detail, !d.isEmpty { return BoxSentence.display(d) }
        switch code {
        case "auth-state-stale", "auth-state-unknown":
            return String(localized: "The server is waiting for the latest account state. Try again in a minute.")
        case "permission-denied", "no-credential":
            return String(localized: "This device isn't allowed to do that. Ask an admin device.")
        case "in-progress":
            return String(localized: "This is already running on the server.")
        case "outcome-unknown":
            return String(localized: "The server restarted while doing this. Check the server, then try again.")
        case "op-expired", "expired":
            return String(localized: "This request is too old. Try again.")
        case "unsupported-version":
            return String(localized: "This server doesn't support that yet. Update the server first.")
        case "not-in-account":
            return String(localized: "This server isn't in the account yet. Try again in a minute.")
        default:
            return String(localized: "The server refused this (\(code)).")
        }
    }
}

/// A server of the account as the head lists it.
public struct AccountServerEntry: Equatable, Sendable {
    public let serverId: String
    public let domain: String
    public let stkEd: String

    /// The servers the session's verified head lists.
    public static func list(of s: CredentialSession) -> [AccountServerEntry] {
        (s.state.body["servers"]?.array ?? []).compactMap { e in
            guard let id = e["serverId"]?.string, let d = e["domain"]?.string, let k = e["stkEd"]?.string else { return nil }
            return AccountServerEntry(serverId: id, domain: d, stkEd: k)
        }
    }
}

/// Whether this phone may send an op now (a check that opens nothing and asks nothing).
public enum BoxCommandGate: Equatable, Sendable {
    case ok
    /// The credential lacks the op's permission: "Ask an admin device".
    case needsApproval
    /// This phone holds no credential.
    case noCredential
    /// The head does not list the server (yet).
    case notInAccount
}

/// What the screens use to send owner orders. The live one signs with the phone's credential; the mock gym's records.
public protocol BoxCommanding: Sendable {
    /// May this phone send `op` for `serverDomain` (nil: the account) with `payload`?
    func gate(op: String, serverDomain: String?, payload: [String: JSONValue]) -> BoxCommandGate
    /// The servers the phone's verified head lists.
    func servers() -> [AccountServerEntry]
    /// Signs `request` and delivers it. Throws `BoxCommandRefusal` for an answer that says no.
    func send(_ request: BoxCommandRequest) async throws -> BoxCommandAnswer
    /// Signs `request` without delivering it (the account-deletion bundle, a migration's freeze carry the signed command).
    func sign(_ request: BoxCommandRequest) async throws -> JSONValue
    /// Hands an already signed command to the box at `serverDomain` (an account-wide order every online box takes now).
    func deliver(command: JSONValue, serverDomain: String) async throws -> BoxCommandAnswer
    /// The head's entry for `domain`, fetching a newer head once when it is missing (a box that just joined).
    func lookUp(domain: String, reason: String) async -> AccountServerEntry?
    /// The server ids of `stks` (the order's names for servers), in the same order; unknown keys are left out.
    func serverIds(ofStks stks: [String]) -> [String]
    /// The server keys of `ids`, in the same order; unknown ids are left out.
    func stks(ofServerIds ids: [String]) -> [String]
    /// Brings this phone's account copy up to the box's before an offline order (`.com` may be gone): `fetch` asks the box
    /// for the entries after `after`, signed for `helloDigest`; they are kept only if they verify on this phone.
    func catchUp(helloDigest: String, reason: String, fetch: @Sendable (_ after: Int, _ sig: [String: String]) async throws -> Rescue.HistoryPage?) async
}

public extension BoxCommanding {
    func catchUp(helloDigest: String, reason: String, fetch: @Sendable (Int, [String: String]) async throws -> Rescue.HistoryPage?) async {}

    func lookUp(domain: String, reason: String) async -> AccountServerEntry? {
        servers().first { $0.domain == domain.lowercased() }
    }

    func gate(op: String, serverDomain: String? = nil) -> BoxCommandGate { gate(op: op, serverDomain: serverDomain, payload: [:]) }

    func serverIds(ofStks stks: [String]) -> [String] {
        let by = Dictionary(servers().map { ($0.stkEd.lowercased(), $0.serverId) }, uniquingKeysWith: { a, _ in a })
        return stks.compactMap { by[$0.lowercased()] }
    }

    func stks(ofServerIds ids: [String]) -> [String] {
        let by = Dictionary(servers().map { ($0.serverId, $0.stkEd.lowercased()) }, uniquingKeysWith: { a, _ in a })
        return ids.compactMap { by[$0] }
    }
}

/// The answer to a command post: a status and a JSON body (empty object when none).
public typealias BoxCommandReply = (status: Int, body: JSONValue)

/// How a signed command travels (injectable for tests).
public protocol BoxCommandTransport: Sendable {
    /// `POST https://<serverDomain>/api/commands` over the box-pinned session.
    func postToBox(serverDomain: String, body: JSONValue) async throws -> BoxCommandReply
    /// `POST /api/accounts/<accountId>/box-commands` at `.com`.
    func deposit(accountId: String, body: JSONValue) async throws -> BoxCommandReply
}

public struct LiveBoxCommandTransport: BoxCommandTransport {
    private let boxSession: URLSession
    private let comSession: URLSession
    private let comBase: @Sendable () -> URL

    public init(boxSession: URLSession, comSession: URLSession = .shared, comBase: @escaping @Sendable () -> URL = { Endpoints.controlBaseUrl }) {
        self.boxSession = boxSession; self.comSession = comSession; self.comBase = comBase
    }

    private func post(_ session: URLSession, _ url: URL, _ body: JSONValue) async throws -> BoxCommandReply {
        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        req.timeoutInterval = 30
        req.setValue("application/json", forHTTPHeaderField: "content-type")
        req.httpBody = Data(try CanonicalJson.canonicalJsonBytes(body))
        let data: Data
        let resp: URLResponse
        do {
            (data, resp) = try await session.gatedData(for: req)
        } catch {
            if let host = url.host, CertPinMismatchSink.shared.consumeRecentMismatch(host: host) {
                throw ScreensClientError.certPinMismatch(host: host)
            }
            throw error
        }
        let status = (resp as? HTTPURLResponse)?.statusCode ?? 0
        return (status, JSONValue.parse(utf8: [UInt8](data)) ?? [:])
    }

    public func postToBox(serverDomain: String, body: JSONValue) async throws -> BoxCommandReply {
        let host = serverDomain.trimmingCharacters(in: CharacterSet(charactersIn: "/ ")).lowercased()
        guard let url = URL(string: "https://\(host)/api/commands") else { throw BoxCommandRefusal(code: "bad-encoding") }
        return try await post(boxSession, url, body)
    }

    public func deposit(accountId: String, body: JSONValue) async throws -> BoxCommandReply {
        guard let url = URL(string: comBase().absoluteString.trimmingCharacters(in: CharacterSet(charactersIn: "/")) + "/api/accounts/\(accountId)/box-commands") else {
            throw BoxCommandRefusal(code: "bad-encoding")
        }
        return try await post(comSession, url, body)
    }
}

/// Signs with a `CredentialSession` and delivers through a `BoxCommandTransport`.
///
/// Before it signs: a head that does not list the server yet, or an F op without a fresh receipt, is refreshed once
/// (the chain is kept through `persist`). An intent that had no definite answer (no connection, "in progress") keeps
/// its `opId` for ten minutes, so a retry of the same order is the same operation (§29.4).
public final class BoxCommander: BoxCommanding, @unchecked Sendable {
    public typealias SessionProvider = @Sendable () throws -> CredentialSession?
    public typealias SignerProvider = @Sendable (_ reason: String) async throws -> CredentialSigner

    private let session: SessionProvider
    private let signer: SignerProvider
    private let client: AuthStateClient
    private let transport: BoxCommandTransport
    private let persist: @Sendable (CredentialChainRecord) -> Void
    private let now: @Sendable () -> Int64
    private let lock = NSLock()
    private var intents: [String: (opId: String, at: Int64)] = [:]
    static let intentKeepMs: Int64 = 600_000

    public init(session: @escaping SessionProvider, signer: @escaping SignerProvider, client: AuthStateClient = AuthStateClient(),
                transport: BoxCommandTransport, persist: @escaping @Sendable (CredentialChainRecord) -> Void = { _ in },
                now: @escaping @Sendable () -> Int64 = { Int64(Date().timeIntervalSince1970 * 1000) }) {
        self.session = session; self.signer = signer; self.client = client; self.transport = transport; self.persist = persist; self.now = now
    }

    // MARK: Checks

    public func servers() -> [AccountServerEntry] {
        guard let s = try? session() else { return [] }
        return Self.servers(of: s)
    }

    static func servers(of s: CredentialSession) -> [AccountServerEntry] { AccountServerEntry.list(of: s) }

    static func serverId(_ s: CredentialSession, _ domain: String?) -> String? {
        guard let domain else { return "*" }
        return servers(of: s).first { $0.domain == domain.lowercased() }?.serverId
    }

    public func gate(op: String, serverDomain: String?, payload: [String: JSONValue]) -> BoxCommandGate {
        guard let s = try? session() else { return .noCredential }
        guard let sid = Self.serverId(s, serverDomain) else { return .notInAccount }
        return s.actionState(op: op, serverId: sid, payload: payload, now: now()) == .needsApproval ? .needsApproval : .ok
    }

    public func lookUp(domain: String, reason: String) async -> AccountServerEntry? {
        if let e = servers().first(where: { $0.domain == domain.lowercased() }) { return e }
        guard let s = try? session() else { return nil }
        do {
            try await s.refresh(client: client, signer: { try await self.signer(reason) }, now: now)
            persist(s.chain)
        } catch {}
        return AccountServerEntry.list(of: s).first { $0.domain == domain.lowercased() }
    }

    private static let historyPages = 64

    public func catchUp(helloDigest: String, reason: String, fetch: @Sendable (Int, [String: String]) async throws -> Rescue.HistoryPage?) async {
        guard let s = try? session(), let key = try? await signer(reason) else { return }
        for _ in 0..<Self.historyPages {
            let after = s.chain.hops.count
            do {
                let sig = try Credential.sign(key, purpose: Rescue.historyTag, payload: Rescue.historyBytes(helloDigest: helloDigest, after: after))
                guard let page = try await fetch(after, sig.json), !page.entries.isEmpty, s.follow(page.entries, now: now()) else { return }
                persist(s.chain)
                if !page.more { return }
            } catch { return }
        }
    }

    // MARK: Signing

    /// The session ready to sign `request`, and its serverId: refreshed once when the head lacks the server or the op
    /// needs a fresher receipt.
    private func prepared(_ request: BoxCommandRequest) async throws -> (CredentialSession, String) {
        guard let s = try session() else { throw BoxCommandRefusal(code: "no-credential") }
        let reason = request.reason
        func refresh() async {
            do {
                try await s.refresh(client: client, signer: { try await self.signer(reason) }, now: now)
                persist(s.chain)
            } catch let e as CredentialSessionError where e.code == "credential-revoked" {
                // handled below: the permission check refuses it
            } catch {}
        }
        var sid = Self.serverId(s, request.serverDomain)
        if sid == nil { await refresh(); sid = Self.serverId(s, request.serverDomain) }
        guard let serverId = sid else { throw BoxCommandRefusal(code: "not-in-account") }
        var state = s.actionState(op: request.op, serverId: serverId, payload: request.payload, now: now())
        if state == .needsFresh { await refresh(); state = s.actionState(op: request.op, serverId: serverId, payload: request.payload, now: now()) }
        switch state {
        case .ok: return (s, serverId)
        case .needsApproval: throw BoxCommandRefusal(code: "permission-denied")
        case .needsFresh: throw BoxCommandRefusal(code: "auth-state-stale")
        }
    }

    private func intentKey(_ r: BoxCommandRequest, _ serverId: String) -> String? {
        var p = r.payload
        p["opId"] = nil
        guard let h = try? CommandV1.payloadHash(p) else { return nil }
        return [r.op, serverId, h].joined(separator: "|")
    }

    private func opId(for key: String?) -> String {
        guard let key else { return CommandV1.opId(intentAt: now()) }
        lock.lock(); defer { lock.unlock() }
        let t = now()
        intents = intents.filter { t - $0.value.at < Self.intentKeepMs }
        if let k = intents[key] { return k.opId }
        let id = CommandV1.opId(intentAt: t)
        intents[key] = (id, t)
        return id
    }

    private func settle(_ key: String?, definite: Bool) {
        guard let key, definite else { return }
        lock.lock(); defer { lock.unlock() }
        intents[key] = nil
    }

    public func sign(_ request: BoxCommandRequest) async throws -> JSONValue {
        try await request.confirm?()
        let (s, serverId) = try await prepared(request)
        var payload = request.payload
        if payload["opId"]?.string == nil { payload["opId"] = .string(opId(for: intentKey(request, serverId))) }
        let reason = request.reason
        do {
            return try await s.signCommand(op: request.op, serverId: serverId, payload: payload, now: now,
                                           signer: { try await self.signer(reason) }).wire
        } catch let e as CredentialSessionError where e.code == "needs-admin-device" {
            throw BoxCommandRefusal(code: "permission-denied")
        } catch let e as CredentialSessionError where e.code == "auth-state-stale" {
            throw BoxCommandRefusal(code: "auth-state-stale")
        }
    }

    // MARK: Delivery

    public func send(_ request: BoxCommandRequest) async throws -> BoxCommandAnswer {
        let command = try await sign(request)
        let key: String? = {
            guard let sid = command["serverId"]?.string else { return nil }
            return intentKey(request, sid)
        }()
        guard let accountId = command["accountId"]?.string else { throw BoxCommandRefusal(code: "bad-encoding") }
        var beside: [String: JSONValue] = ["command": command]
        if let a = request.attachment { beside["attachment"] = .string(a) }

        if request.delivery != .lane, let domain = request.serverDomain {
            do {
                let answer = try await deliver(command: command, serverDomain: domain, attachment: request.attachment)
                settle(key, definite: true)
                return answer
            } catch let e as BoxCommandRefusal {
                settle(key, definite: !(e.code == "in-progress" || e.code == "outcome-unknown"))
                throw e
            } catch {
                guard request.delivery == .boxThenLane else { throw error }
            }
        }
        let r = try await transport.deposit(accountId: accountId, body: .object(beside))
        do {
            let answer = try Self.accept(r, via: .lane, command: command)
            settle(key, definite: true)
            return answer
        } catch let e as BoxCommandRefusal {
            settle(key, definite: true)
            throw e
        }
    }

    public func deliver(command: JSONValue, serverDomain: String) async throws -> BoxCommandAnswer {
        try await deliver(command: command, serverDomain: serverDomain, attachment: nil)
    }

    func deliver(command: JSONValue, serverDomain: String, attachment: String?) async throws -> BoxCommandAnswer {
        var body: [String: JSONValue] = ["command": command]
        if let attachment { body["attachment"] = .string(attachment) }
        if let receipt = try? session()?.chain.receipt?.raw.flatMap({ JSONValue.parse($0) }) { body["receipt"] = receipt }
        return try Self.accept(try await transport.postToBox(serverDomain: serverDomain, body: .object(body)), via: .box, command: command)
    }

    /// 2xx with the gate's `state: done` (or the lane's `ok`) is an answer; anything else is a refusal with its code.
    static func accept(_ r: BoxCommandReply, via: BoxCommandRoute, command: JSONValue) throws -> BoxCommandAnswer {
        let code = r.body["code"]?.string
        if (200..<300).contains(r.status) {
            if via == .box, let state = r.body["state"]?.string, state != "done" {
                throw BoxCommandRefusal(code: code ?? "op-failed", status: r.status, detail: r.body["detail"]?.string)
            }
            return BoxCommandAnswer(via: via, command: command, body: r.body)
        }
        if r.status == 422 { throw BoxCommandRefusal(code: code ?? "op-failed", status: r.status, detail: r.body["detail"]?.string) }
        throw BoxCommandRefusal(code: code ?? "http-\(r.status)", status: r.status, detail: r.body["detail"]?.string)
    }
}

/// The commander of an environment nobody wired (previews): every order is refused as not allowed.
public struct UnavailableBoxCommander: BoxCommanding {
    public init() {}
    public func gate(op: String, serverDomain: String?, payload: [String: JSONValue]) -> BoxCommandGate { .noCredential }
    public func servers() -> [AccountServerEntry] { [] }
    public func send(_ request: BoxCommandRequest) async throws -> BoxCommandAnswer { throw BoxCommandRefusal(code: "no-credential") }
    public func sign(_ request: BoxCommandRequest) async throws -> JSONValue { throw BoxCommandRefusal(code: "no-credential") }
    public func deliver(command: JSONValue, serverDomain: String) async throws -> BoxCommandAnswer { throw BoxCommandRefusal(code: "no-credential") }
}

#if DEBUG
public extension BoxCommandRefusal {
    /// What a mock client's `{error, code}` refusal looks like as the box's command answer.
    static func from(_ error: Error) -> Error {
        guard case let ScreensClientError.http(status, message) = error else { return error }
        let obj = (try? JSONSerialization.jsonObject(with: Data(message.utf8))) as? [String: Any]
        return BoxCommandRefusal(code: (obj?["code"] as? String) ?? "op-failed", status: status, detail: (obj?["error"] as? String) ?? message)
    }
}

/// The mock gym's commander: records every order (and notes it for the gym's probe), answers from `handler` and gates
/// by `allowed`. A server's id is its key (the gym's pods carry the key they were given).
public final class MockBoxCommander: BoxCommanding, @unchecked Sendable {
    public struct Sent: Equatable, Sendable {
        public let op: String
        public let serverDomain: String?
        public let payload: [String: JSONValue]
        public let delivery: BoxCommandDelivery
    }

    private let lock = NSLock()
    private var _sent: [Sent] = []
    private var _nextError: Error?
    private var _allowed = true
    private var _delivered: [String] = []
    private var _nextDeliverError: Error?
    private var _handler: (@Sendable (BoxCommandRequest) async throws -> JSONValue?)?
    private var _now: @Sendable () -> Int64 = { Int64(Date().timeIntervalSince1970 * 1000) }
    public var sent: [Sent] { lock.withLock { _sent } }
    /// The servers a signed command was handed to directly, in order.
    public var delivered: [String] { lock.withLock { _delivered } }
    /// Thrown by the next `deliver`, then cleared.
    public var nextDeliverError: Error? {
        get { lock.withLock { _nextDeliverError } }
        set { lock.withLock { _nextDeliverError = newValue } }
    }
    /// False: this device lacks the permission (every gate says `needsApproval`).
    public var allowed: Bool {
        get { lock.withLock { _allowed } }
        set { lock.withLock { _allowed = newValue } }
    }
    /// Thrown by the next `send`, then cleared.
    public var nextError: Error? {
        get { lock.withLock { _nextError } }
        set { lock.withLock { _nextError = newValue } }
    }
    /// The clock the mock stamps commands with.
    public var now: @Sendable () -> Int64 {
        get { lock.withLock { _now } }
        set { lock.withLock { _now = newValue } }
    }
    /// Applies an order to the mock world and returns the box's outcome.
    public var handler: (@Sendable (BoxCommandRequest) async throws -> JSONValue?)? {
        get { lock.withLock { _handler } }
        set { lock.withLock { _handler = newValue } }
    }

    public init() {}

    public func gate(op: String, serverDomain: String?, payload: [String: JSONValue]) -> BoxCommandGate { allowed ? .ok : .needsApproval }
    public func servers() -> [AccountServerEntry] { [] }
    public func serverIds(ofStks stks: [String]) -> [String] { stks.map { $0.lowercased() } }
    public func stks(ofServerIds ids: [String]) -> [String] { ids }

    public func send(_ request: BoxCommandRequest) async throws -> BoxCommandAnswer {
        try await request.confirm?()
        if let e = lock.withLock({ () -> Error? in defer { _nextError = nil }; return _nextError }) { throw e }
        guard allowed else { throw BoxCommandRefusal(code: "permission-denied") }
        let outcome = try await handler?(request)
        lock.withLock { _sent.append(Sent(op: request.op, serverDomain: request.serverDomain, payload: request.payload, delivery: request.delivery)) }
        MockOrderSigners.shared.recordCommand(op: request.op)
        let command: JSONValue = ["op": .string(request.op), "issuedAt": .int(now()), "payload": .object(request.payload)]
        var body: [String: JSONValue] = ["ok": true, "op": .string(request.op), "state": "done"]
        if let outcome { body["outcome"] = outcome }
        return BoxCommandAnswer(via: request.delivery == .lane ? .lane : .box, command: command, body: .object(body))
    }

    public func deliver(command: JSONValue, serverDomain: String) async throws -> BoxCommandAnswer {
        if let e = lock.withLock({ () -> Error? in defer { _nextDeliverError = nil }; return _nextDeliverError }) { throw e }
        lock.withLock { _delivered.append(serverDomain.lowercased()) }
        return BoxCommandAnswer(via: .box, command: command, body: ["ok": true, "state": "done"])
    }

    public func sign(_ request: BoxCommandRequest) async throws -> JSONValue {
        try await request.confirm?()
        guard allowed else { throw BoxCommandRefusal(code: "permission-denied") }
        lock.withLock { _sent.append(Sent(op: request.op, serverDomain: request.serverDomain, payload: request.payload, delivery: request.delivery)) }
        MockOrderSigners.shared.recordCommand(op: request.op)
        return ["op": .string(request.op), "payload": .object(request.payload)]
    }
}

public extension MockBoxCommander {
    /// Wires the commands a mock box runs to a mock screens client: debug access, the backup policy and "back up now"
    /// change the state its views read, as the real box's executors do (`access` takes the `members.*` orders except rank). `perServer` gives a server its own client;
    /// `clock` stamps what the box records.
    func attach(to screens: MockScreensClient, perServer: @escaping @Sendable (String) -> MockScreensClient? = { _ in nil },
                access: MockServiceAccessClient? = nil,
                clock: @escaping @Sendable () -> Int64 = { Int64(Date().timeIntervalSince1970 * 1000) }) {
        handler = { req in
            let box = req.serverDomain.flatMap(perServer) ?? screens
            func json(_ v: some Encodable) -> JSONValue? {
                (try? JSONEncoder().encode(v)).flatMap { try? JSONSerialization.jsonObject(with: $0) }.flatMap { JSONValue(any: $0) }
            }
            do {
                switch req.op {
                case "debug.grant":
                    let c = try await box.applyDebugGrant(sshPublicKey: req.payload["sshPublicKey"]?.string ?? "",
                                                          endsAt: req.payload["endsAt"]?.safeInt ?? 0, now: clock())
                    return ["change": .string(c.change), "debugAccess": json(c.debugAccess) ?? .null]
                case "debug.revoke":
                    let c = try await box.applyDebugRevoke(now: clock())
                    return ["change": .string(c.change), "debugAccess": json(c.debugAccess) ?? .null]
                case "server.backup-policy":
                    _ = try await box.applyBackupPolicy(policy: req.payload["policy"]?.string ?? "", reserveBytes: req.payload["limitBytes"]?.safeInt ?? 0,
                                                        vault: req.payload["vault"] == true, now: clock())
                    return nil
                case "server.backup-now":
                    _ = try await box.savedBackupsRun()
                    return ["started": true]
                case "members.rank":
                    try await box.applyRank(serviceId: req.payload["ref"]?.string ?? "", target: req.payload["target"]?.string ?? "",
                                            rank: req.payload["rank"]?.string ?? "")
                    return nil
                case "members.access-mode", "members.remove", "members.invite-withdraw":
                    access?.applyCommand(op: req.op, payload: req.payload.compactMapValues { $0.string })
                    return nil
                default:
                    return nil
                }
            } catch {
                throw BoxCommandRefusal.from(error)
            }
        }
    }
}
#endif
