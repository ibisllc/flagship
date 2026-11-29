import Foundation
import FlagshipAPI

/// The apps' half of `.com`'s voi.ci pages and Messages API (docs/voici-and-messages.md §3, §5.2, §6.3, §8.3, and the
/// "D:" wire notes there). Every call goes through `gatedData`. Codes only come back: the apps write the sentences.
public struct VoiciComError: Error, Equatable, Sendable {
    public let status: Int
    public let code: String
    public let retryAfterSec: Int?
    /// `first-contact-limit`: the new conversations a day the account's tier allows.
    public var limit: Int?
    /// What a 409 carries: the stored index (`seq-conflict`) or state blob (`version-conflict`).
    public let stored: JSONValue?
    /// A `seq-conflict` 409 also names the stored seq, pageId and whether the owner removed the page: after a removal
    /// the stored seq is the removal's, one above the index's. `wrong-page` names the stored pageId.
    public var storedSeq: Int64?
    public var storedPageId: String?
    public var storedRemoved = false

    public init(status: Int, code: String, retryAfterSec: Int? = nil, stored: JSONValue? = nil) {
        self.status = status; self.code = code; self.retryAfterSec = retryAfterSec; self.stored = stored
    }

    static func from(status: Int, data: Data) -> VoiciComError {
        let v = JSONValue.parse(utf8: Array(data))
        var e = VoiciComError(status: status, code: v?["code"]?.string ?? (status == 0 ? "network" : "http-\(status)"),
                              retryAfterSec: v?["retryAfterSec"]?.safeInt.map(Int.init),
                              stored: v?["index"] ?? v?["state"] ?? v?["settings"])
        e.limit = v?["limit"]?.safeInt.map(Int.init)
        e.storedSeq = v?["seq"]?.safeInt
        e.storedPageId = v?["pageId"]?.string
        e.storedRemoved = v?["removed"] == .bool(true)
        return e
    }
}

/// One stored envelope of the owner's mailbox.
public struct VoiciInboxItem: Equatable, Sendable {
    public var envelope: JSONValue
    public var storedAt: Int64
    public var fetchedAt: Int64?
    /// Forwarded by the owner's phone after a direct delivery.
    public var direct: Bool
    /// `.com`'s flag on the owner's inbox items (release-manager decision 4): whether the conversation has a live
    /// ring-back channel, so Call back shows disabled from the start. Nil from a `.com` that doesn't send it yet.
    public var ringBack: Bool?
    public init(envelope: JSONValue, storedAt: Int64, fetchedAt: Int64? = nil, direct: Bool = false, ringBack: Bool? = nil) {
        self.envelope = envelope; self.storedAt = storedAt; self.fetchedAt = fetchedAt; self.direct = direct; self.ringBack = ringBack
    }
}

/// `GET /api/voici/pages/<u>/inbox?since=`.
/// One stored missed call: sealed to the page's inbox key (`flagship/voici-missed-call/v1`, docs/voici-calls.md §6).
public struct VoiciMissedCallItem: Equatable, Sendable {
    public var id: String
    public var callId: String
    public var sealed: String
    public var storedAt: Int64
    public init(id: String, callId: String, sealed: String, storedAt: Int64) {
        self.id = id; self.callId = callId; self.sealed = sealed; self.storedAt = storedAt
    }
}

public struct VoiciInbox: Equatable, Sendable {
    public var items: [VoiciInboxItem]
    public var cursor: String
    public var blocks: [String]
    public var revoked: [String]
    public init(items: [VoiciInboxItem], cursor: String, blocks: [String] = [], revoked: [String] = []) {
        self.items = items; self.cursor = cursor; self.blocks = blocks; self.revoked = revoked
    }
}

/// The account's verification keys from `GET /api/username/<u>`.
public struct VoiciAccountKeys: Equatable, Sendable {
    public var irkPub: String
    public var adminRootPub: String?
    public init(irkPub: String, adminRootPub: String?) { self.irkPub = irkPub; self.adminRootPub = adminRootPub }
    /// The sensitive key a page index must be signed with.
    public var sensitive: (kind: String, pub: String) { adminRootPub.map { ("admin-root", $0) } ?? ("irk", irkPub) }
}

/// Device headers for one request (the `/profile` scheme): the caller signs `method` + `path`.
public typealias VoiciDeviceSigner = @Sendable (_ method: String, _ path: String) async -> AccountDirectoryAuthorization?

public protocol VoiciComClient: Sendable {
    func accountKeys(username: String) async throws -> VoiciAccountKeys
    /// The current signed index, nil when the account has no page.
    func page(username: String) async throws -> JSONValue?
    /// One piece, from `files.voi.ci` (the caller checks the hash).
    func piece(pageId: String, sha256: String) async throws -> [UInt8]
    func uploadPiece(username: String, upload: VoiciPieceUpload, signerPub: String, signature: String, bytes: [UInt8]) async throws
    func publish(username: String, index: JSONValue) async throws
    /// `POST /api/voici/pages/<u>/remove` with a signed VoiciPageRemove: the page reads as "no page" afterwards.
    func removePage(username: String, remove: JSONValue) async throws
    func depositDraft(username: String, envelope: JSONValue, device: VoiciDeviceSigner) async throws
    func drafts(username: String) async throws -> [JSONValue]
    func consumeDrafts(username: String, opIds: [String], issuedAt: Int64, signerPub: String, signature: String) async throws
    func inbox(username: String, since: String) async throws -> VoiciInbox
    func send(envelope: JSONValue, direct: Bool) async throws
    func block(username: String, block: VoiciBlock, signature: String) async throws
    func report(report: JSONValue, signature: String) async throws
    /// Sign one browser out: the revoke by P (§6.4). P's signature is enough; the delegation it ends, when this device
    /// kept it, lets `.com` list the sign-out on the page, else `principalPub` and the page go with it.
    func revoke(_ r: WebDelegationRevoke, signature: String, principalPub: String, pageId: String, delegation: JSONValue?, delegationSig: String?) async throws
    func messagesState(username: String) async throws -> JSONValue?
    func putMessagesState(username: String, blob: SealedMessagesState, device: VoiciDeviceSigner) async throws
    /// `integrity` nil for `deviceCheckRef` "none"; `previous` is the attestation a renewal names.
    func attest(username: String, request: MessagesKeyAttestationRequest, signature: String, integrity: JSONValue?,
                previous: JSONValue?, device: VoiciDeviceSigner) async throws -> JSONValue
    /// The visitor's own conversation with a page (§8.3 thread fetch): `{fetch:{conv, since, issuedAt}, signature, cred}`,
    /// signed by a delegated P-256 key. Answers `(items, next, more)`.
    func thread(fetch: VoiciThreadFetch, signature: String, cred: JSONValue) async throws -> (items: [VoiciInboxItem], next: String, more: Bool)
    /// The account's device grants (`GET /api/users/<u>/device-grants`, read token): `{grantId, username, deviceId,
    /// devicePubHex, scopes, issuedAt, expiresAt, signatureHex, signerRoot}` each.
    func deviceGrants(username: String) async throws -> [JSONValue]
    /// The CA keys attestations may be signed by now (the maintainer chain, checked by the app).
    func caKeys() async -> [String]
    /// Every page of the page's missed calls (`GET /api/voici/pages/<u>/calls?since=`, read token), sealed to its inbox key.
    func missedCalls(username: String) async throws -> [VoiciMissedCallItem]
    /// The owner's signed "may call" / "may not call" for one conversation (`POST /api/voici/pages/<u>/call-allow`).
    func callAllow(username: String, allow: JSONValue, signature: String) async throws
    /// Binds this device's call-only key (`POST /api/accounts/<u>/voici-call-key`, device headers, `{binding, signature}`).
    func registerCallKey(username: String, proof: JSONValue, device: VoiciDeviceSigner) async throws
    /// A signed revocation (`POST /api/accounts/<u>/voici-call-key/revoke`, `{revoke, signature}`).
    func revokeCallKey(username: String, revoke: JSONValue, signature: String) async throws
    /// This app placing a call to a page it knows (`POST /api/voici/calls {request}`, docs/voici-calls.md "Calling from
    /// the app"): the room WebSocket and its one-time token.
    func placeCall(request: JSONValue) async throws -> VoiciPlacedCall
    /// The page owner rings a caller back in a conversation with a ring-back channel (`POST /api/voici/rings/<ringId>`,
    /// `{ring, signature}`; the address names no account: `.com` takes it from the page the ring names);
    /// `no-ring-back` when the caller didn't allow call-back there.
    func ring(username: String, ring: JSONValue, signature: String) async throws
    /// This account, as a caller, attaches or stops a conversation's ring-back channel (`POST /api/voici/web/ring-back`,
    /// device headers so the ring reaches this account's devices; `.com` takes the account from the signing device).
    func ringBack(order: JSONValue, account: String, device: VoiciDeviceSigner) async throws
    /// Delete = forget: either side's signed delete (`POST /api/voici/web/conv-delete`); `.com` drops the conversation's
    /// mailbox, ring-back channel, ring and missed calls at once.
    func deleteConversation(_ signed: JSONValue) async throws
    /// The owner blocks (or unblocks) an anonymous caller's conversation (`POST /api/voici/pages/<u>/anon-block`).
    func anonBlock(username: String, signed: JSONValue) async throws
    /// The owner's sealed call hours (`GET /api/accounts/<u>/voici-call-settings`, read token); nil when none is stored.
    func callSettings(username: String) async throws -> JSONValue?
    /// `PUT` the sealed call hours with `version` = stored + 1 (device headers); 409 `version-conflict` carries the stored blob.
    func putCallSettings(username: String, sealed: JSONValue, device: VoiciDeviceSigner) async throws
    /// Comments (docs/voici-and-messages.md §15): what waits for an owner device (read token), nil when none.
    func commentsPending(username: String, since: String) async throws -> JSONValue?
    /// `POST /api/voici/pages/<u>/comments/accept` {items:[{accept, signature}]}.
    func commentsAccept(username: String, items: [JSONValue]) async throws
    /// `POST /api/voici/pages/<u>/comments/delete` {del, signature}.
    func commentDelete(username: String, del: JSONValue, signature: String) async throws
    /// A post's accepted stream (public): `{items:[{envelope, accept} | {owner, signature}], next, more, open, removed, quotedBy}`.
    func comments(pageId: String, postId: String, since: String) async throws -> JSONValue?
    /// `POST /api/voici/pages/<u>/comments/owner` {owner, signature}: the owner's own comment (§15.2).
    func commentOwner(username: String, owner: JSONValue, signature: String) async throws
    /// `GET /api/voici/pages/<u>/meta` (public): `{removedPosts, comments, quotedBy, refNames}`; nil when there is no page.
    func pageMeta(username: String) async throws -> JSONValue?
}

/// `.com`'s answer to a call request: `{callId, room, token, ringMs}`.
public struct VoiciPlacedCall: Equatable, Sendable {
    public var callId: String
    public var room: String
    public var token: String
    public var ringMs: Int64
    public init(callId: String, room: String, token: String, ringMs: Int64) {
        self.callId = callId; self.room = room; self.token = token; self.ringMs = ringMs
    }

    static func parse(_ v: JSONValue?) -> VoiciPlacedCall? {
        guard let callId = v?["callId"]?.string, CanonicalJson.isLowerHex(callId, bytes: 16), let room = v?["room"]?.string,
              let token = v?["token"]?.string, CanonicalJson.isLowerHex(token, bytes: 32) else { return nil }
        return VoiciPlacedCall(callId: callId, room: room, token: token, ringMs: v?["ringMs"]?.time ?? VoiciCalls.ringMs)
    }
}

public extension VoiciComClient {
    func commentsPending(username: String, since: String) async throws -> JSONValue? { nil }
    func commentsAccept(username: String, items: [JSONValue]) async throws { throw VoiciComError(status: 0, code: "unsupported") }
    func commentDelete(username: String, del: JSONValue, signature: String) async throws { throw VoiciComError(status: 0, code: "unsupported") }
    func comments(pageId: String, postId: String, since: String) async throws -> JSONValue? { nil }
    func commentOwner(username: String, owner: JSONValue, signature: String) async throws { throw VoiciComError(status: 0, code: "unsupported") }
    func pageMeta(username: String) async throws -> JSONValue? { nil }
    func missedCalls(username: String) async throws -> [VoiciMissedCallItem] { [] }
    func callAllow(username: String, allow: JSONValue, signature: String) async throws { throw VoiciComError(status: 0, code: "unsupported") }
    func registerCallKey(username: String, proof: JSONValue, device: VoiciDeviceSigner) async throws { throw VoiciComError(status: 0, code: "unsupported") }
    func revokeCallKey(username: String, revoke: JSONValue, signature: String) async throws { throw VoiciComError(status: 0, code: "unsupported") }
    func placeCall(request: JSONValue) async throws -> VoiciPlacedCall { throw VoiciComError(status: 0, code: "unsupported") }
    func ring(username: String, ring: JSONValue, signature: String) async throws { throw VoiciComError(status: 0, code: "unsupported") }
    func ringBack(order: JSONValue, account: String, device: VoiciDeviceSigner) async throws { throw VoiciComError(status: 0, code: "unsupported") }
    func deleteConversation(_ signed: JSONValue) async throws { throw VoiciComError(status: 0, code: "unsupported") }
    func anonBlock(username: String, signed: JSONValue) async throws { throw VoiciComError(status: 0, code: "unsupported") }
    func callSettings(username: String) async throws -> JSONValue? { nil }
    func putCallSettings(username: String, sealed: JSONValue, device: VoiciDeviceSigner) async throws { throw VoiciComError(status: 0, code: "unsupported") }
}

public enum VoiciComPaths {
    public static func seg(_ s: String) -> String { s.lowercased().addingPercentEncoding(withAllowedCharacters: .alphanumerics.union(["-"])) ?? s }
    public static func page(_ u: String) -> String { "/api/voici/pages/\(seg(u))" }
    public static func pieces(_ u: String) -> String { page(u) + "/pieces" }
    public static func publish(_ u: String) -> String { page(u) + "/publish" }
    public static func remove(_ u: String) -> String { page(u) + "/remove" }
    public static func inbox(_ u: String) -> String { page(u) + "/inbox" }
    public static func block(_ u: String) -> String { page(u) + "/block" }
    public static func calls(_ u: String) -> String { page(u) + "/calls" }
    public static func callAllow(_ u: String) -> String { page(u) + "/call-allow" }
    public static func callKey(_ u: String) -> String { "/api/accounts/\(seg(u))/voici-call-key" }
    public static func drafts(_ u: String) -> String { "/api/accounts/\(seg(u))/voici-drafts" }
    public static func consume(_ u: String) -> String { drafts(u) + "/consume" }
    public static func state(_ u: String) -> String { "/api/accounts/\(seg(u))/messages-state" }
    public static func attest(_ u: String) -> String { "/api/accounts/\(seg(u))/messages-attestation" }
    public static let send = "/api/voici/web/send"
    public static let revoke = "/api/voici/web/revoke"
    public static let reports = "/api/voici/reports"
    public static let tagDraftsConsume = "flagship/voici-drafts-consume/v1"
    public static let thread = "/api/voici/web/thread"

    /// `flagship/voici-drafts-consume/v1|<u>|<opIds sorted, joined by ,>|<issuedAt>`, signed by the sensitive key.
    public static func canonicalDraftsConsume(username: String, opIds: [String], issuedAt: Int64) -> [UInt8] {
        CanonicalJson.join([tagDraftsConsume, username.lowercased(), opIds.sorted { CanonicalJson.utf16Less($0, $1) }.joined(separator: ","), String(issuedAt)])
    }
}

public final class LiveVoiciComClient: VoiciComClient, @unchecked Sendable {
    private let session: URLSession
    private let base: URL
    private let readTokens: (any AccountReadTokenSource)?
    private let trust: @Sendable () async -> [String]

    public init(session: URLSession = .shared, base: URL = Endpoints.controlBaseUrl, readTokens: (any AccountReadTokenSource)?,
                caKeys: @escaping @Sendable () async -> [String]) {
        self.session = session
        self.base = base
        self.readTokens = readTokens
        self.trust = caKeys
    }

    private func url(_ path: String, query: [URLQueryItem] = []) -> URL {
        var c = URLComponents(string: base.absoluteString.trimmingCharacters(in: CharacterSet(charactersIn: "/")) + path)!
        if !query.isEmpty { c.queryItems = query }
        return c.url!
    }

    private func json(_ method: String, _ path: String, _ body: JSONValue?, headers: [String: String] = [:]) throws -> URLRequest {
        var r = URLRequest(url: url(path), timeoutInterval: 20)
        r.httpMethod = method
        r.cachePolicy = .reloadIgnoringLocalCacheData
        if let body {
            r.setValue("application/json", forHTTPHeaderField: "content-type")
            r.httpBody = Data(try CanonicalJson.canonicalJson(body).utf8)
        }
        for (k, v) in headers { r.setValue(v, forHTTPHeaderField: k) }
        return r
    }

    private static func deviceHeaders(_ a: AccountDirectoryAuthorization) -> [String: String] {
        ["x-flagship-device-id": a.deviceId, "x-flagship-device-pub": a.signerPubHex, "x-flagship-request-id": a.requestId,
         "x-flagship-issued-at": String(a.issuedAt), "x-flagship-signature": a.signatureHex]
    }

    @discardableResult
    private func call(_ r: URLRequest) async throws -> JSONValue? {
        let (data, res) = try await session.gatedData(for: r)
        let status = (res as? HTTPURLResponse)?.statusCode ?? 0
        guard (200..<300).contains(status) else { throw VoiciComError.from(status: status, data: data) }
        return data.isEmpty ? nil : JSONValue.parse(utf8: Array(data))
    }

    private func read(_ r: URLRequest, username: String) async throws -> JSONValue? {
        let (data, status) = try await sendAccountRead(r, username: username, tokens: readTokens) { try await self.session.gatedData(for: $0) }
        if status == 404 { return nil }
        guard (200..<300).contains(status) else { throw VoiciComError.from(status: status, data: data) }
        return JSONValue.parse(utf8: Array(data))
    }

    public func accountKeys(username: String) async throws -> VoiciAccountKeys {
        let v = try await call(try json("GET", "/api/username/\(VoiciComPaths.seg(username))", nil))
        guard let irk = v?["irkPub"]?.string, CanonicalJson.isLowerHex(irk, bytes: 32) else { throw VoiciComError(status: 200, code: "malformed") }
        let admin = v?["adminRootPub"]?.string.flatMap { CanonicalJson.isLowerHex($0, bytes: 32) ? $0 : nil }
        return VoiciAccountKeys(irkPub: irk, adminRootPub: admin)
    }

    public func page(username: String) async throws -> JSONValue? {
        let (data, res) = try await session.gatedData(for: try json("GET", VoiciComPaths.page(username), nil))
        let status = (res as? HTTPURLResponse)?.statusCode ?? 0
        if status == 404 { return nil }
        guard (200..<300).contains(status) else { throw VoiciComError.from(status: status, data: data) }
        return JSONValue.parse(utf8: Array(data))?["index"]
    }

    public func piece(pageId: String, sha256: String) async throws -> [UInt8] {
        var r = URLRequest(url: Endpoints.voiciFilesBaseUrl.appendingPathComponent("v1/p/\(pageId)/\(sha256)"), timeoutInterval: 20)
        r.httpMethod = "GET"
        let (data, res) = try await session.gatedData(for: r)
        let status = (res as? HTTPURLResponse)?.statusCode ?? 0
        guard status == 200 else { throw VoiciComError.from(status: status, data: data) }
        return Array(data)
    }

    public func uploadPiece(username: String, upload: VoiciPieceUpload, signerPub: String, signature: String, bytes: [UInt8]) async throws {
        var r = URLRequest(url: url(VoiciComPaths.pieces(username)), timeoutInterval: 60)
        r.httpMethod = "POST"
        r.setValue("application/octet-stream", forHTTPHeaderField: "content-type")
        for (k, v) in ["x-flagship-page-id": upload.pageId, "x-flagship-sha256": upload.sha256, "x-flagship-size": String(upload.size),
                       "x-flagship-issued-at": String(upload.issuedAt), "x-flagship-signer-pub": signerPub, "x-flagship-signature": signature] {
            r.setValue(v, forHTTPHeaderField: k)
        }
        r.httpBody = Data(bytes)
        try await call(r)
    }

    public func publish(username: String, index: JSONValue) async throws {
        try await call(try json("POST", VoiciComPaths.publish(username), ["index": index]))
    }

    public func removePage(username: String, remove: JSONValue) async throws {
        try await call(try json("POST", VoiciComPaths.remove(username), remove))
    }

    public func depositDraft(username: String, envelope: JSONValue, device: VoiciDeviceSigner) async throws {
        let path = VoiciComPaths.drafts(username)
        guard let a = await device("POST", path) else { throw VoiciComError(status: 0, code: "no-device-key") }
        try await call(try json("POST", path, envelope, headers: Self.deviceHeaders(a)))
    }

    public func drafts(username: String) async throws -> [JSONValue] {
        (try await read(try json("GET", VoiciComPaths.drafts(username), nil), username: username)?["drafts"]?.array ?? []).compactMap { $0["envelope"] }
    }

    public func consumeDrafts(username: String, opIds: [String], issuedAt: Int64, signerPub: String, signature: String) async throws {
        try await call(try json("POST", VoiciComPaths.consume(username), [
            "consume": ["username": .string(username.lowercased()), "opIds": .array(opIds.map { .string($0) }), "issuedAt": .int(issuedAt)],
            "signature": .string(signature),
        ]))
    }

    /// Every page of `{messages:[{id, envelope, storedAt, direct}], cursor, more, blocks, revoked}` since `since`.
    public func inbox(username: String, since: String) async throws -> VoiciInbox {
        var out = VoiciInbox(items: [], cursor: since)
        for _ in 0..<20 {
            var r = try json("GET", VoiciComPaths.inbox(username), nil)
            r.url = url(VoiciComPaths.inbox(username), query: [URLQueryItem(name: "since", value: out.cursor)])
            guard let v = try await read(r, username: username) else { return out }
            out.items += (v["messages"]?.array ?? v["items"]?.array ?? []).compactMap { i -> VoiciInboxItem? in
                guard let e = i["envelope"], let at = i["storedAt"]?.time else { return nil }
                let ringBack: Bool? = i["ringBack"] == .bool(true) ? true : i["ringBack"] == .bool(false) ? false : nil
                return VoiciInboxItem(envelope: e, storedAt: at, fetchedAt: i["fetchedAt"]?.time, direct: i["direct"] == .bool(true), ringBack: ringBack)
            }
            out.cursor = v["cursor"]?.string ?? out.cursor
            out.blocks = (v["blocks"]?.array ?? []).compactMap(\.string)
            out.revoked = (v["revoked"]?.array ?? []).compactMap(\.string)
            if v["more"] != .bool(true) { break }
        }
        return out
    }

    public func commentsPending(username: String, since: String) async throws -> JSONValue? {
        var r = try json("GET", VoiciComPaths.page(username) + "/comments/pending", nil)
        r.url = url(VoiciComPaths.page(username) + "/comments/pending", query: [URLQueryItem(name: "since", value: since)])
        return try await read(r, username: username)
    }

    public func commentsAccept(username: String, items: [JSONValue]) async throws {
        try await call(try json("POST", VoiciComPaths.page(username) + "/comments/accept", ["items": .array(items)]))
    }

    public func commentDelete(username: String, del: JSONValue, signature: String) async throws {
        try await call(try json("POST", VoiciComPaths.page(username) + "/comments/delete", ["del": del, "signature": .string(signature)]))
    }

    public func comments(pageId: String, postId: String, since: String) async throws -> JSONValue? {
        var r = try json("GET", "/api/voici/comments/\(pageId)/\(postId)", nil)
        r.url = url("/api/voici/comments/\(pageId)/\(postId)", query: [URLQueryItem(name: "since", value: since)])
        let (data, res) = try await session.gatedData(for: r)
        let status = (res as? HTTPURLResponse)?.statusCode ?? 0
        if status == 404 { return nil }
        guard (200..<300).contains(status) else { throw VoiciComError.from(status: status, data: data) }
        return JSONValue.parse(utf8: Array(data))
    }

    public func commentOwner(username: String, owner: JSONValue, signature: String) async throws {
        try await call(try json("POST", VoiciComPaths.page(username) + "/comments/owner", ["owner": owner, "signature": .string(signature)]))
    }

    public func pageMeta(username: String) async throws -> JSONValue? {
        let r = try json("GET", VoiciComPaths.page(username) + "/meta", nil)
        let (data, res) = try await session.gatedData(for: r)
        let status = (res as? HTTPURLResponse)?.statusCode ?? 0
        if status == 404 { return nil }
        guard (200..<300).contains(status) else { throw VoiciComError.from(status: status, data: data) }
        return JSONValue.parse(utf8: Array(data))
    }

    public func send(envelope: JSONValue, direct: Bool) async throws {
        try await call(try json("POST", VoiciComPaths.send, ["envelope": envelope, "direct": .bool(direct)]))
    }

    public func block(username: String, block: VoiciBlock, signature: String) async throws {
        try await call(try json("POST", VoiciComPaths.block(username), ["block": block.json, "signature": .string(signature)]))
    }

    public func report(report: JSONValue, signature: String) async throws {
        try await call(try json("POST", VoiciComPaths.reports, ["report": report, "signature": .string(signature)]))
    }

    public func revoke(_ r: WebDelegationRevoke, signature: String, principalPub: String, pageId: String, delegation: JSONValue?, delegationSig: String?) async throws {
        try await call(try json("POST", VoiciComPaths.revoke, VoiciSignOut.body(r, signature: signature, principalPub: principalPub, pageId: pageId,
                                                                                delegation: delegation, delegationSig: delegationSig)))
    }

    /// `{state: {version, nonce, ct} | null}`.
    public func messagesState(username: String) async throws -> JSONValue? {
        guard let s = try await read(try json("GET", VoiciComPaths.state(username), nil), username: username)?["state"], !s.isNull else { return nil }
        return s
    }

    public func putMessagesState(username: String, blob: SealedMessagesState, device: VoiciDeviceSigner) async throws {
        let path = VoiciComPaths.state(username)
        guard let a = await device("PUT", path) else { throw VoiciComError(status: 0, code: "no-device-key") }
        try await call(try json("PUT", path, ["state": blob.json], headers: Self.deviceHeaders(a)))
    }

    public func attest(username: String, request: MessagesKeyAttestationRequest, signature: String, integrity: JSONValue?,
                       previous: JSONValue?, device: VoiciDeviceSigner) async throws -> JSONValue {
        let path = VoiciComPaths.attest(username)
        guard let a = await device("POST", path) else { throw VoiciComError(status: 0, code: "no-device-key") }
        let req: JSONValue = ["username": .string(request.username), "pseudonymPub": .string(request.pseudonymPub),
                              "renewOfHash": .string(request.renewOfHash), "deviceCheckRef": .string(request.deviceCheckRef),
                              "issuedAt": .int(request.issuedAt)]
        var body: [String: JSONValue] = ["request": req, "signature": .string(signature)]
        if let integrity { body["integrity"] = integrity }
        if let previous { body["previous"] = previous }
        let v = try await call(try json("POST", path, .object(body), headers: Self.deviceHeaders(a)))
        guard let att = v?["attestation"] else { throw VoiciComError(status: 200, code: "malformed") }
        return att
    }

    public func thread(fetch: VoiciThreadFetch, signature: String, cred: JSONValue) async throws -> (items: [VoiciInboxItem], next: String, more: Bool) {
        let v = try await call(try json("POST", VoiciComPaths.thread, ["fetch": fetch.json, "signature": .string(signature), "cred": cred]))
        let items = (v?["items"]?.array ?? []).compactMap { i -> VoiciInboxItem? in
            guard let e = i["envelope"], let at = i["storedAt"]?.time else { return nil }
            return VoiciInboxItem(envelope: e, storedAt: at, fetchedAt: i["fetchedAt"]?.time, direct: i["direct"] == .bool(true))
        }
        return (items, v?["next"]?.string ?? fetch.since, v?["more"] == .bool(true))
    }

    public func deviceGrants(username: String) async throws -> [JSONValue] {
        try await read(try json("GET", "/api/users/\(VoiciComPaths.seg(username))/device-grants", nil), username: username)?["grants"]?.array ?? []
    }

    public func caKeys() async -> [String] { await trust() }

    public func missedCalls(username: String) async throws -> [VoiciMissedCallItem] {
        var out: [VoiciMissedCallItem] = []
        var cursor = ""
        for _ in 0..<20 {
            var r = try json("GET", VoiciComPaths.calls(username), nil)
            r.url = url(VoiciComPaths.calls(username), query: [URLQueryItem(name: "since", value: cursor)])
            guard let v = try await read(r, username: username) else { return out }
            out += (v["items"]?.array ?? []).compactMap { i -> VoiciMissedCallItem? in
                guard let callId = i["callId"]?.string, let sealed = i["sealed"]?.string, let at = i["storedAt"]?.time else { return nil }
                let id = i["id"]?.string ?? i["id"]?.time.map(String.init) ?? callId
                return VoiciMissedCallItem(id: id, callId: callId, sealed: sealed, storedAt: at)
            }
            let next = v["cursor"]?.string ?? cursor
            if v["more"] != .bool(true) || next == cursor { break }
            cursor = next
        }
        return out
    }

    public func callAllow(username: String, allow: JSONValue, signature: String) async throws {
        try await call(try json("POST", VoiciComPaths.callAllow(username), ["allow": allow, "signature": .string(signature)]))
    }

    public func registerCallKey(username: String, proof: JSONValue, device: VoiciDeviceSigner) async throws {
        let path = VoiciComPaths.callKey(username)
        guard let a = await device("POST", path) else { throw VoiciComError(status: 0, code: "no-device-key") }
        try await call(try json("POST", path, proof, headers: Self.deviceHeaders(a)))
    }

    public func revokeCallKey(username: String, revoke: JSONValue, signature: String) async throws {
        try await call(try json("POST", VoiciComPaths.callKey(username) + "/revoke", ["revoke": revoke, "signature": .string(signature)]))
    }

    public func placeCall(request: JSONValue) async throws -> VoiciPlacedCall {
        // The route answers CORS for the voi.ci origin; the app says it speaks for a voi.ci visitor the same way.
        let v = try await call(try json("POST", "/api/voici/calls", ["request": request], headers: ["origin": Endpoints.voiciOrigin]))
        guard let placed = VoiciPlacedCall.parse(v) else { throw VoiciComError(status: 200, code: "malformed") }
        return placed
    }

    public func ring(username: String, ring: JSONValue, signature: String) async throws {
        // The address names only the ring (privacy policy §2.12); an older `.com` path named the account.
        guard let ringId = ring["ringId"]?.string, CanonicalJson.isLowerHex(ringId, bytes: 16) else {
            throw VoiciComError(status: 0, code: "malformed")
        }
        try await call(try json("POST", "/api/voici/rings/\(ringId)", ["ring": ring, "signature": .string(signature)]))
    }

    public func deleteConversation(_ signed: JSONValue) async throws {
        try await call(try json("POST", "/api/voici/web/conv-delete", signed))
    }

    public func callSettings(username: String) async throws -> JSONValue? {
        try await read(try json("GET", "/api/accounts/\(VoiciComPaths.seg(username))/voici-call-settings", nil), username: username)
    }

    public func putCallSettings(username: String, sealed: JSONValue, device: VoiciDeviceSigner) async throws {
        let path = "/api/accounts/\(VoiciComPaths.seg(username))/voici-call-settings"
        guard let a = await device("PUT", path) else { throw VoiciComError(status: 0, code: "no-device-key") }
        try await call(try json("PUT", path, sealed, headers: Self.deviceHeaders(a)))
    }

    public func anonBlock(username: String, signed: JSONValue) async throws {
        try await call(try json("POST", VoiciComPaths.page(username) + "/anon-block", signed))
    }

    public func ringBack(order: JSONValue, account: String, device: VoiciDeviceSigner) async throws {
        let path = "/api/voici/web/ring-back"
        guard let a = await device("POST", path) else { throw VoiciComError(status: 0, code: "no-device-key") }
        // No ?u=: `.com` finds the account from the signing device (privacy policy §2.12).
        try await call(try json("POST", path, order, headers: Self.deviceHeaders(a)))
    }
}

/// `flagship/voici-thread-fetch/v1|<conv>|<since>|<issuedAt>`, signed by a delegated P-256 key (IEEE P1363). The
/// visitor's app uses it only to learn whether a page owner replied (docs/voici-and-messages.md, the "D:" reply note).
public struct VoiciThreadFetch: Equatable, Sendable {
    public static let tag = "flagship/voici-thread-fetch/v1"
    public var conv: String
    public var since: String
    public var issuedAt: Int64
    public init(conv: String, since: String, issuedAt: Int64) { self.conv = conv; self.since = since; self.issuedAt = issuedAt }
    public var json: JSONValue { ["conv": .string(conv), "since": .string(since), "issuedAt": .int(issuedAt)] }

    public func canonicalBytes() throws -> [UInt8] {
        guard CanonicalJson.isLowerHex(conv, bytes: 32), since.utf8.count <= 64,
              since.utf8.allSatisfy({ (0x30...0x39).contains($0) || (0x41...0x5a).contains($0) || (0x61...0x7a).contains($0) || $0 == 0x5f || $0 == 0x2d }),
              issuedAt >= 0 else { throw CanonicalJsonError("\(Self.tag): bad field") }
        return CanonicalJson.join([Self.tag, conv, since, String(issuedAt)])
    }
}

/// "Sign out" of a website (§6.4): the revoke P signs and the body `.com` takes. Any answer but 2xx is a failure.
public enum VoiciSignOut {
    public static func body(_ r: WebDelegationRevoke, signature: String, principalPub: String, pageId: String, delegation: JSONValue?, delegationSig: String?) -> JSONValue {
        if let delegation, let delegationSig {
            return ["revoke": r.json, "signature": .string(signature), "delegation": delegation, "delegationSig": .string(delegationSig)]
        }
        return ["revoke": r.json, "signature": .string(signature), "principalPub": .string(principalPub), "pageId": .string(pageId)]
    }

    /// Signs `delegatePub` out for the pseudonym (`seed`) on `pageId`; throws `VoiciComError` on any refusal.
    public static func send(_ client: VoiciComClient, pageId: String, delegatePub: String, pseudonymSeed: [UInt8],
                            kept: (delegation: JSONValue, signature: String)?, now: Int64) async throws {
        let r = WebDelegationRevoke(delegatePub: delegatePub, issuedAt: now)
        let principalPub = CanonicalJson.hex(try CanonicalJson.ed25519PublicKey(seed: pseudonymSeed))
        try await client.revoke(r, signature: try WebDelegations.signWebDelegationRevoke(r, principalSeed: pseudonymSeed), principalPub: principalPub,
                                pageId: pageId, delegation: kept?.delegation, delegationSig: kept?.signature)
    }
}
