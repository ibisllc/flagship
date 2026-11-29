import Foundation

/// voi.ci comments (docs/voici-and-messages.md §15): the comment stream of a post, the comment envelope and its
/// checks, the owner's accept and delete, the follow order and the comment report. Swift twin of
/// packages/protocol/src/voiciComments.ts; the shared vectors in packages/protocol/test-vectors/voici-comments/ lock
/// the bytes.
public struct VoiciCommentAccept: Equatable, Sendable {
    public var pageId: String
    public var postId: String
    public var msgId: String
    public var from: String
    public var envHash: String
    public var acceptedAt: Int64
    public init(pageId: String, postId: String, msgId: String, from: String, envHash: String, acceptedAt: Int64) {
        self.pageId = pageId; self.postId = postId; self.msgId = msgId; self.from = from; self.envHash = envHash; self.acceptedAt = acceptedAt
    }
    public func json(signature: String? = nil) -> JSONValue {
        var o: [String: JSONValue] = [
            "pageId": .string(pageId), "postId": .string(postId), "msgId": .string(msgId), "from": .string(from),
            "envHash": .string(envHash), "acceptedAt": .int(acceptedAt),
        ]
        if let signature { o["signature"] = .string(signature) }
        return .object(o)
    }
}

public struct VoiciCommentDelete: Equatable, Sendable {
    public var pageId: String
    public var postId: String
    public var msgId: String
    public var issuedAt: Int64
    public init(pageId: String, postId: String, msgId: String, issuedAt: Int64) {
        self.pageId = pageId; self.postId = postId; self.msgId = msgId; self.issuedAt = issuedAt
    }
    public var json: JSONValue { ["pageId": .string(pageId), "postId": .string(postId), "msgId": .string(msgId), "issuedAt": .int(issuedAt)] }
}

/// The page owner's own comment under one of their posts (§15.2): signed by the page's owner key, no accept.
public struct VoiciOwnerComment: Equatable, Sendable {
    public var pageId: String
    public var postId: String
    public var msgId: String
    public var text: String
    public var sentAt: Int64
    public init(pageId: String, postId: String, msgId: String, text: String, sentAt: Int64) {
        self.pageId = pageId; self.postId = postId; self.msgId = msgId; self.text = text; self.sentAt = sentAt
    }
    public var json: JSONValue {
        ["pageId": .string(pageId), "postId": .string(postId), "msgId": .string(msgId), "text": .string(text), "sentAt": .int(sentAt)]
    }
}

/// One row a reader shows from either kind of stream item; `owner` marks the page owner's own.
public struct VoiciStreamComment: Equatable, Sendable {
    public var msgId: String
    public var from: String
    public var text: String
    public var sentAt: Int64
    public var owner: Bool
}

public enum VoiciComments {
    public static let tagComments = "flagship/voici-comments/v1"
    public static let tagAccept = "flagship/voici-comment-accept/v1"
    public static let tagDelete = "flagship/voici-comment-delete/v1"
    public static let tagFollow = "flagship/voici-comment-follow/v1"
    public static let tagOwnerComment = "flagship/voici-owner-comment/v1"
    public static let kind = "voici-comment"
    public static let maxChars = 1000
    public static let maxBodyBytes = 4 * 1024
    static let skewMs: Int64 = 10 * 60_000

    static func hex(_ s: String, _ n: Int) -> Bool { CanonicalJson.isLowerHex(s, bytes: n) }
    static func bad(_ tag: String) -> CanonicalJsonError { CanonicalJsonError("\(tag): bad field") }

    public static func stream(pageId: String, postId: String) throws -> String {
        guard hex(pageId, 16), hex(postId, 16) else { throw bad(tagComments) }
        return CanonicalJson.sha256Hex("\(tagComments)|\(pageId)|\(postId)")
    }

    /// The message text rules, at most 1,000 code points; nil when it passes, else the refusal code.
    public static func checkText(_ text: String) -> String? {
        if let r = VoiciText.checkVoiciText(.messageText, text) { return r.rawValue }
        return text.unicodeScalars.count > maxChars ? "too-long" : nil
    }

    public static func bodyBytes(_ text: String) throws -> [UInt8] {
        guard checkText(text) == nil else { throw bad(kind) }
        return try CanonicalJson.canonicalJsonBytes(.object(["v": 1, "text": .string(text)]))
    }

    /// The public body {v:1, text}: canonical, ≤ 4 KiB; the text or nil.
    public static func parseBody(_ bodyB64: String) -> String? {
        guard let bytes = CanonicalJson.b64Decode(bodyB64), bytes.count <= maxBodyBytes, let s = CanonicalJson.utf8Decode(bytes),
              let v = JSONValue.parse(utf8: bytes), let o = v.object, Set(o.keys) == ["v", "text"], o["v"]?.isOne == true,
              let text = o["text"]?.string, checkText(text) == nil, (try? CanonicalJson.canonicalJson(v)) == s else { return nil }
        return text
    }

    public enum Refusal: String, Sendable {
        case tooLarge = "too-large", malformed, wrongKind = "wrong-kind", wrongAudience = "wrong-audience", wrongConv = "wrong-conv"
        case blocked, revoked, rateLimited = "rate-limited", badAttestation = "bad-attestation", badDelegation = "bad-delegation"
        case badThread = "bad-thread", badSignature = "bad-signature", stale
    }

    /// checkVoiciComment of voiciComments.ts: cheapest first; freshness only when `fresh`.
    public static func check(
        _ input: JSONValue, pageId: String, postId: String, origin: String, caKeys: [String], now: Int64, fresh: Bool = false,
        blocked: Set<String>? = nil, revoked: Set<String>? = nil, rateLimit: ((WebEnvelope) -> Refusal?)? = nil
    ) -> VoiciVerdict<WebEnvelope, Refusal> {
        guard let wire = try? CanonicalJson.canonicalJson(input) else { return .refused(.malformed) }
        if wire.utf8.count > WebEnvelope.maxBytes { return .refused(.tooLarge) }
        guard let env = WebEnvelope.parseWebEnvelope(input, maxBodyBytes: maxBodyBytes) else { return .refused(.malformed) }
        if env.kind != kind || env.sigAlg != .p256 { return .refused(.wrongKind) }
        if !hex(env.from, 32) || !hex(env.conv, 32) || env.seq != 1 { return .refused(.malformed) }
        if parseBody(env.bodyB64) == nil { return .refused(.malformed) }
        let c = env.cred
        if Set(c.keys) != ["attestation", "delegation", "delegationSig", "threadStmt", "threadSig"] { return .refused(.malformed) }
        if !CanonicalJson.same(env.audience, pageId) { return .refused(.wrongAudience) }
        guard let s = try? stream(pageId: pageId, postId: postId), s == env.conv else { return .refused(.wrongConv) }
        if blocked?.contains(env.from) == true { return .refused(.blocked) }
        if let dp = c["delegation"]?["delegatePub"]?.string, revoked?.contains(dp) == true { return .refused(.revoked) }
        if let limited = rateLimit?(env) { return .refused(limited) }
        guard case .ok(let att) = MessagesAttestations.checkMessagesKeyAttestation(c["attestation"], caKeys: caKeys, now: now, pseudonymPub: env.from)
        else { return .refused(.badAttestation) }
        let want = WebDelegations.Want(origin: origin, audience: pageId, principalPub: env.from, now: now, notAfter: att.expiresAt)
        guard case .ok(let del) = WebDelegations.checkWebDelegation(c["delegation"], signature: c["delegationSig"], want: want)
        else { return .refused(.badDelegation) }
        guard let ts = VoiciMessages.parseVoiciThreadStatement(c["threadStmt"]), CanonicalJson.same(ts.pageId, pageId),
              CanonicalJson.same(ts.pseudonymPub, env.from), let threadSig = c["threadSig"]?.string,
              let tsBytes = try? VoiciMessages.canonicalVoiciThreadStatement(ts), CanonicalJson.ed25519VerifyHex(threadSig, tsBytes, env.from)
        else { return .refused(.badThread) }
        if !WebEnvelope.verifyWebEnvelopeSignature(env, signerPub: del.delegatePub) { return .refused(.badSignature) }
        if fresh && abs(env.sentAt - now) > skewMs { return .refused(.stale) }
        return .ok(env)
    }

    public static func hash(_ envelope: WebEnvelope) throws -> String {
        CanonicalJson.sha256Hex(try CanonicalJson.canonicalJsonBytes(envelope.json))
    }

    public static func canonicalAccept(_ a: VoiciCommentAccept) throws -> [UInt8] {
        guard hex(a.pageId, 16), hex(a.postId, 16), hex(a.msgId, 16), hex(a.from, 32), hex(a.envHash, 32), a.acceptedAt >= 0 else { throw bad(tagAccept) }
        return Array([tagAccept, a.pageId, a.postId, a.msgId, a.from, a.envHash, String(a.acceptedAt)].joined(separator: "|").utf8)
    }

    /// The accept for a checked comment on `postId`, signed by the owner messages signing seed.
    public static func signAccept(_ envelope: WebEnvelope, postId: String, acceptedAt: Int64, ownerSignSeed: [UInt8]) throws -> (accept: VoiciCommentAccept, signature: String) {
        let a = VoiciCommentAccept(pageId: envelope.audience, postId: postId, msgId: envelope.msgId, from: envelope.from, envHash: try hash(envelope), acceptedAt: acceptedAt)
        return (a, try CanonicalJson.ed25519SignHex(try canonicalAccept(a), seed: ownerSignSeed))
    }

    public static func parseAccept(_ v: JSONValue?) -> VoiciCommentAccept? {
        guard let o = v?.object, Set(o.keys) == ["pageId", "postId", "msgId", "from", "envHash", "acceptedAt"],
              let pageId = o["pageId"]?.string, let postId = o["postId"]?.string, let msgId = o["msgId"]?.string,
              let from = o["from"]?.string, let envHash = o["envHash"]?.string, let at = o["acceptedAt"]?.time else { return nil }
        let a = VoiciCommentAccept(pageId: pageId, postId: postId, msgId: msgId, from: from, envHash: envHash, acceptedAt: at)
        return (try? canonicalAccept(a)) != nil ? a : nil
    }

    /// A stream item {envelope, accept} as a reader checks it (§15.2): no time checks. The text, or nil.
    public static func verifyAccepted(_ item: JSONValue, pageId: String, postId: String, ownerSignPub: String) -> (envelope: WebEnvelope, text: String)? {
        guard let o = item.object, Set(o.keys) == ["envelope", "accept"], var acc = o["accept"]?.object,
              let signature = acc.removeValue(forKey: "signature")?.string, let a = parseAccept(.object(acc)),
              let envJson = o["envelope"], let env = WebEnvelope.parseWebEnvelope(envJson, maxBodyBytes: maxBodyBytes),
              env.kind == kind, env.sigAlg == .p256, env.audience == pageId,
              a.pageId == pageId, a.postId == postId, a.msgId == env.msgId, a.from == env.from,
              let s = try? stream(pageId: pageId, postId: postId), env.conv == s, (try? hash(env)) == a.envHash,
              let aBytes = try? canonicalAccept(a), CanonicalJson.ed25519VerifyHex(signature, aBytes, ownerSignPub),
              let text = parseBody(env.bodyB64),
              let del = WebDelegations.parseWebDelegation(env.cred["delegation"]), let delSig = env.cred["delegationSig"]?.string,
              del.principalPub == env.from, del.audience == pageId,
              let dBytes = try? WebDelegations.canonicalWebDelegation(del), CanonicalJson.ed25519VerifyHex(delSig, dBytes, env.from),
              WebEnvelope.verifyWebEnvelopeSignature(env, signerPub: del.delegatePub) else { return nil }
        return (env, text)
    }

    public static func canonicalOwnerComment(_ c: VoiciOwnerComment) throws -> [UInt8] {
        guard hex(c.pageId, 16), hex(c.postId, 16), hex(c.msgId, 16), checkText(c.text) == nil, c.sentAt >= 0 else { throw bad(tagOwnerComment) }
        return Array([tagOwnerComment, c.pageId, c.postId, c.msgId, CanonicalJson.sha256Hex(c.text), String(c.sentAt)].joined(separator: "|").utf8)
    }

    public static func signOwnerComment(_ c: VoiciOwnerComment, ownerSignSeed: [UInt8]) throws -> String {
        try CanonicalJson.ed25519SignHex(try canonicalOwnerComment(c), seed: ownerSignSeed)
    }

    public static func parseOwnerComment(_ v: JSONValue?) -> VoiciOwnerComment? {
        guard let o = v?.object, Set(o.keys) == ["pageId", "postId", "msgId", "text", "sentAt"], let pageId = o["pageId"]?.string,
              let postId = o["postId"]?.string, let msgId = o["msgId"]?.string, let text = o["text"]?.string, let at = o["sentAt"]?.time else { return nil }
        let c = VoiciOwnerComment(pageId: pageId, postId: postId, msgId: msgId, text: text, sentAt: at)
        return (try? canonicalOwnerComment(c)) != nil ? c : nil
    }

    /// A stream item {owner, signature} on (pageId, postId), signed by the page's current owner key.
    public static func verifyOwnerComment(_ item: JSONValue, pageId: String, postId: String, ownerSignPub: String) -> VoiciOwnerComment? {
        guard let o = item.object, Set(o.keys) == ["owner", "signature"], let sig = o["signature"]?.string, let c = parseOwnerComment(o["owner"]),
              c.pageId == pageId, c.postId == postId, let b = try? canonicalOwnerComment(c), CanonicalJson.ed25519VerifyHex(sig, b, ownerSignPub) else { return nil }
        return c
    }

    /// Either kind of stream item as one row, or nil when it doesn't verify.
    public static func verifyStreamItem(_ item: JSONValue, pageId: String, postId: String, ownerSignPub: String) -> VoiciStreamComment? {
        if item["owner"] != nil {
            guard let c = verifyOwnerComment(item, pageId: pageId, postId: postId, ownerSignPub: ownerSignPub) else { return nil }
            return VoiciStreamComment(msgId: c.msgId, from: ownerSignPub, text: c.text, sentAt: c.sentAt, owner: true)
        }
        guard let v = verifyAccepted(item, pageId: pageId, postId: postId, ownerSignPub: ownerSignPub) else { return nil }
        return VoiciStreamComment(msgId: v.envelope.msgId, from: v.envelope.from, text: v.text, sentAt: v.envelope.sentAt, owner: false)
    }

    public static func canonicalDelete(_ d: VoiciCommentDelete) throws -> [UInt8] {
        guard hex(d.pageId, 16), hex(d.postId, 16), hex(d.msgId, 16), d.issuedAt >= 0 else { throw bad(tagDelete) }
        return Array([tagDelete, d.pageId, d.postId, d.msgId, String(d.issuedAt)].joined(separator: "|").utf8)
    }

    public static func signDelete(_ d: VoiciCommentDelete, ownerSignSeed: [UInt8]) throws -> String {
        try CanonicalJson.ed25519SignHex(try canonicalDelete(d), seed: ownerSignSeed)
    }

    public static func verifyDelete(_ v: JSONValue?, signature: String, ownerSignPub: String) -> VoiciCommentDelete? {
        guard let o = v?.object, Set(o.keys) == ["pageId", "postId", "msgId", "issuedAt"], let pageId = o["pageId"]?.string,
              let postId = o["postId"]?.string, let msgId = o["msgId"]?.string, let at = o["issuedAt"]?.time else { return nil }
        let d = VoiciCommentDelete(pageId: pageId, postId: postId, msgId: msgId, issuedAt: at)
        guard let b = try? canonicalDelete(d), CanonicalJson.ed25519VerifyHex(signature, b, ownerSignPub) else { return nil }
        return d
    }

    public static func canonicalFollow(stream: String, op: String, endpointHash: String, issuedAt: Int64) throws -> [UInt8] {
        guard hex(stream, 32), op == "on" || op == "off", hex(endpointHash, 32), issuedAt >= 0 else { throw bad(tagFollow) }
        return Array([tagFollow, stream, op, endpointHash, String(issuedAt)].joined(separator: "|").utf8)
    }

    public static func canonicalReport(pageId: String, postId: String, msgId: String, reason: String, note: String, issuedAt: Int64) throws -> [UInt8] {
        guard hex(pageId, 16), hex(postId, 16), hex(msgId, 16), VoiciMessages.reportReasons.contains(reason),
              VoiciText.checkVoiciText(.reportNote, note) == nil, issuedAt >= 0 else { throw bad("flagship/voici-report/v1") }
        return Array(["flagship/voici-report/v1", "comment", pageId, postId, msgId, reason, CanonicalJson.sha256Hex(note), String(issuedAt)].joined(separator: "|").utf8)
    }
}
