import Foundation
import CryptoKit

/// QR pipe v3 (docs/architecture-v2/pq-suites.md §34.1-§34.3). Port of packages/protocol/src/qrPipeV3.ts: the
/// displayer shows a commitment to a fresh X-Wing key, the scanner checks the revealed key against it and
/// encapsulates, both derive the direction keys and the 6-digit SAS from the shared secret and the transcript T.
/// One version only (§26.1). Vectors: packages/protocol/test-vectors/qr-pipe-v3/ (QrPipeV3VectorTests).
public enum QrPipeV3 {
    public static let tag = "flagship/qr-pipe/v3"
    public static let tagCommit = "flagship/qr-pipe/v3/commit"
    public static let channels = ["enrol", "voici-sign-in", "call-handoff", "remote", "studio"]
    public static let paths = ["enrol": "join"]
    public static let sidLen = 16

    public struct QrV3: Equatable, Sendable {
        public let channel: String
        public let sid: [UInt8]
        public let commit: [UInt8]
        public init(channel: String, sid: [UInt8], commit: [UInt8]) { self.channel = channel; self.sid = sid; self.commit = commit }
    }

    public struct Keys: Sendable {
        /// Transcript hash T.
        public let T: [UInt8]
        public let kDS: [UInt8]
        public let kSD: [UInt8]
        /// Six digits with leading zeros.
        public let sas: String
        public init(T: [UInt8], kDS: [UInt8], kSD: [UInt8], sas: String) { self.T = T; self.kDS = kDS; self.kSD = kSD; self.sas = sas }
    }
}

public struct QrPipeError: Error, Equatable, CustomStringConvertible {
    public let code: String
    public let got: String?
    public init(_ code: String, got: String? = nil) { self.code = code; self.got = got }
    public var description: String { got.map { "qr-pipe-v3: \(code) (\($0))" } ?? "qr-pipe-v3: \(code)" }
}

private let b64uAlphabet = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_".utf8)

extension QrPipeV3 {
    /// base64url without padding.
    public static func b64u(_ b: [UInt8]) -> String {
        var out = [UInt8]()
        var i = 0
        while i < b.count {
            let n = (Int(b[i]) << 16) | ((i + 1 < b.count ? Int(b[i + 1]) : 0) << 8) | (i + 2 < b.count ? Int(b[i + 2]) : 0)
            out.append(b64uAlphabet[(n >> 18) & 63]); out.append(b64uAlphabet[(n >> 12) & 63])
            if i + 1 < b.count { out.append(b64uAlphabet[(n >> 6) & 63]) }
            if i + 2 < b.count { out.append(b64uAlphabet[n & 63]) }
            i += 3
        }
        return String(decoding: out, as: UTF8.self)
    }

    /// Strict base64url without padding: any other alphabet, padding or a non-canonical tail is `bad-encoding`.
    public static func unb64u(_ v: JSONValue?) throws -> [UInt8] {
        guard let s = v?.string else { throw QrPipeError("bad-encoding") }
        return try unb64u(s)
    }

    public static func unb64u(_ s: String) throws -> [UInt8] {
        let u = Array(s.utf8)
        var vals = [Int]()
        vals.reserveCapacity(u.count)
        for c in u {
            guard let k = b64uAlphabet.firstIndex(of: c) else { throw QrPipeError("bad-encoding") }
            vals.append(k)
        }
        if u.count % 4 == 1 { throw QrPipeError("bad-encoding") }
        var out = [UInt8]()
        out.reserveCapacity(u.count * 3 / 4)
        var i = 0
        while i < vals.count {
            let c = (0..<4).map { i + $0 < vals.count ? vals[i + $0] : 0 }
            let n = (c[0] << 18) | (c[1] << 12) | (c[2] << 6) | c[3]
            out.append(UInt8((n >> 16) & 255))
            if i + 2 < vals.count { out.append(UInt8((n >> 8) & 255)) }
            if i + 3 < vals.count { out.append(UInt8(n & 255)) }
            i += 4
        }
        if b64u(out) != s { throw QrPipeError("bad-encoding") }
        return out
    }

    @discardableResult
    static func checkChannel(_ channel: String?) throws -> String {
        guard let c = channel, channels.contains(c) else { throw QrPipeError("unsupported-version", got: channel ?? "undefined") }
        return c
    }

    // MARK: the QR (§34.1)

    /// `commit = SHA-256(lp8("flagship/qr-pipe/v3/commit") ‖ lp8(channel) ‖ ekPub)`.
    public static func commit(channel: String, ekPub: [UInt8]) throws -> [UInt8] {
        try checkChannel(channel)
        return Array(SHA256.hash(data: PqBin.lp8(PqBin.utf8(tagCommit)) + PqBin.lp8(PqBin.utf8(channel)) + ekPub))
    }

    /// `https://<apex>/<path>#v=3&c=<channel>&s=<sid>&k=<commit>`.
    public static func url(apex: String, path: String, qr: QrV3) throws -> String {
        if qr.sid.count != sidLen || qr.commit.count != 32 { throw QrPipeError("bad-encoding") }
        return "https://\(apex)/\(path)#v=3&c=\(try checkChannel(qr.channel))&s=\(b64u(qr.sid))&k=\(b64u(qr.commit))"
    }

    /// Parses a v3 QR link (or its fragment): `unsupported-version` for another `v` or channel, `bad-encoding` otherwise.
    public static func parse(_ link: String) throws -> QrV3 {
        let frag = link.firstIndex(of: "#").map { String(link[link.index(after: $0)...]) } ?? link
        var fields: [String: String] = [:]
        for part in frag.split(separator: "&", omittingEmptySubsequences: false) {
            guard let eq = part.firstIndex(of: "="), eq != part.startIndex else { throw QrPipeError("bad-encoding") }
            let k = String(part[..<eq])
            if fields[k] != nil { throw QrPipeError("bad-encoding") }
            fields[k] = String(part[part.index(after: eq)...])
        }
        guard let v = fields["v"] else { throw QrPipeError("bad-encoding") }
        if v != "3" { throw QrPipeError("unsupported-version", got: "v=\(v)") }
        guard fields.count == 4, let c = fields["c"], let s = fields["s"], let k = fields["k"] else { throw QrPipeError("bad-encoding") }
        let channel = try checkChannel(c)
        let sid = try unb64u(s), commit = try unb64u(k)
        if sid.count != sidLen || commit.count != 32 { throw QrPipeError("bad-encoding") }
        return QrV3(channel: channel, sid: sid, commit: commit)
    }

    // MARK: key agreement and keys (§34.2-§34.3)

    /// §34.3 from the shared secret and the transcript inputs.
    public static func keys(channel: String, sid: [UInt8], ekPub: [UInt8], ct: [UInt8], ss: [UInt8]) throws -> Keys {
        let T = Array(SHA256.hash(data: PqBin.lp8(PqBin.utf8(tag)) + PqBin.lp8(PqBin.utf8(try checkChannel(channel))) + sid + ekPub + ct))
        let prk = HKDF<SHA256>.extract(inputKeyMaterial: SymmetricKey(data: ss), salt: PqBin.utf8(tag))
        func expand(_ label: String, _ n: Int) -> [UInt8] {
            HKDF<SHA256>.expand(pseudoRandomKey: prk, info: PqBin.utf8(label) + T, outputByteCount: n).withUnsafeBytes { [UInt8]($0) }
        }
        let s = expand("sas", 4)
        let n = (UInt32(s[0]) << 24) | (UInt32(s[1]) << 16) | (UInt32(s[2]) << 8) | UInt32(s[3])
        let digits = String(n % 1_000_000)
        return Keys(T: T, kDS: expand("d2s", 32), kSD: expand("s2d", 32), sas: String(repeating: "0", count: 6 - digits.count) + digits)
    }

    static func frame(_ x: JSONValue?, _ want: String) throws -> [String: JSONValue] {
        var v = x
        if let s = x?.string {
            guard let p = JSONValue.parse(s) else { throw QrPipeError("bad-encoding") }
            v = p
        }
        guard let o = v?.object else { throw QrPipeError("bad-encoding") }
        let field = want == "reveal" ? "ek" : want == "encap" ? "ct" : "c"
        guard o["t"]?.string == want, o.count == 2, o[field] != nil else { throw QrPipeError("bad-encoding") }
        return o
    }

    /// The scanner's side (§34.2 steps 1-2): checks the revealed key against the QR's commitment
    /// (`qr-commit-mismatch`), then the key itself (`bad-public-key`), and encapsulates. `eseed` (64 bytes) is for
    /// vectors only.
    public static func scannerAccept(qr: QrV3, reveal: JSONValue, eseed: [UInt8]? = nil) throws -> (encap: JSONValue, keys: Keys) {
        let ekPub = try unb64u(frame(reveal, "reveal")["ek"])
        if ekPub.count != PqHybrid.sealPublicKeyLen { throw QrPipeError("bad-encoding") }
        let want = try commit(channel: qr.channel, ekPub: ekPub)
        if qr.commit.count != 32 || !PqBin.equal(want, qr.commit) { throw QrPipeError("qr-commit-mismatch") }
        do { try PqHybrid.parseHybridSealPublicKey(ekPub) } catch { throw QrPipeError("bad-public-key") }
        var coins = eseed ?? PqBin.random(PqHybrid.sealRandomnessLen)
        defer { if eseed == nil { PqBin.zero(&coins) } }
        if coins.count != PqHybrid.sealRandomnessLen { throw QrPipeError("bad-encoding") }
        guard var kem = PqPrim.xwingEncapsulate(ekPub, coins) else { throw QrPipeError("bad-public-key") }
        defer { PqBin.zero(&kem.ss) }
        let encap: JSONValue = ["t": "encap", "ct": .string(b64u(kem.ct))]
        return (encap, try keys(channel: qr.channel, sid: qr.sid, ekPub: ekPub, ct: kem.ct, ss: kem.ss))
    }
}

/// The displayer's side: a fresh X-Wing key for one session (never stored). `ekSeed`/`sid` are for vectors only.
public final class QrDisplayer {
    public let channel: String
    public let sid: [UInt8]
    public let ekPub: [UInt8]
    public let commit: [UInt8]
    private var ekSeed: [UInt8]
    private var used = false

    public init(channel: String, ekSeed: [UInt8]? = nil, sid: [UInt8]? = nil) throws {
        try QrPipeV3.checkChannel(channel)
        self.channel = channel
        self.ekSeed = ekSeed ?? PqBin.random(32)
        self.sid = sid ?? PqBin.random(QrPipeV3.sidLen)
        if self.sid.count != QrPipeV3.sidLen { throw QrPipeError("bad-encoding") }
        ekPub = try PqHybrid.hybridSealKeygen(seed: self.ekSeed).publicKey
        commit = try QrPipeV3.commit(channel: channel, ekPub: ekPub)
    }

    deinit { PqBin.zero(&ekSeed) }

    public var qr: QrPipeV3.QrV3 { QrPipeV3.QrV3(channel: channel, sid: sid, commit: commit) }

    public func url(apex: String, path: String? = nil) throws -> String {
        try QrPipeV3.url(apex: apex, path: path ?? QrPipeV3.paths[channel] ?? channel, qr: qr)
    }

    /// §34.2 step 1.
    public func reveal() -> JSONValue { ["t": "reveal", "ek": .string(QrPipeV3.b64u(ekPub))] }

    /// §34.2 step 3: decapsulates S's ciphertext; the session key is erased from this object afterwards.
    public func acceptEncap(_ frame: JSONValue) throws -> QrPipeV3.Keys {
        if used { throw QrPipeError("decrypt-failed") }
        let ct = try QrPipeV3.unb64u(QrPipeV3.frame(frame, "encap")["ct"])
        if ct.count != PqHybrid.sealEncLen { throw QrPipeError("bad-encoding") }
        let decapsulated = PqPrim.xwingDecapsulate(ct, ekSeed)
        used = true
        PqBin.zero(&ekSeed)
        guard var ss = decapsulated else { throw QrPipeError("decrypt-failed") }
        defer { PqBin.zero(&ss) }
        return try QrPipeV3.keys(channel: channel, sid: sid, ekPub: ekPub, ct: ct, ss: ss)
    }
}

/// The encrypted leg (§34.3): D seals with kDS and opens with kSD, S the reverse. Counters start at 0 per direction
/// and advance by one per message; an out-of-order, repeated or altered frame is `decrypt-failed`.
public final class QrSecureChannel {
    public enum Role: String { case displayer, scanner }
    public let role: Role
    private let keys: QrPipeV3.Keys
    private let sendKey: SymmetricKey
    private let recvKey: SymmetricKey
    private var sendCounter: UInt64 = 0
    private var recvCounter: UInt64 = 0

    public init(keys: QrPipeV3.Keys, role: Role) {
        self.keys = keys
        self.role = role
        sendKey = SymmetricKey(data: role == .displayer ? keys.kDS : keys.kSD)
        recvKey = SymmetricKey(data: role == .displayer ? keys.kSD : keys.kDS)
    }

    public var sas: String { keys.sas }
    public var transcript: [UInt8] { keys.T }

    private static func nonce(_ counter: UInt64) -> AES.GCM.Nonce {
        try! AES.GCM.Nonce(data: [0, 0, 0, 0] + PqBin.u64be(counter))
    }

    public func seal(_ object: [String: JSONValue]) throws -> JSONValue {
        let pt = try CanonicalJson.canonicalJsonBytes(.object(object))
        let box = try AES.GCM.seal(pt, using: sendKey, nonce: Self.nonce(sendCounter), authenticating: keys.T)
        sendCounter += 1
        return ["t": "box", "c": .string(QrPipeV3.b64u([UInt8](box.ciphertext) + [UInt8](box.tag)))]
    }

    public func open(_ frame: JSONValue) throws -> [String: JSONValue] {
        let c = try QrPipeV3.unb64u(QrPipeV3.frame(frame, "box")["c"])
        guard c.count >= 16 else { throw QrPipeError("decrypt-failed") }
        let pt: [UInt8]
        do {
            let box = try AES.GCM.SealedBox(nonce: Self.nonce(recvCounter), ciphertext: c[0..<(c.count - 16)], tag: c[(c.count - 16)...])
            pt = [UInt8](try AES.GCM.open(box, using: recvKey, authenticating: keys.T))
        } catch {
            throw QrPipeError("decrypt-failed")
        }
        recvCounter += 1
        guard let o = JSONValue.parse(utf8: pt)?.object else { throw QrPipeError("bad-encoding") }
        return o
    }
}
