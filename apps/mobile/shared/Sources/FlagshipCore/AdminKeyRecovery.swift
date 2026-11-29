import Foundation
import CryptoKit

/// Recovering the admin key after the device that held it is lost (docs/account-key-rotation.md "Lost the device that
/// held the admin key"). Mirrors packages/protocol/src/adminRootRecovery.ts (test-vectors/admin-root-recovery), the
/// webapp's lib/adminKeyRecovery.js and Android `AdminKeyRecovery`.
///
/// The cloud-recovery passkey step yields the wrap key of the escrowed admin root; the phone asks `.com` with a fresh
/// request key, keeps both in the Keychain until the wait is over, then takes the escrowed copy, opens it and hands
/// the root to the account-key change that removes the lost device. An admin device may reject the request.
public enum AdminKeyRecovery {
    public static let tagRequest = "flagship/admin-root-recovery/v1"
    public static let tagVeto = "flagship/admin-root-recovery-veto/v1"
    public static let tagCancel = "flagship/admin-root-recovery-cancel/v1"
    public static let tagRelease = "flagship/admin-root-recovery-release/v1"

    public enum Failure: Error, Equatable {
        case invalid(String)
        /// `.com` said no: its status and refusal code.
        case refused(Int, String?)
    }

    private static func need(_ ok: Bool, _ what: String) throws { if !ok { throw Failure.invalid(what) } }
    private static func hex64(_ v: String) -> Bool { v.range(of: "^[0-9a-f]{64}$", options: .regularExpression) != nil }

    private static func user(_ u: String) throws -> String {
        try need(!u.isEmpty && u.count <= 64 && u == u.lowercased() && u.range(of: "[|\\x00-\\x1f\\x7f]", options: .regularExpression) == nil, "bad username")
        return u
    }
    private static func key(_ v: String, _ name: String) throws -> String { try need(hex64(v), "\(name) must be 64 lowercase hex"); return v }
    private static func time(_ v: Int64, _ name: String) throws -> String { try need(v >= 0, "bad \(name)"); return String(v) }
    private static func join(_ p: [String]) -> Data { Data(p.joined(separator: "|").utf8) }

    public static func canonicalRequest(username: String, requestPubHex: String, adminRootPubHex: String, issuedAt: Int64) throws -> Data {
        join([tagRequest, try user(username), try key(requestPubHex, "requestPubHex"), try key(adminRootPubHex, "adminRootPubHex"), try time(issuedAt, "issuedAt")])
    }
    public static func canonicalVeto(username: String, requestPubHex: String, initiatedAt: Int64, completesAt: Int64, vetoerPubHex: String, issuedAt: Int64) throws -> Data {
        join([tagVeto, try user(username), try key(requestPubHex, "requestPubHex"), try time(initiatedAt, "initiatedAt"), try time(completesAt, "completesAt"),
              try key(vetoerPubHex, "vetoerPubHex"), try time(issuedAt, "issuedAt")])
    }
    public static func canonicalCancel(username: String, requestPubHex: String, issuedAt: Int64) throws -> Data {
        join([tagCancel, try user(username), try key(requestPubHex, "requestPubHex"), try time(issuedAt, "issuedAt")])
    }
    public static func canonicalRelease(username: String, requestPubHex: String, initiatedAt: Int64, issuedAt: Int64) throws -> Data {
        join([tagRelease, try user(username), try key(requestPubHex, "requestPubHex"), try time(initiatedAt, "initiatedAt"), try time(issuedAt, "issuedAt")])
    }

    /// Where the account's request stands.
    public struct Status: Equatable, Sendable {
        public let requestPubHex: String, adminRootPubHex: String, initiatedAt: Int64, completesAt: Int64, state: String
        public init(requestPubHex: String, adminRootPubHex: String, initiatedAt: Int64, completesAt: Int64, state: String) {
            self.requestPubHex = requestPubHex; self.adminRootPubHex = adminRootPubHex; self.initiatedAt = initiatedAt
            self.completesAt = completesAt; self.state = state
        }
        public var live: Bool { ["waiting", "ready", "released"].contains(state) }
        public var ready: Bool { state == "ready" || state == "released" }
    }

    /// This device's half of a request.
    public struct Pending: Codable, Equatable, Sendable {
        public let requestSeed: Data, wrapKey: Data, digestHex: String?, adminRootPubHex: String, initiatedAt: Int64, completesAt: Int64
        public var requestPubHex: String {
            HexUtil.encode((try? Curve25519.Signing.PrivateKey(rawRepresentation: requestSeed))?.publicKey.rawRepresentation ?? Data())
        }
    }

    public protocol Store: Sendable {
        func load(_ username: String) -> Pending?
        func save(_ username: String, _ p: Pending)
        func forget(_ username: String)
    }

    /// `.com`: the call's status and JSON body.
    public typealias Com = @Sendable (_ method: String, _ path: String, _ body: [String: Any]?) async throws -> (Int, [String: Any]?)

    private static func path(_ u: String, _ tail: String = "") -> String {
        "/api/users/\(u.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? u)/admin-root-recovery\(tail)"
    }

    private static func int(_ v: Any?) -> Int64? {
        if let n = v as? NSNumber { return n.int64Value }
        if let i = v as? Int64 { return i }
        if let i = v as? Int { return Int64(i) }
        return nil
    }

    public static func status(of body: [String: Any]?) -> Status? {
        guard let r = body?["recovery"] as? [String: Any], let pub = r["requestPubHex"] as? String, let root = r["adminRootPubHex"] as? String,
              let i = int(r["initiatedAt"]), let c = int(r["completesAt"]), let st = r["state"] as? String else { return nil }
        return Status(requestPubHex: pub, adminRootPubHex: root, initiatedAt: i, completesAt: c, state: st)
    }

    public static func status(username: String, com: Com) async -> Status? {
        guard let (_, body) = try? await com("GET", path(username.lowercased()), nil) else { return nil }
        return status(of: body)
    }

    private static func sign(_ seed: Data, _ bytes: Data) throws -> String {
        HexUtil.encode(try Curve25519.Signing.PrivateKey(rawRepresentation: seed).signature(for: bytes))
    }

    /// Ask for the escrowed admin root (the proof the passkey-checked fetch just minted lasts 5 minutes).
    public static func begin(username: String, adminRootPubHex: String, wrapKey: Data, proofToken: String, digestHex: String?,
                             com: Com, store: Store, now: Int64) async throws -> Status {
        let u = username.lowercased()
        let root = adminRootPubHex.lowercased()
        let seed = Curve25519.Signing.PrivateKey().rawRepresentation
        let pub = HexUtil.encode(try Curve25519.Signing.PrivateKey(rawRepresentation: seed).publicKey.rawRepresentation)
        let body: [String: Any] = [
            "request": ["username": u, "requestPubHex": pub, "adminRootPubHex": root, "issuedAt": now],
            "signature": try sign(seed, try canonicalRequest(username: u, requestPubHex: pub, adminRootPubHex: root, issuedAt: now)),
            "recoveryProof": ["token": proofToken],
        ]
        let (status, out) = try await com("POST", path(u), body)
        guard status == 200, let st = Self.status(of: out) else { throw Failure.refused(status, out?["code"] as? String) }
        store.save(u, Pending(requestSeed: seed, wrapKey: wrapKey, digestHex: digestHex, adminRootPubHex: root,
                              initiatedAt: st.initiatedAt, completesAt: st.completesAt))
        return st
    }

    public static func cancel(username: String, com: Com, store: Store, now: Int64) async throws -> Bool {
        let u = username.lowercased()
        guard let p = store.load(u) else { return false }
        _ = try? await com("POST", path(u, "/cancel"), [
            "cancel": ["username": u, "requestPubHex": p.requestPubHex, "issuedAt": now],
            "signature": try sign(p.requestSeed, try canonicalCancel(username: u, requestPubHex: p.requestPubHex, issuedAt: now)),
        ])
        store.forget(u)
        return true
    }

    /// After the wait: the escrowed copy, opened and checked to be the root the account pins. The caller stores it.
    public static func release(username: String, com: Com, store: Store, now: Int64,
                               unwrap: (String, Data) throws -> Data) async throws -> Data {
        let u = username.lowercased()
        guard let p = store.load(u) else { throw Failure.refused(0, "no-request") }
        let (status, out) = try await com("POST", path(u, "/release"), [
            "release": ["username": u, "requestPubHex": p.requestPubHex, "initiatedAt": p.initiatedAt, "issuedAt": now],
            "signature": try sign(p.requestSeed, try canonicalRelease(username: u, requestPubHex: p.requestPubHex, initiatedAt: p.initiatedAt, issuedAt: now)),
        ])
        guard status == 200, let wrapped = out?["wrappedAdminRoot"] as? String else { throw Failure.refused(status, out?["code"] as? String) }
        if let want = p.digestHex {
            let got = HexUtil.encode(Data(SHA256.hash(data: Data(base64Encoded: wrapped) ?? Data())))
            guard got == want.lowercased() else { throw Failure.refused(status, "escrow-mismatch") }
        }
        let seed = try unwrap(wrapped, p.wrapKey)
        let pub = HexUtil.encode(try Curve25519.Signing.PrivateKey(rawRepresentation: seed).publicKey.rawRepresentation)
        guard pub == p.adminRootPubHex, (out?["adminRootPubHex"] as? String)?.lowercased() == p.adminRootPubHex else {
            throw Failure.refused(status, "not-the-admin-key")
        }
        store.forget(u)
        return seed
    }

    /// An admin (the admin root, or a device with an admin grant) rejects the request.
    public static func veto(username: String, status s: Status, vetoerPubHex: String, sign signer: (Data) throws -> Data,
                            com: Com, now: Int64) async throws {
        let u = username.lowercased()
        let bytes = try canonicalVeto(username: u, requestPubHex: s.requestPubHex, initiatedAt: s.initiatedAt, completesAt: s.completesAt,
                                      vetoerPubHex: vetoerPubHex, issuedAt: now)
        let (status, out) = try await com("POST", path(u, "/veto"), [
            "veto": ["username": u, "requestPubHex": s.requestPubHex, "initiatedAt": s.initiatedAt, "completesAt": s.completesAt,
                     "vetoerPubHex": vetoerPubHex, "issuedAt": now],
            "signature": HexUtil.encode(try signer(bytes)),
        ])
        guard status == 200 else { throw Failure.refused(status, out?["code"] as? String) }
    }
}
