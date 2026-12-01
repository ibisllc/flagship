import Foundation
import CryptoKit
import FlagshipAPI

/// Flagship Vault from the phone (docs/plans-and-backup-offer.md §10.4), the Swift port of the webapp's lib/vault.js:
/// the ids and keys from the account's UMK, the signed calls to `.com`, setting a server up to write its slot, the
/// included space and the copies to restore.
///
///     vaultId   = first 16 bytes of HKDF(UMK, "flagship/vault-id/v1")
///     owner key = Ed25519 from HKDF(UMK, "flagship/vault-owner-key/v1")
///     slot      = first 16 bytes of HKDF(UMK, "flagship/vault-slot/v1|<serverDomain>")
///
/// Must pass packages/protocol/test-vectors/vault/vectors.json.
public struct VaultKeys: Sendable {
    public let vaultId: String
    public let signer: Curve25519.Signing.PrivateKey
    public let ownerPub: String
    public let slot: String?
}

public struct VaultRequest: Equatable, Sendable {
    public var vaultId: String
    public var signerPub: String
    public var op: String
    public var slot: String = ""
    public var object: String = ""
    public var arg: String = ""
    public var issuedAt: Int64

    public init(vaultId: String, signerPub: String, op: String, slot: String = "", object: String = "", arg: String = "", issuedAt: Int64) {
        self.vaultId = vaultId; self.signerPub = signerPub; self.op = op; self.slot = slot; self.object = object; self.arg = arg; self.issuedAt = issuedAt
    }

    public var json: JSONValue {
        ["vaultId": .string(vaultId), "signerPub": .string(signerPub), "op": .string(op), "slot": .string(slot), "object": .string(object),
         "arg": .string(arg), "issuedAt": .number(Double(issuedAt))]
    }
}

/// A `.com` refusal for a vault call (`code`: `vault-full`, `vault-not-found`, ...).
public struct VaultError: Error, Equatable, Sendable {
    public let code: String
    public let status: Int
    public init(_ code: String, status: Int = 0) { self.code = code; self.status = status }
}

/// What a vault is at `.com` (control-plane vault.ts vaultView).
public struct VaultView: Equatable, Sendable {
    public var state: String
    public var capacityBytes: Int64
    public var usedBytes: Int64
    public var paidBlocks: Int64
    public var paidUntil: Int64
    public var includedBlocks: Int64
    public var includedUntil: Int64
    public var restoreUntil: Int64?
    public var deleteAt: Int64?

    public init(state: String = "active", capacityBytes: Int64 = 0, usedBytes: Int64 = 0, paidBlocks: Int64 = 0, paidUntil: Int64 = 0,
                includedBlocks: Int64 = 0, includedUntil: Int64 = 0, restoreUntil: Int64? = nil, deleteAt: Int64? = nil) {
        self.state = state; self.capacityBytes = capacityBytes; self.usedBytes = usedBytes; self.paidBlocks = paidBlocks
        self.paidUntil = paidUntil; self.includedBlocks = includedBlocks; self.includedUntil = includedUntil
        self.restoreUntil = restoreUntil; self.deleteAt = deleteAt
    }

    public static func parse(_ v: JSONValue?) -> VaultView? {
        guard let v, v["state"]?.string != nil || v["capacityBytes"] != nil else { return nil }
        return VaultView(state: v["state"]?.string ?? "active", capacityBytes: v["capacityBytes"]?.time ?? 0, usedBytes: v["usedBytes"]?.time ?? 0,
                         paidBlocks: v["paidBlocks"]?.time ?? 0, paidUntil: v["paidUntil"]?.time ?? 0,
                         includedBlocks: v["includedBlocks"]?.time ?? 0, includedUntil: v["includedUntil"]?.time ?? 0,
                         restoreUntil: v["restoreUntil"]?.time, deleteAt: v["deleteAt"]?.time)
    }
}

/// One copy in the vault; `server` is the account's server whose slot it is, when it is one of those asked about.
public struct VaultCopy: Equatable, Sendable {
    public let slot: String
    public let object: String
    public let bytes: Int64
    public let createdAt: Int64
    public let server: String?
}

public enum FlagshipVault {
    /// Copies are padded with zeros to this step; the backup's metadata names the real size.
    public static let padBytes: Int64 = 64 * 1024 * 1024

    static func hkdf(_ umk: [UInt8], _ info: String) -> [UInt8] {
        let k = HKDF<SHA256>.deriveKey(inputKeyMaterial: SymmetricKey(data: umk), salt: Data(), info: Data(info.utf8), outputByteCount: 32)
        return k.withUnsafeBytes { Array($0) }
    }

    public static func slot(umk: [UInt8], serverDomain: String) -> String {
        CanonicalJson.hex(Array(hkdf(umk, "flagship/vault-slot/v1|\(serverDomain.lowercased())").prefix(16)))
    }

    public static func keys(umk: [UInt8], serverDomain: String? = nil) throws -> VaultKeys {
        let vaultId = CanonicalJson.hex(Array(hkdf(umk, "flagship/vault-id/v1").prefix(16)))
        let signer = try Curve25519.Signing.PrivateKey(rawRepresentation: hkdf(umk, "flagship/vault-owner-key/v1"))
        return VaultKeys(vaultId: vaultId, signer: signer, ownerPub: CanonicalJson.hex(Array(signer.publicKey.rawRepresentation)),
                         slot: serverDomain.map { slot(umk: umk, serverDomain: $0) })
    }

    public static func openCanonical(vaultId: String, ownerPub: String, issuedAt: Int64) -> [UInt8] {
        Array(["flagship/vault-open/v1", vaultId, ownerPub, String(issuedAt)].joined(separator: "|").utf8)
    }

    public static func writerCanonical(vaultId: String, slot: String, writerPub: String, issuedAt: Int64) -> [UInt8] {
        Array(["flagship/vault-writer/v1", vaultId, slot, writerPub, String(issuedAt)].joined(separator: "|").utf8)
    }

    public static func requestCanonical(_ r: VaultRequest) -> [UInt8] {
        Array(["flagship/vault-request/v1", r.vaultId, r.signerPub, r.op, r.slot, r.object, r.arg, String(r.issuedAt)].joined(separator: "|").utf8)
    }

    public static func sign(_ signer: Curve25519.Signing.PrivateKey, _ bytes: [UInt8]) throws -> String {
        CanonicalJson.hex(Array(try signer.signature(for: bytes)))
    }
}

/// The vault's `.com` routes. Refusals are `VaultError`.
public protocol VaultComClient: Sendable {
    /// POST `path` with no credentials at all: a vault call names the vault, never the account.
    func post(_ path: String, _ body: JSONValue) async throws -> JSONValue?
    /// `POST /api/accounts/<u>/vault-included` with the account read token: blind signatures for this month.
    func included(username: String, _ body: JSONValue) async throws -> JSONValue?
}

public final class LiveVaultComClient: VaultComClient, @unchecked Sendable {
    private let session: URLSession
    private let base: URL
    private let readTokens: (any AccountReadTokenSource)?

    public init(session: URLSession = .shared, base: URL = Endpoints.controlBaseUrl, readTokens: (any AccountReadTokenSource)?) {
        self.session = session
        self.base = base
        self.readTokens = readTokens
    }

    private func request(_ path: String, _ body: JSONValue) throws -> URLRequest {
        var r = URLRequest(url: URL(string: base.absoluteString.trimmingCharacters(in: CharacterSet(charactersIn: "/")) + path)!, timeoutInterval: 30)
        r.httpMethod = "POST"
        r.cachePolicy = .reloadIgnoringLocalCacheData
        r.httpShouldHandleCookies = false
        r.setValue("application/json", forHTTPHeaderField: "content-type")
        r.httpBody = Data(try CanonicalJson.canonicalJson(body).utf8)
        return r
    }

    private static func answer(_ data: Data, _ status: Int) throws -> JSONValue? {
        let v = data.isEmpty ? nil : JSONValue.parse(utf8: Array(data))
        guard (200..<300).contains(status) else { throw VaultError(v?["code"]?.string ?? (status == 0 ? "network" : "http-\(status)"), status: status) }
        return v
    }

    public func post(_ path: String, _ body: JSONValue) async throws -> JSONValue? {
        let (data, res) = try await session.gatedData(for: try request(path, body))
        return try Self.answer(data, (res as? HTTPURLResponse)?.statusCode ?? 0)
    }

    public func included(username: String, _ body: JSONValue) async throws -> JSONValue? {
        let u = username.lowercased()
        let seg = u.addingPercentEncoding(withAllowedCharacters: .alphanumerics.union(CharacterSet(charactersIn: "-"))) ?? u
        let (data, status) = try await sendAccountRead(try request("/api/accounts/\(seg)/vault-included", body), username: u, tokens: readTokens) {
            try await self.session.gatedData(for: $0)
        }
        return try Self.answer(data, status)
    }
}

/// The owner's side of the vault, keyed by the account's UMK.
public final class VaultService: Sendable {
    public let com: any VaultComClient
    private let now: @Sendable () -> Int64

    /// The app's service (set at launch); nil in previews.
    nonisolated(unsafe) public static var shared: VaultService?

    public init(com: any VaultComClient, now: @escaping @Sendable () -> Int64 = { Int64(Date().timeIntervalSince1970 * 1000) }) {
        self.com = com
        self.now = now
    }

    /// One owner-signed call (`op` on `slot`/`object`).
    @discardableResult
    public func ownerRequest(_ keys: VaultKeys, _ op: String, slot: String = "", object: String = "", arg: String = "",
                             extra: [String: JSONValue] = [:]) async throws -> JSONValue? {
        let r = VaultRequest(vaultId: keys.vaultId, signerPub: keys.ownerPub, op: op, slot: slot, object: object, arg: arg, issuedAt: now())
        var body: [String: JSONValue] = ["request": r.json, "signature": .string(try FlagshipVault.sign(keys.signer, FlagshipVault.requestCanonical(r)))]
        for (k, v) in extra { body[k] = v }
        return try await com.post("/api/vault/request", .object(body))
    }

    /// Open the vault (the same owner key again is fine) and let `writerPub` write `slot`.
    public func openFor(_ keys: VaultKeys, slot: String, writerPub: String) async throws {
        let t = now()
        let open = FlagshipVault.openCanonical(vaultId: keys.vaultId, ownerPub: keys.ownerPub, issuedAt: t)
        _ = try await com.post("/api/vault/open", ["vaultId": .string(keys.vaultId), "ownerPub": .string(keys.ownerPub),
                                                    "issuedAt": .number(Double(t)), "signature": .string(try FlagshipVault.sign(keys.signer, open))])
        let w = writerPub.lowercased()
        let writer = FlagshipVault.writerCanonical(vaultId: keys.vaultId, slot: slot, writerPub: w, issuedAt: t)
        _ = try await com.post("/api/vault/writers", ["vaultId": .string(keys.vaultId), "slot": .string(slot), "writerPub": .string(w),
                                                       "issuedAt": .number(Double(t)), "signature": .string(try FlagshipVault.sign(keys.signer, writer))])
    }

    public func status(umk: [UInt8]) async throws -> VaultView {
        guard let v = VaultView.parse(try await ownerRequest(try FlagshipVault.keys(umk: umk), "status")) else { throw VaultError("failed") }
        return v
    }

    /// Every copy, newest first, with the server each slot belongs to when it is one of `servers`.
    public func list(umk: [UInt8], servers: [String]) async throws -> [VaultCopy] {
        var slots: [String: String] = [:]
        for s in servers { slots[FlagshipVault.slot(umk: umk, serverDomain: s)] = s }
        let r = try await ownerRequest(try FlagshipVault.keys(umk: umk), "list")
        return (r?["objects"]?.array ?? []).compactMap { o -> VaultCopy? in
            guard let slot = o["slot"]?.string, let obj = o["object"]?.string else { return nil }
            return VaultCopy(slot: slot, object: obj, bytes: o["bytes"]?.time ?? 0, createdAt: o["createdAt"]?.time ?? 0, server: slots[slot])
        }.sorted { $0.createdAt > $1.createdAt }
    }

    /// A presigned download of one copy (the provider's URL, good for a few minutes) and its padded size.
    public func download(umk: [UInt8], slot: String, object: String) async throws -> (url: URL, bytes: Int64) {
        let r = try await ownerRequest(try FlagshipVault.keys(umk: umk), "download", slot: slot, object: object)
        guard let s = r?["url"]?.string, let url = URL(string: s), url.scheme == "https" else { throw VaultError("download-failed") }
        return (url, r?["bytes"]?.time ?? 0)
    }

    /// This month's included space: blind tokens from `.com` under the account's read token, then redeemed for the
    /// vault by `redeem` (through the private relay), with no account named.
    public func claimIncluded(umk: [UInt8], username: String, blocks: Int, includedKeys: [VoucherPublicKey],
                              redeem: (JSONValue) async throws -> Void) async throws {
        guard let key = includedKeys.first(where: Vouchers.isUsableKey), blocks > 0 else { throw VaultError("no-included-space") }
        let reqs = try (0..<blocks).map { _ in try Vouchers.newRequest(key: key) }
        let r = try await com.included(username: username, ["k": .string(key.keyId), "blinded": .array(reqs.map { .string($0.blinded) })])
        let sigs = (r?["sigs"]?.array ?? []).compactMap(\.string)
        guard sigs.count == reqs.count else { throw VaultError("failed") }
        let tokens = try zip(reqs, sigs).map { try Vouchers.finalize(key: key, pending: $0.pending, blindSig: $1) }
        try await redeem(["v": 1, "vault": .string(try FlagshipVault.keys(umk: umk).vaultId), "for": "vault-included", "vouchers": .array(tokens.map(\.json))])
    }
}
