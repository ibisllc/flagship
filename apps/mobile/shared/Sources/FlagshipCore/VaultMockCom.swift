#if DEBUG
import Foundation
import CryptoKit
import FlagshipAPI

/// Gym and unit tests only: an in-memory `.com` for the vault routes (control-plane vault.ts): the first owner key wins,
/// owner requests are checked under it, the included-space tokens are blind-signed with the mock payments key.
public final class MockVaultComClient: VaultComClient, @unchecked Sendable {
    private let lock = NSLock()
    public var vaultId: String?
    public var ownerPub: String?
    public private(set) var writers: [String: String] = [:]
    public var view = VaultView()
    public var objects: [(slot: String, object: String, bytes: Int64, createdAt: Int64)] = []
    public var downloadURL = URL(string: "https://bucket.example/copy?sig=1")!
    /// Refuse every call with this code.
    public var refuse: String?
    public private(set) var includedAsks: [String] = []
    public private(set) var paths: [String] = []

    public init() {}

    private func locked<T>(_ f: () throws -> T) rethrows -> T { lock.lock(); defer { lock.unlock() }; return try f() }

    public func post(_ path: String, _ body: JSONValue) async throws -> JSONValue? {
        try locked {
            paths.append(path)
            if let c = refuse { throw VaultError(c, status: 409) }
            switch path {
            case "/api/vault/open":
                guard let id = body["vaultId"]?.string, let pub = body["ownerPub"]?.string else { throw VaultError("malformed", status: 400) }
                if let have = ownerPub, have != pub { throw VaultError("vault-taken", status: 409) }
                vaultId = id; ownerPub = pub
                return ["ok": true]
            case "/api/vault/writers":
                guard let slot = body["slot"]?.string, let w = body["writerPub"]?.string else { throw VaultError("malformed", status: 400) }
                writers[slot] = w
                return ["ok": true]
            default:
                guard let r = body["request"], r["vaultId"]?.string == vaultId, let owner = ownerPub else { throw VaultError("vault-not-found", status: 404) }
                let req = VaultRequest(vaultId: r["vaultId"]?.string ?? "", signerPub: r["signerPub"]?.string ?? "", op: r["op"]?.string ?? "",
                                       slot: r["slot"]?.string ?? "", object: r["object"]?.string ?? "", arg: r["arg"]?.string ?? "",
                                       issuedAt: r["issuedAt"]?.time ?? 0)
                guard req.signerPub == owner, let sig = body["signature"]?.string.flatMap({ try? CanonicalJson.hexToBytes($0) }),
                      let key = try? Curve25519.Signing.PublicKey(rawRepresentation: (try? CanonicalJson.hexToBytes(owner)) ?? []),
                      key.isValidSignature(sig, for: FlagshipVault.requestCanonical(req)) else { throw VaultError("forbidden", status: 403) }
                switch req.op {
                case "status":
                    return ["state": .string(view.state), "capacityBytes": .number(Double(view.capacityBytes)), "usedBytes": .number(Double(view.usedBytes)),
                            "paidBlocks": .number(Double(view.paidBlocks)), "paidUntil": .number(Double(view.paidUntil)),
                            "includedBlocks": .number(Double(view.includedBlocks)), "includedUntil": .number(Double(view.includedUntil))]
                case "list":
                    return ["objects": .array(objects.map { ["slot": .string($0.slot), "object": .string($0.object), "bytes": .number(Double($0.bytes)),
                                                              "createdAt": .number(Double($0.createdAt))] })]
                case "download":
                    return ["url": .string(downloadURL.absoluteString), "bytes": .number(Double(objects.first { $0.object == req.object }?.bytes ?? 0))]
                default:
                    return ["ok": true]
                }
            }
        }
    }

    public func included(username: String, _ body: JSONValue) async throws -> JSONValue? {
        let blinded = (body["blinded"]?.array ?? []).compactMap(\.string)
        locked { includedAsks.append(username) }
        let sigs = try MockPaymentsComClient().sign(blinded)
        return ["k": body["k"] ?? .null, "sigs": .array(sigs.map { .string($0) })]
    }
}
#endif
