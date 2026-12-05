#if DEBUG
import Foundation

/// A minimal in-memory `.com` for the authorization-state routes (Debug only: unit tests and the mock gym). It verifies
/// and stores hops like the auth-state service, mints read tokens for any credential of the head and signs no
/// receipt (the interim of `HeadReceiptStore`).
public final class MemoryAuthStateCom: @unchecked Sendable {
    public private(set) var entries: [JSONValue] = []
    var state: AuthState.State?
    var tokens = 0
    /// A hop another device publishes just before the next POST (the POST then meets `409 auth-state-conflict`).
    public var raceBeforeNextPost: JSONValue?
    let lock = NSLock()
    let now: () -> Int64
    public init(genesis: JSONValue, now: @escaping () -> Int64) throws {
        self.now = now
        state = try AuthState.verifyHop(nil, genesis, now: now())
        entries = [genesis]
    }

    public func client() -> AuthStateClient {
        AuthStateClient(baseUrl: { URL(string: "https://com.test")! }, transport: { req in try self.handle(req) })
    }

    func respond(_ status: Int, _ body: JSONValue, _ req: URLRequest) -> (Data, HTTPURLResponse) {
        (Data((try? CanonicalJson.canonicalJsonBytes(body)) ?? []), HTTPURLResponse(url: req.url!, statusCode: status, httpVersion: nil, headerFields: nil)!)
    }

    func handle(_ req: URLRequest) throws -> (Data, HTTPURLResponse) {
        lock.lock(); defer { lock.unlock() }
        let path = req.url!.path
        let body = req.httpBody.flatMap { JSONValue.parse(utf8: [UInt8]($0)) }
        let head: JSONValue = ["version": .int(state!.body["version"]!.safeInt!), "stateHash": .string(state!.stateHash)]
        if path == "/api/receipt-keys" { return respond(200, ["certs": []], req) }
        if path.hasSuffix("/read-token") {
            guard let cmd = body?["command"], cmd["op"]?.string == "com.read-token",
                  cmd["signer"]?.string.flatMap({ AuthState.credentialIn(state!.body, $0, now: now()) }) != nil else {
                return respond(403, ["code": "signer-unknown"], req)
            }
            tokens += 1
            return respond(200, ["token": .string("tok\(tokens)"), "expiresAt": .int(now() + 86_400_000), "username": "harbour"], req)
        }
        if path.hasSuffix("/auth-state"), req.httpMethod == "GET" {
            guard req.value(forHTTPHeaderField: "authorization")?.hasPrefix("Bearer tok") == true else { return respond(401, ["code": "read-token"], req) }
            let after = Int(URLComponents(url: req.url!, resolvingAgainstBaseURL: false)?.queryItems?.first { $0.name == "after" }?.value ?? "0") ?? 0
            return respond(200, ["head": head, "hops": .array(Array(entries.dropFirst(after))), "receipt": .null], req)
        }
        if path.hasSuffix("/auth-state"), req.httpMethod == "POST" {
            if let race = raceBeforeNextPost {
                raceBeforeNextPost = nil
                state = try AuthState.verifyHop(state, race, records: state!.records, now: now())
                entries.append(race)
            }
            for hop in body?["hops"]?.array ?? [] {
                guard hop["body"]?["version"]?.safeInt == state!.body["version"]!.safeInt! + 1 else { return respond(409, ["code": "auth-state-conflict"], req) }
                do { state = try AuthState.verifyHop(state, hop, records: state!.records, now: now()) } catch let r as AuthState.Refusal {
                    return respond(400, ["code": .string(r.code)], req)
                }
                entries.append(hop)
            }
            return respond(200, ["ok": true, "head": ["version": .int(state!.body["version"]!.safeInt!), "stateHash": .string(state!.stateHash)], "receipt": .null], req)
        }
        return respond(404, ["code": "not-found"], req)
    }
}

extension MemoryAuthStateCom {
    static func signerKey(_ k: SoftwareHybridKey) -> JSONValue {
        ["id": .string(PqBin.hex(Credential.credentialId(edPub: k.edPub, mldsaPub: k.mldsaPub))), "edPub": .string(PqBin.hex(k.edPub)), "mldsaPub": .string(PqBin.hex(k.mldsaPub))]
    }

    /// A genesis founded by an admin phone (`permissions`) with its person's recovery authority.
    public static func genesis(admin: SoftwareCredentialSecrets, record: CredentialRecord, permissions: [String], issuedAt: Int64) throws -> JSONValue {
        let accountId = PqBin.hex(PqBin.random(16)), person = PqBin.hex(PqBin.random(16))
        let ra = try SoftwareHybridKey(edSeed: PqBin.random(32), mldsaSeed: PqBin.random(32))
        let proof = try SoftwareHybridKey(edSeed: PqBin.random(32), mldsaSeed: PqBin.random(32))
        let escrow = PqPrim.xwingPublicKey(PqBin.random(32))!
        let xwing = PqPrim.xwingPublicKey(PqBin.random(32))!
        var set = signerKey(ra).object!
        set["escrowKemPub"] = .string(PqBin.hex(escrow))
        set["escrowKemKeyId"] = .string(PqBin.hex(PqHybrid.pqKeyId(suite: 1, publicKey: escrow)))
        set["escrowDigest"] = .string(PqBin.hex(PqBin.random(32)))
        let body: JSONValue = [
            "v": 1, "accountId": .string(accountId), "version": 1, "prevHash": .string(String(repeating: "0", count: 64)),
            "transition": "genesis", "issuedAt": .int(issuedAt), "umkEpoch": 1, "umkProofKey": signerKey(proof),
            "accountBackupRecipient": ["keyId": .string(PqBin.hex(PqHybrid.pqKeyId(suite: 1, publicKey: xwing))), "xwingPub": .string(PqBin.hex(xwing))],
            "people": [["id": .string(person), "level": "admin", "recovery": .object(set)]],
            "recoveryDelaySec": .int(AuthState.recoveryDelaySec), "servers": [],
            "credentials": [["id": .string(record.credIdHex), "kind": "phone", "recordHash": .string(record.recordHashHex),
                             "custody": .string(record.custody.rawValue), "permissions": .array(permissions.sorted().map { .string($0) }), "person": .string(person)]],
        ]
        let bytes = try CanonicalJson.canonicalJsonBytes(body)
        let c = try Credential.sign(admin, purpose: AuthState.tagAuthState, payload: bytes)
        let r = try Credential.sign(ra, purpose: AuthState.tagAuthState, payload: bytes)
        return [
            "body": body,
            "sigs": [["role": "credential", "cred": .string(c.cred), "ed": .string(c.ed), "mldsa": .string(c.mldsa)],
                     ["role": "recovery-authority", "person": .string(person), "ed": .string(r.ed), "mldsa": .string(r.mldsa)]],
            "records": [JSONValue(any: record.json)!],
        ]
    }
}
#endif
