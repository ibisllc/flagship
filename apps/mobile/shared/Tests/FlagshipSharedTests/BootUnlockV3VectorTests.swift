import CryptoKit
import XCTest
@testable import FlagshipCore

/// The phone side of unlock v3 against packages/protocol/test-vectors/boot-unlock-v3 (Q01 P19; pq-suites.md §30): the
/// request cases run as the app runs them (same codes); the replies and leases the box would open are checked from the
/// app's side (seal context, canonical statement and signature), and what the app builds is checked the same way.
final class BootUnlockV3VectorTests: XCTestCase {
    private var fx: JSONValue = .null
    private var cases: [JSONValue] = []

    override func setUpWithError() throws {
        var dir = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        for _ in 0..<14 {
            if FileManager.default.fileExists(atPath: dir.appendingPathComponent("packages/protocol").path) { break }
            dir = dir.deletingLastPathComponent()
        }
        let url = dir.appendingPathComponent("packages/protocol/test-vectors/boot-unlock-v3/vectors.json")
        guard FileManager.default.fileExists(atPath: url.path) else { throw XCTSkip("vectors not found") }
        let v = try XCTUnwrap(JSONValue.parse(utf8: [UInt8](Data(contentsOf: url))))
        fx = try XCTUnwrap(v["fixtures"])
        cases = try XCTUnwrap(v["cases"]?.array)
    }

    private func s(_ o: JSONValue?, _ k: String) -> String { o?[k]?.string ?? "" }
    private func l(_ o: JSONValue?, _ k: String) -> Int64 { o?[k]?.safeInt ?? 0 }
    private func h(_ x: String) -> [UInt8] { PqBin.unhex(x)! }
    private func code(_ f: () throws -> Void) -> String {
        do { try f(); return "ok" } catch let e as BootUnlockV3.Failure { return e.code } catch { return "other: \(error)" }
    }
    private func u64(_ n: Int64) -> [UInt8] { PqBin.u64be(UInt64(n)) }
    private func sha(_ b: [UInt8]) -> String { PqBin.hex(Array(SHA256.hash(data: b))) }

    func testRequestCases() throws {
        for c in cases where s(c, "kind") == "request" {
            let i = c["input"]
            let got = code { _ = try BootUnlockV3.verifyRequest(i?["wire"], bootHybridPublicKey: h(s(i, "bootHybridPub")), now: l(i, "now")) }
            XCTAssertEqual(got, s(c, "expect"), s(c, "name"))
            if s(c, "expect") == "ok" {
                let r = try BootUnlockV3.verifyRequest(i?["wire"], bootHybridPublicKey: h(s(i, "bootHybridPub")), now: l(i, "now"))
                XCTAssertEqual(BootUnlockV3.kemKeyId(h(r.replyKemPub)), s(c["output"], "replyKemKeyId"))
            }
        }
    }

    private func body(_ name: String) -> JSONValue { fx["projections"]![name]!["body"]! }

    private func keys(_ b: JSONValue, signer: String, perm: String) -> ([UInt8], [UInt8]) {
        if signer.hasPrefix("recovery-authority:") {
            let person = String(signer.dropFirst("recovery-authority:".count))
            let a = b["recoveryAuthorities"]!.array!.first { s($0, "person") == person }!
            return (h(s(a, "edPub")), h(s(a, "mldsaPub")))
        }
        let r = b["unlockers"]!.array!.first { s($0, "id") == signer && s($0, "perm") == perm }!
        return (h(s(r, "edPub")), h(s(r, "mldsaPub")))
    }

    private func verifySig(_ k: ([UInt8], [UInt8]), _ purpose: String, _ payload: [UInt8], _ sig: JSONValue) throws {
        var o = sig.object!
        if o["role"] != nil {
            o = ["cred": .string(PqBin.hex(Credential.credentialId(edPub: k.0, mldsaPub: k.1))), "ed": o["ed"]!, "mldsa": o["mldsa"]!]
        }
        try Credential.verifySignature(edPub: k.0, mldsaPub: k.1, purpose: purpose, payload: payload, sig: JSONSerializationBridge.any(.object(o)))
    }

    func testTheRepliesTheBoxOpensAreWhatTheAppBuilds() throws {
        let live = fx["live"]!
        let replySeed = h(s(live, "replyKemSeed"))
        let replyPub = try PqHybrid.hybridSealKeygen(seed: replySeed).publicKey
        let kBoot = h(s(fx, "kBoot"))
        var checked = 0
        for c in cases where s(c, "kind") == "reply" && s(c, "expect") == "ok" {
            let i = c["input"]!
            let reply = i["reply"]!
            let b = body(s(i, "projection"))
            let kind = s(reply, "kind"), signer = s(reply, "signer")
            let sealed = h(s(reply, "sealed"))
            let secret = try PqHybrid.hybridOpen(recipientSecretKey: replySeed, expectedPurpose: BootUnlockV3.tagBootReply, context: [
                h(s(reply, "accountId")), h(s(reply, "serverId")), Array(kind.utf8), h(s(live, "nonce")), u64(l(reply, "shareGen"))], sealed: sealed).plaintext
            let p = kind == "restore" ? secret : (0..<64).map { secret[$0] ^ kBoot[$0] }
            XCTAssertEqual(PqBin.hex(p), s(c["output"], "P"), s(c, "name"))
            let statement = BootUnlockV3.canonicalBootReply(BootUnlockV3.ReplyStatement(
                kind: kind, accountId: s(reply, "accountId"), serverId: s(reply, "serverId"), bootKeyId: s(live, "bootKeyId"), nonce: s(live, "nonce"),
                replyKemKeyId: BootUnlockV3.kemKeyId(replyPub), signer: signer, authVersion: l(reply, "authVersion"), projHash: s(b, "stateHash"),
                shareGen: l(reply, "shareGen"), sealedDigest: sha(sealed), issuedAt: l(reply, "issuedAt")))
            try verifySig(keys(b, signer: signer, perm: kind == "unlock" ? "unlock" : "restore-unlock"), BootUnlockV3.tagBootReply, statement, reply["sig"]!)
            checked += 1
        }
        XCTAssertGreaterThanOrEqual(checked, 3)
    }

    func testTheLeasesTheBoxOpensAreWhatTheAppBuilds() throws {
        let leaseSeed = h(s(fx, "leaseKemSeed"))
        let leasePub = try PqHybrid.hybridSealKeygen(seed: leaseSeed).publicKey
        let kBoot = h(s(fx, "kBoot"))
        var checked = 0
        for c in cases where s(c, "kind") == "lease" && s(c, "expect") == "ok" {
            let i = c["input"]!
            let lease = i["lease"]!
            let b = body(s(i, "projection"))
            let sealed = h(s(lease, "sealed"))
            let share = try PqHybrid.hybridOpen(recipientSecretKey: leaseSeed, expectedPurpose: BootUnlockV3.tagAutoUnlockLease, context: [
                h(s(lease, "accountId")), h(s(lease, "serverId")), h(s(lease, "leaseId")), u64(l(lease, "shareGen"))], sealed: sealed).plaintext
            XCTAssertEqual(PqBin.hex((0..<64).map { share[$0] ^ kBoot[$0] }), s(c["output"], "P"), s(c, "name"))
            let statement = BootUnlockV3.canonicalLease(
                accountId: s(lease, "accountId"), serverId: s(lease, "serverId"), leaseKemKeyId: BootUnlockV3.kemKeyId(leasePub), leaseId: s(lease, "leaseId"),
                shareGen: l(lease, "shareGen"), credId: s(lease, "credId"), authVersion: l(lease, "authVersion"), projHash: s(b, "stateHash"),
                sealedDigest: sha(sealed), issuedAt: l(lease, "issuedAt"), expiresAt: l(lease, "expiresAt"), maxUses: Int(l(lease, "maxUses")))
            try verifySig(keys(b, signer: s(lease, "credId"), perm: "lease"), BootUnlockV3.tagAutoUnlockLease, statement, lease["sig"]!)
            checked += 1
        }
        XCTAssertGreaterThanOrEqual(checked, 2)
    }

    // MARK: what the app builds opens the same way

    private struct World {
        let secrets = try! SoftwareCredentialSecrets(edSeed: [UInt8](repeating: 1, count: 32), mldsaSeed: [UInt8](repeating: 2, count: 32),
                                                    kemUnlockSeed: [UInt8](repeating: 3, count: 32), kemBackupSeed: [UInt8](repeating: 4, count: 32))
        var credId: String { PqBin.hex(Credential.credentialId(edPub: secrets.edPub, mldsaPub: secrets.mldsaPub)) }
        let boot = try! PqHybrid.hybridSigKeygen(edSeed: [UInt8](repeating: 5, count: 32), mldsaSeed: [UInt8](repeating: 6, count: 32))
        let replySeed = [UInt8](repeating: 7, count: 32)
        var sign: BootUnlockV3.Sign { { [secrets] p, m in try Credential.sign(secrets, purpose: p, payload: m) } }
    }

    func testABuiltReplyIsSealedToTheRequestAndSignedByTheCredential() throws {
        let w = World()
        let now: Int64 = 1_790_000_000_000
        let replyPub = try PqHybrid.hybridSealKeygen(seed: w.replySeed).publicKey
        let req = BootUnlockV3.Request(serverDomain: "home.quiet-harbour.flagship.services", bootPubHex: PqBin.hex(Array(w.boot.publicKey[0..<32])),
                                       bootKeyId: BootUnlockV3.sigKeyId(w.boot.publicKey), nonce: String(repeating: "4e", count: 32),
                                       replyKemPub: PqBin.hex(replyPub), issuedAt: now, expiresAt: now + BootUnlockV3.requestLifetimeMs, projVersion: 7,
                                       projHash: String(repeating: "7e", count: 32), shareGen: 1, sig: "")
        let accountId = String(repeating: "79", count: 16), serverId = String(repeating: "0b", count: 32)
        let share = (0..<64).map { UInt8($0) }
        let reply = try BootUnlockV3.buildReply(kind: "unlock", accountId: accountId, serverId: serverId, request: req, signer: w.credId, secret: share,
                                                issuedAt: now, sign: w.sign)
        let sealed = h(s(reply, "sealed"))
        let opened = try PqHybrid.hybridOpen(recipientSecretKey: w.replySeed, expectedPurpose: BootUnlockV3.tagBootReply, context: [
            h(accountId), h(serverId), Array("unlock".utf8), h(req.nonce), u64(1)], sealed: sealed)
        XCTAssertEqual(opened.plaintext, share)
        XCTAssertEqual(PqBin.hex(opened.header.sessionNonce ?? []), req.nonce)
        let statement = BootUnlockV3.canonicalBootReply(BootUnlockV3.ReplyStatement(
            kind: "unlock", accountId: accountId, serverId: serverId, bootKeyId: req.bootKeyId, nonce: req.nonce, replyKemKeyId: BootUnlockV3.kemKeyId(replyPub),
            signer: w.credId, authVersion: 7, projHash: req.projHash, shareGen: 1, sealedDigest: sha(sealed), issuedAt: now))
        try Credential.verifySignature(edPub: w.secrets.edPub, mldsaPub: w.secrets.mldsaPub, purpose: BootUnlockV3.tagBootReply, payload: statement,
                                       sig: JSONSerializationBridge.any(reply["sig"]!))
    }

    func testABuiltLeaseOpensWithTheBoxsLeaseKey() throws {
        let w = World()
        let now: Int64 = 1_790_000_000_000
        let leaseSeed = [UInt8](repeating: 9, count: 32)
        let leasePub = try PqHybrid.hybridSealKeygen(seed: leaseSeed).publicKey
        let accountId = String(repeating: "79", count: 16), serverId = String(repeating: "0b", count: 32), leaseId = String(repeating: "1e", count: 16)
        let proj = String(repeating: "7e", count: 32)
        let share = (0..<64).map { UInt8(($0 * 3) & 0xff) }
        let lease = try BootUnlockV3.sealLease(accountId: accountId, serverId: serverId, leaseKemPub: leasePub, leaseId: leaseId, shareGen: 2, credId: w.credId,
                                               authVersion: 7, projHash: proj, share: share, issuedAt: now, expiresAt: now + 86_400_000, maxUses: 16, sign: w.sign)
        let sealed = h(s(lease, "sealed"))
        let opened = try PqHybrid.hybridOpen(recipientSecretKey: leaseSeed, expectedPurpose: BootUnlockV3.tagAutoUnlockLease, context: [
            h(accountId), h(serverId), h(leaseId), u64(2)], sealed: sealed)
        XCTAssertEqual(opened.plaintext, share)
        let statement = BootUnlockV3.canonicalLease(accountId: accountId, serverId: serverId, leaseKemKeyId: BootUnlockV3.kemKeyId(leasePub), leaseId: leaseId,
                                                    shareGen: 2, credId: w.credId, authVersion: 7, projHash: proj, sealedDigest: sha(sealed), issuedAt: now,
                                                    expiresAt: now + 86_400_000, maxUses: 16)
        try Credential.verifySignature(edPub: w.secrets.edPub, mldsaPub: w.secrets.mldsaPub, purpose: BootUnlockV3.tagAutoUnlockLease, payload: statement,
                                       sig: JSONSerializationBridge.any(lease["sig"]!))
        func seal(_ share: [UInt8], uses: Int) -> String {
            code { _ = try BootUnlockV3.sealLease(accountId: accountId, serverId: serverId, leaseKemPub: leasePub, leaseId: leaseId, shareGen: 2, credId: w.credId,
                                                  authVersion: 7, projHash: proj, share: share, issuedAt: now, expiresAt: now + 1, maxUses: uses, sign: w.sign) }
        }
        XCTAssertEqual(seal(share, uses: 17), "bad-encoding")
        XCTAssertEqual(seal([UInt8](repeating: 0, count: 63), uses: 3), "bad-encoding")
    }

    func testTheCredentialsOwnWrapOpensAndRefusesAnotherCredentialOrAChangedWrap() throws {
        let unlockSeed = [UInt8](repeating: 11, count: 32)
        let unlockPub = try PqHybrid.hybridSealKeygen(seed: unlockSeed).publicKey
        let accountId = String(repeating: "79", count: 16)
        let stk = try PqHybrid.hybridSigKeygen(edSeed: [UInt8](repeating: 12, count: 32), mldsaSeed: [UInt8](repeating: 13, count: 32))
        let serverId = BootUnlockV3.sigKeyId(stk.publicKey)
        let credId = String(repeating: "cd", count: 32)
        let share = (0..<64).map { UInt8($0 + 1) }
        func wrap(_ shareGen: Int64) throws -> JSONValue {
            let ctx = [h(accountId), h(serverId), u64(3), h(credId), u64(5)]
            let sealed = try PqHybrid.hybridSeal(recipientPublicKey: unlockPub, options: HybridSealOptions(purpose: BootUnlockV3.tagDiskUnlockWrap, senderKeyId: h(serverId),
                                                                                                           issuedAt: 1_790_000_000_000), context: ctx, plaintext: share)
            return .object(["v": .int(1), "accountId": .string(accountId), "serverId": .string(serverId), "credId": .string(credId), "shareGen": .int(shareGen),
                            "shareId": .string(String(repeating: "aa", count: 16)), "authVersion": .int(5), "sealed": .string(PqBin.hex(sealed))])
        }
        let ok = try BootUnlockV3.openUnlockWrap(kemUnlockSeed: unlockSeed, wire: try wrap(3), accountId: accountId, serverId: serverId, credId: credId)
        XCTAssertEqual(ok.share, share)
        XCTAssertEqual(ok.wrap.shareGen, 3)
        XCTAssertEqual(code { _ = try BootUnlockV3.openUnlockWrap(kemUnlockSeed: unlockSeed, wire: try wrap(3), accountId: accountId, serverId: serverId, credId: String(repeating: "ef", count: 32)) }, "wrong-server")
        XCTAssertEqual(code { _ = try BootUnlockV3.openUnlockWrap(kemUnlockSeed: unlockSeed, wire: try wrap(4), accountId: accountId, serverId: serverId, credId: credId) }, "decrypt-failed")
        XCTAssertEqual(code { _ = try BootUnlockV3.openUnlockWrap(kemUnlockSeed: [UInt8](repeating: 99, count: 32), wire: try wrap(3), accountId: accountId, serverId: serverId, credId: credId) }, "decrypt-failed")
    }
}

/// A JSONValue back to the `Any` tree the credential verifier takes.
enum JSONSerializationBridge {
    static func any(_ v: JSONValue) -> Any {
        switch v {
        case .null: return NSNull()
        case .bool(let b): return b
        case .number(let d): return NSNumber(value: d)
        case .string(let s): return s
        case .brokenString: return ""
        case .array(let a): return a.map(any)
        case .object(let o): return o.mapValues(any)
        }
    }
}
