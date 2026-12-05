import XCTest
@testable import FlagshipCore

/// The Swift signer of `flagship/command/v1` against packages/protocol/test-vectors/command-v1/vectors.json:
/// canonical bytes and payload hash byte for byte, the deterministic ML-DSA half byte for byte, and a whole
/// signature that verifies (CryptoKit's Ed25519 half is hedged, so it differs from the TS bytes while verifying).
final class CommandV1VectorTests: XCTestCase {
    private func vectors() throws -> [String: JSONValue] {
        var dir = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        for _ in 0..<14 {
            let url = dir.appendingPathComponent("packages/protocol/test-vectors/command-v1/vectors.json")
            if FileManager.default.fileExists(atPath: url.path) {
                let text = try String(contentsOf: url, encoding: .utf8)
                return try XCTUnwrap(JSONValue.parse(text)?.object)
            }
            dir = dir.deletingLastPathComponent()
        }
        throw XCTSkip("command-v1 vectors not found above \(#filePath)")
    }

    private func unsigned(_ w: [String: JSONValue]) throws -> CommandV1.Unsigned {
        CommandV1.Unsigned(
            op: try XCTUnwrap(w["op"]?.string), accountId: try XCTUnwrap(w["accountId"]?.string),
            serverId: try XCTUnwrap(w["serverId"]?.string), signer: try XCTUnwrap(w["signer"]?.string),
            authVersion: try XCTUnwrap(w["authVersion"]?.safeInt), stateHash: try XCTUnwrap(w["stateHash"]?.string),
            payload: try XCTUnwrap(w["payload"]?.object), nonce: try XCTUnwrap(w["nonce"]?.string),
            issuedAt: try XCTUnwrap(w["issuedAt"]?.safeInt), expiresAt: try XCTUnwrap(w["expiresAt"]?.safeInt))
    }

    private func seeds(_ v: [String: JSONValue], _ name: String) throws -> (ed: [UInt8], ml: [UInt8], pk: [UInt8]) {
        let c = try XCTUnwrap(v["fixtures"]?.object?["credentials"]?.object?[name]?.object)
        let r = try XCTUnwrap(c["record"]?.object)
        let pk = try XCTUnwrap(PqBin.unhex((r["edPub"]?.string ?? "") + (r["mldsaPub"]?.string ?? "")))
        return (try XCTUnwrap(PqBin.unhex(c["edSeed"]?.string ?? "")), try XCTUnwrap(PqBin.unhex(c["mldsaXi"]?.string ?? "")), pk)
    }

    func testCanonicalCases() throws {
        let v = try vectors()
        let cases = try XCTUnwrap(v["cases"]?.array).compactMap(\.object).filter { $0["kind"]?.string == "canonical" }
        XCTAssertGreaterThanOrEqual(cases.count, 3)
        for c in cases {
            let input = try XCTUnwrap(c["input"]?.object)
            let out = try XCTUnwrap(c["output"]?.object)
            let cmd = try unsigned(try XCTUnwrap(input["command"]?.object))
            XCTAssertEqual(try CommandV1.canonical(cmd), out["canonical"]?.string)
            XCTAssertEqual(try CommandV1.payloadHash(cmd.payload), out["payloadHash"]?.string)
            XCTAssertEqual(try CommandV1.opBinding(cmd), out["opBinding"]?.string)
            let k = try seeds(v, try XCTUnwrap(input["signAs"]?.string))
            let s = try CommandV1.sign(cmd, edSeed: k.ed, mldsaSeed: k.ml, deterministic: true)
            let want = try XCTUnwrap(out["sig"]?.object)
            XCTAssertEqual(s.sig.cred, want["cred"]?.string)
            XCTAssertEqual(s.sig.mldsa, want["mldsa"]?.string, "ML-DSA half of \(c["name"]?.string ?? "")")
            let sigBytes = try XCTUnwrap(PqBin.unhex(s.sig.ed + s.sig.mldsa))
            XCTAssertNoThrow(try PqHybrid.hybridVerify(publicKey: k.pk, purpose: CommandV1.tag,
                                                      payload: Array(try CommandV1.canonical(cmd).utf8), signature: sigBytes))
            // The vector's own signature gives the vector's commandHash.
            let vectorSigned = CommandV1.Signed(command: cmd, sig: CommandV1.Sig(cred: want["cred"]?.string ?? "",
                                                                                 ed: want["ed"]?.string ?? "", mldsa: want["mldsa"]?.string ?? ""))
            XCTAssertEqual(try CommandV1.commandHash(vectorSigned), out["commandHash"]?.string)
        }
    }

    func testFreshClassSensitivityAndOpBindingOfEveryVerifiedCommand() throws {
        let v = try vectors()
        let cases = try XCTUnwrap(v["cases"]?.array).compactMap(\.object).filter { $0["kind"]?.string == "verify" && $0["expect"]?.string == "ok" }
        XCTAssertGreaterThanOrEqual(cases.count, 20)
        for c in cases {
            let name = c["name"]?.string ?? ""
            let cmd = try unsigned(try XCTUnwrap(c["input"]?.object?["command"]?.object))
            let out = try XCTUnwrap(c["output"]?.object)
            XCTAssertEqual(CommandV1.freshClass(cmd.op, payload: cmd.payload), out["fresh"]?.string, name)
            guard case .bool(let sensitive)? = out["sensitive"] else { return XCTFail("sensitive missing in \(name)") }
            XCTAssertEqual(CommandV1.isSensitive(cmd.op, payload: cmd.payload), sensitive, name)
            XCTAssertEqual(try CommandV1.opBinding(cmd), out["opBinding"]?.string, name)
        }
    }

    func testOpIdCarriesTheIntentTime() {
        XCTAssertEqual(CommandV1.opId(intentAt: 1_790_000_000_000, random8: Array(repeating: 0xab, count: 8)),
                       String(1_790_000_000_000, radix: 16).leftPadded(to: 16) + String(repeating: "ab", count: 8))
    }

    func testRefusesAnOpOutsideTheTable() throws {
        let v = try vectors()
        let c = try XCTUnwrap(v["cases"]?.array).compactMap(\.object).first { $0["name"]?.string == "canonical-com-read-token" }
        var cmd = try unsigned(try XCTUnwrap(c?["input"]?.object?["command"]?.object))
        cmd.op = "server.reboot"
        let k = try seeds(v, "browser")
        XCTAssertThrowsError(try CommandV1.sign(cmd, edSeed: k.ed, mldsaSeed: k.ml)) { e in
            XCTAssertEqual((e as? PqHybridError)?.code, "unsupported-version")
        }
    }
}

private extension String {
    func leftPadded(to n: Int) -> String { String(repeating: "0", count: max(0, n - count)) + self }
}
