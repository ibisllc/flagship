import XCTest
@testable import FlagshipCore

/// Q01 P15: the session's sub-roots (`SubRootProvider`), a member phone's join delivering only its sub-roots, and the
/// credential directory (display name, device labels, push token) against the in-memory `.com`.
final class SubRootSessionTests: XCTestCase {
    private let t0: Int64 = 1_790_000_000_000

    private struct World {
        let com: MemoryAuthStateCom
        let session: CredentialSession
        let admin: SoftwareCredentialSecrets
        let umk: [UInt8], srk: [UInt8]
    }

    private func world(_ permissions: [String] = ["admin", "order:apps", "order:lifecycle", "use:apps", "use:directory", "wallet"]) throws -> World {
        let admin = try SoftwareCredentialSecrets.generate(kind: "phone")
        let record = try admin.record(kind: "phone", custody: .hardwareWrapped, createdAt: t0 - 120_000)
        let g = try MemoryAuthStateCom.genesis(admin: admin, record: record, permissions: permissions, issuedAt: t0 - 60_000)
        let com = try MemoryAuthStateCom(genesis: g, now: { self.t0 })
        let gState = try AuthState.verifyHop(nil, g, now: t0)
        let chain = CredentialChainRecord(accountId: g["body"]!["accountId"]!.string!, credId: record.credIdHex, record: record.canonicalJson,
                                          genesisHash: gState.stateHash, hops: [try CanonicalJson.canonicalJson(g)], receipt: nil, enrolSecrets: nil, username: nil)
        return World(com: com, session: try CredentialSession(chain: chain, now: t0), admin: admin, umk: PqBin.random(32), srk: PqBin.random(32))
    }

    private func directory(_ w: World, held: [String: [UInt8]]) -> CredentialDirectory {
        CredentialDirectory(session: w.session, client: w.com.client(), signer: { w.admin }, subRoot: { try SubRoots.require(held, $0) }, now: { self.t0 })
    }

    // MARK: the provider

    func testTheProviderOpensOnceKeepsOnlySubRootsAndErasesOnClear() async throws {
        let srk = PqBin.random(32), umk = PqBin.random(32)
        var opens = 0
        let p = SubRootProvider(openSilently: { nil }, open: { _ in opens += 1; return ["umk": umk, "srk": srk] })
        XCTAssertNil(p.cached(SubRoots.visitorRoot))
        XCTAssertNil(p.holds(SubRoots.visitorRoot))
        let visitor = try await p.subRoot(SubRoots.visitorRoot, reason: "test")
        XCTAssertEqual(visitor, try EnrolmentV3.deriveSubRoot(srk: srk, name: SubRoots.visitorRoot))
        XCTAssertEqual(p.cached(SubRoots.wallet), VoucherWalletSync.deriveKey(umk: umk))
        XCTAssertNil(p.cached("umk"))
        XCTAssertNil(p.cached("srk"))
        _ = try await p.subRoot(SubRoots.threadSeedRoot, reason: "test")
        XCTAssertEqual(opens, 1)
        p.clear()
        XCTAssertNil(p.cached(SubRoots.visitorRoot))
        _ = try await p.subRoot(SubRoots.householdKey, reason: "test")
        XCTAssertEqual(opens, 2)
    }

    func testBackgroundReadsNeverPromptAndAMissingRootNeedsApproval() async throws {
        let dir = PqBin.random(32)
        let silent = SubRootProvider(openSilently: { [SubRoots.directoryKey: dir] }, open: { _ in XCTFail("prompted"); return [:] })
        XCTAssertEqual(silent.cached(SubRoots.directoryKey), dir)
        XCTAssertNil(silent.cached(SubRoots.threadSeedRoot))
        do {
            _ = try await silent.subRoot(SubRoots.threadSeedRoot, reason: "test")
            XCTFail("no refusal")
        } catch let e as SubRootError {
            XCTAssertEqual(e, SubRootError("needs-approval", need: "use:calls"))
        }
        let locked = SubRootProvider(openSilently: { nil }, open: { _ in XCTFail("prompted"); return [:] })
        XCTAssertNil(locked.cached(SubRoots.visitorRoot))
    }

    /// A member phone (no `admin`) receives exactly the sub-roots its permissions name, never the UMK or SRK, and
    /// reaches the same visitor and voi.ci keys as the admin phone deriving them from the SRK.
    func testAMemberPhoneHoldsOnlyItsSubRoots() async throws {
        let w = try world()
        let (d, s) = await MemoryQrRelayV3.pair()
        let member = try SoftwareCredentialSecrets.generate(kind: "phone")
        let rec = try member.record(kind: "phone", custody: .hardwareWrapped, createdAt: t0 - 1_000)
        let linkBox = AsyncStream<String>.makeStream()
        async let approved = EnrolApproveV3.run(
            session: w.session, signer: { w.admin }, client: w.com.client(), open: { _, _ in d }, controlHost: "flagshipserver.com",
            showQr: { linkBox.continuation.yield($0); linkBox.continuation.finish() },
            confirm: { req in req.requested },
            secretsFor: { kind, perms in
                let sub = try EnrolmentV3.deriveSubRoots(srk: w.srk)
                var out: [String: [UInt8]] = [:]
                for n in EnrolmentV3.secretsAllowed(kind: kind, permissions: perms) {
                    out[n] = n == "umk" ? w.umk : n == "srk" ? w.srk : n == "wallet" ? VoucherWalletSync.deriveKey(umk: w.umk) : sub[n]
                }
                return out
            }, now: { self.t0 })
        var link = ""
        for await l in linkBox.stream { link = l }
        let joined = try await EnrolJoinV3.join(
            link: link, label: "Kitchen iPad", requested: ["use:apps", "use:calls", "use:directory"],
            credential: EnrolCredential(record: rec, signer: member, kemUnlockSeed: member.kemUnlockSeed, kemBackupSeed: member.kemBackupSeed),
            open: { _, _ in s }, receiptKeys: [], onSas: { _ in true }, now: { self.t0 })
        _ = try await approved
        XCTAssertNil(joined.secrets["umk"])
        XCTAssertNil(joined.secrets["srk"])

        let sj = try CredentialSession(chain: joined.chain, now: t0)
        let p = SubRootProvider(openSilently: { nil }, open: { _ in try sj.openEnrolSecrets(kemBackupSeed: member.kemBackupSeed!, now: self.t0) })
        let admin = SubRootProvider(openSilently: { nil }, open: { _ in ["umk": w.umk, "srk": w.srk] })
        for name in [SubRoots.visitorRoot, SubRoots.threadSeedRoot, SubRoots.directoryKey] {
            let a = try await p.subRoot(name, reason: "t"), b = try await admin.subRoot(name, reason: "t")
            XCTAssertEqual(a, b, name)
        }
        let zone = "alice.flagship.services", app = "alice--notes"
        let mv = try await p.subRoot(SubRoots.visitorRoot, reason: "t"), av = try await admin.subRoot(SubRoots.visitorRoot, reason: "t")
        XCTAssertEqual(try SubRoots.visitorAppAccountId(mv, accountZone: zone, appRef: app).publicKey.rawRepresentation,
                       try SubRoots.visitorAppAccountId(av, accountZone: zone, appRef: app).publicKey.rawRepresentation)
        for (name, need) in [(SubRoots.householdKey, "use:household"), (SubRoots.vaultRoot, "use:vault"), (SubRoots.wallet, "wallet")] {
            do {
                _ = try await p.subRoot(name, reason: "t")
                XCTFail("\(name) without its permission")
            } catch let e as SubRootError {
                XCTAssertEqual(e.need, need)
            }
        }
    }

    // MARK: the credential directory

    func testTheDisplayNameIsSealedUnderTheDirectoryKeyAndReadBack() async throws {
        let w = try world()
        let held = try SubRoots.held(["srk": w.srk, "umk": w.umk])
        let dir = directory(w, held: held)
        var got = try await dir.readDisplayName()
        XCTAssertNil(got.displayName)
        XCTAssertEqual(got.revision, 0)
        let rev = try await dir.writeDisplayName("Harbour family", revision: got.revision)
        XCTAssertEqual(rev, 1)
        XCTAssertNotNil(w.com.profile?["ciphertextHex"]?.string)
        got = try await dir.readDisplayName()
        XCTAssertEqual(got.displayName, "Harbour family")
        let rev2 = try await dir.writeDisplayName("Harbour", revision: got.revision)
        XCTAssertEqual(rev2, 2)
        let again = try await dir.readDisplayName()
        XCTAssertEqual(again.displayName, "Harbour")
        // Without the directory key the name stays sealed.
        let blind = directory(w, held: [:])
        let sealed = try await blind.readDisplayName()
        XCTAssertNil(sealed.displayName)
    }

    func testWritingTheNameNeedsLifecycleAndTheDirectoryKey() async throws {
        let w = try world(["admin", "use:apps", "use:directory"])
        let held = try SubRoots.held(["srk": w.srk])
        do {
            try await directory(w, held: held).writeDisplayName("Nope", revision: 0)
            XCTFail("no refusal")
        } catch let e as CredentialSessionError {
            XCTAssertEqual(e.code, "needs-admin-device")
        }
        let w2 = try world(["admin", "order:lifecycle"])
        do {
            try await directory(w2, held: [:]).writeDisplayName("Nope", revision: 0)
            XCTFail("no refusal")
        } catch let e as SubRootError {
            XCTAssertEqual(e.need, "use:directory")
        }
        XCTAssertNil(w.com.profile)
        XCTAssertNil(w2.com.profile)
    }

    func testTheOwnDeviceLabelNamesItInTheCredentialList() async throws {
        let w = try world()
        let held = try SubRoots.held(["srk": w.srk])
        let dir = directory(w, held: held)
        let before = await dir.devices()
        XCTAssertEqual(before.map(\.displayName), [nil])
        try await dir.writeOwnDeviceLabel("Harry's iPhone")
        let label = try XCTUnwrap(w.com.labels[w.session.credId])
        XCTAssertEqual(try SubRoots.openCredentialLabel(held[SubRoots.directoryKey]!, accountId: w.session.accountId, credId: w.session.credId, label: label),
                       "Harry's iPhone")
        let devices = await dir.devices()
        XCTAssertEqual(devices.count, 1)
        XCTAssertEqual(devices.first?.displayName, "Harry's iPhone")
        XCTAssertEqual(devices.first?.isCurrent, true)
        XCTAssertEqual(devices.first?.kind, "phone")
        XCTAssertTrue(devices.first?.permissions.contains("admin") == true)
        let blind = await directory(w, held: [:]).devices()
        XCTAssertEqual(blind.map(\.displayName), [nil])
    }

    func testThePushTokenRegistersAndRevokesForTheCredential() async throws {
        let w = try world(["admin", "use:apps"])
        let dir = directory(w, held: [:])
        let key = CanonicalJson.hex(try PushSeal.publicKey(seed: PqBin.random(32)))
        try await dir.setPushToken(platform: "apns", providerToken: "abcd01", pushKeyHex: key)
        XCTAssertEqual(w.com.pushTokens[w.session.credId]?["abcd01"]?.string, key)
        do {
            try await dir.setPushToken(platform: "apns", providerToken: "abcd02", pushKeyHex: nil)
            XCTFail("a register needs the push key")
        } catch let e as SubRootError {
            XCTAssertEqual(e.code, "bad-encoding")
        }
        try await dir.setPushToken(change: "revoke", platform: "apns", providerToken: "abcd01", pushKeyHex: nil)
        XCTAssertNil(w.com.pushTokens[w.session.credId]?["abcd01"])
    }
}
