import Foundation

/// Join an account and add a device over QR pipe v3 and enrolment v3 (docs/architecture-v2/pq-suites.md §34; Q01 P07).
/// The approving admin device D shows the QR; the new device S scans it, checks D's key against the QR's commitment,
/// and both screens show the same 6-digit code. Only after the person confirms the code on S does S send its request
/// (its credential's public record, the permissions it asks for, its label). D challenges, S proves possession, D's
/// admin confirms the request together with the code, D publishes a `change` adding the credential, and S receives the
/// chain, a receipt and exactly the secrets §34.5 allows, sealed to its own key, with D's delivery signature over them.
///
/// One attempt per session: any failure, a "No" on either screen or a dropped relay sends `abort` and ends it; a new
/// QR starts over (§34.3 R2; no reconnect). Ports of the webapp's `lib/enrolJoin.js` (S) and the recovery surface's
/// `runAddDevice` (D).

/// The credential S enrols: its record and what proves possession of it.
public struct EnrolCredential {
    public let record: CredentialRecord
    public let signer: CredentialSigner
    public let kemUnlockSeed: [UInt8]
    public let kemBackupSeed: [UInt8]?
    public init(record: CredentialRecord, signer: CredentialSigner, kemUnlockSeed: [UInt8], kemBackupSeed: [UInt8]?) {
        self.record = record; self.signer = signer; self.kemUnlockSeed = kemUnlockSeed; self.kemBackupSeed = kemBackupSeed
    }
}

public enum EnrolJoinV3 {
    public enum Step: Equatable, Sendable { case waiting, code, approval }

    public struct Joined {
        public let accountId: String
        public let state: AuthState.State
        public let permissions: [String]
        /// The opened secrets by §34.4 name (the caller installs or wipes them).
        public let secrets: [String: [UInt8]]
        /// What the device keeps (genesis hash, every entry, the receipt, the stored secrets).
        public let chain: CredentialChainRecord
    }

    /// A v3 join link (`https://<apex>/join#v=3&c=enrol&s=…&k=…`, or its bare fragment), or nil when the text is not one.
    public static func parseLink(_ raw: String) -> QrPipeV3.QrV3? {
        let text = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !text.isEmpty else { return nil }
        if text.range(of: "^[A-Za-z][A-Za-z0-9+.-]*://", options: .regularExpression) != nil {
            guard let u = URLComponents(string: text), u.path == "/join" || u.path == "/join/" else { return nil }
        } else if text.range(of: "^#?v=", options: .regularExpression) == nil {
            return nil
        }
        guard let qr = try? QrPipeV3.parse(text), qr.channel == "enrol" else { return nil }
        return qr
    }

    /// Runs S's side. `onSas(code)` shows the code and resolves true when the person confirmed it matches the other
    /// screen (false ends the session for both). `receiptKeys` are the certified receipt keys (`[]`: the interim).
    /// `labelFor` gives the device's name once the code is confirmed (the screen asks for both together).
    public static func join(link: String, label: String, requested: [String], credential: EnrolCredential, open: QrRelayV3Opener,
                            receiptKeys: [HeadReceipt.ReceiptKey], labelFor: (@MainActor () -> String)? = nil,
                            onSas: (String) async -> Bool, onStep: (Step) -> Void = { _ in },
                            now: @escaping () -> Int64 = QrPipeV3.nowMs) async throws -> Joined {
        guard let qr = parseLink(link) else { throw QrPipeError("bad-encoding") }
        let req = Array(Set(requested)).sorted { CanonicalJson.utf16Less($0, $1) }
        let scanner = QrScanner(qr: qr, now: now())
        let pipe = try await open(qr.sid, .scanner)
        var ch: QrSecureChannel?
        do {
            onStep(.waiting)
            let (encap, keys) = try scanner.accept(reveal: try await pipe.next(), now: now())
            try await pipe.send(encap)
            let channel = try QrSecureChannel(keys: keys, role: .scanner, now: now)
            ch = channel
            onStep(.code)
            guard await onSas(channel.sas) else { throw QrPipeError("session-closed") }
            try channel.confirmSas()
            let transcript = PqBin.hex(channel.transcript)
            guard let recordValue = JSONValue(any: credential.record.json) else { throw QrPipeError("bad-encoding") }
            var name = label
            if let labelFor { name = await labelFor() }
            try await pipe.send(try channel.seal(["t": "enrol-request", "record": recordValue,
                                                  "requested": .array(req.map { .string($0) }), "label": .string(name)]))
            let challenge = try channel.open(try await pipe.next())
            onStep(.approval)
            let proof = try EnrolmentV3.prove(signer: credential.signer, kemUnlockSeed: credential.kemUnlockSeed, kemBackupSeed: credential.kemBackupSeed,
                                              record: credential.record, challenge: .object(challenge), transcript: transcript)
            try await pipe.send(try channel.seal(proof.object ?? [:]))
            let message = JSONValue.object(try channel.open(try await pipe.next()))
            var held: HeldHeadReceipt?
            let accepted = try EnrolmentV3.acceptResult(
                message: message, credId: credential.record.credIdHex, recordHash: credential.record.recordHashHex, requested: req,
                channel: transcript, kemBackupSeed: credential.kemBackupSeed, now: now(),
                verifyReceipt: HeadReceiptStore.enrolVerifier(message: message, at: now(), keys: receiptKeys, keep: { held = $0 }),
                verifyDecision: receiptKeys.isEmpty ? nil : HeadReceipt.decisionVerifier(receiptKeys))
            channel.close()
            await pipe.close()
            let hops = message["hops"]?.array ?? []
            let chain = CredentialChainRecord(
                accountId: accepted.state.body["accountId"]?.string ?? "", credId: credential.record.credIdHex,
                record: credential.record.canonicalJson, genesisHash: message["genesisHash"]?.string ?? "",
                hops: try hops.map { try CanonicalJson.canonicalJson($0) }, receipt: held,
                enrolSecrets: try CanonicalJson.canonicalJson(accepted.stored.json), username: nil)
            return Joined(accountId: chain.accountId, state: accepted.state, permissions: accepted.permissions, secrets: accepted.secrets, chain: chain)
        } catch {
            ch?.close()
            await pipe.abort()
            throw error
        }
    }
}

/// The change hop an approver signs (§28.3): one credential added with `permissions`, under the approver's person.
public enum AuthStateHops {
    /// A `change` on `prev` adding `added` with `permissions`, signed by `signer` (credential `signerCredId`).
    /// `issuedAt` is bumped past the previous hop's so a quick second hop still continues the chain. The hop carries
    /// the record only when no entry of `prev` names it already (§26.8).
    public static func enrolChange(prev: AuthState.State, signer: CredentialSigner, signerCredId: String, added: CredentialRecord,
                                   addedRecord: JSONValue, permissions: [String], now: Int64) throws -> JSONValue {
        guard var body = prev.body.object, let creds = prev.body["credentials"]?.array,
              let person = creds.first(where: { $0["id"]?.string == signerCredId })?["person"]?.string else {
            throw CredentialSessionError("signer-unknown")
        }
        let perms = Array(Set(permissions)).sorted { CanonicalJson.utf16Less($0, $1) }
        let entry: JSONValue = [
            "id": .string(added.credIdHex), "kind": .string(added.kind), "recordHash": .string(added.recordHashHex),
            "custody": .string(added.custody.rawValue), "permissions": .array(perms.map { .string($0) }), "person": .string(person),
        ]
        let prevVersion = prev.body["version"]?.safeInt ?? 0
        let prevIssued = prev.body["issuedAt"]?.safeInt ?? 0
        let next = (creds.filter { $0["id"]?.string != added.credIdHex } + [entry])
            .sorted { CanonicalJson.utf16Less($0["id"]?.string ?? "", $1["id"]?.string ?? "") }
        body["version"] = .int(prevVersion + 1)
        body["prevHash"] = .string(prev.stateHash)
        body["transition"] = "change"
        body["issuedAt"] = .int(max(now, prevIssued + 1))
        body["credentials"] = .array(next)
        let b = JSONValue.object(body)
        let s = try Credential.sign(signer, purpose: AuthState.tagAuthState, payload: try CanonicalJson.canonicalJsonBytes(b))
        guard s.cred == signerCredId else { throw CredentialSessionError("signer-unknown") }
        let carried = creds.contains { $0["recordHash"]?.string == added.recordHashHex }
        return [
            "body": b,
            "sigs": [["role": "credential", "cred": .string(s.cred), "ed": .string(s.ed), "mldsa": .string(s.mldsa)]],
            "records": carried ? [] : [addedRecord],
        ]
    }
}

public enum EnrolApproveV3 {
    /// Orchestrator decision 2026-12-05 (least privilege): a new phone is a member phone unless the approver turns on
    /// "Make this an admin phone". These are the permissions that switch carries; the request still names them (§34.4:
    /// granted ⊆ requested), but the review starts with them off.
    public static let adminLevel: Set<String> = ["admin", "restore-unlock"]

    /// What D's admin is shown before confirming (§34.4 step 4).
    public struct Request: Equatable, Sendable {
        public let label: String
        public let kind: String
        /// The first 8 bytes of credId in four groups (a display aid only).
        public let fingerprint: String
        public let custody: String
        /// What S asked for, already limited to what its kind may hold.
        public let requested: [String]
        public let sas: String

        /// Ticked when the review opens: everything requested but the admin-level permissions.
        public var defaultKept: Set<String> { Set(requested.filter { !EnrolApproveV3.adminLevel.contains($0) }) }
        /// Whether the review offers "Make this an admin phone".
        public var offersAdmin: Bool { requested.contains { EnrolApproveV3.adminLevel.contains($0) } }
    }

    /// The permissions a credential of `kind` may hold (§28.4 kind limits).
    public static func kindMayHold(_ kind: String, _ permission: String) -> Bool {
        guard let p = AuthState.parsePermission(permission) else { return false }
        switch kind {
        case "phone", "key-surface": return true
        case "browser": return p.name != "admin" && p.name != "restore-unlock"
        case "watch": return p.name == "unlock"
        default: return false
        }
    }

    /// Runs D's side on this device's admin credential session. `showQr(url)` shows the QR (the relay is already open);
    /// `confirm(request)` resolves the permissions the admin kept (a subset of `requested`), or nil for "No";
    /// `secretsFor(kind, permissions)` returns the secrets by §34.4 name this device may deliver (the UMK and SRK only
    /// on an admin phone). Resolves the added credential's id and the new head.
    public static func run(session: CredentialSession, signer: () async throws -> CredentialSigner, client: AuthStateClient,
                           open: QrRelayV3Opener, controlHost: String, showQr: (String) async -> Void,
                           confirm: (Request) async -> [String]?, secretsFor: (String, [String]) async throws -> [String: [UInt8]],
                           persist: (CredentialChainRecord) async -> Void = { _ in },
                           now: @escaping () -> Int64 = QrPipeV3.nowMs) async throws -> (credId: String, version: Int64, stateHash: String) {
        guard session.isAdmin else { throw CredentialSessionError("needs-admin-device") }
        let d = try QrDisplayer(channel: "enrol", now: now())
        let pipe = try await open(d.sid, .displayer)
        var ch: QrSecureChannel?
        do {
            await showQr(try d.url(apex: controlHost))
            try await pipe.peerJoined()
            try await pipe.send(d.reveal())
            let keys = try d.acceptEncap(try await pipe.next(), now: now())
            let channel = try QrSecureChannel(keys: keys, role: .displayer, now: now)
            ch = channel
            let transcript = PqBin.hex(channel.transcript)
            let req = try EnrolmentV3.parseRequest(.object(try channel.open(try await pipe.next())))
            let (challengeMsg, secret) = try EnrolmentV3.challenge(accountId: session.accountId, record: req.record)
            try await pipe.send(try channel.seal(challengeMsg.object ?? [:]))
            let proof = JSONValue.object(try channel.open(try await pipe.next()))
            let v = EnrolmentV3.verifyProof(record: req.record, secret: secret, transcript: transcript, proof: proof)
            guard v == "ok" else { throw EnrolError(v) }
            let shown = Request(label: req.label, kind: req.record.kind, fingerprint: try EnrolmentV3.fingerprint(credId: req.credId),
                                custody: req.record.custody.rawValue, requested: req.requested.filter { kindMayHold(req.record.kind, $0) },
                                sas: channel.sas)
            guard let kept = await confirm(shown) else { throw QrPipeError("session-closed") }
            let permissions = kept.filter { shown.requested.contains($0) }
            guard !permissions.isEmpty else { throw CredentialSessionError("permission-denied") }
            try channel.confirmSas()

            // §34.4 step 4: D holds a fresh receipt for its effective head before it signs the change. Publication is
            // compare-and-set (§28.11): another hop that won meanwhile is `409 auth-state-conflict`, so D re-fetches the
            // head and signs the same intent again on it (a few times at most).
            guard let recordValue = req.message["record"] else { throw EnrolError("bad-encoding") }
            var change: JSONValue = .null
            var posted: (head: (version: Int64, stateHash: String)?, receipt: JSONValue?) = (nil, nil)
            for attempt in 1...3 {
                try await session.refresh(client: client, signer: signer, now: now)
                guard session.isFresh(now: now()) else { throw CredentialSessionError("auth-state-stale") }
                await persist(session.chain)
                change = try AuthStateHops.enrolChange(prev: session.state, signer: try await signer(), signerCredId: session.credId,
                                                       added: req.record, addedRecord: recordValue, permissions: permissions, now: now())
                _ = try AuthState.verifyHop(session.state, change, records: session.state.records, now: now())
                do {
                    posted = try await client.postHops(accountId: session.accountId, hops: [change])
                    break
                } catch let e as AuthStateClient.Refused where e.code == "auth-state-conflict" && attempt < 3 {
                    continue
                }
            }
            let rkeys = HeadReceiptStore.keys(from: (try? await client.receiptKeyCerts()) ?? [], now: now())
            try session.adopt(published: [change], head: posted.head, receipt: posted.receipt, now: now(), keys: rkeys)
            await persist(session.chain)
            let entry = session.state.body["credentials"]?.array?.first { $0["id"]?.string == req.credId }
            let granted = entry?["permissions"]?.array?.compactMap(\.string) ?? []
            let secrets = try await secretsFor(req.record.kind, granted)
            let result = try EnrolmentV3.result(hops: session.chain.entries, challenge: secret, approver: try await signer(), credId: req.credId,
                                                record: req.record, secrets: secrets, receipt: posted.receipt ?? .null,
                                                freshness: session.freshness(now: now()), channel: transcript)
            try await pipe.send(try channel.seal(result.object ?? [:], afterSas: true))
            channel.close()
            await pipe.close()
            return (req.credId, session.version, session.state.stateHash)
        } catch {
            ch?.close()
            await pipe.abort()
            throw error
        }
    }
}
