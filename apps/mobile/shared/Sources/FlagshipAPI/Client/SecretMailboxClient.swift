import Foundation

/// Client for the phone-as-unlock-endpoint RELAY mailbox on
/// flagshipserver.com (the Wave-2 endpoints in
/// `packages/control-plane/src/secretMailbox.ts`). `.com` is a blind
/// store-and-forward relay; this client is the phone's push-woken HTTPS
/// half.
///
/// The wire types here are PURE (no crypto) — the FlagshipCore
/// `SecretRequestCoordinator` builds the IRK-signed mailbox auth + the
/// sealed/signed reply (via the `Flagship` crypto layer) and hands the
/// finished bytes to this client. Field names match the Worker handlers'
/// JSON exactly (the iOS-Mock-matches-Worker-wire invariant).
public protocol SecretMailboxClient: Sendable {
    /// POST /api/secret-requests — phone, IRK mailbox-auth. Returns the
    /// account's un-answered pending requests, newest first.
    func fetchPendingRequests(auth: MailboxAuthEnvelope) async throws -> SecretRequestsResponse

    /// POST {boot}/api/boot/response — owner-IRK (the `bootAuth` header).
    /// Posts the sealed reply to the dedicated boot worker, where the box
    /// polls for it. Write-once.
    func postResponse(response: SecretResponseBody, bootAuth: String) async throws

    /// GET /api/server/:domain/sealed-luks-key — returns the LUKS key
    /// sealed FOR the phone (the phone unseals it with its delegated /
    /// BAK / IRK Ed25519 key). 404 → no sealed key on file. Stays on the
    /// identity plane (owner identity-state, set at install).
    func fetchSealedLuksKey(serverDomain: String, username: String) async throws -> SealedLuksKeyResponse

    /// GET /api/users/:u/pods — the directory. The phone resolves the
    /// box's STK INDEPENDENTLY of the mailbox echo from here, so a lying
    /// relay can't get the phone to seal for a box it controls. Identity
    /// plane (canonical id-cert source).
    func fetchPods(username: String) async throws -> PodsDirectoryResponse

    /// GET /api/users/:u/stream?cursor=<hex> — the unified live-update channel
    /// (the hanging GET). A SUPERSET of `/pods` (same `pods`/`pending`) plus an
    /// opaque `cursor`: pass the last cursor, the server returns immediately if
    /// anything meaningful changed (or you sent none / a stale one), else HOLDS
    /// up to ~25s and returns on the next change (or a timeout, same cursor).
    /// Unauthenticated, exactly like `/pods`. The single foreground canal that
    /// feeds AppState (collapsing the many per-screen pollers); the caller falls
    /// back to `fetchPods` if this errors / is unreachable.
    func fetchLiveSync(username: String, cursor: String?) async throws -> LiveSyncResponse

    /// PUT {boot}/api/boot/lease — deposit a box-sealed auto-unlock lease on
    /// the boot worker (owner-IRK via the `bootAuth` header). The `lease`
    /// body keeps its own IRK signature so the box re-verifies it. Enables
    /// "auto"-mode self-unlock; the worker stores ciphertext only (I1).
    func depositBoxSealedLease(lease: BoxSealedLeaseWire, signatureHex: String, bootAuth: String) async throws

    /// DELETE {boot}/api/boot/lease/:domain/:id — the kill switch (owner-IRK
    /// via `bootAuth`). Drops the lease so the box can no longer self-unlock
    /// — it falls back to phone-gated approval (downgrade, not brick).
    func revokeBoxSealedLease(request: LeaseRevokeWire, bootAuth: String) async throws

    /// POST /api/server/:domain/pairing-deposit — phone, IRK mailbox-auth.
    /// Create-time pairing: pre-register a sealed `add-paired-session` order on
    /// `.com` the moment the recipe is minted, so the booting box claims it on
    /// first boot and comes online ALREADY paired (no "Pair this server" tap).
    /// `.com` stores only the OPAQUE sealed blob — it never sees the token (I1).
    func depositPairing(serverDomain: String, body: PairingDepositBody) async throws

    /// POST /api/server/:domain/entitlement-deposit — phone, IRK mailbox-auth.
    /// Fold "authorize to serve" into the first-boot unlock: the phone deposits an
    /// owner-IRK-signed entitlement for the box's STK so it claims it on boot with
    /// no separate tap. `deposit.sealed` is the PUBLIC entitlement carrier (what
    /// the box presents at HELLO), not a secret. Reuses `PairingDepositBody`.
    func depositEntitlement(serverDomain: String, body: PairingDepositBody) async throws

    /// POST /api/server/:domain/decommission — phone, IRK mailbox-auth (the SAME
    /// `DeviceEndpointClaim` shape the self-delete / pairing / entitlement deposits
    /// use). Deposits an owner-IRK-signed `ServerDecommission` eviction order for
    /// the retiring box instance (docs/server-replacement-graceful-decommission.md
    /// §6). `.com` mailbox-auths the depositor as the domain's registered owner,
    /// re-verifies the order under that owner's IRK, and records the eviction so
    /// the box self-retires on its next outbound poll. Throws on non-2xx.
    func depositDecommission(serverDomain: String, body: DecommissionDepositBody) async throws

    /// POST /api/server/:domain/swk-deposit — phone, IRK mailbox-auth. Secret-free
    /// recipe: the recipe carries NO SWK; after the box registers, the phone seals
    /// the SWK to the box's REGISTERED identity and IRK-signs the wrapper, depositing
    /// the sealed carrier here for the box to claim on boot. Reuses `PairingDepositBody`.
    func depositSwk(serverDomain: String, body: PairingDepositBody) async throws

    /// POST /api/server/:domain/cgk-deposit — phone, IRK mailbox-auth. The EXACT
    /// twin of `depositSwk` for the Cloud Gossip Key (per-service leadership Phase
    /// 6): the recipe carries NO CGK; after the box registers, the phone seals the
    /// per-cloud CGK to the box's REGISTERED identity + IRK-signs the wrapper and
    /// deposits the sealed carrier here for the box to claim post-boot. `.com`
    /// holds ciphertext only. Reuses `PairingDepositBody`.
    func depositCgk(serverDomain: String, body: PairingDepositBody) async throws

    /// POST /api/accounts/:u/server-order — the owner's signed server order
    /// (docs/server-order.md). `.com` verifies it under the sensitive-order
    /// authority and keeps the newest; 409 when a newer one is already stored.
    func postServerOrder(username: String, body: SignedServerOrderWire) async throws

    /// The serving authority (docs/architecture-v2/serving-wiring.md section 1): the owner's
    /// dead-man setting per server (account read token), the admin-signed policy, a device's
    /// renewal-key delegation, and the leases admin devices sign when the app opens.
    func fetchServing(username: String) async throws -> AccountServingResponse
    func postServingPolicy(username: String, body: ServingPolicyPost) async throws
    func postRenewalDelegation(username: String, body: RenewalDelegationPost) async throws
    func postServingLeases(username: String, body: ServingLeasesPost) async throws -> ServingLeasesResult

    /// POST /api/server/:domain/update — phone, IRK mailbox-auth + ADMIN-authority
    /// order signature (docs/server-update-mechanism.md). Deposits the PUBLIC
    /// admin-signed `flagship/server-update/v1` order on `.com`'s update lane; the
    /// box claims it on its heartbeat, re-verifies it under the pinned admin
    /// master root AND separately confirms the target commit is maintainer-
    /// ENDORSED (the daemon's ReleaseGate) before applying — 2-of-2, so this
    /// deposit alone can never push code. Uses its own `UpdateDepositBody`
    /// (`{auth, authSignature, deposit, order, signature}`).
    func depositUpdate(serverDomain: String, body: UpdateDepositBody) async throws

    /// GET /api/releases?current=<commit>[&refresh=1] — no auth. `.com`'s copy
    /// of the endorsed-release list, in the box catalog's shape, for boxes too
    /// old to serve `/api/screens/updates` themselves. Only a listing: the box
    /// still verifies the endorsement before applying any order.
    func fetchReleaseCatalog(currentCommit: String, refresh: Bool) async throws -> ReleaseCatalogResponse

    /// GET {boot}/api/boot/suspension/:domain — the durable lock record
    /// (owner-IRK via `bootAuth`). SEC-LOCK-001.
    func readBootSuspension(serverDomain: String, bootAuth: String) async throws -> BootSuspensionStateWire

    /// PUT {boot}/api/boot/suspension — an owner-signed lock or resume (a new
    /// epoch). The result says whether the boot worker durably recorded it.
    func putBootSuspension(order: BootSuspensionOrderWire, signatureHex: String, bootAuth: String) async throws -> BootSuspensionPutResult

    /// DELETE {boot}/api/boot/lease/:domain — revoke EVERY lease for the
    /// server (owner-IRK). Used when a serving policy that locks the server is set.
    func revokeAllBoxSealedLeases(serverDomain: String, bootAuth: String) async throws

    /// PUT {boot}/api/boot/watch-key — owner header: a copy of one server's disk key sealed to a watch's
    /// boot-only key, attested by the account key (docs/watch-boot-approval-without-unlock.md, option (a)).
    func depositWatchBootKey(_ deposit: WatchBootDepositWire, bootAuth: String) async throws
    /// GET {boot}/api/boot/watch-key/:domain — delegate header: this watch's copy. 423 while the server is locked.
    func fetchWatchBootKey(serverDomain: String, bootAuth: String) async throws -> WatchBootDepositWire
    /// DELETE {boot}/api/boot/watch-key/:domain — owner header: every watch copy for the server goes.
    func revokeWatchBootKeys(serverDomain: String, bootAuth: String) async throws
    /// GET /api/users/:u/secret-requests — account read token, like `/pods`: the pending requests with the
    /// box's own signature, for a device without the IRK (a locked phone answering for its watch). Verify
    /// each under the STK this phone pinned, never the `stkPub` returned here.
    func fetchSignedSecretRequests(username: String) async throws -> [SignedSecretRequestWire]

    /// GET {com}/api/server/:domain/boot-key — the box's STK-signed boot-key
    /// binding (public), or nil when the box has none (404).
    func fetchBootKeyBinding(serverDomain: String) async throws -> BootKeyBindingWire?

    /// GET {com}/api/server/:domain/pq-key-binding — the box's STK→ML-DSA key binding
    /// (`flagship/pq-key-binding/v1`, role box-stk) as raw JSON, or nil when `.com` has none.
    /// Verified by the caller under the STK this device pinned (architecture v2).
    func fetchBoxPqKeyBinding(serverDomain: String) async throws -> Data?

    /// GET {com}/api/server/:domain/box-kem — the box's X-Wing receive key, vouched for by the STK's hybrid key
    /// (`flagship/box-kem-binding/v1`, pq-suites.md §23), as raw JSON, or nil when `.com` has none. Verified by
    /// the caller (`BoxKem.fetchVerified`) before anything is sealed to it.
    func fetchBoxKem(serverDomain: String) async throws -> Data?
}

public extension SecretMailboxClient {
    func fetchServing(username: String) async throws -> AccountServingResponse {
        throw ScreensClientError.notImplemented("serving")
    }
    func postServingPolicy(username: String, body: ServingPolicyPost) async throws {
        throw ScreensClientError.notImplemented("serving")
    }
    func postRenewalDelegation(username: String, body: RenewalDelegationPost) async throws {
        throw ScreensClientError.notImplemented("serving")
    }
    func postServingLeases(username: String, body: ServingLeasesPost) async throws -> ServingLeasesResult {
        throw ScreensClientError.notImplemented("serving")
    }
    func fetchBootKeyBinding(serverDomain: String) async throws -> BootKeyBindingWire? { nil }
    func fetchBoxPqKeyBinding(serverDomain: String) async throws -> Data? { nil }
    func fetchBoxKem(serverDomain: String) async throws -> Data? { nil }
    func fetchReleaseCatalog(currentCommit: String, refresh: Bool) async throws -> ReleaseCatalogResponse {
        throw ScreensClientError.notImplemented("release list")
    }
    func readBootSuspension(serverDomain: String, bootAuth: String) async throws -> BootSuspensionStateWire {
        throw ScreensClientError.notImplemented("boot suspension")
    }
    func putBootSuspension(order: BootSuspensionOrderWire, signatureHex: String, bootAuth: String) async throws -> BootSuspensionPutResult {
        throw ScreensClientError.notImplemented("boot suspension")
    }
    func revokeAllBoxSealedLeases(serverDomain: String, bootAuth: String) async throws {
        throw ScreensClientError.notImplemented("revoke all leases")
    }
    func depositWatchBootKey(_ deposit: WatchBootDepositWire, bootAuth: String) async throws {
        throw ScreensClientError.notImplemented("watch boot key")
    }
    func fetchWatchBootKey(serverDomain: String, bootAuth: String) async throws -> WatchBootDepositWire {
        throw ScreensClientError.notImplemented("watch boot key")
    }
    func revokeWatchBootKeys(serverDomain: String, bootAuth: String) async throws {
        throw ScreensClientError.notImplemented("watch boot key")
    }
    func fetchSignedSecretRequests(username: String) async throws -> [SignedSecretRequestWire] {
        throw ScreensClientError.notImplemented("signed secret requests")
    }
}

/// `PUT/GET /api/server/:host/boot-key` body (packages/protocol/src/bootKey.ts).
public struct BootKeyBindingWire: Codable, Equatable, Sendable {
    public struct Binding: Codable, Equatable, Sendable {
        public let serverDomain: String
        public let bootPubHex: String
        public let issuedAt: Int64
        public init(serverDomain: String, bootPubHex: String, issuedAt: Int64) {
            self.serverDomain = serverDomain; self.bootPubHex = bootPubHex; self.issuedAt = issuedAt
        }
    }
    public let binding: Binding
    public let signature: String
    /// The STK's hybrid signature over `flagship/boot-key-binding/v2|…` (architecture v2), when
    /// the box has an ML-DSA key; required once this device pinned that key.
    public let hybridSignature: String?
    /// Boot unlock v2 (pq-suites.md §19): the `pq` material as raw JSON, verified by the caller
    /// under the STK's pinned hybrid binding (`BootUnlockV2.verifyMaterial`).
    public var pqJSON: String? = nil
    public init(binding: Binding, signature: String, hybridSignature: String? = nil, pqJSON: String? = nil) {
        self.binding = binding; self.signature = signature; self.hybridSignature = hybridSignature; self.pqJSON = pqJSON
    }
    private enum CodingKeys: String, CodingKey { case binding, signature, hybridSignature, pq }
    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        binding = try c.decode(Binding.self, forKey: .binding)
        signature = try c.decode(String.self, forKey: .signature)
        hybridSignature = try c.decodeIfPresent(String.self, forKey: .hybridSignature)
        pqJSON = rawJSON(try c.decodeIfPresent(AnyCodable.self, forKey: .pq))
    }
    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(binding, forKey: .binding)
        try c.encode(signature, forKey: .signature)
        try c.encodeIfPresent(hybridSignature, forKey: .hybridSignature)
        if let any = anyJSON(pqJSON) { try c.encode(any, forKey: .pq) }
    }
}

/// A free-form JSON member kept as text (Sendable), for the PQ fields the caller verifies itself.
func rawJSON(_ any: AnyCodable?) -> String? {
    guard let any, !(any.value is NSNull), let d = try? JSONEncoder().encode(any) else { return nil }
    return String(data: d, encoding: .utf8)
}

func anyJSON(_ text: String?) -> AnyCodable? {
    guard let text, let d = text.data(using: .utf8) else { return nil }
    return try? JSONDecoder().decode(AnyCodable.self, from: d)
}

/// The boot worker's lock record for a server (`GET /api/boot/suspension/:domain`).
public struct SignedSecretRequestWire: Codable, Equatable, Sendable {
    public let serverDomain: String
    public let requestNonceHex: String
    public let stkPub: String
    public let purpose: String
    public let issuedAt: Int64
    public let requestSignature: String
    public let expiresAt: Int64

    public init(serverDomain: String, requestNonceHex: String, stkPub: String, purpose: String, issuedAt: Int64,
                requestSignature: String, expiresAt: Int64) {
        self.serverDomain = serverDomain
        self.requestNonceHex = requestNonceHex
        self.stkPub = stkPub
        self.purpose = purpose
        self.issuedAt = issuedAt
        self.requestSignature = requestSignature
        self.expiresAt = expiresAt
    }
}

/// One watch's copy of a server's disk key, as the boot worker stores it (`flagship/watch-boot-delegate/v1`).
public struct WatchBootDepositWire: Codable, Equatable, Sendable {
    public let serverDomain: String
    public let delegatePubHex: String
    public let decryptPubHex: String
    public let keySha256Hex: String
    public let issuedAt: Int64
    public let expiresAt: Int64
    public let sealedKeyHex: String
    public let signatureHex: String

    public init(serverDomain: String, delegatePubHex: String, decryptPubHex: String, keySha256Hex: String,
                issuedAt: Int64, expiresAt: Int64, sealedKeyHex: String, signatureHex: String) {
        self.serverDomain = serverDomain
        self.delegatePubHex = delegatePubHex
        self.decryptPubHex = decryptPubHex
        self.keySha256Hex = keySha256Hex
        self.issuedAt = issuedAt
        self.expiresAt = expiresAt
        self.sealedKeyHex = sealedKeyHex
        self.signatureHex = signatureHex
    }
}

public struct BootSuspensionStateWire: Codable, Equatable, Sendable {
    public let serverDomain: String
    public let suspended: Bool
    public let epoch: Int64
    public let seq: Int64
    public let reason: String?
    public let signer: String?
    public let orderIssuedAt: Int64?
    public let updatedAt: Int64?
    public let signature: String?
    public init(serverDomain: String, suspended: Bool, epoch: Int64, seq: Int64, reason: String? = nil,
                signer: String? = nil, orderIssuedAt: Int64? = nil, updatedAt: Int64? = nil, signature: String? = nil) {
        self.serverDomain = serverDomain; self.suspended = suspended; self.epoch = epoch; self.seq = seq
        self.reason = reason; self.signer = signer; self.orderIssuedAt = orderIssuedAt
        self.updatedAt = updatedAt; self.signature = signature
    }
}

/// The `order` object of a suspension PUT. Field names match the worker.
public struct BootSuspensionOrderWire: Codable, Equatable, Sendable {
    public let serverDomain: String
    public let epoch: Int64
    public let seq: Int64
    public let action: String
    public let reason: String
    public let signer: String
    public let issuedAt: Int64
    public init(serverDomain: String, epoch: Int64, seq: Int64, action: String, reason: String, signer: String, issuedAt: Int64) {
        self.serverDomain = serverDomain; self.epoch = epoch; self.seq = seq; self.action = action
        self.reason = reason; self.signer = signer; self.issuedAt = issuedAt
    }
}

/// What a suspension PUT came to. `durable` is true only when the worker says
/// it wrote the record; any other answer must be shown as "not locked".
public struct BootSuspensionPutResult: Equatable, Sendable {
    public let durable: Bool
    public let leasesRevoked: Int
    public let state: BootSuspensionStateWire?
    /// The worker's refusal code (e.g. `stale-epoch`) or `not-durable`.
    public let refusal: String?
    public let status: Int
    public init(durable: Bool, leasesRevoked: Int = 0, state: BootSuspensionStateWire? = nil, refusal: String? = nil, status: Int = 200) {
        self.durable = durable; self.leasesRevoked = leasesRevoked; self.state = state
        self.refusal = refusal; self.status = status
    }
}

/// The server-update deposit body. `auth`/`authSignature` are the SAME IRK
/// mailbox-auth shape as the other phone-mailbox calls; `deposit` addresses the
/// order to a box domain; `order` is the `ServerUpdateOrder` field set and
/// `signature` is the ADMIN-authority signature over its canonical bytes (admin
/// master root when pinned, owner IRK legacy). Field names match the Worker
/// handler (`handlePostUpdateDeposit`) exactly: `{ auth, authSignature,
/// deposit:{serverDomain,requestNonceHex}, order:{serverDomain,targetCommit,
/// fromCommit,nonce,issuedAt}, signature }`.
public struct UpdateDepositBody: Encodable, Equatable, Sendable {
    public struct Deposit: Encodable, Equatable, Sendable {
        public let serverDomain: String
        public let requestNonceHex: String   // hex (32 bytes)
        public init(serverDomain: String, requestNonceHex: String) {
            self.serverDomain = serverDomain; self.requestNonceHex = requestNonceHex
        }
    }
    public struct Order: Encodable, Equatable, Sendable {
        public let serverDomain: String
        public let targetCommit: String
        public let fromCommit: String
        public let nonce: String
        public let issuedAt: Int64
        public init(serverDomain: String, targetCommit: String, fromCommit: String, nonce: String, issuedAt: Int64) {
            self.serverDomain = serverDomain; self.targetCommit = targetCommit
            self.fromCommit = fromCommit; self.nonce = nonce; self.issuedAt = issuedAt
        }
    }
    public let auth: MailboxAuthEnvelope.Auth
    public let authSignature: String
    public let deposit: Deposit
    public let order: Order
    public let signature: String   // hex (64 bytes) — admin authority over the order canonical bytes
    /// Architecture v2: the same authority's hybrid signature, required by a strict server.
    public var pqSignature: PqSignatureWire?
    public init(
        auth: MailboxAuthEnvelope.Auth, authSignature: String,
        deposit: Deposit, order: Order, signature: String, pqSignature: PqSignatureWire? = nil
    ) {
        self.auth = auth; self.authSignature = authSignature
        self.deposit = deposit; self.order = order; self.signature = signature; self.pqSignature = pqSignature
    }
}

/// A hybrid signature beside an order's classical one (`{suite, signature}`, lowercase hex).
public struct PqSignatureWire: Codable, Equatable, Sendable {
    public let suite: String
    public let signature: String
    public init(suite: String, signature: String) { self.suite = suite; self.signature = signature }
}

/// The owner's signed server order as it travels (docs/server-order.md):
/// `{order:{user,stks,issuedAt,nonce}, signature}`. `/pods` returns the newest
/// one `.com` holds as `serverOrder`.
public struct SignedServerOrderWire: Codable, Equatable, Sendable {
    public struct Order: Codable, Equatable, Sendable {
        public let user: String
        public let stks: [String]
        public let issuedAt: Int64
        public let nonce: String
        /// Architecture v2: each server's pinned PQ key id (`-` for none); signed with the order.
        public let pqKeyIds: [String]?
        public init(user: String, stks: [String], issuedAt: Int64, nonce: String, pqKeyIds: [String]? = nil) {
            self.user = user; self.stks = stks; self.issuedAt = issuedAt; self.nonce = nonce; self.pqKeyIds = pqKeyIds
        }
    }
    public let order: Order
    public let signature: String
    /// Architecture v2: the admin root's hybrid signature, required by a strict server.
    public var pqSignature: PqSignatureWire?
    public init(order: Order, signature: String, pqSignature: PqSignatureWire? = nil) {
        self.order = order; self.signature = signature; self.pqSignature = pqSignature
    }
}

/// What a box answers when handed a server order
/// (`POST /api/screens/server-order`): the `issuedAt` of the order it now
/// ranks by. At or past the one sent, it acknowledges it.
public struct ServerOrderAck: Codable, Equatable, Sendable {
    public let heldIssuedAt: Int64
    public init(heldIssuedAt: Int64) { self.heldIssuedAt = heldIssuedAt }
}

/// The decommission deposit body. `auth`/`authSignature` are the SAME IRK
/// mailbox-auth shape as the other phone-mailbox calls; `order` is the
/// `ServerDecommission` field set and `signature` is the owner-IRK signature
/// over its canonical bytes. Field names match the Worker handler
/// (`handlePostDecommission`) exactly: `{ auth, authSignature, order, signature }`.
public struct DecommissionDepositBody: Encodable, Equatable, Sendable {
    public struct Order: Encodable, Equatable, Sendable {
        public let podCanonical: String
        public let retiredStkPubHex: String
        public let finalBackup: Bool
        public let diskDisposition: String
        public let backupEpoch: Int64
        public let nonce: String
        public let issuedAt: Int64
        public init(
            podCanonical: String, retiredStkPubHex: String, finalBackup: Bool,
            diskDisposition: String, backupEpoch: Int64, nonce: String, issuedAt: Int64
        ) {
            self.podCanonical = podCanonical; self.retiredStkPubHex = retiredStkPubHex
            self.finalBackup = finalBackup; self.diskDisposition = diskDisposition
            self.backupEpoch = backupEpoch; self.nonce = nonce; self.issuedAt = issuedAt
        }
    }
    public let auth: MailboxAuthEnvelope.Auth
    public let authSignature: String
    public let order: Order
    public let signature: String
    /// The order's hybrid half while a server is strict (pq-suites.md §21.1); `.com` relays it opaque.
    public var pqSignature: PqSignatureWire? = nil
    public init(auth: MailboxAuthEnvelope.Auth, authSignature: String, order: Order, signature: String) {
        self.auth = auth; self.authSignature = authSignature
        self.order = order; self.signature = signature
    }
}

/// The create-time pairing deposit body. `auth`/`authSignature` are the SAME
/// IRK mailbox-auth shape as the other phone-mailbox calls; `deposit` carries
/// the sealed `{request,signature}` blob (sealed FOR the recipe pairing key the
/// phone embedded). Field names match the Worker handler
/// (`handlePostPairingDeposit`) exactly.
public struct PairingDepositBody: Encodable, Equatable, Sendable {
    public struct Deposit: Encodable, Equatable, Sendable {
        public let serverDomain: String
        public let requestNonceHex: String   // hex (32 bytes)
        public let stkPub: String            // hex (32 bytes) — the pairing key pub (seal recipient)
        public let sealed: String            // hex — sealed `{request,signature}` JSON
        public let issuedAt: Int64
        public init(serverDomain: String, requestNonceHex: String, stkPub: String, sealed: String, issuedAt: Int64) {
            self.serverDomain = serverDomain; self.requestNonceHex = requestNonceHex
            self.stkPub = stkPub; self.sealed = sealed; self.issuedAt = issuedAt
        }
    }
    public let auth: MailboxAuthEnvelope.Auth
    public let authSignature: String
    public let deposit: Deposit
    public init(auth: MailboxAuthEnvelope.Auth, authSignature: String, deposit: Deposit) {
        self.auth = auth; self.authSignature = authSignature; self.deposit = deposit
    }
}

// MARK: - Wire types

/// The IRK-signed `DeviceEndpointClaim` mailbox-auth credential + its
/// signature. Mirrors the Worker's `{ auth, authSignature }` body.
public struct MailboxAuthEnvelope: Codable, Equatable, Sendable {
    public struct Auth: Codable, Equatable, Sendable {
        public let username: String
        public let endpointLabel: String
        public let phoneIrkPub: String   // hex (32 bytes) — the account IRK
        public let issuedAt: Int64
        public let expiresAt: Int64
        public let nonce: String         // hex (32 bytes, 64 hex chars)
        public init(
            username: String, endpointLabel: String, phoneIrkPub: String,
            issuedAt: Int64, expiresAt: Int64, nonce: String
        ) {
            self.username = username; self.endpointLabel = endpointLabel
            self.phoneIrkPub = phoneIrkPub; self.issuedAt = issuedAt
            self.expiresAt = expiresAt; self.nonce = nonce
        }
    }
    public let auth: Auth
    public let authSignature: String     // hex (64 bytes) — Ed25519 by the IRK
    public init(auth: Auth, authSignature: String) {
        self.auth = auth; self.authSignature = authSignature
    }
}

/// One pending request as the mailbox returns it. `deviceInfo` is the
/// box's UNSIGNED display hint (ip/region/os) for the "is this my box?"
/// confirm — NOT the boundary. `stkPub` here is the mailbox's ECHO; the
/// phone re-resolves the STK from the directory before trusting it.
public struct PendingSecretRequest: Codable, Equatable, Sendable, Identifiable {
    public let serverDomain: String
    public let requestNonceHex: String
    public let stkPub: String            // hex echo (re-verified vs directory)
    public let purpose: String           // "unlock-key" | "entitlement"
    public let issuedAt: Int64
    public let requestSignature: String  // hex (64 bytes) — STK signature
    public let deviceInfo: DeviceInfoHint?
    public let postedAt: Int64
    public let expiresAt: Int64
    /// Boot unlock v2: the request's `pq` extension (reply key + the boot key's hybrid
    /// signature) as raw JSON; the phone verifies it (`BootUnlockV2.verifyRequest`).
    public var pqJSON: String? = nil

    /// Stable id for SwiftUI lists — (domain, nonce) is unique per request.
    public var id: String { "\(serverDomain)#\(requestNonceHex)" }

    public init(
        serverDomain: String, requestNonceHex: String, stkPub: String,
        purpose: String, issuedAt: Int64, requestSignature: String,
        deviceInfo: DeviceInfoHint?, postedAt: Int64, expiresAt: Int64, pqJSON: String? = nil
    ) {
        self.serverDomain = serverDomain; self.requestNonceHex = requestNonceHex
        self.stkPub = stkPub; self.purpose = purpose; self.issuedAt = issuedAt
        self.requestSignature = requestSignature; self.deviceInfo = deviceInfo
        self.postedAt = postedAt; self.expiresAt = expiresAt; self.pqJSON = pqJSON
    }

    private enum CodingKeys: String, CodingKey {
        case serverDomain, requestNonceHex, stkPub, purpose, issuedAt, requestSignature, deviceInfo, postedAt, expiresAt, pq
    }
    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        serverDomain = try c.decode(String.self, forKey: .serverDomain)
        requestNonceHex = try c.decode(String.self, forKey: .requestNonceHex)
        stkPub = try c.decode(String.self, forKey: .stkPub)
        purpose = try c.decode(String.self, forKey: .purpose)
        issuedAt = try c.decode(Int64.self, forKey: .issuedAt)
        requestSignature = try c.decode(String.self, forKey: .requestSignature)
        deviceInfo = try c.decodeIfPresent(DeviceInfoHint.self, forKey: .deviceInfo)
        postedAt = try c.decode(Int64.self, forKey: .postedAt)
        expiresAt = try c.decode(Int64.self, forKey: .expiresAt)
        pqJSON = rawJSON(try c.decodeIfPresent(AnyCodable.self, forKey: .pq))
    }
    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(serverDomain, forKey: .serverDomain)
        try c.encode(requestNonceHex, forKey: .requestNonceHex)
        try c.encode(stkPub, forKey: .stkPub)
        try c.encode(purpose, forKey: .purpose)
        try c.encode(issuedAt, forKey: .issuedAt)
        try c.encode(requestSignature, forKey: .requestSignature)
        try c.encodeIfPresent(deviceInfo, forKey: .deviceInfo)
        try c.encode(postedAt, forKey: .postedAt)
        try c.encode(expiresAt, forKey: .expiresAt)
        if let any = anyJSON(pqJSON) { try c.encode(any, forKey: .pq) }
    }
}

/// The box's self-reported device-info display hint (the builder / boot
/// stage posts it alongside the SecretRequest). All fields optional — a
/// missing field renders as "—" in the confirm sheet.
public struct DeviceInfoHint: Codable, Equatable, Sendable {
    public let ip: String?
    public let region: String?
    public let os: String?
    public let hostname: String?
    /// First contact (docs/first-contact.md): HMAC-SHA256 under the recipe's one-time secret, proving the
    /// key this request names is the one built from that recipe. Only the device that made the recipe can
    /// check it; `.com` passes it through unread.
    public let enrollmentProof: String?
    /// "unavailable" when the box's boot unlock could not use its private relay and asked directly
    /// (docs/outbound-proxy.md "Disk unlock at boot"); the approval card says so.
    public let privateRelay: String?
    public init(ip: String? = nil, region: String? = nil, os: String? = nil, hostname: String? = nil, enrollmentProof: String? = nil, privateRelay: String? = nil) {
        self.ip = ip; self.region = region; self.os = os; self.hostname = hostname
        self.enrollmentProof = enrollmentProof
        self.privateRelay = privateRelay
    }
}

public struct SecretRequestsResponse: Codable, Equatable, Sendable {
    public let username: String
    public let requests: [PendingSecretRequest]
    public init(username: String, requests: [PendingSecretRequest]) {
        self.username = username; self.requests = requests
    }
}

/// The phone's reply body. `sealed` is the hex of either the
/// SealedSecretResponse's sealed bytes (unlock-key) or the hex-encoded
/// EntitlementBundle JSON carrier (entitlement).
public struct SecretResponseBody: Codable, Equatable, Sendable {
    public let serverDomain: String
    public let requestNonceHex: String
    public let purpose: String
    public let sealed: String   // hex
    public let issuedAt: Int64
    public init(serverDomain: String, requestNonceHex: String, purpose: String, sealed: String, issuedAt: Int64) {
        self.serverDomain = serverDomain; self.requestNonceHex = requestNonceHex
        self.purpose = purpose; self.sealed = sealed; self.issuedAt = issuedAt
    }
}

public struct SealedLuksKeyResponse: Codable, Equatable, Sendable {
    public let serverDomain: String
    public let sealedKey: String   // hex — sealed FOR the phone
    public let sealedAt: Int64
    public init(serverDomain: String, sealedKey: String, sealedAt: Int64) {
        self.serverDomain = serverDomain; self.sealedKey = sealedKey; self.sealedAt = sealedAt
    }
}

/// The box's STK-signed daemon-status report, relayed VERBATIM by `/pods`
/// (cert-model A′ phase 4 — cert-fingerprint pinning). `.com` stores the
/// exact signed tuple + signature the daemon POSTed and never re-derives it,
/// so a phone that derived the box STK locally re-verifies the leaf-cert
/// fingerprint end-to-end: a rogue `.com` can DROP this block but cannot
/// FORGE one. Field set + canonical bytes mirror
/// `packages/protocol/src/daemonStatus.ts` (pinned cross-platform vector in
/// its test file); verification lives in `FlagshipCore.DaemonStatus`.
public struct DaemonStatusReport: Codable, Equatable, Sendable {
    public let serverDomain: String
    /// Leaf-cert SHA-256 fingerprint: lowercase hex, no colons. Nil when the
    /// box has no cert yet (liveness-only report).
    public let certSha256: String?
    public let certValidUntil: Int64?
    public let certIssuer: String?
    public let appsServed: [String]
    public let nonce: String
    public let issuedAt: Int64

    public init(
        serverDomain: String,
        certSha256: String?,
        certValidUntil: Int64?,
        certIssuer: String?,
        appsServed: [String],
        nonce: String,
        issuedAt: Int64
    ) {
        self.serverDomain = serverDomain
        self.certSha256 = certSha256
        self.certValidUntil = certValidUntil
        self.certIssuer = certIssuer
        self.appsServed = appsServed
        self.nonce = nonce
        self.issuedAt = issuedAt
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.serverDomain = try c.decode(String.self, forKey: .serverDomain)
        self.certSha256 = try c.decodeIfPresent(String.self, forKey: .certSha256)
        self.certValidUntil = try c.decodeIfPresent(Int64.self, forKey: .certValidUntil)
        self.certIssuer = try c.decodeIfPresent(String.self, forKey: .certIssuer)
        self.appsServed = try c.decodeIfPresent([String].self, forKey: .appsServed) ?? []
        self.nonce = try c.decode(String.self, forKey: .nonce)
        self.issuedAt = try c.decode(Int64.self, forKey: .issuedAt)
    }

    private enum CodingKeys: String, CodingKey {
        case serverDomain, certSha256, certValidUntil, certIssuer, appsServed, nonce, issuedAt
    }
}

/// `signedStatus` on a `/pods` pod: the verbatim report + its Ed25519
/// signature (hex) under the box STK.
public struct SignedDaemonStatus: Codable, Equatable, Sendable {
    public let report: DaemonStatusReport
    public let signatureHex: String
    public init(report: DaemonStatusReport, signatureHex: String) {
        self.report = report
        self.signatureHex = signatureHex
    }
}

/// One un-answered box→owner approval request, from the cheap UNAUTHENTICATED
/// `/pods` digest that drives the Box Request Inbox (docs/box-request-inbox.md).
/// This is the detection tier only: `type` is the secret-request purpose; the
/// full signed request is fetched over the authenticated mailbox path when the
/// owner taps to satisfy it. Mirrors control-plane `PendingRequestSummary`.
public struct PendingRequestSummaryWire: Codable, Equatable, Sendable {
    /// requestNonceHex — the box's reply is keyed by (serverDomain, this).
    public let id: String
    /// Secret-request purpose: "unlock-key" | "entitlement" | …future types.
    public let type: String
    /// issuedAt from the signed SecretRequest (ms).
    public let issuedAt: Int64
    /// Row TTL (ms).
    public let expiresAt: Int64
    public init(id: String, type: String, issuedAt: Int64, expiresAt: Int64) {
        self.id = id; self.type = type
        self.issuedAt = issuedAt; self.expiresAt = expiresAt
    }
}

/// A directory entry from GET /api/users/:u/pods. `identityPubKey` is the
/// box's registered STK — the trust anchor the phone re-verifies against.
public struct PodDirectoryEntry: Codable, Equatable, Sendable {
    public let serverDomain: String
    public let identityPubKey: String   // hex (32 bytes) — the STK
    public let revokedAt: Int64?
    /// Why it was revoked (`lost` / `stolen` / `decommissioned` for an owner
    /// revoke the owner can undo; anything else means the box is gone). nil
    /// on a live box and on a Worker that predates the field.
    public let revocationReason: String?
    /// Wall-clock ms of the box's last daemon-status check-in, or nil if the
    /// daemon has NEVER reported. A registered server with `lastReported ==
    /// nil` AND no cert is a "registered but never came online" box — the
    /// install reserved the name + registered the STK, but the daemon never
    /// reached the cloud. The phone derives `cameOnline` from this client-side
    /// (no backend change needed; the field was already in the /pods response).
    public let lastReported: Int64?
    /// Wall-clock ms the box's registration was admitted (`registeredAt` in the
    /// `/pods` wire response, already present). Threaded onto the client model
    /// so the phone can compute a "coming online" grace window for a box that
    /// registered recently but hasn't checked in yet — distinct from a box
    /// registered long ago that genuinely never came online. nil ⇒ a pre-field
    /// Worker response (defaults to 0 downstream, i.e. no grace).
    public let registeredAt: Int64?
    /// True iff the directory carries a `currentCert` block for this box (the
    /// daemon reported a real cert). Decoded as a presence flag — the cert
    /// detail itself isn't needed to tell a dead box from a live one.
    public let hasCert: Bool
    /// A′ pinning — the STK-signed daemon-status report relayed verbatim,
    /// or nil when the daemon never reported (or `.com` dropped it).
    /// Consumed by `FlagshipCore.CertPinRegistry`; decoded LENIENTLY so a
    /// garbled relay yields nil (⇒ no pin) instead of failing the whole
    /// pods-list decode.
    public let signedStatus: SignedDaemonStatus?
    /// PER-BOX relay-trust verdict — the box's separately STK-signed
    /// `flagship/box-trust-status/v1` envelope, relayed VERBATIM. The phone
    /// re-verifies it under `identityPubKey` (the STK) and aggregates the
    /// untrusted ones BY `failingCertHash` across all pods into the red trust
    /// sliver (`FlagshipCore.RelayTrustAggregator`). nil when the box reports no
    /// trust status (old daemon / never evaluated). Decoded LENIENTLY so a
    /// garbled relay yields nil rather than failing the whole pods-list decode.
    public let trustStatus: SignedBoxTrustStatus?
    /// The typed Box Request Inbox digest for this pod (docs/box-request-inbox.md)
    /// — the list of approvals this box is currently asking its owner for
    /// (`unlock-key`, `entitlement`, …future types). The unified client inbox is
    /// the flatMap of this across pods; it replaced the old compat
    /// `awaitingUnlock` / `awaitingEntitlement` booleans (dropped from /pods
    /// once every surface read this). Lenient: absent ⇒ empty.
    public let pendingRequests: [PendingRequestSummaryWire]
    /// HONEST LIVENESS (multi-pod Fix A) — `.com`'s server-authoritative
    /// reachability for this box (`liveness: "live"|"unreachable"|"never"`),
    /// computed from the daemon-status heartbeat against a freshness window.
    /// nil ⇒ a pre-field Worker response that didn't carry it. Decoded as a raw
    /// string (forward-compatible: an unknown future value yields nil rather
    /// than failing the whole pods-list decode).
    public let liveness: String?
    /// Wall-clock ms since the box's last heartbeat (`lastSeenMsAgo`), or nil
    /// when it never checked in / a pre-field Worker.
    public let lastSeenMsAgo: Int64?
    /// Per-service leadership (Phase 6) — the service slugs this box currently
    /// LEADS, relayed verbatim from `/pods` (`leadsServices`). Additive; absent ⇒
    /// empty (a pre-field Worker, or the box leads nothing). Decoded LENIENTLY so
    /// a garbled value yields [] rather than failing the whole pods-list decode.
    public let leadsServices: [String]
    /// The box's latest signed health report, as `.com` relays it (see
    /// `BoxHealth`). nil on a box that hasn't updated to the reporter, and on
    /// a garbled relay, so it never fails the pods-list decode.
    public let health: BoxHealth?
    /// `issuedAt` of the server order the box last reported ranking by (its
    /// acknowledgement, docs/server-order.md). nil when it never reported one.
    public let orderIssuedAt: Int64?
    /// The box was created to restore a backup and is waiting for it (or
    /// restoring it): Home says so. Advisory, from the box's heartbeat; nil
    /// once the backup is in (docs/server-backup-and-clone.md).
    public let awaitingBackup: AwaitingBackupWire?
    /// The box runs a release this `.com` no longer fully serves (a 0.2 box
    /// under 0.3): Home and its page tell the owner to update it. nil when it
    /// needs none (and for demo accounts, which Flagship updates itself).
    public let updateRequired: UpdateRequiredWire?
    /// The box's outbound proxy isn't working (`failing`, the box may be
    /// offline) or the box connects around it (`fallback`), from its
    /// heartbeat or the lane: shown even when the box can't be reached.
    public let proxyAlert: ProxyAlertWire?
    public init(
        serverDomain: String,
        identityPubKey: String,
        revokedAt: Int64? = nil,
        revocationReason: String? = nil,
        lastReported: Int64? = nil,
        registeredAt: Int64? = nil,
        hasCert: Bool = false,
        signedStatus: SignedDaemonStatus? = nil,
        trustStatus: SignedBoxTrustStatus? = nil,
        pendingRequests: [PendingRequestSummaryWire] = [],
        liveness: String? = nil,
        lastSeenMsAgo: Int64? = nil,
        leadsServices: [String] = [],
        health: BoxHealth? = nil,
        orderIssuedAt: Int64? = nil,
        awaitingBackup: AwaitingBackupWire? = nil,
        updateRequired: UpdateRequiredWire? = nil,
        proxyAlert: ProxyAlertWire? = nil
    ) {
        self.serverDomain = serverDomain; self.identityPubKey = identityPubKey
        self.revokedAt = revokedAt; self.lastReported = lastReported
        self.revocationReason = revocationReason
        self.registeredAt = registeredAt; self.hasCert = hasCert
        self.signedStatus = signedStatus
        self.trustStatus = trustStatus
        self.pendingRequests = pendingRequests
        self.liveness = liveness
        self.lastSeenMsAgo = lastSeenMsAgo
        self.leadsServices = leadsServices
        self.health = health
        self.orderIssuedAt = orderIssuedAt
        self.awaitingBackup = awaitingBackup
        self.updateRequired = updateRequired
        self.proxyAlert = proxyAlert
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.serverDomain = try c.decode(String.self, forKey: .serverDomain)
        self.identityPubKey = try c.decode(String.self, forKey: .identityPubKey)
        self.revokedAt = try c.decodeIfPresent(Int64.self, forKey: .revokedAt)
        self.revocationReason = (try? c.decodeIfPresent(String.self, forKey: .revocationReason)) ?? nil
        self.lastReported = try c.decodeIfPresent(Int64.self, forKey: .lastReported)
        self.registeredAt = try c.decodeIfPresent(Int64.self, forKey: .registeredAt)
        self.liveness = try c.decodeIfPresent(String.self, forKey: .liveness)
        self.lastSeenMsAgo = try c.decodeIfPresent(Int64.self, forKey: .lastSeenMsAgo)
        self.leadsServices = (try? c.decodeIfPresent([String].self, forKey: .leadsServices)) ?? []
        self.pendingRequests = (try? c.decodeIfPresent([PendingRequestSummaryWire].self, forKey: .pendingRequests)) ?? []
        // `currentCert` is an object-or-null on the wire; decode it as a
        // presence flag (we only need "is there a cert" here).
        let cert = (try? c.decodeIfPresent(CurrentCert.self, forKey: .currentCert)) ?? nil
        self.hasCert = cert != nil
        self.signedStatus = (try? c.decodeIfPresent(SignedDaemonStatus.self, forKey: .signedStatus)) ?? nil
        self.trustStatus = (try? c.decodeIfPresent(SignedBoxTrustStatus.self, forKey: .trustStatus)) ?? nil
        self.health = (try? c.decodeIfPresent(BoxHealth.self, forKey: .health)) ?? nil
        self.orderIssuedAt = (try? c.decodeIfPresent(Int64.self, forKey: .orderIssuedAt)) ?? nil
        self.awaitingBackup = (try? c.decodeIfPresent(AwaitingBackupWire.self, forKey: .awaitingBackup)) ?? nil
        self.updateRequired = (try? c.decodeIfPresent(UpdateRequiredWire.self, forKey: .updateRequired)) ?? nil
        self.proxyAlert = ((try? c.decodeIfPresent(ProxyAlertWire.self, forKey: .proxyAlert)) ?? nil).flatMap { $0.isKnown ? $0 : nil }
    }

    /// Encode mirrors the wire shape (the presence flag round-trips through a
    /// minimal `currentCert` object). The type is decode-only in practice, but
    /// a custom `init(from:)` suppresses Encodable synthesis, so we provide it.
    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(serverDomain, forKey: .serverDomain)
        try c.encode(identityPubKey, forKey: .identityPubKey)
        try c.encodeIfPresent(revokedAt, forKey: .revokedAt)
        try c.encodeIfPresent(revocationReason, forKey: .revocationReason)
        try c.encodeIfPresent(lastReported, forKey: .lastReported)
        try c.encodeIfPresent(registeredAt, forKey: .registeredAt)
        if hasCert { try c.encode(CurrentCert(sha256: nil), forKey: .currentCert) }
        try c.encodeIfPresent(signedStatus, forKey: .signedStatus)
        try c.encodeIfPresent(trustStatus, forKey: .trustStatus)
        try c.encodeIfPresent(liveness, forKey: .liveness)
        try c.encodeIfPresent(lastSeenMsAgo, forKey: .lastSeenMsAgo)
        if !leadsServices.isEmpty { try c.encode(leadsServices, forKey: .leadsServices) }
        if !pendingRequests.isEmpty { try c.encode(pendingRequests, forKey: .pendingRequests) }
        try c.encodeIfPresent(health, forKey: .health)
        try c.encodeIfPresent(orderIssuedAt, forKey: .orderIssuedAt)
        try c.encodeIfPresent(awaitingBackup, forKey: .awaitingBackup)
        try c.encodeIfPresent(updateRequired, forKey: .updateRequired)
        try c.encodeIfPresent(proxyAlert, forKey: .proxyAlert)
    }

    /// `cameOnline` derivation, shared by the reconciler. A box that has
    /// reported daemon status OR holds a cert has come online at least once.
    public var cameOnline: Bool { lastReported != nil || hasCert }

    /// Revocation reasons the owner can undo. A server revoked for one of these
    /// stays in the list as "Revoked"; any other reason (or none) means it was
    /// deleted, transferred or retired, and it stays hidden.
    public static let restorableRevocationReasons: Set<String> = ["lost", "stolen", "decommissioned"]

    /// True for an owner revoke (lost / stolen / decommissioned) the list shows.
    public var isRestorableRevoke: Bool {
        revokedAt != nil && Self.restorableRevocationReasons.contains(revocationReason ?? "")
    }

    private struct CurrentCert: Codable, Equatable { let sha256: String? }
    private enum CodingKeys: String, CodingKey {
        case serverDomain, identityPubKey, revokedAt, revocationReason, lastReported, registeredAt, currentCert, signedStatus, trustStatus, pendingRequests, liveness, lastSeenMsAgo, leadsServices, health, orderIssuedAt, awaitingBackup, updateRequired, proxyAlert
    }
}

/// `/pods` `updateRequired`: the box runs a release from before the one `.com`
/// needs (control-plane boxUpdateRequired.ts), so its certificate can't renew.
public struct UpdateRequiredWire: Codable, Equatable, Sendable {
    /// `box-too-old`
    public let reason: String
    /// When its current certificate runs out (ms), or nil when `.com` doesn't know.
    public let certificateExpiresAt: Int64?
    public init(reason: String = "box-too-old", certificateExpiresAt: Int64? = nil) {
        self.reason = reason
        self.certificateExpiresAt = certificateExpiresAt
    }
}

/// `/pods` `proxyAlert`: the server's outbound proxy isn't working.
public struct ProxyAlertWire: Codable, Equatable, Sendable {
    /// `failing` | `fallback`
    public let state: String
    /// `unreachable` | `auth` | `refused` | `protocol` (anything else reads as unreachable).
    public let code: String?
    public let since: Int64?
    public init(state: String, code: String? = nil, since: Int64? = nil) {
        self.state = state
        self.code = code
        self.since = since
    }
    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        state = try c.decode(String.self, forKey: .state)
        code = (try? c.decodeIfPresent(String.self, forKey: .code)) ?? nil
        since = (try? c.decodeIfPresent(Int64.self, forKey: .since)) ?? nil
    }
    var isKnown: Bool { state == "failing" || state == "fallback" }
}

/// `/pods` `awaitingBackup`: the backup a server waits for, and whether it is restoring it.
public struct AwaitingBackupWire: Codable, Equatable, Sendable {
    public let archiveId: String
    /// `waiting` | `restoring`
    public let state: String
    public init(archiveId: String, state: String) {
        self.archiveId = archiveId
        self.state = state
    }
}

/// #56 — an active outstanding install order, surfaced in the SAME
/// unauthenticated `/pods` response as registered servers. A just-created,
/// not-yet-registered server now rides this list instead of the fragile
/// biometric-IRK `outstanding-orders` path, so a list refresh triggers NO
/// Face ID prompt. Mirrors control-plane `PendingPodEntry`.
///
/// `orderRef` — NOT the raw auth-code serial — identifies the order:
/// `hex(sha256("flagship/order-ref/v1|" + serial))` (FlagshipCore.OrderRef).
/// The serial is a provision-status write capability, so it never rides
/// this unauthenticated response; a device that minted the order computes
/// the same ref locally to reconcile, and keeps polling deep install
/// progress with its locally-stored serial.
public struct PendingPodEntry: Codable, Equatable, Sendable {
    /// Opaque sha256 order ref (64 hex chars). Empty if a pre-cutover
    /// Worker response omitted it (mixed-deploy tolerance).
    public let orderRef: String
    public let serverName: String
    /// `<serverName>.<username>.flagship.services` — the reserved FQDN.
    public let fqdn: String
    /// Latest reported provisioning phase, or nil.
    public let phase: String?
    public let createdAt: Int64
    public init(orderRef: String, serverName: String, fqdn: String, phase: String?, createdAt: Int64) {
        self.orderRef = orderRef; self.serverName = serverName
        self.fqdn = fqdn; self.phase = phase; self.createdAt = createdAt
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.orderRef = try c.decodeIfPresent(String.self, forKey: .orderRef) ?? ""
        self.serverName = try c.decode(String.self, forKey: .serverName)
        self.fqdn = try c.decode(String.self, forKey: .fqdn)
        self.phase = try c.decodeIfPresent(String.self, forKey: .phase)
        self.createdAt = try c.decodeIfPresent(Int64.self, forKey: .createdAt) ?? 0
    }

    private enum CodingKeys: String, CodingKey {
        case orderRef, serverName, fqdn, phase, createdAt
    }
}

public struct PodsDirectoryResponse: Codable, Equatable, Sendable {
    public let username: String
    public let pods: [PodDirectoryEntry]
    /// #56 — active outstanding orders, merged into the same fetch. Optional on
    /// the wire so a pre-#56 Worker response (no `pending` key) still decodes.
    public let pending: [PendingPodEntry]
    /// The owner's newest server order (docs/server-order.md), or nil.
    public let serverOrder: SignedServerOrderWire?
    public init(
        username: String,
        pods: [PodDirectoryEntry],
        pending: [PendingPodEntry] = [],
        serverOrder: SignedServerOrderWire? = nil
    ) {
        self.username = username; self.pods = pods; self.pending = pending; self.serverOrder = serverOrder
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.username = try c.decode(String.self, forKey: .username)
        self.pods = try c.decode([PodDirectoryEntry].self, forKey: .pods)
        self.pending = try c.decodeIfPresent([PendingPodEntry].self, forKey: .pending) ?? []
        self.serverOrder = try? c.decodeIfPresent(SignedServerOrderWire.self, forKey: .serverOrder)
    }

    private enum CodingKeys: String, CodingKey {
        case username, pods, pending, serverOrder
    }

    /// The STK registered for `serverDomain`, lowercased-domain match.
    /// Returns nil when the directory has no (non-revoked) entry for it —
    /// the coordinator MUST refuse to seal in that case.
    public func identityPubKey(forServerDomain domain: String) -> String? {
        let target = domain.lowercased()
        return pods.first(where: {
            $0.serverDomain.lowercased() == target && $0.revokedAt == nil
        })?.identityPubKey
    }
}

/// The wire shape of `GET /api/users/:u/stream` — the live-update channel. A
/// SUPERSET of `PodsDirectoryResponse` (same `pods`/`pending`) plus the opaque
/// `cursor` the client echoes back to detect change. `pods`/`pending` decode
/// with the SAME lenient rules as `/pods`, so the projection into AppState is
/// identical whether the data arrived via the stream or the fallback fetch.
public struct LiveSyncResponse: Codable, Equatable, Sendable {
    /// Opaque change-detection cursor — store it, echo it back next request.
    public let cursor: String
    public let username: String
    public let pods: [PodDirectoryEntry]
    public let pending: [PendingPodEntry]
    public let serverOrder: SignedServerOrderWire?
    public init(
        cursor: String,
        username: String,
        pods: [PodDirectoryEntry],
        pending: [PendingPodEntry] = [],
        serverOrder: SignedServerOrderWire? = nil
    ) {
        self.cursor = cursor; self.username = username; self.pods = pods; self.pending = pending
        self.serverOrder = serverOrder
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.cursor = try c.decodeIfPresent(String.self, forKey: .cursor) ?? ""
        self.username = try c.decode(String.self, forKey: .username)
        self.pods = try c.decode([PodDirectoryEntry].self, forKey: .pods)
        self.pending = try c.decodeIfPresent([PendingPodEntry].self, forKey: .pending) ?? []
        self.serverOrder = try? c.decodeIfPresent(SignedServerOrderWire.self, forKey: .serverOrder)
    }

    private enum CodingKeys: String, CodingKey {
        case cursor, username, pods, pending, serverOrder
    }

    /// Project to the `/pods`-shaped directory response the reconciler consumes
    /// (it doesn't need the cursor). Lets the same reconcile path serve both the
    /// live stream and the fallback fetch with no branching.
    public var directory: PodsDirectoryResponse {
        PodsDirectoryResponse(username: username, pods: pods, pending: pending, serverOrder: serverOrder)
    }
}

/// The wire shape of a box-sealed lease deposit body's `lease` object.
/// Field names match the Worker handler (handlePostBoxSealedLease).
public struct BoxSealedLeaseWire: Codable, Equatable, Sendable {
    public let serverDomain: String
    public let stkPub: String       // hex
    public let leaseId: String
    public let sealedKey: String    // hex
    public let issuedAt: Int64
    public let expiresAt: Int64
    public let maxUses: Int?
    public init(
        serverDomain: String, stkPub: String, leaseId: String, sealedKey: String,
        issuedAt: Int64, expiresAt: Int64, maxUses: Int? = nil
    ) {
        self.serverDomain = serverDomain; self.stkPub = stkPub; self.leaseId = leaseId
        self.sealedKey = sealedKey; self.issuedAt = issuedAt; self.expiresAt = expiresAt
        self.maxUses = maxUses
    }
}

/// The wire shape of a lease-revoke body's `request` object.
public struct LeaseRevokeWire: Codable, Equatable, Sendable {
    public let serverDomain: String
    public let leaseId: String
    public let issuedAt: Int64
    public init(serverDomain: String, leaseId: String, issuedAt: Int64) {
        self.serverDomain = serverDomain; self.leaseId = leaseId; self.issuedAt = issuedAt
    }
}

// MARK: - Live

public final class LiveSecretMailboxClient: SecretMailboxClient, @unchecked Sendable {
    /// Control-plane apex + boot sub-origin, derived from `Endpoints`
    /// (prod-default, test-build override). Prod is byte-identical.
    public static var defaultBaseUrl: URL { Endpoints.controlBaseUrl }
    /// The dedicated boot worker — lease deposit/revoke + sealed-response
    /// post land here (identity-gated by the `bootAuth` header). Separate
    /// host so an enterprise clone can self-host boot operations.
    public static var defaultBootBaseUrl: URL { Endpoints.bootBaseUrl }

    private let urlSession: URLSession
    private let baseUrl: URL
    private let bootBaseUrl: URL
    /// A′ pinning — observer invoked with every decoded `/pods` response so
    /// the wiring layer can feed `FlagshipCore.CertPinRegistry`. LIVE-only
    /// by construction (the Mock never calls it ⇒ demo/mock sessions can
    /// never install pins). Pin maintenance must never break the directory
    /// fetch or list rendering, so the registry side never throws.
    private let onPods: (@Sendable (PodsDirectoryResponse) -> Void)?
    /// The account read token `/pods` and `/stream` require
    /// (docs/account-read-token.md); nil sends none.
    private let readTokens: (any AccountReadTokenSource)?

    public init(
        urlSession: URLSession = .shared,
        baseUrl: URL = defaultBaseUrl,
        bootBaseUrl: URL = defaultBootBaseUrl,
        readTokens: (any AccountReadTokenSource)? = nil,
        onPods: (@Sendable (PodsDirectoryResponse) -> Void)? = nil
    ) {
        self.urlSession = urlSession
        self.baseUrl = baseUrl
        self.bootBaseUrl = bootBaseUrl
        self.readTokens = readTokens
        self.onPods = onPods
    }

    public func fetchPendingRequests(auth: MailboxAuthEnvelope) async throws -> SecretRequestsResponse {
        // The list is IRK-signed in the body; the Worker exposes it as
        // POST as well as GET (a GET with a body is awkward for URLSession).
        let body = try JSONEncoder().encode(auth)
        return try await postReturning("/api/secret-requests", body: body)
    }

    public func postResponse(response: SecretResponseBody, bootAuth: String) async throws {
        // The boot worker expects `{ response: {...} }` + the owner-IRK
        // Flagship-Boot-v1 Authorization header (the gate authenticates it).
        let body = try JSONEncoder().encode(BootResponsePost(response: response))
        try await sendBoot("POST", "/api/boot/response", body: body, bootAuth: bootAuth, acceptStatuses: [200, 201, 204])
    }

    /// `.com` hands the IRK-sealed disk key only to the account's own
    /// devices, so the read carries the account read token.
    public func fetchSealedLuksKey(serverDomain: String, username: String) async throws -> SealedLuksKeyResponse {
        let encoded = serverDomain.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? serverDomain
        var req = URLRequest(url: baseUrl.appendingPathComponent("/api/server/\(encoded)/sealed-luks-key"))
        req.httpMethod = "GET"
        req.cachePolicy = .reloadIgnoringLocalCacheData
        let (data, status) = try await sendAccountRead(req, username: username, tokens: readTokens) {
            try await urlSession.gatedData(for: $0)
        }
        guard (200..<300).contains(status) else {
            throw ScreensClientError.http(status: status, message: String(data: data, encoding: .utf8) ?? "")
        }
        return try JSONDecoder().decode(SealedLuksKeyResponse.self, from: data)
    }

    public func fetchPods(username: String) async throws -> PodsDirectoryResponse {
        let encoded = username.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? username
        var req = URLRequest(url: baseUrl.appendingPathComponent("/api/users/\(encoded)/pods"))
        req.httpMethod = "GET"
        req.cachePolicy = .reloadIgnoringLocalCacheData
        let (data, status) = try await sendAccountRead(req, username: username, tokens: readTokens) {
            try await urlSession.gatedData(for: $0)
        }
        guard (200..<300).contains(status) else {
            throw ScreensClientError.http(status: status, message: String(data: data, encoding: .utf8) ?? "")
        }
        let response = try JSONDecoder().decode(PodsDirectoryResponse.self, from: data)
        onPods?(response)
        return response
    }

    public func fetchLiveSync(username: String, cursor: String?) async throws -> LiveSyncResponse {
        let encoded = username.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? username
        var path = "/api/users/\(encoded)/stream"
        if let cursor, !cursor.isEmpty {
            let q = cursor.addingPercentEncoding(withAllowedCharacters: .urlQueryAllowed) ?? cursor
            path += "?cursor=\(q)"
        }
        // The hanging GET holds up to ~25s server-side; give the request a
        // generous timeout so a healthy hold isn't mistaken for a failure (the
        // caller's loop falls back to /pods on a real error). String-concat the
        // URL so the `?cursor=` query lands verbatim.
        guard let url = URL(string: baseUrl.absoluteString + path) else {
            throw ScreensClientError.http(status: 0, message: String(localized: "bad stream URL"))
        }
        var req = URLRequest(url: url)
        req.httpMethod = "GET"
        req.timeoutInterval = 40
        req.cachePolicy = .reloadIgnoringLocalCacheData
        let (data, status) = try await sendAccountRead(req, username: username, tokens: readTokens) {
            try await urlSession.gatedData(for: $0)
        }
        guard (200..<300).contains(status) else {
            throw ScreensClientError.http(status: status, message: String(data: data, encoding: .utf8) ?? "")
        }
        let decoded = try JSONDecoder().decode(LiveSyncResponse.self, from: data)
        // Reuse the A′-pin observer path — the stream carries the same
        // `signedStatus` as /pods, so the pin registry stays fed off the canal.
        onPods?(decoded.directory)
        return decoded
    }

    public func depositBoxSealedLease(lease: BoxSealedLeaseWire, signatureHex: String, bootAuth: String) async throws {
        let body = try JSONEncoder().encode(LeaseDepositPost(lease: lease, signature: signatureHex))
        try await sendBoot("PUT", "/api/boot/lease", body: body, bootAuth: bootAuth, acceptStatuses: [200, 201])
    }

    public func revokeBoxSealedLease(request: LeaseRevokeWire, bootAuth: String) async throws {
        // FQDN + hex leaseId are URL-safe, so the literal path matches the
        // path the `bootAuth` signature commits to (the gate binds it exactly).
        let path = "/api/boot/lease/\(request.serverDomain)/\(request.leaseId)"
        try await sendBoot("DELETE", path, body: Data(), bootAuth: bootAuth, acceptStatuses: [200, 204])
    }

    public func readBootSuspension(serverDomain: String, bootAuth: String) async throws -> BootSuspensionStateWire {
        let (data, status) = try await bootExchange("GET", "/api/boot/suspension/\(serverDomain)", body: Data(), bootAuth: bootAuth)
        guard status == 200 else {
            throw ScreensClientError.http(status: status, message: String(data: data, encoding: .utf8) ?? "")
        }
        return try JSONDecoder().decode(BootSuspensionStateWire.self, from: data)
    }

    public func putBootSuspension(order: BootSuspensionOrderWire, signatureHex: String, bootAuth: String) async throws -> BootSuspensionPutResult {
        struct Body: Encodable { let order: BootSuspensionOrderWire; let signature: String }
        struct Reply: Decodable {
            let durable: Bool?
            let leasesRevoked: Int?
            let state: BootSuspensionStateWire?
            let code: String?
            let error: String?
            let current: BootSuspensionStateWire?
        }
        let body = try JSONEncoder().encode(Body(order: order, signature: signatureHex))
        let (data, status) = try await bootExchange("PUT", "/api/boot/suspension", body: body, bootAuth: bootAuth)
        let reply = try? JSONDecoder().decode(Reply.self, from: data)
        if status == 200, reply?.durable == true {
            return BootSuspensionPutResult(durable: true, leasesRevoked: reply?.leasesRevoked ?? 0, state: reply?.state, status: status)
        }
        if status == 503 { return BootSuspensionPutResult(durable: false, refusal: "not-durable", status: status) }
        return BootSuspensionPutResult(durable: false, state: reply?.current, refusal: reply?.code ?? reply?.error ?? "refused", status: status)
    }

    public func fetchBootKeyBinding(serverDomain: String) async throws -> BootKeyBindingWire? {
        let encoded = serverDomain.lowercased().addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? serverDomain
        var req = URLRequest(url: baseUrl.appendingPathComponent("/api/server/\(encoded)/boot-key"))
        req.httpMethod = "GET"
        req.cachePolicy = .reloadIgnoringLocalCacheData
        let (data, resp) = try await urlSession.gatedData(for: req)
        let status = (resp as? HTTPURLResponse)?.statusCode ?? 0
        if status == 404 { return nil }
        guard (200..<300).contains(status) else {
            throw ScreensClientError.http(status: status, message: String(data: data, encoding: .utf8) ?? "")
        }
        return try JSONDecoder().decode(BootKeyBindingWire.self, from: data)
    }

    public func fetchBoxKem(serverDomain: String) async throws -> Data? {
        let encoded = serverDomain.lowercased().addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? serverDomain
        var req = URLRequest(url: baseUrl.appendingPathComponent("/api/server/\(encoded)/box-kem"))
        req.httpMethod = "GET"
        req.cachePolicy = .reloadIgnoringLocalCacheData
        let (data, resp) = try await urlSession.gatedData(for: req)
        let status = (resp as? HTTPURLResponse)?.statusCode ?? 0
        if status == 404 { return nil }
        guard (200..<300).contains(status) else {
            throw ScreensClientError.http(status: status, message: String(data: data, encoding: .utf8) ?? "")
        }
        return data
    }

    public func fetchBoxPqKeyBinding(serverDomain: String) async throws -> Data? {
        let encoded = serverDomain.lowercased().addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? serverDomain
        var req = URLRequest(url: baseUrl.appendingPathComponent("/api/server/\(encoded)/pq-key-binding"))
        req.httpMethod = "GET"
        req.cachePolicy = .reloadIgnoringLocalCacheData
        let (data, resp) = try await urlSession.gatedData(for: req)
        let status = (resp as? HTTPURLResponse)?.statusCode ?? 0
        if status == 404 { return nil }
        guard (200..<300).contains(status) else {
            throw ScreensClientError.http(status: status, message: String(data: data, encoding: .utf8) ?? "")
        }
        return data
    }

    public func revokeAllBoxSealedLeases(serverDomain: String, bootAuth: String) async throws {
        try await sendBoot("DELETE", "/api/boot/lease/\(serverDomain)", body: Data(), bootAuth: bootAuth, acceptStatuses: [200, 204])
    }

    public func depositWatchBootKey(_ deposit: WatchBootDepositWire, bootAuth: String) async throws {
        struct Body: Encodable { let deposit: WatchBootDepositWire }
        try await sendBoot("PUT", "/api/boot/watch-key", body: try JSONEncoder().encode(Body(deposit: deposit)),
                           bootAuth: bootAuth, acceptStatuses: [200, 201])
    }

    public func fetchWatchBootKey(serverDomain: String, bootAuth: String) async throws -> WatchBootDepositWire {
        struct Reply: Decodable { let deposit: WatchBootDepositWire }
        let (data, status) = try await bootExchange("GET", "/api/boot/watch-key/\(serverDomain)", body: Data(), bootAuth: bootAuth)
        guard status == 200 else {
            throw ScreensClientError.http(status: status, message: String(data: data, encoding: .utf8) ?? "")
        }
        return try JSONDecoder().decode(Reply.self, from: data).deposit
    }

    public func fetchSignedSecretRequests(username: String) async throws -> [SignedSecretRequestWire] {
        struct Reply: Decodable { let requests: [SignedSecretRequestWire] }
        let encoded = username.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? username
        var req = URLRequest(url: baseUrl.appendingPathComponent("/api/users/\(encoded)/secret-requests"))
        req.httpMethod = "GET"
        req.cachePolicy = .reloadIgnoringLocalCacheData
        let (data, status) = try await sendAccountRead(req, username: username, tokens: readTokens) {
            try await urlSession.gatedData(for: $0)
        }
        guard (200..<300).contains(status) else {
            throw ScreensClientError.http(status: status, message: String(data: data, encoding: .utf8) ?? "")
        }
        return try JSONDecoder().decode(Reply.self, from: data).requests
    }

    public func revokeWatchBootKeys(serverDomain: String, bootAuth: String) async throws {
        try await sendBoot("DELETE", "/api/boot/watch-key/\(serverDomain)", body: Data(), bootAuth: bootAuth, acceptStatuses: [200, 204])
    }

    public func depositPairing(serverDomain: String, body: PairingDepositBody) async throws {
        let encoded = serverDomain.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? serverDomain
        // String-concat the URL (not appendingPathComponent) so the multi-segment
        // control-plane path lands verbatim — mirrors `sendBoot`. The deposit is
        // on `.com` (identity plane), not the boot worker.
        guard let url = URL(string: baseUrl.absoluteString + "/api/server/\(encoded)/pairing-deposit") else {
            throw ScreensClientError.http(status: 0, message: String(localized: "bad pairing-deposit URL"))
        }
        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "content-type")
        req.httpBody = try JSONEncoder().encode(body)
        let (data, resp) = try await urlSession.gatedData(for: req)
        let status = (resp as? HTTPURLResponse)?.statusCode ?? 0
        if (200..<300).contains(status) { return }
        throw ScreensClientError.http(status: status, message: String(data: data, encoding: .utf8) ?? "")
    }

    public func depositEntitlement(serverDomain: String, body: PairingDepositBody) async throws {
        let encoded = serverDomain.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? serverDomain
        guard let url = URL(string: baseUrl.absoluteString + "/api/server/\(encoded)/entitlement-deposit") else {
            throw ScreensClientError.http(status: 0, message: String(localized: "bad entitlement-deposit URL"))
        }
        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "content-type")
        req.httpBody = try JSONEncoder().encode(body)
        let (data, resp) = try await urlSession.gatedData(for: req)
        let status = (resp as? HTTPURLResponse)?.statusCode ?? 0
        if (200..<300).contains(status) { return }
        throw ScreensClientError.http(status: status, message: String(data: data, encoding: .utf8) ?? "")
    }

    public func depositSwk(serverDomain: String, body: PairingDepositBody) async throws {
        let encoded = serverDomain.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? serverDomain
        guard let url = URL(string: baseUrl.absoluteString + "/api/server/\(encoded)/swk-deposit") else {
            throw ScreensClientError.http(status: 0, message: String(localized: "bad swk-deposit URL"))
        }
        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "content-type")
        req.httpBody = try JSONEncoder().encode(body)
        let (data, resp) = try await urlSession.gatedData(for: req)
        let status = (resp as? HTTPURLResponse)?.statusCode ?? 0
        if (200..<300).contains(status) { return }
        throw ScreensClientError.http(status: status, message: String(data: data, encoding: .utf8) ?? "")
    }

    public func depositCgk(serverDomain: String, body: PairingDepositBody) async throws {
        let encoded = serverDomain.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? serverDomain
        guard let url = URL(string: baseUrl.absoluteString + "/api/server/\(encoded)/cgk-deposit") else {
            throw ScreensClientError.http(status: 0, message: String(localized: "bad cgk-deposit URL"))
        }
        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "content-type")
        req.httpBody = try JSONEncoder().encode(body)
        let (data, resp) = try await urlSession.gatedData(for: req)
        let status = (resp as? HTTPURLResponse)?.statusCode ?? 0
        if (200..<300).contains(status) { return }
        throw ScreensClientError.http(status: status, message: String(data: data, encoding: .utf8) ?? "")
    }

    public func postServerOrder(username: String, body: SignedServerOrderWire) async throws {
        let encoded = username.lowercased().addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? username
        guard let url = URL(string: baseUrl.absoluteString + "/api/accounts/\(encoded)/server-order") else {
            throw ScreensClientError.http(status: 0, message: String(localized: "bad server-order URL"))
        }
        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "content-type")
        req.httpBody = try JSONEncoder().encode(body)
        let (data, resp) = try await urlSession.gatedData(for: req)
        let status = (resp as? HTTPURLResponse)?.statusCode ?? 0
        if (200..<300).contains(status) { return }
        throw ScreensClientError.http(status: status, message: String(data: data, encoding: .utf8) ?? "")
    }

    private func accountPath(_ username: String, _ tail: String) throws -> URL {
        let encoded = username.lowercased().addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? username
        guard let url = URL(string: baseUrl.absoluteString + "/api/accounts/\(encoded)/\(tail)") else {
            throw ScreensClientError.http(status: 0, message: String(localized: "bad account URL"))
        }
        return url
    }

    private func postAccount(_ username: String, _ tail: String, body: Data) async throws -> Data {
        var req = URLRequest(url: try accountPath(username, tail))
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "content-type")
        req.httpBody = body
        let (data, resp) = try await urlSession.gatedData(for: req)
        let status = (resp as? HTTPURLResponse)?.statusCode ?? 0
        if (200..<300).contains(status) { return data }
        throw ScreensClientError.http(status: status, message: String(data: data, encoding: .utf8) ?? "")
    }

    public func fetchServing(username: String) async throws -> AccountServingResponse {
        var req = URLRequest(url: try accountPath(username, "serving"))
        req.httpMethod = "GET"
        req.cachePolicy = .reloadIgnoringLocalCacheData
        let (data, status) = try await sendAccountRead(req, username: username, tokens: readTokens) {
            try await urlSession.gatedData(for: $0)
        }
        guard (200..<300).contains(status) else {
            throw ScreensClientError.http(status: status, message: String(data: data, encoding: .utf8) ?? "")
        }
        return try JSONDecoder().decode(AccountServingResponse.self, from: data)
    }

    public func postServingPolicy(username: String, body: ServingPolicyPost) async throws {
        _ = try await postAccount(username, "serving-policy", body: try JSONEncoder().encode(body))
    }

    public func postRenewalDelegation(username: String, body: RenewalDelegationPost) async throws {
        _ = try await postAccount(username, "renewal-delegations", body: try JSONEncoder().encode(body))
    }

    public func postServingLeases(username: String, body: ServingLeasesPost) async throws -> ServingLeasesResult {
        let data = try await postAccount(username, "serving-leases", body: try JSONEncoder().encode(body))
        return (try? JSONDecoder().decode(ServingLeasesResult.self, from: data)) ?? ServingLeasesResult(accepted: body.leases.count)
    }

    public func depositUpdate(serverDomain: String, body: UpdateDepositBody) async throws {
        let encoded = serverDomain.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? serverDomain
        guard let url = URL(string: baseUrl.absoluteString + "/api/server/\(encoded)/update") else {
            throw ScreensClientError.http(status: 0, message: String(localized: "bad update URL"))
        }
        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "content-type")
        req.httpBody = try JSONEncoder().encode(body)
        let (data, resp) = try await urlSession.gatedData(for: req)
        let status = (resp as? HTTPURLResponse)?.statusCode ?? 0
        if (200..<300).contains(status) { return }
        throw ScreensClientError.http(status: status, message: String(data: data, encoding: .utf8) ?? "")
    }

    public func fetchReleaseCatalog(currentCommit: String, refresh: Bool) async throws -> ReleaseCatalogResponse {
        let q = currentCommit.addingPercentEncoding(withAllowedCharacters: .alphanumerics) ?? currentCommit
        guard let url = URL(string: baseUrl.absoluteString + "/api/releases?current=\(q)" + (refresh ? "&refresh=1" : "")) else {
            throw ScreensClientError.http(status: 0, message: String(localized: "bad releases URL"))
        }
        var req = URLRequest(url: url)
        req.httpMethod = "GET"
        req.cachePolicy = .reloadIgnoringLocalCacheData
        let (data, resp) = try await urlSession.gatedData(for: req)
        let status = (resp as? HTTPURLResponse)?.statusCode ?? 0
        guard (200..<300).contains(status) else {
            throw ScreensClientError.http(status: status, message: String(data: data, encoding: .utf8) ?? "")
        }
        do {
            return try JSONDecoder().decode(ReleaseCatalogResponse.self, from: data)
        } catch {
            throw ScreensClientError.decoding(String(describing: error))
        }
    }

    public func depositDecommission(serverDomain: String, body: DecommissionDepositBody) async throws {
        let encoded = serverDomain.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? serverDomain
        guard let url = URL(string: baseUrl.absoluteString + "/api/server/\(encoded)/decommission") else {
            throw ScreensClientError.http(status: 0, message: String(localized: "bad decommission URL"))
        }
        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "content-type")
        req.httpBody = try JSONEncoder().encode(body)
        let (data, resp) = try await urlSession.gatedData(for: req)
        let status = (resp as? HTTPURLResponse)?.statusCode ?? 0
        if (200..<300).contains(status) { return }
        throw ScreensClientError.http(status: status, message: String(data: data, encoding: .utf8) ?? "")
    }

    private struct BootResponsePost: Encodable { let response: SecretResponseBody }
    private struct LeaseDepositPost: Encodable { let lease: BoxSealedLeaseWire; let signature: String }

    /// A boot-worker request (POST/PUT/DELETE) with the owner-IRK
    /// `Authorization: Flagship-Boot-v1 …` header. The URL is built by
    /// string concat (not appendingPathComponent) so the path matches the
    /// one the header signature commits to, byte-for-byte.
    /// Like `sendBoot`, but hands back the status and body for routes whose answer matters.
    private func bootExchange(_ method: String, _ path: String, body: Data, bootAuth: String) async throws -> (Data, Int) {
        guard let url = URL(string: bootBaseUrl.absoluteString + path) else {
            throw ScreensClientError.http(status: 0, message: String(localized: "bad boot URL"))
        }
        var req = URLRequest(url: url)
        req.httpMethod = method
        req.timeoutInterval = 20
        req.setValue("application/json", forHTTPHeaderField: "content-type")
        req.setValue(bootAuth, forHTTPHeaderField: "Authorization")
        if !body.isEmpty { req.httpBody = body }
        let (data, resp) = try await urlSession.gatedData(for: req)
        return (data, (resp as? HTTPURLResponse)?.statusCode ?? 0)
    }

    private func sendBoot(_ method: String, _ path: String, body: Data, bootAuth: String, acceptStatuses: Set<Int>) async throws {
        guard let url = URL(string: bootBaseUrl.absoluteString + path) else {
            throw ScreensClientError.http(status: 0, message: String(localized: "bad boot URL"))
        }
        var req = URLRequest(url: url)
        req.httpMethod = method
        req.setValue("application/json", forHTTPHeaderField: "content-type")
        req.setValue(bootAuth, forHTTPHeaderField: "Authorization")
        if !body.isEmpty { req.httpBody = body }
        let (data, resp) = try await urlSession.gatedData(for: req)
        let status = (resp as? HTTPURLResponse)?.statusCode ?? 0
        if acceptStatuses.contains(status) { return }
        throw ScreensClientError.http(status: status, message: String(data: data, encoding: .utf8) ?? "")
    }

    /// A POST/DELETE with a JSON body, accepting a set of success statuses.
    private func send(_ method: String, _ path: String, body: Data, acceptStatuses: Set<Int>) async throws {
        var req = URLRequest(url: baseUrl.appendingPathComponent(path))
        req.httpMethod = method
        req.setValue("application/json", forHTTPHeaderField: "content-type")
        req.httpBody = body
        let (data, resp) = try await urlSession.gatedData(for: req)
        let status = (resp as? HTTPURLResponse)?.statusCode ?? 0
        if acceptStatuses.contains(status) { return }
        throw ScreensClientError.http(status: status, message: String(data: data, encoding: .utf8) ?? "")
    }

    private func post(_ path: String, body: Data, acceptStatuses: Set<Int>) async throws {
        var req = URLRequest(url: baseUrl.appendingPathComponent(path))
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "content-type")
        req.httpBody = body
        let (data, resp) = try await urlSession.gatedData(for: req)
        let status = (resp as? HTTPURLResponse)?.statusCode ?? 0
        if acceptStatuses.contains(status) { return }
        throw ScreensClientError.http(status: status, message: String(data: data, encoding: .utf8) ?? "")
    }

    private func postReturning<Resp: Decodable>(_ path: String, body: Data) async throws -> Resp {
        var req = URLRequest(url: baseUrl.appendingPathComponent(path))
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "content-type")
        req.httpBody = body
        let (data, resp) = try await urlSession.gatedData(for: req)
        let status = (resp as? HTTPURLResponse)?.statusCode ?? 0
        guard (200..<300).contains(status) else {
            throw ScreensClientError.http(status: status, message: String(data: data, encoding: .utf8) ?? "")
        }
        return try JSONDecoder().decode(Resp.self, from: data)
    }

    private func getReturning<Resp: Decodable>(_ path: String) async throws -> Resp {
        var req = URLRequest(url: baseUrl.appendingPathComponent(path))
        req.httpMethod = "GET"
        let (data, resp) = try await urlSession.gatedData(for: req)
        let status = (resp as? HTTPURLResponse)?.statusCode ?? 0
        guard (200..<300).contains(status) else {
            throw ScreensClientError.http(status: status, message: String(data: data, encoding: .utf8) ?? "")
        }
        return try JSONDecoder().decode(Resp.self, from: data)
    }
}

// MARK: - Mock

#if DEBUG
/// In-memory mailbox for previews / the unconfigured default. Returns an
/// empty inbox so the approval surface renders the empty state without a
/// network call.
public final class MockSecretMailboxClient: SecretMailboxClient, @unchecked Sendable {
    public var pending: [PendingSecretRequest] = []
    public var directory: [PodDirectoryEntry] = []
    /// Servers their owner deleted: `.com` leaves them out of `/pods`.
    public var deletedDomains: Set<String> = []
    private var visibleDirectory: [PodDirectoryEntry] {
        directory.filter { !deletedDomains.contains($0.serverDomain.lowercased()) }
    }
    /// #56 — active outstanding orders the merged `/pods` fetch returns.
    public var directoryPending: [PendingPodEntry] = []
    /// The `serverOrder` `fetchPods` returns.
    public var directoryServerOrder: SignedServerOrderWire?
    public var sealedLuksKeyHex: String?
    /// What `fetchBootKeyBinding` returns, per lowercased domain.
    public var bootKeyBindings: [String: BootKeyBindingWire] = [:]
    public func fetchBootKeyBinding(serverDomain: String) async throws -> BootKeyBindingWire? {
        bootKeyBindings[serverDomain.lowercased()]
    }
    /// What `fetchBoxPqKeyBinding` returns (raw JSON), per lowercased domain.
    public var boxPqKeyBindings: [String: Data] = [:]
    /// What `fetchBoxKem` returns (raw JSON), per lowercased domain.
    public var boxKems: [String: Data] = [:]
    public func fetchBoxKem(serverDomain: String) async throws -> Data? {
        boxKems[serverDomain.lowercased()]
    }
    public func fetchBoxPqKeyBinding(serverDomain: String) async throws -> Data? {
        boxPqKeyBindings[serverDomain.lowercased()]
    }
    public private(set) var deposited: [(lease: BoxSealedLeaseWire, signatureHex: String, bootAuth: String)] = []
    public private(set) var revoked: [(request: LeaseRevokeWire, bootAuth: String)] = []
    public private(set) var postedResponses: [(response: SecretResponseBody, bootAuth: String)] = []
    public init() {}

    public func fetchPendingRequests(auth: MailboxAuthEnvelope) async throws -> SecretRequestsResponse {
        SecretRequestsResponse(username: auth.auth.username, requests: pending)
    }
    public func postResponse(response: SecretResponseBody, bootAuth: String) async throws {
        if bootHeader(bootAuth)?.role == "delegate", lockedDomains.contains(response.serverDomain.lowercased()) {
            throw ScreensClientError.http(status: 423, message: Self.lockedBody)
        }
        postedResponses.append((response, bootAuth))
        // `.com` drops a request once it has an answer.
        pending.removeAll {
            $0.serverDomain.lowercased() == response.serverDomain.lowercased() && $0.requestNonceHex == response.requestNonceHex
        }
    }
    public func fetchSealedLuksKey(serverDomain: String, username: String) async throws -> SealedLuksKeyResponse {
        guard let hex = sealedLuksKeyHex else {
            throw ScreensClientError.http(status: 404, message: String(localized: "no sealed key on file"))
        }
        return SealedLuksKeyResponse(serverDomain: serverDomain, sealedKey: hex, sealedAt: 1)
    }
    /// Make every `fetchPods` throw (tests of a service that is down).
    public var podsError: Error?
    /// How many times `fetchPods` was called.
    public private(set) var podsFetchCount = 0

    public func fetchPods(username: String) async throws -> PodsDirectoryResponse {
        GymProbe.note("read pods")
        podsFetchCount += 1
        if let err = podsError { throw err }
        return PodsDirectoryResponse(username: username, pods: visibleDirectory, pending: directoryPending, serverOrder: directoryServerOrder)
    }

    /// Scripted live-sync responses for tests: each `fetchLiveSync` call pops the
    /// next entry; once exhausted it returns a DETERMINISTIC snapshot built from
    /// `directory`/`directoryPending` with a content-stable cursor (so a loop
    /// keeps a stable cursor and never hangs). Set `liveSyncError` to make the
    /// next call throw (exercising the /pods fallback).
    public var liveSyncScript: [LiveSyncResponse] = []
    public var liveSyncError: Error?
    /// Cursors observed across calls — lets a test assert the cursor is echoed.
    public private(set) var liveSyncCursors: [String?] = []

    public func fetchLiveSync(username: String, cursor: String?) async throws -> LiveSyncResponse {
        liveSyncCursors.append(cursor)
        if let err = liveSyncError {
            liveSyncError = nil
            throw err
        }
        if !liveSyncScript.isEmpty {
            return liveSyncScript.removeFirst()
        }
        // Deterministic fallback snapshot — a content-stable cursor so a steady
        // state holds the same cursor (no churn) and the test loop terminates.
        let stableCursor = "mock-\(visibleDirectory.count)-\(directoryPending.count)"
        return LiveSyncResponse(
            cursor: stableCursor, username: username,
            pods: visibleDirectory, pending: directoryPending
        )
    }

    public func depositBoxSealedLease(lease: BoxSealedLeaseWire, signatureHex: String, bootAuth: String) async throws {
        deposited.append((lease, signatureHex, bootAuth))
    }
    public func revokeBoxSealedLease(request: LeaseRevokeWire, bootAuth: String) async throws {
        revoked.append((request, bootAuth))
    }
    /// Servers whose every lease was revoked (`DELETE {boot}/api/boot/lease/:domain`, release 0.3's
    /// SEC-DEADMAN-001: setting a serving policy that locks first drops every auto-unlock lease).
    public private(set) var revokedAll: [(serverDomain: String, bootAuth: String)] = []
    /// The worker's handleRevokeAllLeases: an owner header for that server and route, then every lease goes.
    public func revokeAllBoxSealedLeases(serverDomain: String, bootAuth: String) async throws {
        struct Header: Decodable { let role: String; let serverDomain: String; let method: String; let path: String; let signatureHex: String }
        var b64 = String(bootAuth.split(separator: " ").last ?? "")
            .replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        while b64.count % 4 != 0 { b64 += "=" }
        guard let data = Data(base64Encoded: b64),
              let h = try? JSONDecoder().decode(Header.self, from: data),
              h.role == "owner", h.method == "DELETE", h.serverDomain == serverDomain,
              h.path == "/api/boot/lease/\(serverDomain)", !h.signatureHex.isEmpty
        else { throw ScreensClientError.http(status: 401, message: "unauthorized") }
        revokedAll.append((serverDomain, bootAuth))
        GymProbe.note("revoked all leases \(serverDomain)")
    }
    /// The boot worker's watch copies, by server (lower-cased).
    public var watchBootKeys: [String: WatchBootDepositWire] = [:]
    /// Servers the owner locked: a delegate gets nothing for them (423).
    public var lockedDomains: Set<String> = []
    public private(set) var watchBootKeyRevokes: [String] = []

    private struct BootHeader: Decodable { let role: String; let serverDomain: String; let method: String; let path: String; let pubKeyHex: String? }

    private func bootHeader(_ bootAuth: String) -> BootHeader? {
        var b64 = String(bootAuth.split(separator: " ").last ?? "")
            .replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        while b64.count % 4 != 0 { b64 += "=" }
        guard let data = Data(base64Encoded: b64) else { return nil }
        return try? JSONDecoder().decode(BootHeader.self, from: data)
    }

    private static let lockedBody = #"{"error":"this server is locked: approve its start-up from your phone","locked":true}"#

    public func depositWatchBootKey(_ deposit: WatchBootDepositWire, bootAuth: String) async throws {
        guard let h = bootHeader(bootAuth), h.role == "owner", h.method == "PUT", h.path == "/api/boot/watch-key",
              h.serverDomain.lowercased() == deposit.serverDomain.lowercased()
        else { throw ScreensClientError.http(status: 401, message: "unauthorized") }
        watchBootKeys[deposit.serverDomain.lowercased()] = deposit
        GymProbe.note("watch boot key deposited \(deposit.serverDomain)")
    }

    public func fetchWatchBootKey(serverDomain: String, bootAuth: String) async throws -> WatchBootDepositWire {
        guard let h = bootHeader(bootAuth), h.role == "delegate", h.method == "GET",
              h.path == "/api/boot/watch-key/\(serverDomain)"
        else { throw ScreensClientError.http(status: 401, message: "unauthorized") }
        if lockedDomains.contains(serverDomain.lowercased()) { throw ScreensClientError.http(status: 423, message: Self.lockedBody) }
        guard let d = watchBootKeys[serverDomain.lowercased()], d.delegatePubHex == h.pubKeyHex else {
            throw ScreensClientError.http(status: 404, message: #"{"error":"no copy for this watch"}"#)
        }
        return d
    }

    /// What `.com`'s read-token route returns; defaults to `pending`. Tests replace it to lie.
    public var signedRequestsOverride: [SignedSecretRequestWire]?

    public func fetchSignedSecretRequests(username: String) async throws -> [SignedSecretRequestWire] {
        signedRequestsOverride ?? pending.map {
            SignedSecretRequestWire(serverDomain: $0.serverDomain, requestNonceHex: $0.requestNonceHex, stkPub: $0.stkPub,
                                    purpose: $0.purpose, issuedAt: $0.issuedAt, requestSignature: $0.requestSignature,
                                    expiresAt: $0.expiresAt)
        }
    }

    public func revokeWatchBootKeys(serverDomain: String, bootAuth: String) async throws {
        guard let h = bootHeader(bootAuth), h.role == "owner", h.method == "DELETE",
              h.path == "/api/boot/watch-key/\(serverDomain)"
        else { throw ScreensClientError.http(status: 401, message: "unauthorized") }
        watchBootKeys[serverDomain.lowercased()] = nil
        watchBootKeyRevokes.append(serverDomain)
        GymProbe.note("watch boot key removed \(serverDomain)")
    }

    public private(set) var pairingDeposits: [(serverDomain: String, body: PairingDepositBody)] = []
    public func depositPairing(serverDomain: String, body: PairingDepositBody) async throws {
        pairingDeposits.append((serverDomain, body))
    }
    public private(set) var entitlementDeposits: [(serverDomain: String, body: PairingDepositBody)] = []
    public func depositEntitlement(serverDomain: String, body: PairingDepositBody) async throws {
        entitlementDeposits.append((serverDomain, body))
    }
    public private(set) var swkDeposits: [(serverDomain: String, body: PairingDepositBody)] = []
    /// When set, `depositSwk` throws it once (to exercise best-effort/retry paths).
    public var swkDepositError: Error?
    public func depositSwk(serverDomain: String, body: PairingDepositBody) async throws {
        if let e = swkDepositError {
            swkDepositError = nil
            throw e
        }
        swkDeposits.append((serverDomain, body))
    }
    public private(set) var cgkDeposits: [(serverDomain: String, body: PairingDepositBody)] = []
    /// When set, `depositCgk` throws it once (to exercise best-effort/retry paths).
    public var cgkDepositError: Error?
    public func depositCgk(serverDomain: String, body: PairingDepositBody) async throws {
        if let e = cgkDepositError {
            cgkDepositError = nil
            throw e
        }
        cgkDeposits.append((serverDomain, body))
    }
    /// `.com`'s serving view (`GET /api/accounts/:u/serving`), and what was posted to it.
    public var serving: [AccountServingEntry] = []
    public private(set) var servingPolicies: [(username: String, body: ServingPolicyPost)] = []
    public private(set) var renewalDelegations: [(username: String, body: RenewalDelegationPost)] = []
    public private(set) var servingLeasePosts: [(username: String, body: ServingLeasesPost)] = []
    public func fetchServing(username: String) async throws -> AccountServingResponse {
        AccountServingResponse(servers: serving)
    }
    public func postServingPolicy(username: String, body: ServingPolicyPost) async throws {
        try MockOrderSigners.shared.require(.sensitive, kind: "serving-policy", signatureHex: body.signature, payload: body.policy)
        servingPolicies.append((username, body))
        if let i = serving.firstIndex(where: { $0.boxPub == body.policy.box }) {
            serving[i].policy = SignedServingRecord(record: body.policy, signature: body.signature)
            serving[i].grace = body.policy.grace
            serving[i].onLapse = body.policy.onLapse
            if body.policy.grace == "indefinite" { serving[i].until = nil }
        }
        GymProbe.note("serving policy \(body.policy.grace) \(body.policy.onLapse) gen \(body.policy.policyGen)")
    }
    public func postRenewalDelegation(username: String, body: RenewalDelegationPost) async throws {
        try MockOrderSigners.shared.require(.sensitive, kind: "renewal-delegation", signatureHex: body.signature, payload: body.delegation)
        renewalDelegations.append((username, body))
        GymProbe.note("renewal key delegated")
    }
    public func postServingLeases(username: String, body: ServingLeasesPost) async throws -> ServingLeasesResult {
        servingLeasePosts.append((username, body))
        for item in body.leases {
            if let i = serving.firstIndex(where: { $0.boxPub == item.lease.box }) { serving[i].until = item.lease.notAfter }
        }
        GymProbe.note("serving leases \(body.leases.count)")
        return ServingLeasesResult(accepted: body.leases.count)
    }
    public private(set) var serverOrders: [(username: String, body: SignedServerOrderWire)] = []
    /// When set, `postServerOrder` throws it once.
    public var serverOrderError: Error?
    public func postServerOrder(username: String, body: SignedServerOrderWire) async throws {
        if let e = serverOrderError {
            serverOrderError = nil
            throw e
        }
        try MockOrderSigners.shared.require(.sensitive, kind: "server-order", signatureHex: body.signature, payload: body)
        serverOrders.append((username, body))
    }
    public private(set) var updateDeposits: [(serverDomain: String, body: UpdateDepositBody)] = []
    /// When set, `depositUpdate` throws it once.
    public var nextUpdateError: Error?
    public func depositUpdate(serverDomain: String, body: UpdateDepositBody) async throws {
        if let e = nextUpdateError { nextUpdateError = nil; throw e }
        try MockOrderSigners.shared.require(.sensitive, kind: "server-update", signatureHex: body.signature, payload: body)
        updateDeposits.append((serverDomain, body))
    }
    /// What `fetchReleaseCatalog` returns; nil ⇒ an up-to-date catalog with no
    /// releases listed.
    public var releaseCatalog: ReleaseCatalogResponse?
    /// When set, `fetchReleaseCatalog` throws it once.
    public var nextReleaseCatalogError: Error?
    public private(set) var releaseCatalogRequests: [(currentCommit: String, refresh: Bool)] = []
    public func fetchReleaseCatalog(currentCommit: String, refresh: Bool) async throws -> ReleaseCatalogResponse {
        releaseCatalogRequests.append((currentCommit, refresh))
        if let e = nextReleaseCatalogError { nextReleaseCatalogError = nil; throw e }
        return releaseCatalog ?? ReleaseCatalogResponse(
            checkedAt: Int64(Date().timeIntervalSince1970 * 1000), currentCommit: currentCommit,
            latest: nil, releases: [], stale: nil)
    }
    /// Optional error to throw on the next `depositDecommission`, then cleared.
    public var nextDecommissionError: Error?
    public private(set) var decommissionDeposits: [(serverDomain: String, body: DecommissionDepositBody)] = []
    public func depositDecommission(serverDomain: String, body: DecommissionDepositBody) async throws {
        if let e = nextDecommissionError { nextDecommissionError = nil; throw e }
        try MockOrderSigners.shared.require(.sensitive, kind: "server-decommission", signatureHex: body.signature, payload: body)
        decommissionDeposits.append((serverDomain, body))
    }
}
#endif
