// Phone-as-unlock-endpoint RELAY mailbox client (Wave-2 endpoints in
// packages/control-plane/src/secretMailbox.ts). Kotlin mirror of
// FlagshipAPI/Client/SecretMailboxClient.swift.
//
// `.com` is a blind store-and-forward relay; this is the phone's
// push-woken HTTPS half. The wire types are PURE (no crypto) — the
// SecretRequestCoordinator builds the IRK-signed mailbox auth + the
// sealed/signed reply and hands the finished bytes here. Field names match
// the Worker handlers' JSON exactly.

package com.flagshipserver.app.api

import com.flagshipserver.app.core.AccountReadTokens
import com.flagshipserver.app.core.Endpoints
import com.flagshipserver.app.core.HttpException
import com.flagshipserver.app.core.JsonHttpTransport
import kotlinx.serialization.Serializable
import kotlinx.serialization.builtins.nullable

interface SecretMailboxClient {
    /** POST /api/secret-requests — phone, IRK mailbox-auth. Returns the
     *  account's un-answered pending requests, newest first. */
    suspend fun fetchPendingRequests(auth: MailboxAuthEnvelope): SecretRequestsResponse

    /** POST {boot}/api/boot/response — owner-IRK (the `bootAuth` header).
     *  Posts the sealed reply to the dedicated boot worker, where the box
     *  polls for it. Write-once. */
    suspend fun postResponse(response: SecretResponseBody, bootAuth: String)

    /** GET /api/server/:domain/sealed-luks-key — the LUKS key sealed FOR
     *  the phone. 404 → no sealed key on file. Stays on the identity plane. */
    suspend fun fetchSealedLuksKey(serverDomain: String, username: String): SealedLuksKeyResponse

    /** POST /api/server/:host/rekey-deposit — an admin-root-signed re-key after an account-key change
     *  (docs/account-key-rotation.md "Servers"). Returns the HTTP status (0 when it never got one). */
    suspend fun postRekeyDeposit(serverDomain: String, carrier: kotlinx.serialization.json.JsonObject): Int = 0

    /** POST /api/server/:host/sealed-luks-key/rekey — the disk key sealed again to the new account key. */
    suspend fun postSealedLuksKeyRekey(serverDomain: String, body: kotlinx.serialization.json.JsonObject): Int = 0

    /** POST /api/server/:host/sealed-luks-key/hybrid — a pre-0.5 X25519 copy moved to the hybrid form, once
     *  (pq-suites.md §24). Returns the HTTP status (0 when it never got one). */
    suspend fun postSealedLuksKeyHybrid(serverDomain: String, body: kotlinx.serialization.json.JsonObject): Int = 0

    /** PUT /api/accounts/:u/account-kem — the account receive key, signed by the account key (pq-suites.md §24). */
    suspend fun putAccountKem(username: String, binding: kotlinx.serialization.json.JsonObject): Int = 0

    /** GET /api/server/:host/boot-key: the STK-signed binding of the box's boot key, or null when
     *  the box has none (404). Public; the caller verifies it under the pinned STK. */
    suspend fun fetchBootKeyBinding(serverDomain: String): com.flagshipserver.app.core.BootKeyBindingWire? = null

    /** GET /api/server/:host/pq-key-binding: the box's STK→ML-DSA key binding (architecture v2),
     *  or null (404). Public; the caller verifies it under the pinned STK. */
    suspend fun fetchPqKeyBinding(serverDomain: String): kotlinx.serialization.json.JsonElement? = null

    /** GET /api/server/:host/box-kem: the box's X-Wing receive key, vouched for by the STK's hybrid key
     *  (`flagship/box-kem-binding/v1`, pq-suites.md §23), or null (404). Verified by the caller
     *  ([com.flagshipserver.app.core.pq.BoxKem.fetchVerified]) before anything is sealed to it. */
    suspend fun fetchBoxKem(serverDomain: String): kotlinx.serialization.json.JsonElement? = null

    /** GET /api/users/:u/pods — the directory. The phone resolves the
     *  box's STK INDEPENDENTLY of the mailbox echo from here. Identity plane. */
    suspend fun fetchPods(username: String): PodsDirectoryResponse

    /** GET /api/users/:u/stream?cursor=<hex> — the unified live-update channel
     *  (the hanging GET). A SUPERSET of `/pods` (same `pods`/`pending`) plus an
     *  opaque `cursor`: pass the last cursor, the server returns immediately if
     *  anything meaningful changed (or you sent none / a stale one), else HOLDS
     *  up to ~25s and returns on the next change (or a timeout, same cursor).
     *  Unauthenticated, exactly like `/pods`. The single foreground canal that
     *  feeds AppState; the caller falls back to [fetchPods] if this errors. */
    suspend fun fetchLiveSync(username: String, cursor: String?): LiveSyncResponse

    /** PUT {boot}/api/boot/lease — deposit a box-sealed auto-unlock lease on
     *  the boot worker (owner-IRK via `bootAuth`). The `lease` body keeps its
     *  own IRK signature so the box re-verifies it; the worker stores
     *  ciphertext only (I1). */
    suspend fun depositBoxSealedLease(lease: BoxSealedLeaseWire, signatureHex: String, bootAuth: String)

    /** DELETE {boot}/api/boot/lease/:domain/:id — the kill switch (owner-IRK
     *  via `bootAuth`). Drops the lease so the box falls back to phone-gated
     *  approval (downgrade, not brick). */
    suspend fun revokeBoxSealedLease(request: LeaseRevokeWire, bootAuth: String)

    /** GET {boot}/api/boot/suspension/:domain — the durable lock record
     *  (owner-IRK via `bootAuth`). SEC-LOCK-001. */
    suspend fun readBootSuspension(serverDomain: String, bootAuth: String): BootSuspensionStateWire =
        throw UnsupportedOperationException("boot suspension")

    /** PUT {boot}/api/boot/suspension — an owner-signed lock or resume (a new
     *  epoch). `durable` on the result is true only when the worker says it
     *  wrote the record; anything else must be shown as "not locked". */
    suspend fun putBootSuspension(
        order: BootSuspensionOrderWire,
        signatureHex: String,
        bootAuth: String,
    ): BootSuspensionPutResult = throw UnsupportedOperationException("boot suspension")

    /** PUT {boot}/api/boot/watch-key — the disk key sealed to the watch's
     *  boot-only key, attested by the account key (owner-IRK `bootAuth`). */
    suspend fun putWatchBootKey(deposit: WatchBootDepositWire, bootAuth: String): Unit =
        throw UnsupportedOperationException("watch boot key")

    /** GET {boot}/api/boot/watch-key/:domain — signed by the watch delegate: its
     *  own copy. 423 while the server is locked, 404 when there is none. */
    suspend fun getWatchBootKey(serverDomain: String, bootAuth: String): WatchBootDepositWire =
        throw UnsupportedOperationException("watch boot key")

    /** GET /api/users/:u/secret-requests — the pending requests with the box's own signature,
     *  read with the account read token (no IRK), for the watch path. Verify each under the STK
     *  this phone pinned, never the `stkPub` it carries. */
    suspend fun readSecretRequests(username: String): SignedSecretRequestsResponse =
        throw UnsupportedOperationException("secret requests")

    /** DELETE {boot}/api/boot/watch-key/:domain — the owner takes every watch copy away. */
    suspend fun deleteWatchBootKey(serverDomain: String, bootAuth: String): Unit =
        throw UnsupportedOperationException("watch boot key")

    /** DELETE {boot}/api/boot/lease/:domain — revoke EVERY lease for the
     *  server (owner-IRK). Used when a serving policy that locks the server is set. */
    suspend fun revokeAllBoxSealedLeases(serverDomain: String, bootAuth: String): Unit =
        throw UnsupportedOperationException("revoke all leases")

    /** POST /api/server/:domain/pairing-deposit — phone, IRK mailbox-auth.
     *  Create-time pairing: pre-register a sealed `add-paired-session` order on
     *  `.com` the moment the recipe is minted, so the booting box claims it on
     *  first boot and comes online ALREADY paired (no "Pair this server" tap).
     *  `.com` stores only the OPAQUE sealed blob — it never sees the token (I1). */
    suspend fun depositPairing(serverDomain: String, body: PairingDepositBody)

    /** POST /api/server/:domain/entitlement-deposit — phone, IRK mailbox-auth.
     *  Fold "authorize to serve" into the first-boot unlock: the phone deposits
     *  an owner-IRK-signed entitlement for the box's STK so it claims it on boot
     *  with no separate tap. `deposit.sealed` is the PUBLIC entitlement carrier
     *  (what the box presents at HELLO), not a secret. Reuses [PairingDepositBody]
     *  — identical wire shape. */
    suspend fun depositEntitlement(serverDomain: String, body: PairingDepositBody)

    /** POST /api/server/:domain/decommission — phone, IRK mailbox-auth (the SAME
     *  `DeviceEndpointClaim` shape the self-delete / pairing / entitlement deposits
     *  use). Deposits an owner-IRK-signed `ServerDecommission` eviction order for
     *  the retiring box instance (docs/server-replacement-graceful-decommission.md
     *  §6). `.com` mailbox-auths the depositor as the domain's registered owner,
     *  re-verifies the order under that owner's IRK, and records the eviction so
     *  the box self-retires on its next outbound poll. Throws on non-2xx. */
    /** POST /api/server/:domain/swk-deposit — phone, IRK mailbox-auth. Secret-free
     * recipe: after the box registers, the phone seals the SWK to its registered
     * identity and IRK-signs the wrapper, depositing the sealed carrier for the box
     * to claim on boot. Reuses PairingDepositBody. */
    suspend fun depositSwk(serverDomain: String, body: PairingDepositBody)

    /** POST /api/server/:domain/cgk-deposit — phone, IRK mailbox-auth. The EXACT
     *  twin of [depositSwk] for the Cloud Gossip Key (per-service leadership Phase
     *  6): the recipe carries NO CGK; after the box registers, the phone seals the
     *  per-cloud CGK to the box's REGISTERED identity + IRK-signs the wrapper and
     *  deposits the sealed carrier here for the box to claim post-boot. `.com`
     *  holds ciphertext only. Reuses [PairingDepositBody]. */
    suspend fun depositCgk(serverDomain: String, body: PairingDepositBody)

    /** POST /api/accounts/:u/server-order — the owner's signed server order
     *  (docs/server-order.md). `.com` checks the signature and keeps the newest;
     *  an order no newer than the stored one is a 409. */
    suspend fun postServerOrder(username: String, wire: com.flagshipserver.app.core.ServerOrderWire)

    /** The serving authority (docs/architecture-v2/serving-wiring.md section 1): the owner's
     *  dead-man setting per server (account read token), the admin-signed policy, a device's
     *  renewal-key delegation, and the leases admin devices sign when the app opens. */
    suspend fun fetchServing(username: String): AccountServingResponse =
        throw ScreensError.NotImplemented("serving")
    suspend fun postServingPolicy(username: String, body: ServingPolicyPost): Unit =
        throw ScreensError.NotImplemented("serving")
    suspend fun postRenewalDelegation(username: String, body: RenewalDelegationPost): Unit =
        throw ScreensError.NotImplemented("serving")
    suspend fun postServingLeases(username: String, body: ServingLeasesPost): ServingLeasesResult =
        throw ScreensError.NotImplemented("serving")

    suspend fun depositDecommission(serverDomain: String, body: DecommissionDepositBody)

    /** POST /api/server/:domain/update — phone, IRK mailbox-auth + ADMIN-authority
     *  order signature (docs/server-update-mechanism.md). Deposits the PUBLIC
     *  admin-signed `flagship/server-update/v1` order on `.com`'s update lane; the
     *  box claims it on its heartbeat, re-verifies it under the pinned admin
     *  master root AND separately confirms the target commit is maintainer-
     *  ENDORSED (the daemon's ReleaseGate) before applying — 2-of-2, so this
     *  deposit alone can never push code. Uses its own [UpdateDepositBody]
     *  (`{auth, authSignature, deposit, order, signature}`). */
    suspend fun depositUpdate(serverDomain: String, body: UpdateDepositBody)

    /** POST /api/server/:domain/migration — phone, IRK mailbox-auth. Phase 1 of
     *  "Migrate to new machine / VM" (docs/server-migration.md): deposits the
     *  admin-signed ServerMigrationOrder. Throws on non-2xx (409 ⇒ a different
     *  migration is already in progress). */
    suspend fun depositMigrationStart(serverDomain: String, body: MigrationStartBody)

    /** GET /api/server/:domain/migration — PUBLIC phase state for the progress
     *  timeline. Returns null when no session exists (404). */
    suspend fun fetchMigration(serverDomain: String): MigrationSession?

    /** POST /api/server/:domain/migration/confirm-ready — phone, admin-signed
     *  control (409 unless the session is pre-seeded). */
    suspend fun depositMigrationConfirmReady(serverDomain: String, body: MigrationControlBody)

    /** POST /api/server/:domain/migration/freeze — phone. Phase 5: EXACTLY the
     *  graceful-decommission deposit (the eviction lane reused verbatim), posted
     *  to the session-validated freeze route (409 unless ready/freezing). */
    suspend fun depositMigrationFreeze(serverDomain: String, body: DecommissionDepositBody)

    /** POST /api/server/:domain/migration/abort — phone, admin-signed control.
     *  Allowed at every phase before take-over; 409 after (the point of no
     *  return). */
    suspend fun depositMigrationAbort(serverDomain: String, body: MigrationControlBody)

    /** GET /api/releases?current=<commit>[&refresh=1] — public. The endorsed
     *  releases placed relative to [currentCommit], in the box catalog's shape.
     *  Only for a box too old to list its own ([loadReleaseCatalog]); the box
     *  still checks the endorsement before it applies an order. */
    suspend fun fetchReleases(currentCommit: String, refresh: Boolean): ReleaseCatalogResponse
}

/** The server-update deposit body. `auth`/`authSignature` are the SAME IRK
 *  mailbox-auth shape as the other phone-mailbox calls; `deposit` addresses the
 *  order to a box domain; `order` is the `ServerUpdateOrder` field set and
 *  `signature` is the ADMIN-authority signature over its canonical bytes (admin
 *  master root when pinned, owner IRK legacy). Field names match the Worker
 *  handler (`handlePostUpdateDeposit`) exactly: `{ auth, authSignature,
 *  deposit:{serverDomain,requestNonceHex}, order:{serverDomain,targetCommit,
 *  fromCommit,nonce,issuedAt}, signature }`. */
@Serializable
data class UpdateDepositBody(
    val auth: MailboxAuthEnvelope.Auth,
    val authSignature: String,
    val deposit: Deposit,
    val order: Order,
    val signature: String,   // hex (64 bytes) — admin authority over the order canonical bytes
    /** Architecture v2: the same authority's hybrid signature, required by a strict server. */
    val pqSignature: PqSignatureWire? = null,
) {
    @Serializable
    data class Deposit(
        val serverDomain: String,
        val requestNonceHex: String,   // hex (32 bytes)
    )

    @Serializable
    data class Order(
        val serverDomain: String,
        val targetCommit: String,
        val fromCommit: String,
        val nonce: String,
        val issuedAt: Long,
    )
}

/** The server-migration initiate deposit — `{ auth, authSignature, order,
 *  signature }`. `auth`/`authSignature` are the SAME IRK mailbox-auth shape as
 *  the other phone-mailbox calls; `order` is the ServerMigrationOrder field set
 *  and `signature` is the admin-root (legacy IRK) signature over its canonical
 *  bytes. Field names match the Worker handler (`handlePostMigrationStart`)
 *  exactly. */
@Serializable
data class MigrationStartBody(
    val auth: MailboxAuthEnvelope.Auth,
    val authSignature: String,
    val order: Order,
    val signature: String,
    /** The order's hybrid half while a server is strict (pq-suites.md §21.1); `.com` relays it opaque. */
    val pqSignature: PqSignatureWire? = null,
) {
    @Serializable
    data class Order(
        val serverDomain: String,
        val oldStkPubHex: String,     // hex (32 bytes) — the CURRENT instance's STK
        val diskDisposition: String,  // "keep" | "wipe-after-handoff" (never "wipe-now")
        val nonce: String,            // hex (32 bytes)
        val issuedAt: Long,
    )
}

/** The confirm-ready / abort deposit — `{ auth, authSignature, control,
 *  signature }`. */
@Serializable
data class MigrationControlBody(
    val auth: MailboxAuthEnvelope.Auth,
    val authSignature: String,
    val control: Control,
    val signature: String,
) {
    @Serializable
    data class Control(
        val serverDomain: String,
        val action: String,   // "confirm-ready" | "abort"
        val nonce: String,    // hex (32 bytes)
        val issuedAt: Long,
    )
}

/** The GET body — the session's phase state + the 8-step timeline stamps.
 *  `finalDeltaAt`/`oldClosedOutAt` are joined live from the eviction row by the
 *  Worker. Every stamp is defaulted so an absent field never breaks the poll
 *  (mixed-deploy tolerance, like the /pods decode). */
@Serializable
data class MigrationSession(
    val serverDomain: String,
    /** initiated | provisioned | pre-seeded | ready | freezing | taken-over | aborted */
    val phase: String,
    val disposition: String = "",
    val oldStkPubHex: String = "",
    val newServerDomain: String? = null,
    val newStkPubHex: String? = null,
    val initiatedAt: Long? = null,
    val attachedAt: Long? = null,
    val preSeededAt: Long? = null,
    val readyAt: Long? = null,
    val freezeAt: Long? = null,
    val finalDeltaAt: Long? = null,
    val takenOverAt: Long? = null,
    val abortedAt: Long? = null,
    val oldClosedOutAt: Long? = null,
    /** Derived by the Worker: taken over AND the old box closed out. */
    val done: Boolean = false,
)

/** The decommission deposit body. `auth`/`authSignature` are the SAME IRK
 *  mailbox-auth shape as the other phone-mailbox calls; `order` is the
 *  `ServerDecommission` field set and `signature` is the owner-IRK signature over
 *  its canonical bytes. Field names match the Worker handler
 *  (`handlePostDecommission`) exactly: `{ auth, authSignature, order, signature }`. */
@Serializable
data class DecommissionDepositBody(
    val auth: MailboxAuthEnvelope.Auth,
    val authSignature: String,
    val order: Order,
    val signature: String,
    /** The order's hybrid half while a server is strict (pq-suites.md §21.1); `.com` relays it opaque. */
    val pqSignature: PqSignatureWire? = null,
) {
    @Serializable
    data class Order(
        val podCanonical: String,
        val retiredStkPubHex: String,
        val finalBackup: Boolean,
        val diskDisposition: String,
        val backupEpoch: Long,
        val nonce: String,
        val issuedAt: Long,
    )
}

/** The create-time pairing deposit body. `auth`/`authSignature` are the SAME IRK
 *  mailbox-auth shape as the other phone-mailbox calls; `deposit` carries the
 *  sealed `{request,signature}` blob (sealed FOR the recipe pairing key the phone
 *  embedded). Field names match the Worker handler (`handlePostPairingDeposit`). */
@Serializable
data class PairingDepositBody(
    val auth: MailboxAuthEnvelope.Auth,
    val authSignature: String,
    val deposit: Deposit,
) {
    @Serializable
    data class Deposit(
        val serverDomain: String,
        val requestNonceHex: String,  // hex (32 bytes)
        val stkPub: String,           // hex (32 bytes) — pairing key pub (seal recipient)
        val sealed: String,           // hex — sealed `{request,signature}` JSON
        val issuedAt: Long,
    )
}

// MARK: - Wire types

@Serializable
data class MailboxAuthEnvelope(
    val auth: Auth,
    val authSignature: String,    // hex (64 bytes) — Ed25519 by the IRK
) {
    @Serializable
    data class Auth(
        val username: String,
        val endpointLabel: String,
        val phoneIrkPub: String,  // hex (32 bytes) — the account IRK
        val issuedAt: Long,
        val expiresAt: Long,
        val nonce: String,        // hex (32 bytes, 64 hex chars)
    )
}

@Serializable
data class PendingSecretRequest(
    val serverDomain: String,
    val requestNonceHex: String,
    val stkPub: String,           // hex echo (re-verified vs directory)
    val purpose: String,          // "unlock-key" | "entitlement"
    val issuedAt: Long,
    val requestSignature: String, // hex (64 bytes) — STK signature
    val deviceInfo: DeviceInfoHint? = null,
    val postedAt: Long,
    val expiresAt: Long,
    /** Boot unlock v2: the request's reply key + the boot key's hybrid signature, verified by the phone. */
    val pq: kotlinx.serialization.json.JsonElement? = null,
) {
    /** Stable id — (domain, nonce) is unique per request. */
    val id: String get() = "$serverDomain#$requestNonceHex"
}

/** The box's self-reported device-info display hint for the "is this my
 *  box?" confirm. NOT signed, NOT the boundary. */
@Serializable
data class DeviceInfoHint(
    val ip: String? = null,
    val region: String? = null,
    val os: String? = null,
    val hostname: String? = null,
    /** First contact (docs/first-contact.md): the box's HMAC under the recipe's enrollment secret,
     *  on its first entitlement request. Checked only by the device holding that secret. */
    val enrollmentProof: String? = null,
    /** "unavailable" when the boot unlock could not use its private relay and asked directly. */
    val privateRelay: String? = null,
)

@Serializable
data class SecretRequestsResponse(
    val username: String,
    val requests: List<PendingSecretRequest> = emptyList(),
)

@Serializable
data class SecretResponseBody(
    val serverDomain: String,
    val requestNonceHex: String,
    val purpose: String,
    val sealed: String,           // hex
    val issuedAt: Long,
)

/** `flagship/watch-boot-delegate/v1` deposit as the boot worker takes and returns it. */
@Serializable
data class WatchBootDepositWire(
    val serverDomain: String,
    val delegatePubHex: String,
    val decryptPubHex: String,
    val keySha256Hex: String,
    val issuedAt: Long,
    val expiresAt: Long,
    val sealedKeyHex: String,
    val signatureHex: String,
) {
    fun toDeposit() = com.flagshipserver.app.core.WatchBootDelegate.Deposit(
        com.flagshipserver.app.core.WatchBootDelegate.Attestation(serverDomain, delegatePubHex, decryptPubHex, keySha256Hex, issuedAt, expiresAt),
        sealedKeyHex,
        signatureHex,
    )

    companion object {
        fun of(d: com.flagshipserver.app.core.WatchBootDelegate.Deposit) = WatchBootDepositWire(
            d.attestation.serverDomain, d.attestation.delegatePubHex, d.attestation.decryptPubHex,
            d.attestation.keySha256Hex, d.attestation.issuedAt, d.attestation.expiresAt, d.sealedKeyHex, d.signatureHex,
        )
    }
}

@Serializable
data class WatchBootDepositBody(val deposit: WatchBootDepositWire)

/** One pending request from GET /api/users/:u/secret-requests, signed by the box. */
@Serializable
data class SignedSecretRequest(
    val serverDomain: String,
    val requestNonceHex: String,
    val stkPub: String,
    val purpose: String,
    val issuedAt: Long,
    val requestSignature: String,
    val expiresAt: Long,
)

@Serializable
data class SignedSecretRequestsResponse(val requests: List<SignedSecretRequest> = emptyList())

@Serializable
data class SealedLuksKeyResponse(
    val serverDomain: String,
    val sealedKey: String,        // hex — sealed FOR the phone
    val sealedAt: Long,
)

/** The `lease` object inside a box-sealed-lease deposit body (matches
 *  handlePostBoxSealedLease). */
@Serializable
data class BoxSealedLeaseWire(
    val serverDomain: String,
    val stkPub: String,           // hex
    val leaseId: String,
    val sealedKey: String,        // hex
    val issuedAt: Long,
    val expiresAt: Long,
    val maxUses: Int? = null,
)

/** The `request` object inside a lease-revoke body. */
@Serializable
data class LeaseRevokeWire(
    val serverDomain: String,
    val leaseId: String,
    val issuedAt: Long,
)

@Serializable
data class LeaseDepositPost(val lease: BoxSealedLeaseWire, val signature: String)

/** The boot worker's lock record for a server (`GET /api/boot/suspension/:domain`). */
@Serializable
data class BootSuspensionStateWire(
    val serverDomain: String,
    val suspended: Boolean,
    val epoch: Long,
    val seq: Long,
    val reason: String? = null,
    val signer: String? = null,
    val orderIssuedAt: Long? = null,
    val updatedAt: Long? = null,
    val signature: String? = null,
)

/** The `order` object of a suspension PUT. Field names match the worker. */
@Serializable
data class BootSuspensionOrderWire(
    val serverDomain: String,
    val epoch: Long,
    val seq: Long,
    val action: String,
    val reason: String,
    val signer: String,
    val issuedAt: Long,
)

@Serializable
data class BootSuspensionPutBody(val order: BootSuspensionOrderWire, val signature: String)

@Serializable
data class BootSuspensionPutReply(
    val durable: Boolean? = null,
    val leasesRevoked: Int? = null,
    val state: BootSuspensionStateWire? = null,
    val code: String? = null,
    val error: String? = null,
    val current: BootSuspensionStateWire? = null,
)

/** What a suspension PUT came to; `durable` is the only thing that means "locked". */
data class BootSuspensionPutResult(
    val durable: Boolean,
    val leasesRevoked: Int = 0,
    val state: BootSuspensionStateWire? = null,
    val refusal: String? = null,
    val status: Int = 200,
)

/** The `{ response }` body for POST {boot}/api/boot/response. */
@Serializable
data class BootResponsePost(val response: SecretResponseBody)

/** Minimal cert presence shape — we only need "is there a cert" to tell a
 *  dead box from a live one, so we decode just one field. Mirrors the iOS
 *  presence-flag decode. */
@Serializable
data class PodCurrentCert(
    val sha256: String? = null,
)

/** A′ pinning — the box's STK-signed daemon-status report tuple, relayed
 *  VERBATIM by `/pods`. Field names match the daemon's wire JSON (which is
 *  what the signature commits to via the canonical bytes in
 *  core.DaemonStatusReport). Every field is defaulted so a partial/garbled
 *  relay still DECODES (and then fails VERIFICATION) instead of failing the
 *  whole pods-list decode. */
@Serializable
data class DaemonStatusReportWire(
    val serverDomain: String = "",
    val certSha256: String? = null,
    val certValidUntil: Long? = null,
    val certIssuer: String? = null,
    val appsServed: List<String> = emptyList(),
    val nonce: String = "",
    val issuedAt: Long = 0,
)

/** `signedStatus` on a `/pods` pod: the verbatim report + the box's STK
 *  signature over its canonical bytes. `.com` can relay or drop this but
 *  cannot forge it — the phone re-verifies under a LOCALLY derived STK. */
@Serializable
data class SignedDaemonStatus(
    val report: DaemonStatusReportWire? = null,
    val signatureHex: String = "",
)

/** PER-BOX relay-trust verdict tuple, relayed VERBATIM by `/pods`. Field names
 *  match the daemon's wire JSON (what the STK signature commits to via the
 *  canonical bytes in core.BoxTrustStatusReport). `relayVerdict` stays a raw
 *  String on the wire; the aggregator maps it to the enum. Every field is
 *  defaulted so a garbled relay still DECODES (then fails VERIFICATION). */
@Serializable
data class BoxTrustStatusReportWire(
    val serverDomain: String = "",
    val relayVerdict: String = "",
    val lockedDown: Boolean = false,
    val failingCertHash: String? = null,
    val coveringExceptionCertHash: String? = null,
    val nonce: String = "",
    val issuedAt: Long = 0,
)

/** `trustStatus` on a `/pods` pod: the verbatim box-trust-status report + the
 *  box's STK signature over its canonical bytes. `.com` can relay or drop this
 *  but cannot forge it — the phone re-verifies under the pod's identityPubKey
 *  (the registered STK). Consumed by core.RelayTrustAggregator. */
@Serializable
data class SignedBoxTrustStatus(
    val report: BoxTrustStatusReportWire? = null,
    val signatureHex: String = "",
)

/** One un-answered box→owner approval request, from the cheap UNAUTHENTICATED
 *  `/pods` digest that drives the Box Request Inbox (docs/box-request-inbox.md).
 *  Detection tier only: `type` is the secret-request purpose; the full signed
 *  request is fetched over the authenticated mailbox path when the owner taps to
 *  satisfy it. Mirrors control-plane `PendingRequestSummary` / iOS
 *  `PendingRequestSummaryWire`. */
@Serializable
data class PendingRequestSummaryWire(
    /** requestNonceHex — the box's reply is keyed by (serverDomain, this). */
    val id: String,
    /** Secret-request purpose: "unlock-key" | "entitlement" | …future types. */
    val type: String,
    /** issuedAt from the signed SecretRequest (ms). */
    val issuedAt: Long = 0,
    /** Row TTL (ms). */
    val expiresAt: Long = 0,
)

/** `health` on a `/pods` pod: the box's latest signed health report as `.com`
 *  relays it (control-plane serverHealth.ts), plus `receivedAt` on the server
 *  clock. Every field is defaulted so a partial relay still decodes; the
 *  verdict (core.ServerHealthVerdict) treats a missing `receivedAt` as no
 *  report. Mirror of iOS. */
@Serializable
data class BoxHealthWire(
    val v: Int? = null,
    val domain: String? = null,
    /** Box clock, ms. */
    val at: Long? = null,
    val uptimeS: Long? = null,
    val memTotalMB: Long? = null,
    val memAvailMB: Long? = null,
    val swapUsedMB: Long? = null,
    /** Kernel OOM kills since boot. */
    val oomKills: Long? = null,
    val daemon: BoxHealthDaemonWire? = null,
    /** The daemon holds a connection to the relay. */
    val tunnel: Boolean? = null,
    val diskUsedPct: Int? = null,
    /** Server clock, ms. */
    val receivedAt: Long? = null,
)

@Serializable
data class BoxHealthDaemonWire(
    /** "active" | "activating" | "deactivating" | "inactive" | "failed" | "reloading". */
    val state: String? = null,
    val restarts: Long? = null,
    val lastExit: Long? = null,
)

/** `/pods` `updateRequired`: the box runs a release from before the one `.com`
 *  needs (control-plane boxUpdateRequired.ts, a 0.2 box under 0.3), so its
 *  certificate can't renew. Mirror of iOS UpdateRequiredWire. */
@Serializable
data class UpdateRequiredWire(
    /** `box-too-old` */
    val reason: String = "box-too-old",
    /** When its current certificate runs out (ms), or null when `.com` doesn't know. */
    val certificateExpiresAt: Long? = null,
)

/** `/pods` `proxyAlert`: the server's outbound proxy isn't working (docs/outbound-proxy.md "Failure handling").
 *  [state] `failing` (the server is offline until the proxy works or the owner changes it) or `fallback` (it
 *  connects directly meanwhile); [code] `unreachable` | `auth` | `refused` | `protocol`. Reported by the box to
 *  `.com`, so it shows even while the box can't be reached. */
@Serializable
data class ProxyAlertWire(
    val state: String,
    val code: String? = null,
    val since: Long = 0,
)

/** Decodes `proxyAlert` leniently: a garbled value (or an unknown state) reads as null. */
object LenientProxyAlertSerializer : kotlinx.serialization.KSerializer<ProxyAlertWire?> {
    override val descriptor = ProxyAlertWire.serializer().nullable.descriptor
    override fun deserialize(decoder: kotlinx.serialization.encoding.Decoder): ProxyAlertWire? {
        val input = decoder as? kotlinx.serialization.json.JsonDecoder
            ?: return runCatching { ProxyAlertWire.serializer().deserialize(decoder) }.getOrNull()
        val element = input.decodeJsonElement()
        if (element !is kotlinx.serialization.json.JsonObject) return null
        return runCatching { input.json.decodeFromJsonElement(ProxyAlertWire.serializer(), element) }.getOrNull()
            ?.takeIf { it.state == "failing" || it.state == "fallback" }
    }
    override fun serialize(encoder: kotlinx.serialization.encoding.Encoder, value: ProxyAlertWire?) {
        if (value == null) encoder.encodeNull() else ProxyAlertWire.serializer().serialize(encoder, value)
    }
}

/** Decodes `updateRequired` leniently: a garbled value reads as null instead
 *  of failing the whole pods-list decode (as iOS's `try?`). */
object LenientUpdateRequiredSerializer : kotlinx.serialization.KSerializer<UpdateRequiredWire?> {
    override val descriptor = UpdateRequiredWire.serializer().nullable.descriptor
    override fun deserialize(decoder: kotlinx.serialization.encoding.Decoder): UpdateRequiredWire? {
        val input = decoder as? kotlinx.serialization.json.JsonDecoder
            ?: return runCatching { UpdateRequiredWire.serializer().deserialize(decoder) }.getOrNull()
        val element = input.decodeJsonElement()
        if (element !is kotlinx.serialization.json.JsonObject) return null
        return runCatching { input.json.decodeFromJsonElement(UpdateRequiredWire.serializer(), element) }.getOrNull()
    }
    override fun serialize(encoder: kotlinx.serialization.encoding.Encoder, value: UpdateRequiredWire?) {
        if (value == null) encoder.encodeNull() else UpdateRequiredWire.serializer().serialize(encoder, value)
    }
}

/** `/pods` `awaitingBackup`: the backup a server waits for, and whether it is restoring it. */
@Serializable
data class AwaitingBackupWire(
    val archiveId: String,
    /** `waiting` | `restoring` */
    val state: String,
)

@Serializable
data class PodDirectoryEntry(
    val serverDomain: String,
    val identityPubKey: String,   // hex (32 bytes) — the STK
    val revokedAt: Long? = null,
    /** Why it was revoked; null while live or from a pre-field Worker. Only
     *  lost / stolen / decommissioned keep a revoked server on the list. */
    val revocationReason: String? = null,
    /** Wall-clock ms of the box's last daemon-status check-in, or null if the
     *  daemon has NEVER reported. A registered server with `lastReported ==
     *  null` AND no cert is a "registered but never came online" box. The
     *  field was already in the /pods response; the phone derives `cameOnline`
     *  from it client-side (no backend change). Mirror of iOS. */
    val lastReported: Long? = null,
    /** Wall-clock ms the box's registration was admitted (`registeredAt` in the
     *  `/pods` wire response). Threaded so the phone can compute a "coming
     *  online" grace window. null ⇒ a pre-field Worker (treated as 0 = no grace).
     *  Mirror of iOS PodDirectoryEntry.registeredAt. */
    val registeredAt: Long? = null,
    /** Present when the daemon has reported a real cert. Decoded as a presence
     *  signal for `cameOnline`. */
    val currentCert: PodCurrentCert? = null,
    /** A′ pinning — the STK-signed daemon-status report relayed verbatim, or
     *  null when the daemon never reported (or `.com` dropped it). Consumed by
     *  core.CertPinRegistry; defaulted for mixed-deploy tolerance. */
    val signedStatus: SignedDaemonStatus? = null,
    /** PER-BOX relay-trust verdict — the box's separately STK-signed
     *  box-trust-status envelope, relayed VERBATIM. The phone re-verifies it
     *  under `identityPubKey` and aggregates the untrusted ones BY
     *  `failingCertHash` across all pods (core.RelayTrustAggregator). null when
     *  the box reports no trust status (old daemon). Defaulted for
     *  mixed-deploy tolerance. Mirror of iOS PodDirectoryEntry.trustStatus. */
    val trustStatus: SignedBoxTrustStatus? = null,
    /** The typed Box Request Inbox digest for this pod (docs/box-request-inbox.md)
     *  — the list of approvals this box is currently asking its owner for
     *  (`unlock-key`, `entitlement`, …future types). The unified client inbox is
     *  the flatMap of this across pods; it replaced the old compat
     *  `awaitingUnlock` / `awaitingEntitlement` booleans (dropped from /pods once
     *  every surface read this). Defaulted ⇒ absent is empty. Mirror of iOS. */
    val pendingRequests: List<PendingRequestSummaryWire> = emptyList(),
    /** HONEST LIVENESS (Fix A) — the server-authoritative reachability for this
     *  box, computed by `.com` from the daemon-status heartbeat against a
     *  freshness window: `"live"` | `"unreachable"` | `"never"`. null ⇒ a
     *  pre-field Worker (the reconciler falls back to the registration-derived
     *  `cameOnline` path). Mirror of iOS PodDirectoryEntry.liveness. */
    val liveness: String? = null,
    /** Wall-clock ms since the box's last heartbeat (`lastSeenMsAgo`), or null
     *  if it never checked in / a pre-field Worker. Humanized into "offline —
     *  last seen <…>" for an `unreachable` box. Mirror of iOS. */
    val lastSeenMsAgo: Long? = null,
    /** Per-service leadership (Phase 6) — the service slugs this box currently
     *  LEADS, relayed verbatim from `/pods` (`leadsServices`). Additive; absent ⇒
     *  empty (a pre-field Worker, or the box leads nothing). Defaulted so a
     *  garbled/absent value yields [] rather than failing the whole pods-list
     *  decode. Mirror of iOS PodDirectoryEntry.leadsServices. */
    val leadsServices: List<String> = emptyList(),
    /** Latest box health report; null on a box that doesn't send one yet. */
    val health: BoxHealthWire? = null,
    /** `issuedAt` of the server order this box last reported holding
     *  (docs/server-order.md); null when none or unknown. */
    val orderIssuedAt: Long? = null,
    /** The box was created to restore a backup and is waiting for it (or
     *  restoring it): Home says so. Advisory, from the box's heartbeat; null
     *  once the backup is in (docs/server-backup-and-clone.md). */
    val awaitingBackup: AwaitingBackupWire? = null,
    /** The box runs a release this `.com` no longer fully serves (a 0.2 box
     *  under 0.3): Home and its page tell the owner to update it. null when it
     *  needs none (and for demo accounts, which Flagship updates itself). */
    @Serializable(with = LenientUpdateRequiredSerializer::class)
    val updateRequired: UpdateRequiredWire? = null,
    /** The server's outbound proxy isn't working; null when it works, none is set, or an older `.com`. */
    @Serializable(with = LenientProxyAlertSerializer::class)
    val proxyAlert: ProxyAlertWire? = null,
) {
    /** A box that has reported daemon status OR holds a cert has come online
     *  at least once. Mirror of iOS PodDirectoryEntry.cameOnline. */
    val cameOnline: Boolean get() = lastReported != null || currentCert != null
}

/** #56 — an active outstanding install order, surfaced in the SAME
 *  unauthenticated `/pods` response as registered servers. A just-created,
 *  not-yet-registered server now rides this list instead of the fragile
 *  biometric-IRK `outstanding-orders` path, so a list refresh triggers NO
 *  biometric prompt. Mirrors control-plane `PendingPodEntry` /
 *  iOS `PendingPodEntry`.
 *
 *  `orderRef` — NOT the raw auth-code serial — identifies the order:
 *  `hex(sha256("flagship/order-ref/v1|" + serial))` (core.OrderRef). The
 *  serial is a provision-status write capability, so it never rides this
 *  unauthenticated response; a device that minted the order computes the
 *  same ref locally to reconcile, and keeps polling deep install progress
 *  with its locally-stored serial. Defaulted for mixed-deploy tolerance. */
@Serializable
data class PendingPodEntry(
    val orderRef: String = "",
    val serverName: String,
    /** `<serverName>.<username>.flagship.services` — the reserved FQDN,
     *  identical whether or not the box has registered yet. */
    val fqdn: String,
    /** Latest reported provisioning phase, or null on any lookup failure. */
    val phase: String? = null,
    val createdAt: Long = 0,
    val state: String = "pending",
)

@Serializable
data class PodsDirectoryResponse(
    val username: String,
    val pods: List<PodDirectoryEntry> = emptyList(),
    /** #56 — active outstanding orders, merged into the same fetch. Has a
     *  default so a pre-#56 Worker response (no `pending` key) still decodes. */
    val pending: List<PendingPodEntry> = emptyList(),
    /** The owner's signed server order (docs/server-order.md), or null. */
    val serverOrder: com.flagshipserver.app.core.ServerOrderWire? = null,
) {
    /** The STK registered for `serverDomain` (case-insensitive, non-
     *  revoked). Null when the directory can't vouch for the box. */
    fun identityPubKey(forServerDomain: String): String? {
        val target = forServerDomain.lowercase()
        return pods.firstOrNull {
            it.serverDomain.lowercase() == target && it.revokedAt == null
        }?.identityPubKey
    }
}

/** The wire shape of `GET /api/users/:u/stream` — the live-update channel. A
 *  SUPERSET of [PodsDirectoryResponse] (same `pods`/`pending`) plus the opaque
 *  `cursor` the client echoes back to detect change. Decodes with the SAME
 *  lenient defaults, so the projection into AppState is identical whether the
 *  data arrived via the stream or the fallback fetch. */
@Serializable
data class LiveSyncResponse(
    /** Opaque change-detection cursor — store it, echo it back next request. */
    val cursor: String = "",
    val username: String,
    val pods: List<PodDirectoryEntry> = emptyList(),
    val pending: List<PendingPodEntry> = emptyList(),
    val serverOrder: com.flagshipserver.app.core.ServerOrderWire? = null,
) {
    /** Project to the `/pods`-shaped directory the reconciler consumes (it
     *  doesn't need the cursor). Lets the same reconcile path serve both the
     *  live stream and the fallback fetch with no branching. */
    val directory: PodsDirectoryResponse
        get() = PodsDirectoryResponse(username, pods, pending, serverOrder)
}

// MARK: - Live

class LiveSecretMailboxClient(
    private val transport: JsonHttpTransport,
    baseUrl: String = DEFAULT_BASE_URL,
    bootBaseUrl: String = DEFAULT_BOOT_BASE_URL,
    /** A′ pinning — observer invoked with every decoded `/pods` response so
     *  the wiring layer can feed core.CertPinRegistry. LIVE-only by
     *  construction (the mock never calls it ⇒ demo/mock sessions can never
     *  install pins). Failures are swallowed: pin maintenance must never
     *  break the directory fetch or list rendering. */
    private val onPods: ((PodsDirectoryResponse) -> Unit)? = null,
) : SecretMailboxClient {
    private val base = baseUrl.trimEnd('/')
    private val bootBase = bootBaseUrl.trimEnd('/')

    companion object {
        /** Control-plane apex + boot sub-origin, via [Endpoints] (prod-default
         *  + test override). The dedicated boot worker — lease deposit/revoke
         *  + sealed-response post land there (separate host so an enterprise
         *  clone can self-host). */
        val DEFAULT_BASE_URL: String get() = Endpoints.controlBaseUrl
        val DEFAULT_BOOT_BASE_URL: String get() = Endpoints.bootBaseUrl
    }

    override suspend fun fetchPendingRequests(auth: MailboxAuthEnvelope): SecretRequestsResponse =
        // The list is IRK-signed in the body; the Worker exposes it as POST
        // as well as GET (a GET with a body is awkward for OkHttp).
        transport.postJsonForResponse(
            "$base/api/secret-requests", auth,
            serializer = MailboxAuthEnvelope.serializer(),
            responseSerializer = SecretRequestsResponse.serializer(),
        )

    override suspend fun postResponse(response: SecretResponseBody, bootAuth: String) {
        val bytes = transport.json
            .encodeToString(BootResponsePost.serializer(), BootResponsePost(response))
            .toByteArray(Charsets.UTF_8)
        transport.execute(
            method = "POST",
            url = "$bootBase/api/boot/response",
            body = bytes,
            contentType = "application/json",
            extraHeaders = mapOf("Authorization" to bootAuth),
            accept = setOf(200, 201, 204),
        )
    }

    // `.com` hands the IRK-sealed disk key only to the account's own devices.
    override suspend fun fetchSealedLuksKey(serverDomain: String, username: String): SealedLuksKeyResponse {
        val encoded = java.net.URLEncoder.encode(serverDomain, "UTF-8")
        return AccountReadTokens.authorize(username) { auth ->
            transport.getJson(
                "$base/api/server/$encoded/sealed-luks-key",
                responseSerializer = SealedLuksKeyResponse.serializer(),
                extraHeaders = auth,
            )
        }
    }

    override suspend fun postRekeyDeposit(serverDomain: String, carrier: kotlinx.serialization.json.JsonObject): Int =
        postStatus("$base/api/server/${java.net.URLEncoder.encode(serverDomain.lowercase(), "UTF-8")}/rekey-deposit",
            kotlinx.serialization.json.buildJsonObject { put("deposit", carrier) }.toString())

    override suspend fun postSealedLuksKeyRekey(serverDomain: String, body: kotlinx.serialization.json.JsonObject): Int =
        postStatus("$base/api/server/${java.net.URLEncoder.encode(serverDomain.lowercase(), "UTF-8")}/sealed-luks-key/rekey", body.toString())

    override suspend fun postSealedLuksKeyHybrid(serverDomain: String, body: kotlinx.serialization.json.JsonObject): Int =
        postStatus("$base/api/server/${java.net.URLEncoder.encode(serverDomain.lowercase(), "UTF-8")}/sealed-luks-key/hybrid", body.toString())

    override suspend fun putAccountKem(username: String, binding: kotlinx.serialization.json.JsonObject): Int =
        postStatus("$base/api/accounts/${java.net.URLEncoder.encode(username.lowercase(), "UTF-8")}/account-kem", binding.toString(), method = "PUT")

    private suspend fun postStatus(url: String, json: String, method: String = "POST"): Int = runCatching {
        transport.execute(
            method = method, url = url, body = json.toByteArray(Charsets.UTF_8), contentType = "application/json",
            accept = (200..599).toSet(),
        ).status
    }.getOrDefault(0)

    override suspend fun fetchBootKeyBinding(serverDomain: String): com.flagshipserver.app.core.BootKeyBindingWire? {
        val encoded = java.net.URLEncoder.encode(serverDomain.lowercase(), "UTF-8")
        val r = transport.execute("GET", "$base/api/server/$encoded/boot-key", accept = setOf(200, 404))
        if (r.status != 200) return null
        return com.flagshipserver.app.core.BootKey.parse(String(r.body, Charsets.UTF_8))
    }

    override suspend fun fetchBoxKem(serverDomain: String): kotlinx.serialization.json.JsonElement? {
        val encoded = java.net.URLEncoder.encode(serverDomain.lowercase(), "UTF-8")
        val r = transport.execute("GET", "$base/api/server/$encoded/box-kem", accept = setOf(200, 404))
        if (r.status != 200) return null
        return runCatching { kotlinx.serialization.json.Json.parseToJsonElement(String(r.body, Charsets.UTF_8)) }.getOrNull()
    }

    override suspend fun fetchPqKeyBinding(serverDomain: String): kotlinx.serialization.json.JsonElement? {
        val encoded = java.net.URLEncoder.encode(serverDomain.lowercase(), "UTF-8")
        val r = transport.execute("GET", "$base/api/server/$encoded/pq-key-binding", accept = setOf(200, 404))
        if (r.status != 200) return null
        return runCatching { kotlinx.serialization.json.Json.parseToJsonElement(String(r.body, Charsets.UTF_8)) }.getOrNull()
    }

    override suspend fun fetchPods(username: String): PodsDirectoryResponse {
        val encoded = java.net.URLEncoder.encode(username, "UTF-8")
        val response = AccountReadTokens.authorize(username) { auth ->
            transport.getJson(
                "$base/api/users/$encoded/pods",
                responseSerializer = PodsDirectoryResponse.serializer(),
                extraHeaders = auth,
            )
        }
        onPods?.let { observe -> runCatching { observe(response) } }
        return response
    }

    override suspend fun fetchLiveSync(username: String, cursor: String?): LiveSyncResponse {
        val encoded = java.net.URLEncoder.encode(username, "UTF-8")
        var url = "$base/api/users/$encoded/stream"
        if (!cursor.isNullOrEmpty()) {
            url += "?cursor=${java.net.URLEncoder.encode(cursor, "UTF-8")}"
        }
        // The hanging GET holds up to ~25s server-side; the transport's read
        // timeout must allow that (the caller falls back to /pods on a real
        // error). The stream carries the same `signedStatus` as /pods, so reuse
        // the A′-pin observer off the projected directory.
        val response = AccountReadTokens.authorize(username) { auth ->
            transport.getJson(
                url,
                responseSerializer = LiveSyncResponse.serializer(),
                extraHeaders = auth,
            )
        }
        onPods?.let { observe -> runCatching { observe(response.directory) } }
        return response
    }

    override suspend fun depositBoxSealedLease(lease: BoxSealedLeaseWire, signatureHex: String, bootAuth: String) {
        val bytes = transport.json
            .encodeToString(LeaseDepositPost.serializer(), LeaseDepositPost(lease, signatureHex))
            .toByteArray(Charsets.UTF_8)
        transport.execute(
            method = "PUT",
            url = "$bootBase/api/boot/lease",
            body = bytes,
            contentType = "application/json",
            extraHeaders = mapOf("Authorization" to bootAuth),
            accept = setOf(200, 201),
        )
    }

    override suspend fun revokeBoxSealedLease(request: LeaseRevokeWire, bootAuth: String) {
        // FQDN + hex leaseId are URL-safe, so the literal path matches the
        // one the bootAuth signature commits to (the gate binds it exactly).
        transport.execute(
            method = "DELETE",
            url = "$bootBase/api/boot/lease/${request.serverDomain}/${request.leaseId}",
            body = null,
            contentType = null,
            extraHeaders = mapOf("Authorization" to bootAuth),
            accept = setOf(200, 204),
        )
    }

    override suspend fun putWatchBootKey(deposit: WatchBootDepositWire, bootAuth: String) {
        val bytes = transport.json
            .encodeToString(WatchBootDepositBody.serializer(), WatchBootDepositBody(deposit))
            .toByteArray(Charsets.UTF_8)
        transport.execute(
            method = "PUT",
            url = "$bootBase/api/boot/watch-key",
            body = bytes,
            contentType = "application/json",
            extraHeaders = mapOf("Authorization" to bootAuth),
            accept = setOf(200, 201),
        )
    }

    override suspend fun readSecretRequests(username: String): SignedSecretRequestsResponse {
        val encoded = java.net.URLEncoder.encode(username, "UTF-8")
        return AccountReadTokens.authorize(username) { auth ->
            transport.getJson(
                "$base/api/users/$encoded/secret-requests",
                responseSerializer = SignedSecretRequestsResponse.serializer(),
                extraHeaders = auth,
            )
        }
    }

    override suspend fun getWatchBootKey(serverDomain: String, bootAuth: String): WatchBootDepositWire =
        transport.getJson(
            url = "$bootBase/api/boot/watch-key/$serverDomain",
            responseSerializer = WatchBootDepositBody.serializer(),
            extraHeaders = mapOf("Authorization" to bootAuth),
        ).deposit

    override suspend fun deleteWatchBootKey(serverDomain: String, bootAuth: String) {
        transport.execute(
            method = "DELETE",
            url = "$bootBase/api/boot/watch-key/$serverDomain",
            body = null,
            contentType = null,
            extraHeaders = mapOf("Authorization" to bootAuth),
            accept = setOf(200, 204),
        )
    }

    override suspend fun readBootSuspension(serverDomain: String, bootAuth: String): BootSuspensionStateWire =
        transport.getJson(
            url = "$bootBase/api/boot/suspension/$serverDomain",
            responseSerializer = BootSuspensionStateWire.serializer(),
            extraHeaders = mapOf("Authorization" to bootAuth),
        )

    override suspend fun putBootSuspension(
        order: BootSuspensionOrderWire,
        signatureHex: String,
        bootAuth: String,
    ): BootSuspensionPutResult {
        val bytes = transport.json
            .encodeToString(BootSuspensionPutBody.serializer(), BootSuspensionPutBody(order, signatureHex))
            .toByteArray(Charsets.UTF_8)
        val res = transport.execute(
            method = "PUT",
            url = "$bootBase/api/boot/suspension",
            body = bytes,
            contentType = "application/json",
            extraHeaders = mapOf("Authorization" to bootAuth),
            accept = setOf(200, 400, 403, 404, 409, 503),
        )
        val reply = runCatching {
            transport.json.decodeFromString(BootSuspensionPutReply.serializer(), String(res.body, Charsets.UTF_8))
        }.getOrNull()
        if (res.status == 200 && reply?.durable == true) {
            return BootSuspensionPutResult(durable = true, leasesRevoked = reply.leasesRevoked ?: 0, state = reply.state, status = res.status)
        }
        if (res.status == 503) return BootSuspensionPutResult(durable = false, refusal = "not-durable", status = res.status)
        return BootSuspensionPutResult(
            durable = false,
            state = reply?.current,
            refusal = reply?.code ?: reply?.error ?: "refused",
            status = res.status,
        )
    }

    override suspend fun revokeAllBoxSealedLeases(serverDomain: String, bootAuth: String) {
        transport.execute(
            method = "DELETE",
            url = "$bootBase/api/boot/lease/$serverDomain",
            body = null,
            contentType = null,
            extraHeaders = mapOf("Authorization" to bootAuth),
            accept = setOf(200, 204),
        )
    }

    override suspend fun depositPairing(serverDomain: String, body: PairingDepositBody) {
        // The pairing deposit is on `.com` (identity plane), not the boot worker.
        val encoded = java.net.URLEncoder.encode(serverDomain, "UTF-8")
        val bytes = transport.json
            .encodeToString(PairingDepositBody.serializer(), body)
            .toByteArray(Charsets.UTF_8)
        transport.execute(
            method = "POST",
            url = "$base/api/server/$encoded/pairing-deposit",
            body = bytes,
            contentType = "application/json",
            accept = setOf(200),
        )
    }

    override suspend fun depositEntitlement(serverDomain: String, body: PairingDepositBody) {
        val encoded = java.net.URLEncoder.encode(serverDomain, "UTF-8")
        val bytes = transport.json
            .encodeToString(PairingDepositBody.serializer(), body)
            .toByteArray(Charsets.UTF_8)
        transport.execute(
            method = "POST",
            url = "$base/api/server/$encoded/entitlement-deposit",
            body = bytes,
            contentType = "application/json",
            accept = setOf(200),
        )
    }

    override suspend fun depositSwk(serverDomain: String, body: PairingDepositBody) {
        val encoded = java.net.URLEncoder.encode(serverDomain, "UTF-8")
        val bytes = transport.json
            .encodeToString(PairingDepositBody.serializer(), body)
            .toByteArray(Charsets.UTF_8)
        transport.execute(
            method = "POST",
            url = "$base/api/server/$encoded/swk-deposit",
            body = bytes,
            contentType = "application/json",
            accept = setOf(200),
        )
    }

    override suspend fun depositCgk(serverDomain: String, body: PairingDepositBody) {
        val encoded = java.net.URLEncoder.encode(serverDomain, "UTF-8")
        val bytes = transport.json
            .encodeToString(PairingDepositBody.serializer(), body)
            .toByteArray(Charsets.UTF_8)
        transport.execute(
            method = "POST",
            url = "$base/api/server/$encoded/cgk-deposit",
            body = bytes,
            contentType = "application/json",
            accept = setOf(200),
        )
    }

    override suspend fun postServerOrder(username: String, wire: com.flagshipserver.app.core.ServerOrderWire) {
        val encoded = java.net.URLEncoder.encode(username.lowercase(), "UTF-8")
        val bytes = transport.json
            .encodeToString(com.flagshipserver.app.core.ServerOrderWire.serializer(), wire)
            .toByteArray(Charsets.UTF_8)
        transport.execute(
            method = "POST",
            url = "$base/api/accounts/$encoded/server-order",
            body = bytes,
            contentType = "application/json",
            accept = setOf(200),
        )
    }

    private suspend fun <T> postAccount(username: String, tail: String, body: T, serializer: kotlinx.serialization.KSerializer<T>): ByteArray {
        val encoded = java.net.URLEncoder.encode(username.lowercase(), "UTF-8")
        return transport.execute(
            method = "POST",
            url = "$base/api/accounts/$encoded/$tail",
            body = transport.json.encodeToString(serializer, body).toByteArray(Charsets.UTF_8),
            contentType = "application/json",
            accept = setOf(200, 201),
        ).body
    }

    override suspend fun fetchServing(username: String): AccountServingResponse {
        val encoded = java.net.URLEncoder.encode(username.lowercase(), "UTF-8")
        return AccountReadTokens.authorize(username) { auth ->
            transport.getJson(
                "$base/api/accounts/$encoded/serving",
                responseSerializer = AccountServingResponse.serializer(),
                extraHeaders = auth,
            )
        }
    }

    override suspend fun postServingPolicy(username: String, body: ServingPolicyPost) {
        postAccount(username, "serving-policy", body, ServingPolicyPost.serializer())
    }

    override suspend fun postRenewalDelegation(username: String, body: RenewalDelegationPost) {
        postAccount(username, "renewal-delegations", body, RenewalDelegationPost.serializer())
    }

    override suspend fun postServingLeases(username: String, body: ServingLeasesPost): ServingLeasesResult {
        val bytes = postAccount(username, "serving-leases", body, ServingLeasesPost.serializer())
        return runCatching { transport.json.decodeFromString(ServingLeasesResult.serializer(), String(bytes, Charsets.UTF_8)) }
            .getOrDefault(ServingLeasesResult(accepted = body.leases.size))
    }

    override suspend fun depositDecommission(serverDomain: String, body: DecommissionDepositBody) {
        val encoded = java.net.URLEncoder.encode(serverDomain, "UTF-8")
        val bytes = transport.json
            .encodeToString(DecommissionDepositBody.serializer(), body)
            .toByteArray(Charsets.UTF_8)
        transport.execute(
            method = "POST",
            url = "$base/api/server/$encoded/decommission",
            body = bytes,
            contentType = "application/json",
            accept = setOf(200),
        )
    }

    override suspend fun depositUpdate(serverDomain: String, body: UpdateDepositBody) {
        val encoded = java.net.URLEncoder.encode(serverDomain, "UTF-8")
        val bytes = transport.json
            .encodeToString(UpdateDepositBody.serializer(), body)
            .toByteArray(Charsets.UTF_8)
        transport.execute(
            method = "POST",
            url = "$base/api/server/$encoded/update",
            body = bytes,
            contentType = "application/json",
            accept = setOf(200),
        )
    }

    override suspend fun depositMigrationStart(serverDomain: String, body: MigrationStartBody) {
        val encoded = java.net.URLEncoder.encode(serverDomain, "UTF-8")
        val bytes = transport.json
            .encodeToString(MigrationStartBody.serializer(), body)
            .toByteArray(Charsets.UTF_8)
        transport.execute(
            method = "POST",
            url = "$base/api/server/$encoded/migration",
            body = bytes,
            contentType = "application/json",
            accept = setOf(200),
        )
    }

    override suspend fun fetchMigration(serverDomain: String): MigrationSession? {
        val encoded = java.net.URLEncoder.encode(serverDomain, "UTF-8")
        val resp = transport.execute(
            method = "GET",
            url = "$base/api/server/$encoded/migration",
            accept = setOf(200, 404),
        )
        if (resp.status == 404) return null
        return transport.json.decodeFromString(
            MigrationSession.serializer(), String(resp.body, Charsets.UTF_8),
        )
    }

    override suspend fun depositMigrationConfirmReady(serverDomain: String, body: MigrationControlBody) {
        val encoded = java.net.URLEncoder.encode(serverDomain, "UTF-8")
        val bytes = transport.json
            .encodeToString(MigrationControlBody.serializer(), body)
            .toByteArray(Charsets.UTF_8)
        transport.execute(
            method = "POST",
            url = "$base/api/server/$encoded/migration/confirm-ready",
            body = bytes,
            contentType = "application/json",
            accept = setOf(200),
        )
    }

    override suspend fun depositMigrationFreeze(serverDomain: String, body: DecommissionDepositBody) {
        val encoded = java.net.URLEncoder.encode(serverDomain, "UTF-8")
        val bytes = transport.json
            .encodeToString(DecommissionDepositBody.serializer(), body)
            .toByteArray(Charsets.UTF_8)
        transport.execute(
            method = "POST",
            url = "$base/api/server/$encoded/migration/freeze",
            body = bytes,
            contentType = "application/json",
            accept = setOf(200),
        )
    }

    override suspend fun depositMigrationAbort(serverDomain: String, body: MigrationControlBody) {
        val encoded = java.net.URLEncoder.encode(serverDomain, "UTF-8")
        val bytes = transport.json
            .encodeToString(MigrationControlBody.serializer(), body)
            .toByteArray(Charsets.UTF_8)
        transport.execute(
            method = "POST",
            url = "$base/api/server/$encoded/migration/abort",
            body = bytes,
            contentType = "application/json",
            accept = setOf(200),
        )
    }

    override suspend fun fetchReleases(currentCommit: String, refresh: Boolean): ReleaseCatalogResponse {
        val encoded = java.net.URLEncoder.encode(currentCommit, "UTF-8")
        return transport.getJson(
            "$base/api/releases?current=$encoded" + if (refresh) "&refresh=1" else "",
            responseSerializer = ReleaseCatalogResponse.serializer(),
        )
    }
}

// MARK: - Mock

/** A hybrid signature beside an order's classical one (`{suite, signature}`, lowercase hex). */
@Serializable
data class PqSignatureWire(val suite: String, val signature: String)
