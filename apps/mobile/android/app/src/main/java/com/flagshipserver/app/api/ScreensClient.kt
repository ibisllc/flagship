// Kotlin mirror of FlagshipAPI/Client/ScreensClient.swift.
//
// All paired-session-gated endpoints on the user's pod
// (`<server>.<user>.flagship.services`). Two implementations:
//   - MockScreensClient — in-memory fixtures, used in tests + previews
//   - LiveScreensClient — OkHttp + `x-flagship-session` header (stub)
//
// MIRRORS: packages/server-daemon/src/screens/screensHttp.ts
// When the contract changes, update both this file AND
// apps/mobile/ios/Sources/FlagshipAPI/Client/ScreensClient.swift in
// the same commit.

package com.flagshipserver.app.api

import com.flagshipserver.app.core.FSStrings
import com.flagshipserver.app.R
import com.flagshipserver.app.core.UserErrorText
import kotlinx.coroutines.flow.Flow
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive

interface ScreensClient {
    // P1.1 server-detail
    suspend fun serverDetail(): ServerDetailResponse

    /** `GET /api/screens/outbound-proxy` (docs/outbound-proxy.md). */
    suspend fun outboundProxy(): OutboundProxySummary =
        throw ScreensError.NotImplemented("outbound proxy")

    /** `POST /api/screens/outbound-proxy`: apply the owner's signed proxy order. */
    suspend fun outboundProxySet(req: OutboundProxySetRequest): OutboundProxySetResponse =
        throw ScreensError.NotImplemented("outbound proxy")

    /** Endorsed releases the box verified for itself (GET /api/screens/updates). */
    suspend fun serverUpdates(refresh: Boolean): ReleaseCatalogResponse =
        throw ScreensError.NotImplemented("release list")

    // P1.2 apps-list
    suspend fun appsList(): AppsListResponse

    // P1.3 app-detail
    suspend fun appDetail(serviceId: String): AppDetailResponse

    // P1.4 marketplace-browse
    suspend fun marketplaceBrowse(): MarketplaceBrowseResponse

    // Marketplace install (docs/marketplace.md "Installing"): POST the owner's
    // signed `flagship/marketplace-install/v1` order to the server
    // (`POST /api/screens/marketplace/install`). The server downloads exactly
    // the bundle the order names from `.com`, checks it and builds it. A
    // refusal throws [ScreensError.Http]; [boxError] reads its sentence.
    suspend fun installFromMarketplace(envelope: MarketplaceInstallEnvelope): MarketplaceInstallResponse

    // Report a listing to `.com` (`POST /api/marketplace/<creator>/<slug>/report`,
    // no account). [reason] is one of [MARKETPLACE_REPORT_REASONS].
    suspend fun reportMarketplaceListing(creator: String, slug: String, reason: String)

    // P1.5 vibe-code/start
    suspend fun vibeCodeStart(req: VibeCodeStartRequest): VibeCodeStartResponse

    // P1.7 vibe-code/:id
    suspend fun vibeCodeStatus(sessionId: String): VibeCodeStatusResponse

    // P1.10 browser-tabs/list/:serviceId
    suspend fun browserTabsList(serviceId: String): BrowserTabsListResponse

    // P1.12 paired-sessions/list
    suspend fun pairedSessionsList(): PairedSessionsListResponse

    // P1.13 paired-sessions/:tokenPrefix
    suspend fun revokePairedSession(tokenPrefix: String)

    // P1.14 orders/send
    suspend fun ordersSend(req: OrdersSendRequest): OrdersSendResponse

    // P1.17 url-controller/owned
    suspend fun urlControllerOwned(): UrlControllerOwnedResponse

    // P1.18 url-controller/claim
    suspend fun urlControllerClaim(req: UrlControllerClaimRequest): UrlControllerClaimResponse

    // P1.19 app-backup/start
    suspend fun appBackupStart(req: AppBackupStartRequest): AppBackupStartResponse

    /** The finished archive at `fetchPath` (`/api/backups/<id>`). The server hands
     *  it out once and deletes it. */
    suspend fun appBackupFetch(fetchPath: String): ByteArray =
        throw ScreensError.NotImplemented("app backup download")

    // P1.21 server-metrics (extension)
    suspend fun serverMetrics(podId: String): ServerMetricsResponse

    // P1.22 custom-domain verify (extension)
    suspend fun verifyCustomDomain(req: VerifyCustomDomainRequest): VerifyCustomDomainResponse

    // P1.23 post-recovery status — daemon's J.3/J.4 reattach snapshot
    suspend fun postRecoveryStatus(): PostRecoveryStatusResponse

    /** GET /api/screens/account-key/status (docs/account-key-rotation.md): the account-key epoch this box
     *  verified itself and whether it can follow a rotation. Null from a client that can't ask. */
    suspend fun accountKeyStatus(): AccountKeyStatusResponse? = null

    // W10 — per-app env-var KV editor. Values flow ONLY through /set;
    // /list returns names only; /unset removes a name.
    suspend fun serviceEnvList(appId: String): ServiceEnvListResponse
    suspend fun serviceEnvSet(appId: String, req: ServiceEnvSetRequest): ServiceEnvOpResponse
    suspend fun serviceEnvUnset(appId: String, req: ServiceEnvUnsetRequest): ServiceEnvOpResponse

    // W10 — vibe-code session public state + reply.
    suspend fun vibeCodeSessionState(sessionId: String): VibeCodeSessionPublicState
    suspend fun vibeCodeSessionReply(sessionId: String, req: VibeCodeReplyRequest): VibeCodeReplyResponse

    /** Deploy a `ready-to-deploy` scratch (vibe-code) session: builds the
     *  emitted manifest + files into a container and installs it on the box.
     *  Hits the daemon's legacy `POST /api/llm/sessions/<id>/deploy` — the only
     *  deploy trigger for scratch sessions (the WS stream is a pure relay and
     *  never auto-deploys). Returns `{ok, serviceId, url}` (same shape as the
     *  build-modes deploy). Mirror of iOS ScreensClient.vibeCodeDeploy. */
    suspend fun vibeCodeDeploy(sessionId: String): BuildDeployResponse

    /** `POST /api/llm/sessions/<id>/deploy {background:true}`: start the
     *  staged deploy and follow it on [vibeCodeStatus]. An older box ignores
     *  `background` and answers when it's live. Default: the waiting call. */
    /** [credential]: the owner's current AI key (relay setting included), so a
     *  retry after turning the relay off uses the new setting. */
    suspend fun vibeCodeDeployStart(sessionId: String, credential: BuildCredential? = null): VibeCodeDeployReply {
        val r = vibeCodeDeploy(sessionId)
        return VibeCodeDeployReply(ok = r.ok, serviceId = r.serviceId, url = r.url, inviteOnly = r.inviteOnly)
    }

    /** The daemon's live vibe-code sessions (legacy `GET /api/llm/sessions`,
     *  same paired-session auth as [vibeCodeDeploy]). */
    suspend fun vibeCodeSessions(): VibeCodeSessionsResponse = VibeCodeSessionsResponse()

    /** Is this name free for a new service? Boxes too old to answer say yes;
     *  they refuse a clash at deploy instead. */
    suspend fun vibeCodeNameCheck(name: String): VibeCodeNameCheck = VibeCodeNameCheck.Unknown

    /** `POST /api/screens/ai/models {credential}`: the model menu for this
     *  credential (the key is used for this one call). */
    suspend fun aiModels(credential: BuildCredential?): AiModelsResponse =
        throw ScreensError.NotImplemented("model menu")

    /** Stop a build session and delete it, its files and its AI key, which
     *  frees its name. */
    suspend fun vibeCodeDiscard(sessionId: String): Unit =
        throw ScreensError.NotImplemented("discard")

    /** `POST /api/screens/adapter-report/:serviceId {detail}`: tell the public
     *  store the adaptation this service was built from has a problem. */
    suspend fun adapterReport(serviceId: String, detail: String): Unit =
        throw ScreensError.NotImplemented("report")

    /** `POST /api/screens/services/:serviceId/egress`: apply the owner's signed
     *  internet approval for a live app (`hosts: []` revokes). */
    suspend fun serviceEgressSet(serviceId: String, req: AppEgressRequest): AppEgressResponse =
        throw ScreensError.NotImplemented("internet approval")

    /** `GET /api/screens/services/:serviceId/access`: the app's access list
     *  and the hosts waiting for an answer (§3a). */
    suspend fun serviceAccess(serviceId: String): AppAccessState =
        throw ScreensError.NotImplemented("access list")

    /** `POST /api/screens/services/:serviceId/access`: apply the owner's
     *  signed list. */
    suspend fun serviceAccessSet(serviceId: String, req: AppAccessSetRequest): AppAccessSetResponse =
        throw ScreensError.NotImplemented("access list")

    /** `POST /api/screens/services/:serviceId/access/dismiss`: forget a
     *  pending request without changing the list (unsigned). */
    suspend fun serviceAccessDismiss(serviceId: String, host: String): Unit =
        throw ScreensError.NotImplemented("access list")

    /** `POST /api/screens/services/:serviceId/access/draft/dismiss`: discard
     *  a suggested list (unsigned: a draft opens nothing). */
    suspend fun serviceAccessDraftDismiss(serviceId: String): Unit =
        throw ScreensError.NotImplemented("access list")

    /** `GET /api/screens/services/:serviceId/db` (docs/app-apis.md §6): each
     *  Postgres store's tables. Owner sessions only (a companion gets 403); a
     *  box without the Database section answers 404. */
    suspend fun serviceDb(serviceId: String): AppDbOverview =
        throw ScreensError.NotImplemented("database")

    /** `GET …/db/:store/tables/:table?offset&limit`: one page of rows. */
    suspend fun serviceDbTable(serviceId: String, store: String, table: String, offset: Int, limit: Int): AppDbRows =
        throw ScreensError.NotImplemented("database")

    /** `GET …/db/:store/tables/:table/export.csv`: the whole table as CSV. */
    suspend fun serviceDbExportCsv(serviceId: String, store: String, table: String): ByteArray =
        throw ScreensError.NotImplemented("database")

    /** `POST …/db/:store/query`: READ ONLY unless it carries a signed grant. */
    suspend fun serviceDbQuery(serviceId: String, store: String, req: AppDbQueryRequest): AppDbQueryResult =
        throw ScreensError.NotImplemented("database")

    /** `GET /api/screens/services/:serviceId/members` (Access control): the
     *  members, their grants and ranks. Owner sessions only (companions get 403). */
    suspend fun appMembers(serviceId: String): AppMembersResponse =
        throw ScreensError.NotImplemented("app members")

    /** `POST …/members/rank`: an admin's signed `flagship/app-rank/v1` order
     *  (409: a newer order won, sign again; 403: not an admin). */
    suspend fun setAppRank(serviceId: String, req: AppRankRequest): AppRankResponse =
        throw ScreensError.NotImplemented("app members")

    /** `GET /api/screens/services/:serviceId/list-scope`: whether the app keeps
     *  a separate access list on each server (a Pro option). */
    suspend fun appListScope(serviceId: String): AppListScopeState =
        throw ScreensError.NotImplemented("list scope")

    /** `POST …/list-scope`: an admin's signed `flagship/app-list-scope/v1`
     *  (402 pro-required; 403 not an admin; 409 a newer order won, sign again). */
    suspend fun setAppListScope(serviceId: String, req: AppListScopeRequest): AppListScopeState =
        throw ScreensError.NotImplemented("list scope")

    /** `GET /api/screens/access-lists/summary`: the account's apps with separate lists. */
    suspend fun accessListsSummary(): AccessListsSummary =
        throw ScreensError.NotImplemented("list scope")

    /** `GET /api/screens/services/:serviceId/api-keys` (docs/app-apis.md §3).
     *  A box without API keys answers 404. */
    suspend fun serviceApiKeys(serviceId: String): AppApiKeysResponse =
        throw ScreensError.NotImplemented(FSStrings.get(R.string.api_keys))

    /** `POST /api/screens/services/:serviceId/api-keys`: the owner's signed
     *  grant; the reply carries the full key, once. */
    suspend fun serviceApiKeyCreate(serviceId: String, req: AppApiKeyCreateRequest): AppApiKeyCreateResponse =
        throw ScreensError.NotImplemented(FSStrings.get(R.string.api_keys))

    /** `DELETE /api/screens/services/:serviceId/api-keys/:keyId` (unsigned:
     *  it only removes access). */
    suspend fun serviceApiKeyRevoke(serviceId: String, keyId: String): Unit =
        throw ScreensError.NotImplemented(FSStrings.get(R.string.api_keys))

    /** `GET /api/screens/access-requests`: every app's pending requests. */
    suspend fun accessRequests(): AccessRequestsResponse =
        throw ScreensError.NotImplemented("access requests")

    /** `GET /api/screens/chat/requests`: held app-chat requests and the apps
     *  that take chats without asking. A box without app chat answers 404. */
    suspend fun chatRequests(): ChatRequestsResponse =
        throw ScreensError.NotImplemented("chat requests")

    /** `POST /api/screens/chat/answer`: an owner-signed answer to one request. */
    suspend fun chatAnswer(body: ChatAnswerBody): Unit =
        throw ScreensError.NotImplemented("chat requests")

    /** `POST /api/screens/chat/always/revoke` (unsigned: it only narrows what
     *  is open). Answers how many conversations it ended. */
    suspend fun chatAlwaysRevoke(app: ChatAppIdentity, sender: ChatAppIdentity?): ChatAlwaysRevokeResponse =
        throw ScreensError.NotImplemented("chat requests")

    /** `GET /api/browser/owner/grant-requests` (owner session): what apps ask of the box's
     *  browser beyond their manifest. A box with the app browser off answers 404. */
    suspend fun browserGrantRequests(): BrowserGrantRequestsResponse =
        throw ScreensError.NotImplemented("browser grant requests")

    /** `POST /api/browser/owner/grant-requests/answer`: Allow carries the owner's signed
     *  flagship/browser-grant/v1; Deny needs the session alone. */
    suspend fun browserGrantAnswer(body: BrowserGrantAnswerBody): Unit =
        throw ScreensError.NotImplemented("browser grant requests")

    /** `GET /api/browser/owner/grants?serviceId=`: the grants the owner gave beyond the manifest, still in force. */
    suspend fun browserGrants(serviceId: String?): OwnerBrowserGrantsResponse =
        throw ScreensError.NotImplemented("browser grants")

    /** `POST /api/browser/owner/grants/revoke`: withdraw one, signed; the box drops it at once. */
    suspend fun browserGrantRevoke(body: BrowserGrantRevokeBody): Unit =
        throw ScreensError.NotImplemented("browser grants")

    /** `GET /api/screens/settings/access-alerts`: whether this box pushes
     *  access requests. An older box answers 404. */
    suspend fun accessAlerts(): AccessAlertsSetting =
        throw ScreensError.NotImplemented("access alerts")

    /** `POST /api/screens/settings/access-alerts {enabled}` (unsigned: it can
     *  only reduce what the box sends). */
    suspend fun accessAlertsSet(enabled: Boolean): AccessAlertsSetting =
        throw ScreensError.NotImplemented("access alerts")

    /** `GET /api/update-reports`: whether this server sends Flagship one anonymous
     *  note per update (owner sessions only; docs/runbooks/canary.md). */
    suspend fun updateReports(): UpdateReportsSetting =
        throw ScreensError.NotImplemented("update reports")

    /** `POST /api/update-reports {share}`. */
    suspend fun updateReportsSet(share: Boolean): UpdateReportsSetting =
        throw ScreensError.NotImplemented("update reports")

    /** `GET /api/screens/events` (WebSocket): the box's live events, e.g.
     *  `{"type":"access-request","serviceId":…}`. Ends when the socket closes;
     *  a box without the socket ends it at once. */
    fun screensEvents(): Flow<ScreensEvent> = kotlinx.coroutines.flow.emptyFlow()

    /** The FQDN of the box this client talks to, which a signed grant names. */
    suspend fun boxFqdn(): String? = null

    /** `POST /api/screens/server-order` (docs/server-order.md): the owner's
     *  signed order, the same wire posted to `.com`. 200 `{ok, adopted,
     *  heldIssuedAt}`; 422 when it doesn't verify; a box from before answers 404. */
    suspend fun deliverServerOrder(wire: com.flagshipserver.app.core.ServerOrderWire): ServerOrderDeliveryResponse =
        throw ScreensError.NotImplemented("server order")

    /** `POST /api/screens/serving` (serving-wiring.md section 3): hand the box the owner's serving
     *  policy, leases and delegations; it verifies each under its pinned admin key before keeping it. */
    suspend fun postServing(body: BoxServingPost): BoxServingAck =
        throw ScreensError.NotImplemented("serving")

    /** `GET /api/screens/server-wildcard-grant` (docs/first-contact.md): whether the box holds the
     *  admin's app-name certificate grant. A box from before answers 404. */
    suspend fun serverWildcardGrantGranted(): Boolean =
        throw ScreensError.NotImplemented("server wildcard grant")

    /** `POST /api/screens/server-wildcard-grant` `{issuedAt, signature}`: the signed grant over the
     *  pinned key. 403 when the box can't verify it. */
    suspend fun postServerWildcardGrant(issuedAt: Long, signatureHex: String): Unit =
        throw ScreensError.NotImplemented("server wildcard grant")

    /** `POST /api/screens/debug-access` with `{grant, signatureHex}` (the JSON
     *  string from DebugAccess.envelopeJson). A refusal carries the box's
     *  sentence (`boxError()`); a box from before answers 404. */
    suspend fun debugAccessGrant(bodyJson: String): DebugAccessChangeResponse =
        throw ScreensError.NotImplemented("debug access")

    /** `POST /api/screens/box-release {order, signatureHex, pqSignature?}`: wipes a retail box.
     *  A refusal carries a `release-*` code (`ReleaseThisBox.refusal`). */
    suspend fun releaseBox(bodyJson: String): Unit =
        throw ScreensError.NotImplemented("release this box")

    // ---- Container stack (packages/server-daemon/src/archV2Switch.ts) --------------------------

    /** `GET /api/stack`: the stack, the switch record and the plan for the other stack. */
    suspend fun stackStatus(): StackStatus = throw ScreensError.NotImplemented("stack")

    /** `POST /api/stack/switch` `{order, signature, dryRun?}`; a refusal is Http(409) with `{error, code, plan}`. */
    suspend fun stackSwitch(body: StackSwitchBody): StackSwitchReply = throw ScreensError.NotImplemented("stack")

    // ---- Accelerators (packages/server-daemon/src/gpu/http.ts) ---------------------------------

    /** `GET /api/screens/accelerators`: the server's GPUs, who holds or waits for each. */
    suspend fun accelerators(): AcceleratorsView = throw ScreensError.NotImplemented("accelerators")

    /** `POST /api/screens/accelerators/stop {allocationId}`: take a GPU back from the app holding it. */
    suspend fun stopAccelerator(allocationId: String): Unit = throw ScreensError.NotImplemented("accelerators")

    /** `POST /api/screens/accelerators/approvals`: the owner's signed flagship/gpu-approval/v2. */
    suspend fun approveGpu(body: GpuApprovalBody): Unit = throw ScreensError.NotImplemented("accelerators")

    /** `POST /api/screens/accelerators/approvals/withdraw`: the signed flagship/gpu-approval-withdraw/v1. */
    suspend fun withdrawGpuApproval(body: GpuApprovalWithdrawBody): Unit = throw ScreensError.NotImplemented("accelerators")

    // ---- Local AI (docs/architecture-v2/local-ai.md §4) ----------------------------------------

    /** `GET /api/screens/local-ai`: models, the job queue, the GPUs and the app grants. */
    suspend fun localAi(): LocalAiView = throw ScreensError.NotImplemented("local AI")

    /** `GET /api/screens/local-ai/jobs/<jobId>`: one training job with its checkpoints. */
    suspend fun localAiJob(jobId: String): LocalAiJobDetail = throw ScreensError.NotImplemented("local AI")

    /** `POST …/settings`: [useGpu] and/or the model the box serves ([clearServeModel] sends null). */
    suspend fun localAiSettings(useGpu: Boolean? = null, serveModel: String? = null, clearServeModel: Boolean = false): Unit =
        throw ScreensError.NotImplemented("local AI")

    /** `POST …/models/<action>` with `{modelId}`: download, cancel or delete. */
    suspend fun localAiModel(action: String, modelId: String): Unit = throw ScreensError.NotImplemented("local AI")

    /** `POST …/service/start {modelId?}` or `…/service/stop`. */
    suspend fun localAiService(start: Boolean, modelId: String? = null): Unit = throw ScreensError.NotImplemented("local AI")

    /** `POST …/train {order, signature}` (flagship/local-ai-train/v1). */
    suspend fun localAiTrain(body: LocalAiTrainBody): Unit = throw ScreensError.NotImplemented("local AI")

    /** `POST …/jobs/<action>` with `{jobId}`: cancel, resume or delete. */
    suspend fun localAiJobAction(action: String, jobId: String): Unit = throw ScreensError.NotImplemented("local AI")

    /** `POST …/apps/grant {order, signature}` (flagship/local-ai-app-grant/v1). */
    suspend fun localAiGrant(body: LocalAiGrantBody): Unit = throw ScreensError.NotImplemented("local AI")

    /** `GET /api/screens/services/:id/permissions`: what can act for this app and the work under it. */
    suspend fun servicePermissions(serviceId: String): com.flagshipserver.app.core.ServicePermissions =
        throw ScreensError.NotImplemented("permissions")

    /** `POST …/permissions/revoke`: end one grant, or all of the app's when [grantId] is null. */
    suspend fun revokeServicePermission(serviceId: String, grantId: String?): com.flagshipserver.app.core.PermissionRevokeResult =
        throw ScreensError.NotImplemented("permissions")

    /** `GET /api/screens/restored-access`: permissions a restore held back for an admin. */
    suspend fun restoredAccessDrafts(): com.flagshipserver.app.core.RestoredAccessList =
        throw ScreensError.NotImplemented("restored permissions")

    /** `POST /api/service-access/restored`: an admin's signature over the exact draft. */
    suspend fun approveRestoredAccess(body: com.flagshipserver.app.core.RestoredAccessApproveBody): Unit =
        throw ScreensError.NotImplemented("restored permissions")

    suspend fun discardRestoredAccess(serviceRef: String): Unit =
        throw ScreensError.NotImplemented("restored permissions")

    /** `GET/POST /api/screens/services/:id/update-mode`: manual (default), staged, automatic or frozen. */
    suspend fun updateMode(serviceId: String): com.flagshipserver.app.core.UpdateModeState =
        throw ScreensError.NotImplemented("update modes")

    suspend fun setUpdateMode(serviceId: String, mode: String): Unit =
        throw ScreensError.NotImplemented("update modes")

    /** `/api/screens/companion-delegation`: let one Remote session build or deploy one app. */
    suspend fun companionDelegations(sessionId: String): com.flagshipserver.app.core.CompanionDelegationList =
        throw ScreensError.NotImplemented("delegations")

    suspend fun allowCompanionBuild(body: com.flagshipserver.app.core.CompanionDelegationBody): Unit =
        throw ScreensError.NotImplemented("delegations")

    suspend fun endCompanionDelegation(sessionId: String, serviceRef: String): Unit =
        throw ScreensError.NotImplemented("delegations")

    /** `GET /api/screens/security-sliver`: the box's security notices, each line with its own severity. */
    suspend fun securitySliver(): com.flagshipserver.app.core.SecuritySliverResponse =
        throw ScreensError.NotImplemented("security sliver")

    /** `GET /api/screens/services/:id/publisher`: the pinned publisher key and any key waiting for the owner. */
    suspend fun publisherState(serviceId: String): com.flagshipserver.app.core.WaitingPublisherResponse =
        throw ScreensError.NotImplemented("publisher key")

    /** `POST /api/screens/services/:id/publisher/trust` with the owner's signature over exactly that change. */
    suspend fun trustPublisher(serviceId: String, trust: com.flagshipserver.app.core.PublisherTrust, signatureHex: String): Unit =
        throw ScreensError.NotImplemented("publisher key")

    /** `POST /api/screens/services/:id/publisher/reject`: keep updates paused. */
    suspend fun rejectPublisher(serviceId: String): Unit =
        throw ScreensError.NotImplemented("publisher key")

    /** `POST /api/screens/debug-access/revoke` with `{revoke, signatureHex}`. */
    suspend fun debugAccessRevoke(bodyJson: String): DebugAccessChangeResponse =
        throw ScreensError.NotImplemented("debug access")

    /** `GET /api/screens/direct-access` (docs/direct-access-and-domains.md §7). A box from before answers 404. */
    suspend fun directAccess(): com.flagshipserver.app.core.DirectAccess.View =
        throw ScreensError.NotImplemented("direct access")

    /** `POST /api/screens/overlay/punch` with `{offer}` (docs/overlay-network.md §9.2): the box's answer, or null. */
    suspend fun overlayPunch(offer: kotlinx.serialization.json.JsonObject): kotlinx.serialization.json.JsonElement? = null

    /** `GET /api/screens/overlay/stranger-direct` (docs/overlay-network.md §10). A box from before answers 404. */
    suspend fun strangerDirect(): com.flagshipserver.app.core.overlay.OverlayStranger.View =
        throw ScreensError.NotImplemented("direct paths for strangers")

    /** `POST /api/screens/overlay/stranger-direct` with the owner's signed order. */
    suspend fun setStrangerDirect(signed: com.flagshipserver.app.core.overlay.OverlayStranger.SignedOrder): com.flagshipserver.app.core.overlay.OverlayStranger.Change =
        throw ScreensError.NotImplemented("direct paths for strangers")

    /** `POST /api/screens/direct-access` with the owner's signed order. */
    suspend fun setDirectAccess(signed: com.flagshipserver.app.core.DirectAccess.SignedOrder): com.flagshipserver.app.core.DirectAccess.Change =
        throw ScreensError.NotImplemented("direct access")

    /** `POST /api/screens/services/copy` (docs/app-placement.md §5), sent to
     *  the TARGET box with the owner's signed grant: 202 `{copyId}`; 400
     *  malformed, 403 bad signature / not this box / stale, 409 already there
     *  or already copying. A box from before copies answers 404. */
    suspend fun serviceCopy(req: AppCopyRequest): AppCopyResponse =
        throw ScreensError.NotImplemented("copies")

    /** `POST /api/screens/app-sync/order` (docs/app-sync-and-failover.md §3):
     *  the owner's signed switch, sent to every server that has the app. 200
     *  the server's [AppSyncStatus], also when the plan or the database holds
     *  it back (`on: false` with `blocked`); 409 not installed here or a newer
     *  order in place; 403 bad signature or stale. A box from before sync
     *  answers 404. */
    suspend fun appSyncOrder(req: AppSyncOrderRequest): AppSyncStatus =
        throw ScreensError.NotImplemented("app-sync")

    /** `GET /api/screens/app-sync/status/<serviceId>`: null (404 "not
     *  synced") when the switch is off on this server. */
    suspend fun appSyncStatus(serviceId: String): AppSyncStatus? =
        throw ScreensError.NotImplemented("app-sync")

    // "Backup/clone server": the two files of a backup, the data file downloaded
    // in chunks; and the restore of one onto a server waiting for it.
    suspend fun serverArchiveStart(req: ServerArchiveStartRequest): Unit =
        throw ScreensError.NotImplemented("server backup")
    suspend fun serverArchiveStatus(): ServerArchiveStatus? =
        throw ScreensError.NotImplemented("server backup")
    /** ≤ 4 MiB of the ready backup's one `.flagship` file, from [offset]. */
    suspend fun serverArchiveBundleChunk(offset: Long): ByteArray =
        throw ScreensError.NotImplemented("server backup")
    suspend fun serverArchiveForget(): Unit =
        throw ScreensError.NotImplemented("server backup")
    /** The owner's signed approval for one browser download request. */
    suspend fun serverArchiveApprove(req: ServerArchiveApproveRequest): Unit =
        throw ScreensError.NotImplemented("server backup")
    suspend fun serverRestoreStart(req: ServerRestoreStartRequest): ServerRestoreStartResponse =
        throw ScreensError.NotImplemented("server import")
    suspend fun serverRestoreChunk(offset: Long, data: ByteArray): Unit =
        throw ScreensError.NotImplemented("server import")
    suspend fun serverRestoreCommit(req: ServerRestoreCommitRequest): Unit =
        throw ScreensError.NotImplemented("server import")
    suspend fun serverRestoreStatus(): ServerRestoreStatusResponse =
        throw ScreensError.NotImplemented("server import")

    // Saved backups (docs/server-backup-and-clone.md, "Scheduled backups"):
    // `/api/screens/server-archive/backups`, owner sessions only.
    suspend fun savedBackups(): SavedBackupsView =
        throw ScreensError.NotImplemented("saved backups")
    /** 400 `{error}` with the box's sentence when the schedule is refused. */
    suspend fun putBackupSchedule(schedule: BackupSchedule): SavedBackupsView =
        throw ScreensError.NotImplemented("saved backups")
    suspend fun depositBackupKeys(req: BackupKeysRequest): SavedBackupsView =
        throw ScreensError.NotImplemented("saved backups")
    /** 202 `{archiveId}`; 409 `code: no-keys` when the box has no keys, 409 when busy. */
    suspend fun runBackupNow(): BackupRunResponse =
        throw ScreensError.NotImplemented("saved backups")
    /** ≤ 4 MiB of a saved backup's one `.flagship` file, from [offset]. */
    suspend fun savedBackupBundleChunk(archiveId: String, offset: Long): ByteArray =
        throw ScreensError.NotImplemented("saved backups")
    suspend fun savedBackupLink(archiveId: String): SavedBackupLink =
        throw ScreensError.NotImplemented("saved backups")
    suspend fun deleteSavedBackup(archiveId: String): SavedBackupsView =
        throw ScreensError.NotImplemented("saved backups")

    // Restore a backup into a running server (docs/restore-into-server.md §6.2):
    // `/api/screens/server-restore-merge`, owner sessions only; the orders are admin-signed.
    suspend fun restoreMergeStatus(): RestoreMergeView =
        throw ScreensError.NotImplemented("restore into a server")
    /** 202 `{restoreId, received}`; 409 `code: busy` while a backup, restore or Migrate runs. */
    suspend fun restoreMergeStage(req: RestoreMergeStageRequest): RestoreMergeStarted =
        throw ScreensError.NotImplemented("restore into a server")
    /** 409 `code: offset` with `received` when the box wants another offset. */
    suspend fun restoreMergeChunk(offset: Long, data: ByteArray): Unit =
        throw ScreensError.NotImplemented("restore into a server")
    suspend fun restoreMergeCommit(keyHex: String): Unit =
        throw ScreensError.NotImplemented("restore into a server")
    /** 202; 409 with the box's sentence when a line is refused, 507 when it won't fit. */
    suspend fun restoreMergePlan(req: RestoreMergePlanRequest): Unit =
        throw ScreensError.NotImplemented("restore into a server")
    suspend fun restoreMergeCancel(): Unit =
        throw ScreensError.NotImplemented("restore into a server")
    suspend fun restoreMergeUndo(req: RestoreMergeUndoRequest): Unit =
        throw ScreensError.NotImplemented("restore into a server")
    /** A saved backup's small backup file (the sealed JSON the account key opens). */
    suspend fun savedBackupFile(archiveId: String): ByteArray =
        throw ScreensError.NotImplemented("saved backups")

    // The backup policy and the size limit it puts on app data.
    suspend fun backupPolicy(): BackupPolicyView =
        throw ScreensError.NotImplemented("backup policy")
    /** 403 not an admin / another server, 409 `code: over-backup-limit` or a newer policy, all `{error}`. */
    suspend fun setBackupPolicy(req: BackupPolicyRequest): BackupPolicyView =
        throw ScreensError.NotImplemented("backup policy")

    // Cluster backup and Flagship Vault (docs/plans-and-backup-offer.md §10), owner sessions only.
    /** `GET /api/screens/vault`: `{writerPub, vaultId, slot, state, remote, lastUpload, lastError}`. */
    suspend fun boxVault(): JsonObject =
        throw ScreensError.NotImplemented("vault")
    /** `POST /api/screens/vault/config` `{vaultId, slot}`: the box writes its slot from now on. */
    suspend fun setBoxVault(vaultId: String, slot: String): JsonObject =
        throw ScreensError.NotImplemented("vault")
    /** The copies of other servers' backups this box keeps. */
    suspend fun clusterHeld(): ClusterHeldCopies =
        throw ScreensError.NotImplemented("cluster backup")
    /** ≤ 4 MiB of one held copy's `.flagship` file, from [offset]. */
    suspend fun clusterHeldChunk(source: String, archiveId: String, offset: Long): ByteArray =
        throw ScreensError.NotImplemented("cluster backup")

    /** What this box did, newest first (`before` is the `seq` cursor). */
    suspend fun boxActivity(limit: Int = 100, before: Int? = null): List<BoxActivityEntry> = emptyList()

    /** `GET /api/screens/services/copies`: the copies this box is receiving. */
    suspend fun serviceCopies(): AppCopiesResponse =
        throw ScreensError.NotImplemented("copies")

    /** `DELETE /api/services/:serviceId {request, signature}`: the owner-signed
     *  uninstall, verified by the box against its owner IRK. */
    suspend fun uninstallService(serviceId: String, body: UninstallServiceBody): Unit =
        throw ScreensError.NotImplemented("uninstall")

    // P9 — peer-backup management.
    suspend fun peerBackupStatus(): PeerBackupStatusResponse
    suspend fun peerBackupToggle(participate: Boolean): PeerBackupStatusResponse
    /** A lost server's peer backup record, read by this running server. */
    suspend fun peerBackupRoot(req: PeerRootRequest): PeerRootSummary =
        throw ScreensError.NotImplemented("peer backup restore")
    /** Have this waiting server fetch the backup's pieces from other servers. */
    suspend fun serverRestoreFromPeers(req: PeerRootRequest): Unit =
        throw ScreensError.NotImplemented("peer backup restore")

    // P14 — companion-dock (60s pairing ticket → 4h read-only browser).
    suspend fun companionMintTicket(req: CompanionMintTicketRequest): CompanionMintTicketResponse
    /** A single-use ticket for the Firefox extension. An older box answers 404. */
    suspend fun companionMintExtensionTicket(): CompanionMintExtensionTicketResponse =
        throw ScreensError.NotImplemented("extension pairing")
    suspend fun companionList(): CompanionListResponse
    suspend fun companionRevoke(req: CompanionRevokeRequest): CompanionRevokeResponse

    // P14 Phase 2 — owner-side companion write-relay queue. List the
    // pending unsigned write-requests companions have forwarded; record
    // an outcome once the owner signs + dispatches (or refuses).
    suspend fun companionPendingWrites(): CompanionPendingWritesResponse
    suspend fun companionResolvePending(req: CompanionResolvePendingRequest): CompanionResolvePendingResponse

    // P1.15 install-events SSE — streams provisioning progress
    fun installEvents(serial: String): Flow<InstallEvent>

    // P1.6 vibe-code stream — token/build-log/deploy events
    fun vibeCodeStream(sessionId: String): Flow<VibeCodeFrame>

    // P8 browser-tab framebuffer stream — opens a WS to
    // `/api/screens/browser-tabs/:tabId/stream` and returns a
    // bidirectional handle.
    fun browserTabStream(tabId: String): BrowserStream
}

sealed class ScreensError(message: String) : Throwable(message) {
    object NotPaired : ScreensError(FSStrings.get(R.string.not_paired_to_a_server_yet))
    object NoSessionToken : ScreensError(FSStrings.get(R.string.no_session_token_re_pair))
    data class Http(val status: Int, val body: String) :
        ScreensError("HTTP $status: $body"),
        com.flagshipserver.app.core.HasHttpStatus {
        override val httpStatus: Int get() = status
    }
    data class Decoding(val reason: String) : ScreensError("Could not parse response: $reason")
    data class NotImplemented(val feature: String) : ScreensError("Not implemented yet: $feature")
}

/**
 * Plain-language copy for a thrown error, mirroring iOS `ScreensClientError.userFacing`.
 * A typed [ScreensError] already carries user-safe wording; anything else (raw
 * network/IO exceptions, JSON parse throwables) must NOT reach the UI verbatim —
 * a user should never see "noSessionToken" or a stack message. Surfaces that show
 * an error to the user route it through this instead of a raw `t.message`.
 */
fun Throwable.userFacing(): String = when (this) {
    is ScreensError.Http -> com.flagshipserver.app.core.UserErrorText.of(this, where = "box")
    is ScreensError.Decoding -> {
        com.flagshipserver.app.core.ErrorLog.caught("box", this, com.flagshipserver.app.core.NetworkErrorHumanizer.errorCode(this))
        FSStrings.get(R.string.the_servers_answer_couldnt_be_read)
    }
    is ScreensError -> message ?: FSStrings.get(R.string.something_went_wrong_try_again)
    else -> com.flagshipserver.app.core.UserErrorText.of(
        this, FSStrings.get(R.string.couldnt_reach_the_server_check_your), where = "box",
    )
}

/** The box's own `{error}` wording from a refused call, if it sent one. */
fun Throwable.boxError(): String? {
    if (this !is ScreensError.Http) return null
    val obj = runCatching { Json.parseToJsonElement(body) as? JsonObject }.getOrNull() ?: return null
    val err = obj["error"] as? JsonPrimitive ?: return null
    return err.content.takeIf { err.isString && it.isNotEmpty() }
}
