import Foundation

/// Async protocol covering every `/api/screens/*` endpoint the iOS app
/// consumes. Concrete implementations:
///   - MockScreensClient — realistic in-memory fixtures, used in dev,
///     previews, and tests.
///   - LiveScreensClient — URLSession + x-flagship-session header, talks
///     to a real paired pod (`<server>.<user>.flagship.services`).
///
/// MIRRORS: packages/server-daemon/src/screens/screensHttp.ts
public protocol ScreensClient: Sendable {
    // P1.1 server-detail
    func serverDetail() async throws -> ServerDetailResponse
    /// Endorsed releases the box verified for itself (GET /api/screens/updates).
    func serverUpdates(refresh: Bool) async throws -> ReleaseCatalogResponse

    // P1.2 apps-list
    func appsList() async throws -> AppsListResponse

    // P1.3 app-detail
    func appDetail(serviceId: String) async throws -> AppDetailResponse

    // P1.4 marketplace-browse
    func marketplaceBrowse() async throws -> MarketplaceBrowseResponse

    // Marketplace install (docs/marketplace.md): the owner's signed order naming the listing's bundle, posted to
    // `POST /api/screens/marketplace/install` on the server; the server downloads and checks that exact bundle.
    func installFromMarketplace(_ envelope: MarketplaceInstallEnvelope) async throws -> MarketplaceInstallResponse

    // Report a listing to `.com` (`POST https://flagshipserver.com/api/marketplace/<creator>/<slug>/report`, no auth).
    func reportMarketplaceListing(creator: String, slug: String, reason: String) async throws

    // P1.5 vibe-code/start
    func vibeCodeStart(_ req: VibeCodeStartRequest) async throws -> VibeCodeStartResponse

    // P1.7 vibe-code/:id
    func vibeCodeStatus(sessionId: String) async throws -> VibeCodeStatusResponse

    // P1.10 browser-tabs/list/:serviceId
    func browserTabsList(serviceId: String) async throws -> BrowserTabsListResponse

    // P1.12 paired-sessions/list
    func pairedSessionsList() async throws -> PairedSessionsListResponse

    // P1.13 paired-sessions/:tokenPrefix (DELETE)
    func revokePairedSession(tokenPrefix: String) async throws

    // P1.14 orders/send
    func ordersSend(_ req: OrdersSendRequest) async throws -> OrdersSendResponse

    // P1.17 url-controller/owned
    func urlControllerOwned() async throws -> UrlControllerOwnedResponse

    // P1.18 url-controller/claim
    func urlControllerClaim(_ req: UrlControllerClaimRequest) async throws -> UrlControllerClaimResponse

    // P1.19 app-backup/start
    func appBackupStart(_ req: AppBackupStartRequest) async throws -> AppBackupStartResponse
    /// The finished archive at `fetchPath` (`/api/backups/<id>`). The box hands
    /// it out once and deletes it.
    func appBackupFetch(fetchPath: String) async throws -> Data

    // P1.21 server-metrics (extension; daemon side pending)
    func serverMetrics(podId: String) async throws -> ServerMetricsResponse

    // P1.15 install-events (SSE) — streams provisioning progress for a
    // freshly-minted build code as it boots, registers, gets a cert,
    // and goes ready. AsyncStream ends with the terminal event.
    func installEvents(serial: String) -> AsyncStream<InstallEvent>

    // P1.6 vibe-code stream — streams build progress (tokens, manifest
    // emit, repo create, deploy) for a vibe-code session.
    func vibeCodeStream(sessionId: String) -> AsyncStream<VibeCodeFrame>

    // P1.22 custom-domain verify (extension; daemon-side pending) —
    // ask the daemon to resolve the _flagship.<fqdn> TXT record and
    // confirm the user-claimed custom URL is pointing at us.
    func verifyCustomDomain(_ req: VerifyCustomDomainRequest) async throws -> VerifyCustomDomainResponse

    // P1.23 post-recovery status — snapshot of the J.3/J.4 reattach
    // walk so the phone's recovery confirmation screen can render
    // per-app re-anchoring counts + the undo deadline.
    func postRecoveryStatus() async throws -> PostRecoveryStatusResponse
    /// What the box verified itself about the account key (docs/account-key-rotation.md); a box that predates
    /// the rotation answers 404.
    func accountKeyStatus() async throws -> AccountKeyBoxStatusResponse

    // W10 — per-app env-var KV editor. Values flow ONLY through /set;
    // /list returns names only; /unset removes a name.
    func serviceEnvList(appId: String) async throws -> ServiceEnvListResponse
    func serviceEnvSet(appId: String, _ req: ServiceEnvSetRequest) async throws -> ServiceEnvOpResponse
    func serviceEnvUnset(appId: String, _ req: ServiceEnvUnsetRequest) async throws -> ServiceEnvOpResponse

    // W10 — vibe-code session public state + reply. The chat surface
    // polls /sessions/<id>; the owner POSTs /reply when the AI is
    // awaiting a tool response (talkToUser or requestEnvVar ack).
    func vibeCodeSessionState(sessionId: String) async throws -> VibeCodeSessionPublicState
    func vibeCodeSessions() async throws -> VibeCodeSessionsResponse
    /// Is this name free for a new service? Boxes too old to answer say yes;
    /// they refuse a clash at deploy instead.
    func vibeCodeNameCheck(name: String) async throws -> VibeCodeNameCheck
    /// Stop a build session and delete it, its files and its AI key.
    func vibeCodeDiscard(sessionId: String) async throws
    func vibeCodeSessionReply(sessionId: String, _ req: VibeCodeReplyRequest) async throws -> VibeCodeReplyResponse
    /// The models a key can use (`POST /api/screens/ai/models`). The key is
    /// used for this one call.
    func aiModels(_ req: AiModelsRequest) async throws -> AiModelsResponse
    /// Deploy a `ready-to-deploy` scratch (vibe-code) session: builds the
    /// emitted manifest + files into a container and installs it on the box.
    /// Hits the daemon's legacy `POST /api/llm/sessions/<id>/deploy` (the only
    /// deploy trigger for scratch sessions — the WS stream is a pure relay and
    /// never auto-deploys). Returns `{ok, serviceId, url}` (same shape as the
    /// build-modes deploy).
    func vibeCodeDeploy(sessionId: String) async throws -> BuildDeployResponse
    /// `POST /api/llm/sessions/<id>/deploy {background:true}`: a current box
    /// answers `{ok, started}` at once (follow `vibeCodeStatus`); an older one
    /// ignores `background` and answers when the app is live.
    func vibeCodeDeployStart(sessionId: String) async throws -> VibeCodeDeployReply
    /// The same, carrying the chat's current key (`credential`, with its relay
    /// setting) so the box's fix-up AI uses what the owner has now.
    func vibeCodeDeployStart(sessionId: String, credential: LlmProviderCredential?) async throws -> VibeCodeDeployReply
    /// `POST /api/screens/services/<id>/egress`: apply the owner's signed
    /// internet grant for a live app (`hosts: []` revokes).
    func serviceEgressSet(serviceId: String, _ req: AppEgressSetRequest) async throws -> AppEgressSetResponse

    // App access lists (docs/ai-privacy-and-staging.md §3a).
    /// The box these calls go to (its server FQDN): what a signed order for
    /// it must name as `serverDomain`. Nil when not known.
    func boxDomain() async -> String?
    /// `GET /api/screens/services/<id>/access`.
    func serviceAccess(serviceId: String) async throws -> AppAccessState
    /// `POST /api/screens/services/<id>/access`: the owner's signed list.
    func serviceAccessSet(serviceId: String, _ req: AppAccessSetRequest) async throws -> AppAccessSetResponse
    /// `POST /api/screens/services/<id>/access/dismiss {host}`: forget a
    /// request without changing the list. Returns the box's `access` (nil
    /// when it sends none).
    @discardableResult
    func serviceAccessDismiss(serviceId: String, host: String) async throws -> AppAccessState?
    /// `POST /api/screens/services/<id>/access/draft/dismiss`: discard the
    /// suggested list (no signature: a draft opens nothing). Returns the
    /// box's `access` (nil when it sends none).
    @discardableResult
    func serviceAccessDraftDismiss(serviceId: String) async throws -> AppAccessState?
    /// `GET /api/screens/access-requests`: every app's suggested lists and
    /// waiting hosts.
    func accessRequests() async throws -> AppAccessRequestsResponse
    /// `GET /api/screens/events` (WebSocket): one value per
    /// `{"type":"access-request"}` frame. Finishes when the socket closes.
    func accessRequestEvents() -> AsyncStream<Void>
    /// `GET /api/screens/chat/requests`: app chats waiting for an admin, and the apps that take chats without asking.
    func chatRequests() async throws -> ChatRequestsResponse
    /// `POST /api/screens/chat/answer`: the owner's signed answer.
    func chatAnswer(_ answer: ChatAnswerRequest) async throws
    /// `POST /api/screens/chat/always/revoke`: the app asks again from now on. Returns how many
    /// conversations that Always allow had let in were ended.
    @discardableResult
    func chatRevokeAlways(_ revoke: ChatRevokeRequest) async throws -> Int
    /// `GET /api/browser/owner/grant-requests`: apps asking for browser access beyond their manifest.
    /// Empty when the box has no app browser (404).
    func browserGrantRequests() async throws -> BrowserGrantRequestsResponse
    /// `POST /api/browser/owner/grant-requests/answer`: allow (signed) or deny.
    func browserGrantAnswer(_ answer: BrowserGrantAnswerRequest) async throws
    /// `GET /api/browser/owner/grants?serviceId=`: the grants the owner gave an app beyond its manifest.
    /// Empty when the box has no app browser (404).
    func browserGrants(serviceId: String) async throws -> OwnerBrowserGrantsResponse
    /// `POST /api/browser/owner/grants/revoke`: withdraw one (signed); the box drops it at once.
    func browserGrantRevoke(_ revoke: BrowserGrantRevokeRequest) async throws
    /// `POST /api/build/apps/<id>/sync`: compare an imported app with its upstream and open a build
    /// holding the merge. Nothing goes live until the owner deploys that build.
    func appSync(serviceId: String, _ req: AppSyncRequest) async throws -> AppSyncResponse
    /// `POST /api/screens/server-order` (docs/server-order.md): hand the box
    /// the owner's signed server order; it answers with the one it now holds.
    /// An older box answers 404 and gets the order from `.com` instead.
    @discardableResult
    func deliverServerOrder(_ order: SignedServerOrderWire) async throws -> ServerOrderAck
    /// `POST /api/screens/serving` (serving-wiring.md section 3): hand the box the owner's serving
    /// policy, leases and delegations; it verifies each under its pinned admin key before keeping it.
    func postServing(_ body: BoxServingPost) async throws
    /// `GET /api/screens/server-wildcard-grant` (docs/first-contact.md): whether
    /// the box holds the admin's app-name certificate grant.
    func serverWildcardGrantStatus() async throws -> Bool
    /// `POST /api/screens/server-wildcard-grant {issuedAt, signature}`: hand the
    /// box the signed grant. A refusal is `.http` with the box's `{error}`.
    func deliverServerWildcardGrant(issuedAt: Int64, signatureHex: String) async throws
    /// `POST /api/screens/debug-access {grant, signatureHex}`: turn debug
    /// access on or renew it. `body` is `DebugAccess.envelopeJSON`. A refusal
    /// is `.http` with the box's `{error}` sentence.
    func servicePermissions(serviceId: String) async throws -> ServicePermissions
    func restoredAccessDrafts() async throws -> RestoredAccessList
    func approveRestoredAccess(request: [String: Any], signatureHex: String) async throws
    func discardRestoredAccess(serviceRef: String) async throws
    func updateMode(serviceId: String) async throws -> UpdateModeState
    func setUpdateMode(serviceId: String, mode: String) async throws
    func companionDelegations(sessionId: String) async throws -> CompanionDelegationList
    func allowCompanionBuild(request: [String: Any], signatureHex: String) async throws
    func endCompanionDelegation(sessionId: String, serviceRef: String) async throws
    func revokeServicePermission(serviceId: String, grantId: String?) async throws -> PermissionRevokeResult
    func debugAccessGrant(body: String) async throws -> DebugAccessChange
    /// N14: the security sliver's lines, and the owner's answer to a waiting publisher key (N11).
    func securitySliver() async throws -> SecuritySliverResponse
    func publisherState(serviceId: String) async throws -> WaitingPublisherResponse
    func trustPublisher(serviceId: String, trust: PublisherTrust, signatureHex: String) async throws
    func rejectPublisher(serviceId: String) async throws
    /// `POST /api/screens/debug-access/revoke {revoke, signatureHex}`.
    func debugAccessRevoke(body: String) async throws -> DebugAccessChange
    /// `POST /api/screens/box-release {order, signatureHex, pqSignature?}`: wipes a retail box.
    func releaseBox(body: Data) async throws
    /// `GET /api/screens/direct-access` (docs/direct-access-and-domains.md §7).
    func directAccess() async throws -> DirectAccess.View
    /// `POST /api/screens/direct-access` with the owner's signed order.
    func setDirectAccess(_ signed: DirectAccess.SignedOrder) async throws -> DirectAccess.Change
    /// `GET /api/screens/overlay/stranger-direct` (docs/overlay-network.md §10). A box from before answers 404.
    func strangerDirect() async throws -> OverlayStranger.View
    /// `POST /api/screens/overlay/stranger-direct` with the owner's signed order.
    func setStrangerDirect(_ signed: OverlayStranger.SignedOrder) async throws -> OverlayStranger.Change
    // MARK: Container stack (packages/server-daemon/src/archV2Switch.ts)
    /// `GET /api/stack`: the stack, the switch record and the plan for the other stack.
    func stackStatus() async throws -> StackStatus
    /// `POST /api/stack/switch` `{order, signature, dryRun?}`: a refusal is `.http(409)` with `{error, code, plan}`.
    func stackSwitch(body: [String: Any]) async throws -> StackSwitchReply
    // MARK: Accelerators (packages/server-daemon/src/gpu/http.ts)
    /// `GET /api/screens/accelerators`: the server's GPUs, who holds or waits for each.
    func accelerators() async throws -> AcceleratorsView
    /// `POST /api/screens/accelerators/stop {allocationId}`: take a GPU back from the app holding it.
    func stopAccelerator(allocationId: String) async throws
    /// `POST /api/screens/accelerators/approvals`: the owner's signed `flagship/gpu-approval/v2` for one app installation.
    func approveGpu(body: [String: Any]) async throws
    /// `POST /api/screens/accelerators/approvals/withdraw`: the signed `flagship/gpu-approval-withdraw/v1`.
    func withdrawGpuApproval(body: [String: Any]) async throws
    // MARK: Local AI (docs/architecture-v2/local-ai.md §4)
    /// `GET /api/screens/local-ai`: models, the job queue, GPUs, app access.
    func localAi() async throws -> LocalAiView
    /// `GET /api/screens/local-ai/jobs/<jobId>`: one training job with its checkpoints.
    func localAiJobDetail(jobId: String) async throws -> LocalAiJobDetail
    /// `POST /api/screens/local-ai/settings {useGpu}`.
    func localAiSetUseGpu(_ useGpu: Bool) async throws -> LocalAiSettings
    /// `POST /api/screens/local-ai/settings {serveModel}` (nil: the box picks).
    func localAiSetServeModel(_ modelId: String?) async throws -> LocalAiSettings
    /// `POST /api/screens/local-ai/models/download|cancel|delete {modelId}`. A refusal is `.http` with `{error, code}`.
    func localAiModel(_ action: LocalAiModelAction, modelId: String) async throws
    /// `POST /api/screens/local-ai/service/start {modelId?}`.
    func localAiServiceStart(modelId: String?) async throws -> LocalAiService
    /// `POST /api/screens/local-ai/service/stop`.
    func localAiServiceStop() async throws -> LocalAiService
    /// `POST /api/screens/local-ai/train {order, signature}` (`LocalAiTrainOrder.body`).
    func localAiTrain(body: [String: Any]) async throws -> LocalAiJob
    /// `POST /api/screens/local-ai/jobs/cancel|resume|delete {jobId}`.
    func localAiJob(_ action: LocalAiJobAction, jobId: String) async throws
    /// `POST /api/screens/local-ai/apps/grant {order, signature}` (`LocalAiAppGrant.body`).
    func localAiGrant(body: [String: Any]) async throws
    /// `GET /api/screens/settings/access-alerts`. An older box answers 404.
    func accessAlertsSetting() async throws -> AccessAlertsSetting
    /// `GET /api/screens/outbound-proxy` (docs/outbound-proxy.md).
    func outboundProxy() async throws -> OutboundProxySummary
    /// `POST /api/screens/outbound-proxy`: the owner's signed proxy order. The
    /// box tests a new proxy before it switches and answers 422 when it fails.
    func outboundProxySet(_ req: OutboundProxySetRequest) async throws -> OutboundProxySetResponse
    /// `POST /api/screens/settings/access-alerts {enabled}` (owner session;
    /// no signature: it can only quiet the box).
    @discardableResult
    func setAccessAlerts(enabled: Bool) async throws -> AccessAlertsSetting
    /// `GET /api/update-reports`: whether this server sends Flagship one
    /// anonymous note per update (owner sessions only; docs/runbooks/canary.md).
    func updateReportsSetting() async throws -> UpdateReportsSetting
    /// `POST /api/update-reports {share}`.
    @discardableResult
    func setUpdateReports(share: Bool) async throws -> UpdateReportsSetting

    // App API keys (docs/app-apis.md §3).
    /// `GET /api/screens/services/<id>/api-keys`. A box without API keys
    /// answers 404.
    func serviceApiKeys(serviceId: String) async throws -> AppApiKeysResponse
    /// `POST /api/screens/services/<id>/api-keys`: the owner's signed grant.
    /// The answer carries the full key, once.
    func serviceApiKeyCreate(serviceId: String, _ req: AppApiKeyCreateRequest) async throws -> AppApiKeyCreateResponse
    /// `DELETE /api/screens/services/<id>/api-keys/<keyId>` (owner session, no
    /// signature: it only removes access).
    func serviceApiKeyRevoke(serviceId: String, keyId: String) async throws

    // The owner's Database section (docs/app-apis.md §6). Owner sessions
    // only: companions get 403; a box without it answers 404.
    /// `GET /api/screens/services/<id>/db`: each Postgres store's tables.
    func serviceDb(serviceId: String) async throws -> AppDbStoresResponse
    /// `GET …/db/<store>/tables/<table>?offset&limit` (limit at most 1000).
    func serviceDbTableRows(serviceId: String, store: String, table: String,
                            offset: Int, limit: Int) async throws -> AppDbTableRows
    /// `GET …/db/<store>/tables/<table>/export.csv`: the whole table as CSV.
    func serviceDbExportCsv(serviceId: String, store: String, table: String) async throws -> Data
    /// `POST …/db/<store>/query`: read-only unsigned; with a signed
    /// `flagship/app-db-write/v1` order, read-write.
    func serviceDbQuery(serviceId: String, store: String, _ req: AppDbQueryRequest) async throws -> AppDbQueryResult

    // Access control — members' roles (docs/service-access-gating.md, "Open
    // mode + members"). Owner sessions only: companions get 403.
    /// `GET /api/screens/services/<id>/members`: the account's devices and
    /// co-managers, the members, their grants and ranks.
    func appMembers(serviceId: String) async throws -> AppMembersResponse
    /// `POST …/members/rank`: an admin's signed `flagship/app-rank/v1` order.
    /// 403 = not an admin, 409 = a newer order already applied (sign again).
    func setAppRank(serviceId: String, _ req: AppRankRequest) async throws -> AppRankResponse
    /// `GET /api/screens/services/<id>/list-scope`: one access list on every
    /// server, or a separate one on each (a Pro option). An older box answers 404.
    func appListScope(serviceId: String) async throws -> AppListScopeState
    /// `POST …/list-scope`: an admin's signed `flagship/app-list-scope/v1`.
    /// 402 = needs Pro, 403 = not an admin, 409 = stale (sign again).
    func setAppListScope(serviceId: String, _ req: AppListScopeRequest) async throws -> AppListScopeState
    /// `GET /api/screens/access-lists/summary`: the account's apps with a
    /// separate list on each server.
    func accessListsSummary() async throws -> AccessListsSummary

    // Copying an app between the owner's servers (docs/app-placement.md §5).
    /// `POST /api/screens/services/copy` to the TARGET box: the owner's signed
    /// `flagship/app-copy/v1` order. 202 `{copyId}`; an older box answers 404.
    func serviceCopy(_ req: AppCopyRequest) async throws -> AppCopyStartResponse
    /// `GET /api/screens/services/copies`: copies onto this box and how far
    /// each has got.
    func serviceCopies() async throws -> AppCopiesResponse

    // Live app sync (docs/app-sync-and-failover.md §3, §7).
    /// `POST /api/screens/app-sync/order`: the owner's signed
    /// `flagship/app-sync/v1` order, sent to every server that has the app.
    /// 200 is this server's view, also when the switch is held back (`blocked`).
    func appSyncOrder(_ req: AppSyncOrderRequest) async throws -> AppSyncView
    /// `GET /api/screens/app-sync/status/<serviceId>`: this server's own state
    /// of the app; 404 "not synced" means sync is off there.
    func appSyncStatus(serviceId: String) async throws -> AppSyncView

    // P9 — peer-backup management.
    // "Backup/clone server": a sealed archive of every app, downloaded in
    // chunks; and the import of one onto this box.
    func serverArchiveStart(_ req: ServerArchiveStartRequest) async throws
    func serverArchiveStatus() async throws -> ServerArchiveStatus?
    /// The small backup file (JSON) of the ready backup.
    func serverArchiveBackupFile() async throws -> Data
    func serverArchiveChunk(offset: Int64) async throws -> Data
    func serverArchiveForget() async throws
    /// The owner's signed approval for one browser download request.
    func serverArchiveApprove(_ req: ServerArchiveApproveRequest) async throws
    func serverRestoreStart(_ req: ServerRestoreStartRequest) async throws -> ServerRestoreStartResponse
    func serverRestoreChunk(offset: Int64, data: Data) async throws
    func serverRestoreCommit(_ req: ServerRestoreCommitRequest) async throws
    func serverRestoreStatus() async throws -> ServerRestoreStatusResponse
    /// What this box did, newest first (`before` is the `seq` cursor).
    func boxActivity(limit: Int, before: Int?) async throws -> [BoxActivityEntry]
    /// ≤ 4 MiB of a backup's one `.flagship` file from `offset`
    /// (`<route>/bundle?offset=N`): Back up now's backup, or a saved one.
    func serverArchiveBundle(_ route: ServerArchiveRoute, offset: Int64) async throws -> Data
    // Saved backups and their schedule (docs/server-backup-and-clone.md,
    // "Scheduled backups"): `GET /api/screens/server-archive/backups` and
    // the changes to it, each answering the same view.
    func savedBackups() async throws -> SavedBackupsView
    func savedBackupsSetSchedule(_ schedule: BackupSchedule) async throws -> SavedBackupsView
    /// An admin device's signed `flagship/server-archive-keys/v1` batch.
    func savedBackupsDepositKeys(_ req: ArchiveKeysDepositRequest) async throws -> SavedBackupsView
    /// Back up now into the list: 202 `{archiveId}`; 409 `code: no-keys` with an empty pool.
    func savedBackupsRun() async throws -> SavedBackupRunResponse
    func savedBackupDelete(archiveId: String) async throws -> SavedBackupsView
    /// The server's backup policy and the size limit it puts on app data.
    func backupPolicy() async throws -> BackupPolicyView
    /// A signed `flagship/backup-policy/v1` (409 `code: over-backup-limit` when the server holds more).
    func setBackupPolicy(_ req: BackupPolicyRequest) async throws -> BackupPolicyView
    /// `GET /api/screens/vault`: the box's writer key, the vault id and slot it writes, its state.
    func boxVault() async throws -> VaultBoxStatus
    /// `POST /api/screens/vault/config`: the box writes its slot from now on.
    func setBoxVault(_ req: VaultBoxConfigRequest) async throws -> VaultBoxStatus
    /// The copies of other servers' backups this box keeps (cluster backup).
    func clusterHeld() async throws -> ClusterHeldCopies
    /// ≤ 4 MiB of one held copy's `.flagship` file, from `offset`.
    func clusterHeldChunk(source: String, archiveId: String, offset: Int64) async throws -> Data

    func peerBackupStatus() async throws -> PeerBackupStatusResponse
    func peerBackupToggle(participate: Bool) async throws -> PeerBackupStatusResponse
    /// A lost server's peer backup record, opened by this running server (docs/peer-backup.md).
    func peerBackupRoot(_ req: PeerRestoreRequest) async throws -> PeerRootSummary
    /// The waiting server fetches the backup's pieces from other servers.
    func serverRestoreFromPeers(_ req: PeerRestoreRequest) async throws

    // Restore a backup into this running server, app by app (docs/restore-into-server.md §6).
    func restoreMergeStatus() async throws -> RestoreMergeView
    func restoreMergeStage(_ req: RestoreMergeSigned<RestoreMergeStageOrder>) async throws -> RestoreMergeStarted
    func restoreMergeChunk(offset: Int64, data: Data) async throws
    func restoreMergeCommit(keyHex: String) async throws
    func restoreMergePlan(_ req: RestoreMergeSigned<RestoreMergePlanOrder>) async throws
    func restoreMergeCancel() async throws
    func restoreMergeUndo(_ req: RestoreMergeSigned<RestoreMergeUndoOrder>) async throws
    /// A saved backup's small backup file (its key slots), to open it with the account key.
    func savedBackupFile(archiveId: String) async throws -> Data

    // P8 — browser-tab framebuffer stream. Opens a WS to
    // `/api/screens/browser-tabs/:tabId/stream` (with the session token
    // as a query param) and returns a bidirectional handle: incoming
    // frames flow through `incoming`, outgoing pointer / key events
    // ship through `send(_:)`.
    func browserTabStream(tabId: String) -> any BrowserStream

    // P14 — companion-dock. Phone mints a 60-second ticket → desktop
    // browser scans → 4-hour read-only companion session. iOS owns
    // mint / list / revoke; the browser hits a separate `/redeem`.
    func companionMintTicket(_ req: CompanionMintTicketRequest) async throws -> CompanionMintTicketResponse
    /// `POST /api/screens/companion/mint-extension-ticket` (body `{}`); 404 on an older box.
    func companionMintExtensionTicket() async throws -> CompanionMintExtensionTicketResponse
    func companionList() async throws -> CompanionListResponse
    func companionRevoke(_ req: CompanionRevokeRequest) async throws -> CompanionRevokeResponse

    // P14 Phase 2 — owner-side companion write-relay queue. List the
    // pending unsigned write-requests companions have forwarded; record
    // an outcome once the owner signs + dispatches (or refuses).
    func companionPendingWrites() async throws -> CompanionPendingWritesResponse
    func companionResolvePending(_ req: CompanionResolvePendingRequest) async throws -> CompanionResolvePendingResponse

    // Build-a-service modes — the "how do you want to build it?" chooser
    // fans into git / mcp / journal; scratch reuses the vibe-code surface.
    // All paired-session gated; mirrors buildmodes/buildModesHttp.ts.

    /// git: clone a repo + report Flagship-fitness.
    /// `POST /api/build/git`
    func buildGit(_ req: BuildGitRequest) async throws -> BuildGitResponse
    /// git (non-fit): run the AI adapt pass. 503 → "AI adapt not
    /// configured" (caller falls back to scratch).
    /// `POST /api/build/sessions/:id/adapt`
    func buildAdapt(buildId: String, _ req: BuildAdaptRequest) async throws -> BuildAdaptResponse
    /// mcp: create the per-build IDE connection (URL + bearer key + config).
    /// `POST /api/build/mcp`
    func buildMcpCreate(_ req: BuildMcpRequest) async throws -> BuildMcpResponse
    /// mcp: re-display the existing connection.
    /// `GET /api/build/sessions/:id/mcp`
    func buildMcpInfo(buildId: String) async throws -> BuildMcpConnection
    /// mcp: regenerate the bearer key (invalidates the old one).
    /// `POST /api/build/sessions/:id/mcp/rotate`
    func buildMcpRotate(buildId: String, _ req: BuildMcpRequest) async throws -> BuildMcpConnection
    /// Value-free list of env vars an authoring agent asked the owner to
    /// set on the box. NEVER a value.
    /// `GET /api/build/sessions/:id/env-requests`
    func buildEnvRequests(buildId: String) async throws -> BuildEnvRequestsResponse
    /// Deploy the build artifact (mode-agnostic) → installed service.
    /// `POST /api/build/sessions/:id/deploy`
    func buildDeploy(buildId: String) async throws -> BuildDeployResponse
    /// `POST …/adapt {background:true}`: start the AI adapt, then poll `buildState`.
    func buildAdaptStart(buildId: String, _ req: BuildAdaptRequest) async throws -> BuildAdaptReply
    /// `GET /api/build/sessions/:id`: the build's state, with `adapt` progress.
    func buildState(buildId: String) async throws -> BuildStateResponse
    /// `POST …/discard`: forget an open git or IDE build, freeing its name.
    func buildDiscard(buildId: String) async throws
    /// `GET …/adapter`: the flagship.app.json that makes a git import's repo
    /// run the way this build does, for the repo's author to commit.
    func buildAdapterFile(buildId: String) async throws -> String
    /// `POST /api/screens/adapter-report/:serviceId {detail}`: tell the public
    /// store the adaptation this service was built from has a problem.
    func adapterReport(serviceId: String, detail: String) async throws
    /// The list of past builds across every mode (the journal index).
    /// `GET /api/build/sessions`
    func buildSessions() async throws -> BuildSessionsResponse
    /// One build's append-only timeline.
    /// `GET /api/build/sessions/:id/journal`
    func buildJournal(buildId: String) async throws -> BuildJournalResponse
}

public enum ScreensClientError: Error, LocalizedError, Sendable {
    case notPaired
    case noSessionToken
    case http(status: Int, message: String)
    case decoding(String)
    case notImplemented(String)
    /// UX-A — the box served a cert whose fingerprint doesn't match the pin
    /// the phone recorded for it (cert-model A′ hard-fail). Distinct from an
    /// ordinary network failure: it means an active interceptor, not bad
    /// signal. `host` is the box / service host that failed to pin.
    case certPinMismatch(host: String)
    /// The control server (`.com`) failed maintainer-trust verification and the
    /// owner has not granted an exception — every backend call is short-
    /// circuited until the blessing verifies or the owner overrides. Distinct
    /// from a network error (we never halt on the absence of a verdict).
    case controlServerUntrusted

    /// A short, NON-technical sentence safe to show a normal person. Never
    /// leaks a raw status code or a server-supplied message string (UX-B).
    public var errorDescription: String? {
        switch self {
        case .notPaired:
            return String(localized: "This device isn't connected to a server yet.")
        case .noSessionToken:
            return String(localized: "Your connection to this box expired. Reconnect and try again.")
        case .http(let s, let body):
            if let r = RateLimitedRefusal.from(status: s, body: body) { return r.message }
            if AddServerRefusal.matches(status: s, body: body) { return AddServerRefusal.message }
            return UserErrorText.forStatus(s, body: body)
        case .decoding:
            return String(localized: "Something came back we couldn't read. Try again in a moment.")
        case .notImplemented:
            return String(localized: "That isn't available yet.")
        case .certPinMismatch:
            return String(localized: "This box's security certificate doesn't match what we expected — someone may be intercepting the connection. Reinstall the box, or contact whoever runs it before continuing.")
        case .controlServerUntrusted:
            return String(localized: "We can't currently verify the Flagship control server. Connecting is paused until it checks out — or you can choose to continue anyway.")
        }
    }

    /// UX-A/UX-B — the one place every surface should route a caught error
    /// through to get a string safe to show a normal person: a
    /// `ScreensClientError` yields its plain-language `errorDescription`
    /// (incl. the cert-pin-mismatch warning); anything else (a raw URLSession
    /// transport error, a `CancellationError`, …) collapses to a single
    /// honest "couldn't reach the server" rather than leaking Apple's
    /// developer-facing `localizedDescription`.
    public static func userFacing(_ error: Error) -> String {
        if let e = error as? ScreensClientError, let d = e.errorDescription {
            return d
        }
        return UserErrorText.of(error)
    }

    /// The box's own explanation (`{"error": "…"}`) of a refused request, for
    /// the build flows whose refusals are written for the owner (a repo that
    /// won't clone, an invalid name, a failed deploy). Nil for anything else.
    public static func boxReason(_ error: Error) -> String? {
        if let r = RateLimitedRefusal.from(error) { return r.message }
        guard case let ScreensClientError.http(status, message) = error, (400...599).contains(status),
              let obj = try? JSONSerialization.jsonObject(with: Data(message.utf8)) as? [String: Any],
              let reason = obj["error"] as? String, !reason.isEmpty else { return nil }
        return reason
    }

    /// The build-a-service `/api/build/*` surface is mounted only when the box
    /// has its service platform wired. When it isn't, the ENTIRE prefix 404s —
    /// so a 404 on a build ENTRY call (git "Check repo", MCP create, the build
    /// list) unambiguously means "this box can't build services", not "that
    /// thing was removed". Surfaces should route those entry-call failures
    /// through here so the user sees the truth instead of the generic
    /// "couldn't find that" copy. Returns nil for anything but a 404 so the
    /// caller falls back to the normal plain-language mapping.
    public static func buildPlatformAbsent(_ error: Error) -> String? {
        if case let ScreensClientError.http(status, _) = error, status == 404 {
            return String(localized: "This server isn't set up to build services yet. Building services needs the services feature enabled on this box.")
        }
        return nil
    }

    /// UX-B — map a raw HTTP status to plain language. Centralised here so no
    /// surface has to interpolate a bare code into a user-facing string.
    public static func plainLanguage(forStatus status: Int) -> String {
        switch status {
        case 0:
            // No HTTP response at all — transport-level failure.
            return String(localized: "Couldn't reach the server. Check your connection and try again.")
        case 401, 403:
            return String(localized: "You're not signed in for that. Try signing in again.")
        case 404:
            return String(localized: "We couldn't find that. It may have moved or been removed.")
        case 408, 429:
            return String(localized: "The server is busy right now. Give it a moment and try again.")
        case 500...599:
            return String(localized: "Service temporarily unavailable. Try again in a few minutes.")
        case 400...499:
            return UserErrorText.refused
        default:
            return String(localized: "Something went wrong. Try again in a moment.")
        }
    }
}

public extension ScreensClient {
    func accountKeyStatus() async throws -> AccountKeyBoxStatusResponse {
        throw ScreensClientError.http(status: 404, message: "")
    }

    func companionMintExtensionTicket() async throws -> CompanionMintExtensionTicketResponse {
        throw ScreensClientError.notImplemented("extension tickets")
    }
    func securitySliver() async throws -> SecuritySliverResponse { SecuritySliverResponse(lines: []) }
    func publisherState(serviceId: String) async throws -> WaitingPublisherResponse {
        throw ScreensClientError.notImplemented("publisher keys")
    }
    func trustPublisher(serviceId: String, trust: PublisherTrust, signatureHex: String) async throws {
        throw ScreensClientError.notImplemented("publisher keys")
    }
    func rejectPublisher(serviceId: String) async throws {
        throw ScreensClientError.notImplemented("publisher keys")
    }
    func servicePermissions(serviceId: String) async throws -> ServicePermissions {
        throw ScreensClientError.notImplemented("permissions")
    }
    func restoredAccessDrafts() async throws -> RestoredAccessList { throw ScreensClientError.notImplemented("restored permissions") }
    func restoreMergeStatus() async throws -> RestoreMergeView { throw ScreensClientError.notImplemented("restore into a server") }
    func restoreMergeStage(_ req: RestoreMergeSigned<RestoreMergeStageOrder>) async throws -> RestoreMergeStarted { throw ScreensClientError.notImplemented("restore into a server") }
    func restoreMergeChunk(offset: Int64, data: Data) async throws { throw ScreensClientError.notImplemented("restore into a server") }
    func restoreMergeCommit(keyHex: String) async throws { throw ScreensClientError.notImplemented("restore into a server") }
    func restoreMergePlan(_ req: RestoreMergeSigned<RestoreMergePlanOrder>) async throws { throw ScreensClientError.notImplemented("restore into a server") }
    func restoreMergeCancel() async throws { throw ScreensClientError.notImplemented("restore into a server") }
    func restoreMergeUndo(_ req: RestoreMergeSigned<RestoreMergeUndoOrder>) async throws { throw ScreensClientError.notImplemented("restore into a server") }
    func savedBackupFile(archiveId: String) async throws -> Data { throw ScreensClientError.notImplemented("restore into a server") }
    func approveRestoredAccess(request: [String: Any], signatureHex: String) async throws { throw ScreensClientError.notImplemented("restored permissions") }
    func discardRestoredAccess(serviceRef: String) async throws { throw ScreensClientError.notImplemented("restored permissions") }
    func updateMode(serviceId: String) async throws -> UpdateModeState { throw ScreensClientError.notImplemented("update modes") }
    func setUpdateMode(serviceId: String, mode: String) async throws { throw ScreensClientError.notImplemented("update modes") }
    func companionDelegations(sessionId: String) async throws -> CompanionDelegationList { throw ScreensClientError.notImplemented("delegations") }
    func allowCompanionBuild(request: [String: Any], signatureHex: String) async throws { throw ScreensClientError.notImplemented("delegations") }
    func endCompanionDelegation(sessionId: String, serviceRef: String) async throws { throw ScreensClientError.notImplemented("delegations") }
    func revokeServicePermission(serviceId: String, grantId: String?) async throws -> PermissionRevokeResult {
        throw ScreensClientError.notImplemented("permissions")
    }
    func debugAccessGrant(body: String) async throws -> DebugAccessChange {
        throw ScreensClientError.notImplemented("debug access")
    }
    func debugAccessRevoke(body: String) async throws -> DebugAccessChange {
        throw ScreensClientError.notImplemented("debug access")
    }
    func releaseBox(body: Data) async throws { throw ScreensClientError.notImplemented("release this box") }
    func directAccess() async throws -> DirectAccess.View { throw ScreensClientError.notImplemented("direct access") }
    func setDirectAccess(_ signed: DirectAccess.SignedOrder) async throws -> DirectAccess.Change {
        throw ScreensClientError.notImplemented("direct access")
    }
    func strangerDirect() async throws -> OverlayStranger.View { throw ScreensClientError.notImplemented("direct paths for strangers") }
    func setStrangerDirect(_ signed: OverlayStranger.SignedOrder) async throws -> OverlayStranger.Change {
        throw ScreensClientError.notImplemented("direct paths for strangers")
    }
    func stackStatus() async throws -> StackStatus { throw ScreensClientError.notImplemented("stack") }
    func stackSwitch(body: [String: Any]) async throws -> StackSwitchReply { throw ScreensClientError.notImplemented("stack") }
    func accelerators() async throws -> AcceleratorsView { throw ScreensClientError.notImplemented("accelerators") }
    func stopAccelerator(allocationId: String) async throws { throw ScreensClientError.notImplemented("accelerators") }
    func approveGpu(body: [String: Any]) async throws { throw ScreensClientError.notImplemented("accelerators") }
    func withdrawGpuApproval(body: [String: Any]) async throws { throw ScreensClientError.notImplemented("accelerators") }
    func localAi() async throws -> LocalAiView { throw ScreensClientError.notImplemented("local AI") }
    func localAiJobDetail(jobId: String) async throws -> LocalAiJobDetail { throw ScreensClientError.notImplemented("local AI") }
    func localAiSetUseGpu(_ useGpu: Bool) async throws -> LocalAiSettings { throw ScreensClientError.notImplemented("local AI") }
    func localAiSetServeModel(_ modelId: String?) async throws -> LocalAiSettings { throw ScreensClientError.notImplemented("local AI") }
    func localAiModel(_ action: LocalAiModelAction, modelId: String) async throws { throw ScreensClientError.notImplemented("local AI") }
    func localAiServiceStart(modelId: String?) async throws -> LocalAiService { throw ScreensClientError.notImplemented("local AI") }
    func localAiServiceStop() async throws -> LocalAiService { throw ScreensClientError.notImplemented("local AI") }
    func localAiTrain(body: [String: Any]) async throws -> LocalAiJob { throw ScreensClientError.notImplemented("local AI") }
    func localAiJob(_ action: LocalAiJobAction, jobId: String) async throws { throw ScreensClientError.notImplemented("local AI") }
    func localAiGrant(body: [String: Any]) async throws { throw ScreensClientError.notImplemented("local AI") }
    func appBackupFetch(fetchPath: String) async throws -> Data {
        throw ScreensClientError.notImplemented("app backup download")
    }
    func serverUpdates(refresh: Bool) async throws -> ReleaseCatalogResponse {
        throw ScreensClientError.decoding("release list unavailable")
    }
    func vibeCodeSessions() async throws -> VibeCodeSessionsResponse {
        VibeCodeSessionsResponse(sessions: [])
    }
    func vibeCodeNameCheck(name: String) async throws -> VibeCodeNameCheck { .unknown }
    func aiModels(_ req: AiModelsRequest) async throws -> AiModelsResponse {
        throw ScreensClientError.notImplemented("ai models")
    }
    func vibeCodeDiscard(sessionId: String) async throws {
        throw ScreensClientError.notImplemented("discard")
    }
    /// Start the AI adapt without waiting for it. Default: the waiting call.
    func buildAdaptStart(buildId: String, _ req: BuildAdaptRequest) async throws -> BuildAdaptReply {
        let r = try await buildAdapt(buildId: buildId, req)
        return BuildAdaptReply(ok: r.ok, fileCount: r.fileCount)
    }
    func buildState(buildId: String) async throws -> BuildStateResponse {
        throw ScreensClientError.notImplemented("build state")
    }
    /// Default: the waiting deploy, reported as finished.
    func vibeCodeDeployStart(sessionId: String) async throws -> VibeCodeDeployReply {
        let r = try await vibeCodeDeploy(sessionId: sessionId)
        return VibeCodeDeployReply(ok: r.ok, serviceId: r.serviceId, url: r.url, inviteOnly: r.inviteOnly)
    }
    func serviceEgressSet(serviceId: String, _ req: AppEgressSetRequest) async throws -> AppEgressSetResponse {
        throw ScreensClientError.notImplemented("app internet access")
    }
    func vibeCodeDeployStart(sessionId: String, credential: LlmProviderCredential?) async throws -> VibeCodeDeployReply {
        try await vibeCodeDeployStart(sessionId: sessionId)
    }
    func boxDomain() async -> String? { nil }
    func serviceAccess(serviceId: String) async throws -> AppAccessState {
        throw ScreensClientError.notImplemented("app access list")
    }
    func serviceAccessSet(serviceId: String, _ req: AppAccessSetRequest) async throws -> AppAccessSetResponse {
        throw ScreensClientError.notImplemented("app access list")
    }
    func serviceAccessDismiss(serviceId: String, host: String) async throws -> AppAccessState? {
        throw ScreensClientError.notImplemented("app access list")
    }
    func serviceAccessDraftDismiss(serviceId: String) async throws -> AppAccessState? {
        throw ScreensClientError.notImplemented("app access list")
    }
    func accessRequests() async throws -> AppAccessRequestsResponse {
        throw ScreensClientError.notImplemented("app access requests")
    }
    func serviceDb(serviceId: String) async throws -> AppDbStoresResponse {
        throw ScreensClientError.notImplemented("app database")
    }
    func serviceDbTableRows(serviceId: String, store: String, table: String,
                            offset: Int, limit: Int) async throws -> AppDbTableRows {
        throw ScreensClientError.notImplemented("app database")
    }
    func serviceDbExportCsv(serviceId: String, store: String, table: String) async throws -> Data {
        throw ScreensClientError.notImplemented("app database")
    }
    func serviceDbQuery(serviceId: String, store: String, _ req: AppDbQueryRequest) async throws -> AppDbQueryResult {
        throw ScreensClientError.notImplemented("app database")
    }
    func appMembers(serviceId: String) async throws -> AppMembersResponse {
        throw ScreensClientError.notImplemented("app members")
    }
    func setAppRank(serviceId: String, _ req: AppRankRequest) async throws -> AppRankResponse {
        throw ScreensClientError.notImplemented("app members")
    }
    func appListScope(serviceId: String) async throws -> AppListScopeState {
        throw ScreensClientError.notImplemented("separate access lists")
    }
    func setAppListScope(serviceId: String, _ req: AppListScopeRequest) async throws -> AppListScopeState {
        throw ScreensClientError.notImplemented("separate access lists")
    }
    func accessListsSummary() async throws -> AccessListsSummary {
        throw ScreensClientError.notImplemented("separate access lists")
    }
    func accessRequestEvents() -> AsyncStream<Void> {
        AsyncStream { $0.finish() }
    }
    func chatRequests() async throws -> ChatRequestsResponse {
        throw ScreensClientError.notImplemented("app chat")
    }
    func chatAnswer(_ answer: ChatAnswerRequest) async throws {
        throw ScreensClientError.notImplemented("app chat")
    }
    func chatRevokeAlways(_ revoke: ChatRevokeRequest) async throws -> Int {
        throw ScreensClientError.notImplemented("app chat")
    }
    func browserGrantRequests() async throws -> BrowserGrantRequestsResponse {
        BrowserGrantRequestsResponse(requests: [])
    }
    func browserGrantAnswer(_ answer: BrowserGrantAnswerRequest) async throws {
        throw ScreensClientError.notImplemented("browser access")
    }
    func browserGrants(serviceId: String) async throws -> OwnerBrowserGrantsResponse {
        OwnerBrowserGrantsResponse(grants: [])
    }
    func browserGrantRevoke(_ revoke: BrowserGrantRevokeRequest) async throws {
        throw ScreensClientError.notImplemented("browser access")
    }
    func appSync(serviceId: String, _ req: AppSyncRequest) async throws -> AppSyncResponse {
        throw ScreensClientError.notImplemented("upstream sync")
    }
    func deliverServerOrder(_ order: SignedServerOrderWire) async throws -> ServerOrderAck {
        throw ScreensClientError.notImplemented("server order")
    }
    func postServing(_ body: BoxServingPost) async throws {
        throw ScreensClientError.notImplemented("serving")
    }
    func accessAlertsSetting() async throws -> AccessAlertsSetting {
        throw ScreensClientError.notImplemented("access alerts setting")
    }
    func outboundProxy() async throws -> OutboundProxySummary {
        throw ScreensClientError.notImplemented("outbound proxy")
    }
    func outboundProxySet(_ req: OutboundProxySetRequest) async throws -> OutboundProxySetResponse {
        throw ScreensClientError.notImplemented("outbound proxy")
    }
    func setAccessAlerts(enabled: Bool) async throws -> AccessAlertsSetting {
        throw ScreensClientError.notImplemented("access alerts setting")
    }
    func updateReportsSetting() async throws -> UpdateReportsSetting {
        throw ScreensClientError.notImplemented("update reports setting")
    }
    func setUpdateReports(share: Bool) async throws -> UpdateReportsSetting {
        throw ScreensClientError.notImplemented("update reports setting")
    }
    func serviceApiKeys(serviceId: String) async throws -> AppApiKeysResponse {
        throw ScreensClientError.notImplemented("app API keys")
    }
    func serviceApiKeyCreate(serviceId: String, _ req: AppApiKeyCreateRequest) async throws -> AppApiKeyCreateResponse {
        throw ScreensClientError.notImplemented("app API keys")
    }
    func serviceApiKeyRevoke(serviceId: String, keyId: String) async throws {
        throw ScreensClientError.notImplemented("app API keys")
    }
    func buildDiscard(buildId: String) async throws {
        throw ScreensClientError.notImplemented("discard")
    }
    func serviceCopy(_ req: AppCopyRequest) async throws -> AppCopyStartResponse {
        throw ScreensClientError.notImplemented("app copy")
    }
    func serviceCopies() async throws -> AppCopiesResponse {
        throw ScreensClientError.notImplemented("app copy")
    }
    func appSyncOrder(_ req: AppSyncOrderRequest) async throws -> AppSyncView {
        throw ScreensClientError.notImplemented("app sync")
    }
    func appSyncStatus(serviceId: String) async throws -> AppSyncView {
        throw ScreensClientError.notImplemented("app sync")
    }
    func serverArchiveStart(_ req: ServerArchiveStartRequest) async throws {
        throw ScreensClientError.notImplemented("server backup")
    }
    func serverArchiveStatus() async throws -> ServerArchiveStatus? {
        throw ScreensClientError.notImplemented("server backup")
    }
    func serverArchiveChunk(offset: Int64) async throws -> Data {
        throw ScreensClientError.notImplemented("server backup")
    }
    func serverArchiveBackupFile() async throws -> Data {
        throw ScreensClientError.notImplemented("server backup")
    }
    func serverArchiveForget() async throws {
        throw ScreensClientError.notImplemented("server backup")
    }
    func serverArchiveApprove(_ req: ServerArchiveApproveRequest) async throws {
        throw ScreensClientError.notImplemented("server backup")
    }
    func serverRestoreStart(_ req: ServerRestoreStartRequest) async throws -> ServerRestoreStartResponse {
        throw ScreensClientError.notImplemented("server import")
    }
    func serverRestoreChunk(offset: Int64, data: Data) async throws {
        throw ScreensClientError.notImplemented("server import")
    }
    func serverRestoreCommit(_ req: ServerRestoreCommitRequest) async throws {
        throw ScreensClientError.notImplemented("server import")
    }
    func serverRestoreStatus() async throws -> ServerRestoreStatusResponse {
        throw ScreensClientError.notImplemented("server import")
    }
    func boxActivity(limit: Int, before: Int?) async throws -> [BoxActivityEntry] { [] }
    func serverArchiveBundle(_ route: ServerArchiveRoute, offset: Int64) async throws -> Data {
        throw ScreensClientError.notImplemented("server backup")
    }
    func peerBackupRoot(_ req: PeerRestoreRequest) async throws -> PeerRootSummary {
        throw ScreensClientError.notImplemented("peer backup")
    }
    func serverRestoreFromPeers(_ req: PeerRestoreRequest) async throws {
        throw ScreensClientError.notImplemented("peer backup")
    }
    func savedBackups() async throws -> SavedBackupsView {
        throw ScreensClientError.notImplemented("saved backups")
    }
    func savedBackupsSetSchedule(_ schedule: BackupSchedule) async throws -> SavedBackupsView {
        throw ScreensClientError.notImplemented("saved backups")
    }
    func savedBackupsDepositKeys(_ req: ArchiveKeysDepositRequest) async throws -> SavedBackupsView {
        throw ScreensClientError.notImplemented("saved backups")
    }
    func savedBackupsRun() async throws -> SavedBackupRunResponse {
        throw ScreensClientError.notImplemented("saved backups")
    }
    func savedBackupDelete(archiveId: String) async throws -> SavedBackupsView {
        throw ScreensClientError.notImplemented("saved backups")
    }
    func backupPolicy() async throws -> BackupPolicyView {
        throw ScreensClientError.notImplemented("backup policy")
    }
    func setBackupPolicy(_ req: BackupPolicyRequest) async throws -> BackupPolicyView {
        throw ScreensClientError.notImplemented("backup policy")
    }
    func boxVault() async throws -> VaultBoxStatus {
        throw ScreensClientError.notImplemented("vault")
    }
    func setBoxVault(_ req: VaultBoxConfigRequest) async throws -> VaultBoxStatus {
        throw ScreensClientError.notImplemented("vault")
    }
    func clusterHeld() async throws -> ClusterHeldCopies {
        throw ScreensClientError.notImplemented("cluster backup")
    }
    func clusterHeldChunk(source: String, archiveId: String, offset: Int64) async throws -> Data {
        throw ScreensClientError.notImplemented("cluster backup")
    }
    func buildAdapterFile(buildId: String) async throws -> String {
        throw ScreensClientError.notImplemented("flagship.app.json")
    }
    func adapterReport(serviceId: String, detail: String) async throws {
        throw ScreensClientError.notImplemented("report")
    }
}
