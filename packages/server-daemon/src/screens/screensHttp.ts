/**
 * `/api/screens/*` BFF endpoints.
 *
 * One handler module, per-endpoint dispatch. All routes are paired-
 * session gated. Each handler returns a view-shaped response (see
 * `./types.ts`) tailored to a single webapp / mobile screen.
 *
 * Deps are injected — handlers degrade with `503 not configured` when
 * an underlying subsystem is null. This keeps the dispatch layer
 * agnostic to which features the calling daemon happens to have wired
 * (browser bundle, backups, vibe-code, Forgejo, ...).
 */

import { appSandboxStatus } from "../appSandbox/state.js";
import type { PairedSessionGate } from "../alertInboxHttp.js";
import type { HttpRequest, HttpResponse } from "../runtime.js";
import type { ServicePlatform, InstalledService } from "../servicePlatform.js";
import type { AppBackupService } from "../serviceBackup.js";
import type { AppMembership } from "../membership.js";
import type { AuthorityHub } from "../authority/hub.js";
import type { CompanionDelegations } from "../authority/companionDelegations.js";
import { STAGED_HOLD_MS, UPDATE_POLICIES, type UpdatePolicy } from "../updateClient.js";
import type { RestoredAccessDrafts } from "../restoredAccessDrafts.js";
import type { TrackWork } from "../authority/sessionWork.js";
import type { SecuritySliver } from "../securitySliver.js";
import { keyFingerprint, type PublisherPins } from "../publisherPins.js";
import type { PublisherTrust } from "@flagship/protocol";
import { isTicketableRoute, TICKET_TTL_MS, type UpgradeTicketStore } from "./upgradeTickets.js";
import { pairedSessionId, type FilePairedSessionStore } from "../pairedSessionStore.js";
import type { TabRegistry } from "../browser/tabRegistry.js";
import {
  continueRefusal,
  type VibeCodeSession,
  type VibeCodeSessionRegistry,
} from "../llm/vibeCodeSession.js";
import type { AppEnvStore } from "../serviceEnvStore.js";
import type { BuildCredentialStore } from "../llm/buildCredentialStore.js";
import { parseRelayFlag, type LlmCredential } from "../llmHarness.js";
import { isAppAccessPath } from "../egress/approvals.js";
import { isChatApprovalPath } from "../chat/approvals.js";
import { SERVER_WILDCARD_GRANT_PATH } from "../serverWildcardGrant.js";
import { OUTBOUND_PROXY_PATH, type OutboundProxySummary } from "../outboundProxy/http.js";
import { isAppApiKeysPath, type AppApiKeysHttp } from "../appApiKeys.js";
import { ACCESS_ALERTS_PATH, buildAccessAlertSettingHttp, type AccessAlertSetting } from "../egress/accessAlertSetting.js";
import { SERVER_ORDER_PATH, buildServerOrderHttp } from "../serverOrderHttp.js";
import { SERVING_PATH, buildServingHttp } from "../servingHttp.js";
import type { ServingStore } from "../servingStore.js";
import type { ServerOrderHolder } from "../serverOrderHolder.js";
import { DEBUG_PATH, DEBUG_REVOKE_PATH, buildDebugAccessHttp, type DebugAccessController } from "../debugAccessGate.js";
import { BOX_RELEASE_PATH, buildBoxReleaseHttp, type BoxReleaseConsumer } from "../retailClaim/releaseOrder.js";
import { DIRECT_ACCESS_PATH, DIRECT_ADDRESS_PATH, LAN_HINT_V2_PATH, buildDirectAccessHttp, type buildSignedLanHintV2, type DirectAccessController } from "../directAccess.js";
import { STRANGER_DIRECT_PATH, buildStrangerDirectHttp, type StrangerDirectController } from "../transport/strangerDirect.js";
import { OVERLAY_PUNCH_PATH, buildOverlayPunchHttp, type OverlayUdp } from "../transport/overlayUdp.js";
import {
  summarizeAttachment,
  prepareAttachments,
  type PdfText,
} from "../llm/vibeCodeAttachments.js";
import type { Attachment, FetchLike } from "@flagship/llm-providers";
import { parseServiceEnvChange, parseServiceId, signMarketplaceList } from "@flagship/protocol";
import { checkServiceName, type NameHolders, type ServiceNameDeps } from "../llm/serviceName.js";
import type { EditableService } from "../buildmodes/buildOrchestrator.js";
import { EDIT_SOURCE_MAX_BYTES } from "../llm/vibeCodeStartStreaming.js";
import type { MarketplaceListRequest } from "@flagship/protocol";
import { sha256 } from "@noble/hashes/sha256";
import type {
  AppBackupStartRequest,
  AppBackupStartResponse,
  AppDetailResponse,
  AppStorage,
  ServerStorage,
  AppsListResponse,
  AppSummary,
  VibeCodeNameCheckResponse,
  BrowserTab,
  BrowserTabsListResponse,
  LineagePausedListResponse,
  LineagePauseSummary,
  LineageResolveRequest,
  LineageResolveResponse,
  MarketplaceBrowseResponse,
  OrdersSendRequest,
  OrdersSendResponse,
  OwnedUrl,
  PairedSessionSummary,
  PairedSessionsListResponse,
  PeerBackupStatusResponse,
  PeerBackupToggleRequest,
  RecentInstallEvent,
  ReleaseStatusResponse,
  ServerDetailResponse,
  ServiceEnvListResponse,
  ServiceEnvOpResponse,
  TierStatusResponse,
  UrlControllerClaimRequest,
  UrlControllerOwnedResponse,
  VerifyCustomDomainRequest,
  VerifyCustomDomainResponse,
  ServerMetricsResponse,
  VibeCodeReplyRequest,
  VibeCodeReplyResponse,
  VibeCodeSessionPublicState,
  VibeCodeStartRequest,
  VibeCodeStartResponse,
  AiModelsResponse,
  VibeCodeStatusResponse,
} from "./types.js";
import {
  buildPeerBackupStatus,
  type PeerBackupSnapshotDeps,
} from "./peerBackupStatus.js";
import {
  denyCompanionWrite,
  handleListCompanions,
  handleMintTicket,
  handleMintExtensionTicket,
  handleCertPin,
  handleRedeemTicket,
  handleRevokeCompanion,
  type CompanionBffDeps,
} from "./companion.js";
import {
  handleMyPending,
  handlePendingWrites,
  handleRequestWrite,
  handleResolvePending,
  type CompanionWriteRelayDeps,
} from "./companionWriteRelay.js";
import type { BackupLoop } from "../backupLoop.js";
import { collectServerMetrics, type ServerMetricsProvider } from "./serverMetrics.js";
import { verifyCustomDomain, type DnsResolver } from "./verifyCustomDomain.js";
import {
  toReleaseStatusResponse,
  type ReleaseStatusProvider,
} from "../releaseStatusProvider.js";
import type { UpdateOutcomeRecord } from "../updateOutcome.js";
import { isAppDbPath } from "../dataLayer/ownerDb.js";
import { isMemberRolesPath } from "../memberRoles.js";
import { isListScopePath } from "../accessScopeHttp.js";
import { isAppCopyPath } from "../appCopy/target.js";
import { isServerArchivePath } from "../serverArchive/service.js";
import { isRestoreMergePath } from "../serverArchive/merge/service.js";
import { isBackupPolicyPath } from "../backupPolicy/http.js";
import type { ReleaseCatalogSource } from "../updateReleases.js";
import type { AppStatusSource } from "../appStatus.js";
import type { ServiceActivityKind } from "../serviceActivity.js";

const J = { "content-type": "application/json" } as const;

export interface UrlControllerLike {
  claim(fqdn: string): Promise<void>;
  release(fqdn: string): Promise<void>;
  list(): string[];
}

export interface InstallEventLog {
  /** Most-recent first; capped to N at the source. */
  recent(): RecentInstallEvent[];
}

/**
 * Phone-tap resolver for the update-pack lineage-break auto-pause.
 *
 * The daemon's update-puller marks an app `lineagePaused: true` when
 * the lineage verifier refuses a new pack. The phone view fetches the
 * paused list, then POSTs `{ serviceId, decision }` to roll the anchor
 * forward (`accept`) or uninstall the app entirely (`revoke`).
 *
 * Wiring: production daemon supplies an adapter that:
 *   - `list()` walks the AppPullStateStore for entries with `lineagePaused`
 *   - `accept(serviceId)` delegates to `UpdateClient.acceptLineageBreak`
 *   - `revoke(serviceId)` calls `ServicePlatform.uninstall` directly (it's a
 *     phone-gated action; the BFF's paired-session check is the trust
 *     equivalent of the host's IRK signature in this context)
 */
export interface LineageResolverLike {
  list(): Promise<LineagePauseSummary[]>;
  accept(serviceId: string): Promise<{ ok: boolean; outcome: "accepted" | "already-clear"; reason?: string }>;
  revoke(serviceId: string): Promise<{ ok: boolean; reason?: string }>;
}

export interface ScreensHttpDeps {
  gate: PairedSessionGate;
  /** N06 — single-use WebSocket upgrade tickets (screens/upgradeTickets.ts). */
  upgradeTickets?: UpgradeTicketStore | null;
  /** SEC-AUTH-002 — what a Remote session may build or deploy: one named app, on the phone's signature. */
  delegations?: CompanionDelegations | null;
  /** N09 — permissions a restore held back for approval. */
  restoredAccess?: RestoredAccessDrafts | null;
  /** N05 — register a running build against the starting session's grant. */
  trackWork?: TrackWork;
  /** N05 — grants, operations and live work, for the per-service Access and permissions page. */
  authorityHub?: AuthorityHub | null;
  /** N14 — the security sliver's record (securitySliver.ts). */
  securitySliver?: SecuritySliver | null;
  /** N11 — the first publisher key verified per app, and the owner's approval of a change. */
  publisherPins?: PublisherPins | null;
  /** The keys whose signature may approve a new publisher key (the owner's admin root, else account key). */
  publisherTrustKeys?: (() => Uint8Array[]) | null;
  /**
   * Rescue session (rescue/rescue.ts, docs/data-sovereignty.md): `/api/rescue/*`,
   * answered BEFORE the paired-session gate because it has its own proof (a
   * signed order bound to this box's certificate) and its own narrow token.
   */
  rescue?: { handle: (req: HttpRequest) => Promise<HttpResponse | null> } | null;
  /** Share this server (shares/sharesHttp.ts). */
  shares?: ScreensSharesLike | null;
  /**
   * Who may open each app (docs/service-access-gating.md): the app page
   * tells a co-manager a members-only app still needs an invite.
   */
  accessMode?: ((serviceId: string) => "open" | "members-only" | null) | null;
  /** Bytes an app's files volume uses (null when unknown); shown on its page. */
  filesBytes?: ((volume: string) => Promise<number | null>) | null;
  /** Per-app disk limits (appQuota/manager.ts) for server-detail and app-detail. */
  storage?: {
    app: (serviceId: string) => AppStorage | null;
    server: () => ServerStorage;
  } | null;
  /**
   * Live apps' internet access (egress/approvals.ts): the signed access-list
   * endpoints (`/services/:id/access`, `.../access/dismiss`,
   * `/access-requests`, and the v1 `/services/:id/egress`), and the views
   * the apps list and detail carry (`egress` for older apps, `access`).
   */
  /** API keys apps accept from machine clients (`/services/:id/api-keys`, appApiKeys.ts). */
  appApiKeys?: AppApiKeysHttp | null;
  /** The admin's grant for the account's app names on this box's certificate (serverWildcardGrant.ts). */
  serverWildcardGrant?: ((path: string, method: string, req: HttpRequest) => Promise<HttpResponse | null>) | null;
  /** The admin screens for app chat (chat/approvals.ts); null before the chat harness exists. */
  chatApprovals?: ((path: string, method: string, req: HttpRequest) => Promise<HttpResponse | null>) | null;
  /**
   * The box's outbound proxy (`/api/screens/outbound-proxy`,
   * docs/outbound-proxy.md): read by any session, changed only by the owner
   * with a signed order. Its summary rides on server-detail.
   */
  outboundProxy?: {
    handle: (path: string, method: string, req: HttpRequest, ctx: { companion: boolean }) => Promise<HttpResponse | null>;
    summary: () => OutboundProxySummary;
  } | null;
  appEgress?: {
    handle: (path: string, method: string, req: HttpRequest) => Promise<HttpResponse | null>;
    view: (serviceId: string, declared: readonly string[]) => { declared: string[]; approved: string[] };
    access?: (serviceId: string) => { rules: number; pending: number; draft?: true };
  } | null;
  /**
   * The owner's "Internet request alerts" switch
   * (`/api/screens/settings/access-alerts`, egress/accessAlertSetting.ts).
   * Absent on a box without it: the path 404s and the apps skip it.
   */
  accessAlerts?: Pick<AccessAlertSetting, "enabled" | "set"> | null;
  /**
   * The owner's server order (`/api/screens/server-order`, serverOrderHttp.ts):
   * the phone delivers a new order straight to the box and reads back which
   * one it holds. Absent ⇒ the path 404s and the order arrives via `.com`.
   */
  serverOrder?: Pick<ServerOrderHolder, "current" | "offer"> | null;
  /** This server's GPUs, their holders and queue (gpu/http.ts); it denies companions itself. */
  accelerators?: ((path: string, method: string, req: HttpRequest) => Promise<HttpResponse | null>) | null;
  /** Local AI (localAi/http.ts): models, the job queue, fine-tuning, app grants. */
  localAi?: ((path: string, method: string, req: HttpRequest) => Promise<HttpResponse | null>) | null;
  /**
   * Owner debug access (`/api/screens/debug-access`, debugAccessGate.ts): an
   * admin-signed SSH key let in until it ends. Its state rides server-detail.
   */
  debugAccess?: Pick<DebugAccessController, "view" | "grant" | "revoke"> | null;
  /** "Release this box" on a claimed retail box (`/api/screens/box-release`, retailClaim/releaseOrder.ts). */
  boxRelease?: Pick<BoxReleaseConsumer, "take" | "view"> | null;
  /**
   * Direct access (`/api/screens/direct-access`, `/lan-hint/v2`; directAccess.ts): the owner's signed order for
   * reaching the box at its public addresses. Its state rides server-detail.
   */
  /**
   * The owner's opt-in for showing strangers a direct path (`/api/screens/overlay/stranger-direct`,
   * transport/strangerDirect.ts). Its state rides server-detail as `overlay.strangerDirect`.
   */
  strangerDirect?: StrangerDirectController | null;
  /**
   * The overlay's punch exchange (`/api/screens/overlay/punch`, transport/overlayUdp.ts). Always answered, so a
   * phone learns at once that a box has no UDP path (null here) and stays on the others.
   */
  overlayPunch?: () => OverlayUdp | null;
  directAccess?: {
    controller: DirectAccessController;
    sign: (msg: Uint8Array) => Uint8Array;
    lanHintV2: () => ReturnType<typeof buildSignedLanHintV2>;
  } | null;
  /**
   * The owner's Database section (`/services/:id/db…`, dataLayer/ownerDb.ts):
   * an app's live data, owner sessions only (companions get 403 on every
   * method). Never reachable through MCP or a build tool.
   */
  appDb?: { handle: (path: string, method: string, req: HttpRequest) => Promise<HttpResponse | null> } | null;
  /**
   * Members' roles (`/services/:id/members…`, memberRoles.ts): owner sessions
   * only (companions get 403 on every method, the list names members).
   */
  memberRoles?: { handle: (path: string, method: string, req: HttpRequest) => Promise<HttpResponse | null> } | null;
  /** Separate lists per server (accessScopeHttp.ts, feat/marketplace): owner sessions; companions read only. */
  listScope?: { handle: (path: string, method: string, req: HttpRequest) => Promise<HttpResponse | null> } | null;
  /**
   * Copying an app onto this server from another (appCopy/target.ts,
   * docs/app-placement.md §5): `POST /services/copy`, `GET /services/copies`
   * (owner sessions only), and the rows the apps list shows while one runs.
   */
  appCopy?: {
    handle: (path: string, method: string, req: HttpRequest, ctx: { companion: boolean }) => Promise<HttpResponse | null>;
    inProgress: (hostUsername: string) => AppSummary[];
  } | null;
  /**
   * "Backup/clone server" (serverArchive/service.ts): make the sealed archive
   * of every app, hand it over in chunks, and import one onto this server.
   * Owner sessions only.
   */
  serverArchive?: { handle: (path: string, method: string, req: HttpRequest, ctx: { companion: boolean }) => Promise<HttpResponse | null> } | null;
  /** Restore a backup into this running server (serverArchive/merge/service.ts): owner sessions only. */
  restoreMerge?: { handle: (req: HttpRequest) => Promise<HttpResponse | null> } | null;
  /** The backup policy and its size limit (backupPolicy/http.ts). Owner sessions only. */
  backupPolicy?: { handle: (path: string, method: string, req: HttpRequest, ctx: { companion: boolean }) => Promise<HttpResponse | null> } | null;
  /**
   * Every app's container state in one Docker call (appStatus.ts). Unset ⇒
   * every app is `unknown`.
   */
  appStatus?: AppStatusSource | null;
  /**
   * What works on each installed app right now (serviceActivity.ts):
   * deploying or editing. Rows of copies still arriving (`appCopy`) say
   * `copying` themselves. Unset ⇒ installed apps carry no `activity`.
   */
  appActivity?: ((serviceIds: readonly string[]) => Map<string, ServiceActivityKind>) | null;
  /**
   * Services built from a published repo adapter, and a way to report one
   * to flagshipserver.com (anonymously: the adapter, and the owner's note).
   */
  adapterReports?: {
    originOf(serviceId: string): { repo: string } | null;
    report(serviceId: string, detail: string): Promise<boolean>;
  };
  /** Where an app imported on this box came from (ImportProvenanceStore.importedFrom); null when it wasn't. */
  importedFrom?: (serviceId: string) => Promise<{ repo: string; commit?: string; ref?: string } | null>;
  serverFqdn: string;
  username: string;
  daemonVersion: string;
  /** Unix-ms when the daemon started. */
  startedAt: number;
  servicePlatform?: ServicePlatform | null;
  pairedSessions?: FilePairedSessionStore | null;
  /**
   * Live cert info for server-detail. The runtime supplies a small
   * snapshot here at install time; the screens layer doesn't read the
   * cert chain itself (no PEM parsing in the BFF).
   */
  certInfo?: (() => { notAfter?: number; notBefore?: number; sans?: string[] } | null) | null;
  /**
   * LAN-direct (docs/lan-direct.md): the box's STK-signed local endpoints, or
   * null when it has none to offer. Served only behind the paired-session gate
   * so the home network's layout is visible to the owner's devices alone.
   */
  lanHint?: (() => { hint: import("@flagship/protocol").LanHint; signatureHex: string } | null) | null;
  /**
   * The box's own code-checkout HEAD — the applied-commit truth the
   * self-update consumer enforces `fromCommit` against (production:
   * `buildCurrentCommitProvider` over FLAGSHIP_SELF_REPO). Unset/null
   * when the daemon isn't running from a git checkout; server-detail
   * then reports `currentCommit: null` and clients disable the
   * update action.
   */
  currentCommit?: (() => string | null) | null;
  /** The last update order's verdict (updateOutcome.ts), or null. */
  lastUpdate?: (() => UpdateOutcomeRecord | null) | null;
  /**
   * The serving authority (servingStore.ts): its view rides server-detail, and `/api/screens/serving` takes an
   * admin's signed policy and leases. Absent ⇒ neither.
   */
  serving?: Pick<ServingStore, "offer" | "view"> | null;
  /** Endorsed releases this box could move to (updateReleases.ts). */
  releaseCatalog?: ReleaseCatalogSource | null;
  /** The runtime verification view for server-detail (runtimeVerification.ts). */
  runtimeVerification?: { view(): import("../runtimeVerification.js").RuntimeVerificationView | null } | null;
  /** Recent install/uninstall events for server-detail. */
  installEventLog?: InstallEventLog | null;
  /** Tab ownership for app-detail / browser-tabs. */
  tabRegistry?: TabRegistry | null;
  /** Backups for app-detail "lastBackup" + backup start. */
  appBackup?: AppBackupService | null;
  /** Url-controller for owned + claim. */
  urlController?: UrlControllerLike | null;
  /** Vibe-code orchestration. Required by P1.5/P1.7. */
  vibeCode?: VibeCodeRuntime | null;
  /** Phone-orders dispatcher. Required by P1.14. */
  ordersDispatch?: OrdersDispatchLike | null;
  /** .com control plane URL for proxy endpoints (marketplace, tier, install-events). */
  controlPlaneBaseUrl?: string | null;
  /**
   * Task #28 — box-originated marketplace publish. When wired, POST
   * /api/screens/marketplace/publish takes a running service, builds a signed
   * `MarketplaceListRequest` from its manifest, and submits it to .com's
   * listing-upsert. Signed with the box's daemon IDENTITY key (the owner IRK is
   * phone-held); .com accepts it because the box is a registered server of the
   * creator's account (see control-plane handleMarketplaceList's server-signer
   * path). When null, the endpoint returns 503.
   */
  marketplacePublish?: {
    /** The box's daemon identity keypair (the additive host-authority signer). */
    signingKey: { privateKey: Uint8Array; publicKey: Uint8Array };
    /** The account username — the listing's `creator` (and the box's owner). */
    creatorUsername: string;
  } | null;
  /** Override fetch for .com proxies (tests inject; production uses globalThis.fetch). */
  fetchImpl?: FetchLike;
  /** Test seam — derives the calling client's session token from the request. */
  resolveCallerToken?: (req: HttpRequest) => string | null;
  /** Test seam — clock for any timing-sensitive responses. */
  now?: () => number;
  /**
   * Optional offline-verified view of Flagship's own `.maintainers/`
   * folder. Powers GET /api/screens/release-status. When unset, the
   * endpoint reports an empty status — the daemon may have been
   * deployed outside a git clone with `.maintainers/`.
   */
  releaseStatus?: ReleaseStatusProvider | null;
  /**
   * Snapshot provider for the J.4 post-recovery membership re-attach
   * report. The webapp polls this after a recovery completes; the
   * daemon-side runner stashes the latest ReissuanceReport in a slot
   * that this thunk reads. Null when no recovery has happened on this
   * daemon since boot.
   */
  postRecoveryStatus?: (() => unknown | null) | null;
  /** Account master-key rotation: the epoch this box verified, the hint, re-keys due, its capability. */
  accountKeyStatus?: (() => unknown | null) | null;
  /**
   * Resolver for the update-pack lineage-break auto-pause. Powers
   * `GET + POST /api/screens/lineage-resolve`. When unset, the GET
   * returns an empty list and POST returns 503.
   */
  lineageResolver?: LineageResolverLike | null;
  /** N11 — how each service takes updates: manual (default), staged or automatic. */
  updateMode?: {
    get(serviceId: string): Promise<UpdatePolicy | null>;
    set(serviceId: string, policy: UpdatePolicy): Promise<{ ok: true } | { ok: false; reason: string }>;
  } | null;
  /**
   * Snapshot provider for /api/screens/server-metrics/:podId. The
   * default reads from /proc on Linux and returns zero-valued
   * placeholders on darwin. Tests inject a deterministic provider.
   */
  serverMetrics?: ServerMetricsProvider | null;
  /**
   * DNS resolver for /api/screens/url-controller/verify. The default
   * uses Cloudflare DoH (no native dependency); tests inject a stub.
   */
  dnsResolver?: DnsResolver | null;
  /**
   * W10 — per-app env-var store. Required by the
   * /api/screens/services/:appId/env/* handlers. Same store the
   * `vibeCode.appEnvStore` injection point uses; surfaces names ONLY
   * (the .names() accessor) for `GET /env`, and routes signed
   * SetServiceEnvRequest envelopes into the running ServicePlatform's
   * setEnv() for /set + /unset. Values never echo through any response.
   */
  appEnvStore?: AppEnvStore | null;
  /**
   * W10 — resolver for the vibe-code session's editing app id. The
   * /api/screens/llm/sessions/<id>/reply handler uses this to decide
   * which app to credit a requestEnvVar ack against. Same shape as
   * VibeCodeHttpDeps.resolveAppId; default is "first installed app's
   * id" in tests, production reads from the session's pending manifest.
   */
  resolveSessionAppId?: ((session: VibeCodeSession) => string | null) | null;
  /**
   * P9 — Snapshot-builder deps for the /api/screens/peer-backup/*
   * endpoints. The toggle handler reuses `peerBackup.backupLoop` to
   * flip the participation flag; the status handler projects the
   * combined view from the registry + repair stats. All sub-deps are
   * optional — the BFF surfaces an honest "not participating, empty"
   * payload when no peer-backup state is wired.
   */
  peerBackup?: PeerBackupSnapshotDeps | null;
  /**
   * Peer backup between accounts (docs/peer-backup.md). When set, the status
   * route answers with its v2 status, and the root route opens a lost
   * server's record with the PBK a device sends.
   */
  peerNet?: {
    status(): Promise<unknown>;
    describeRoot(serverId: string, pbk: Uint8Array): Promise<unknown>;
  } | null;
  /**
   * P14 — Companion-browser dock. Wires the four
   * /api/screens/companion/* endpoints + the PUBLIC /api/companion/
   * redeem endpoint into the screens dispatch. The redeem path is
   * intentionally NOT gated by the paired-session check — the
   * ticketId+secret IS the proof of authorization (the owner minted
   * the ticket via the gated mint-ticket endpoint and handed it to
   * the companion via a QR code).
   *
   * When unset, all four endpoints return 503 — the webapp + mobile
   * surfaces degrade with an empty companion-list rather than
   * pretending the feature is on.
   */
  companion?: CompanionBffDeps | null;
}

export interface VibeCodeRuntime {
  registry: VibeCodeSessionRegistry;
  /** Every holder of a name (AI chats and git imports); default the registry. */
  nameHolders?: NameHolders;
  /** Username on whose behalf to spawn sessions. */
  username: string;
  /** Server FQDN for the spawned session metadata. */
  serverFqdn: string;
  /**
   * Transient, sealed-at-rest BYOK credential store keyed by sessionId.
   * The start/reply handlers store a delivered credential here; the
   * `startStreaming` thunk opens it just-in-time for the provider call.
   * When omitted, the start path can never stream (always
   * `needsCredential: true`) — the daemon was wired without BYOK.
   *
   * flagshipserver.com is NEVER in this path — the credential arrives
   * over the paired-session-gated pinned pipe and never leaves the box.
   */
  credentials?: BuildCredentialStore;
  /**
   * Non-streaming convenience: when supplied, P1.5's "start" handler
   * fires-and-forgets a session-driving task that pushes assistant
   * tokens into the session. P1.6 (WS stream) replays them. When
   * omitted, the session is created empty and the consumer must drive
   * it some other way (e.g. via the existing /api/llm/sessions feed).
   */
  startStreaming?: (args: {
    sessionId: string;
    prompt: string;
    model?: string;
    effort?: string;
    attachments?: Attachment[];
  }) => Promise<void>;
  /**
   * The model menu for a key: Flagship Inference's catalog, or the key's
   * live model list joined with `.com`'s capability table. The key is used
   * for this one call and never stored.
   */
  aiModels?: (credential: LlmCredential) => Promise<AiModelsResponse>;
  /** PDF text extraction for document attachments (tests inject one). */
  pdfText?: PdfText;
  /**
   * Re-invoke the model after the owner answered a `talkToUser` question or
   * acked a `requestEnvVar`. Without this, a reply appends to the session and
   * flips it back to `streaming` but the LLM is never resumed — so a
   * chat-guided build stalls forever after the first question. The thunk
   * rebuilds the request from the FULL conversation history so the model
   * continues. Same box-only / value-free contract as `startStreaming`.
   * Optional: when omitted, replies are recorded but the model is not resumed
   * (the pre-existing behaviour).
   */
  resumeStreaming?: (sessionId: string, model?: string, opts?: { switched?: boolean }) => Promise<void>;
  /**
   * Value-free journal hook: a message brought a key from another provider
   * (the provider NAME only, never the key).
   */
  onProviderSwitched?: (args: { sessionId: string; provider: string }) => void;
  /** An installed service's current code, for a session that changes it. */
  editableService?: (serviceId: string) => Promise<EditableService>;
  /** Cheap check for the detail screen: built here, with its source on disk. */
  canEdit?: (serviceId: string) => boolean;
  /**
   * Value-free journal hook for a scratch chat turn. The daemon wires
   * this to the shared build journal (buildId = the vibe sessionId) so
   * scratch turns appear alongside git/mcp builds. `attachmentSummaries`
   * are NAME + kind + size strings ONLY — never the content/base64 — so
   * the journal never captures an attachment value. Fire-and-forget;
   * never blocks the chat. Optional: omitted in tests that don't assert
   * journaling.
   */
  recordScratchTurn?: (args: {
    sessionId: string;
    text: string;
    attachmentSummaries: string[];
    /** On the opening turn: the owner's name for the build. */
    name?: string;
  }) => void;
}

export interface ScreensSharesLike {
  /** Owner routes under /api/screens (shares, revoke, activity); null when not one of them. */
  handleOwner(path: string, method: string, req: HttpRequest): Promise<HttpResponse | null>;
}

export interface OrdersDispatchLike {
  /** Dispatch an already-verified PhoneOrder envelope. Returns optional response payload. */
  dispatch(args: {
    envelope: Buffer;
  }): Promise<{ ok: boolean; response?: Record<string, unknown> }>;
}

export function buildScreensHttp(deps: ScreensHttpDeps) {
  const now = deps.now ?? (() => Date.now());
  const nameDeps = (v: VibeCodeRuntime): ServiceNameDeps => ({
    registry: v.nameHolders ?? v.registry,
    hostUsername: v.username,
    installed: deps.servicePlatform ?? null,
  });

  return async function handle(req: HttpRequest): Promise<HttpResponse | null> {
    const rawPath = req.path.split("?")[0]!;

    if (deps.rescue && (rawPath === "/api/rescue" || rawPath.startsWith("/api/rescue/"))) {
      return deps.rescue.handle(req);
    }

    // ---- P14 PUBLIC /api/companion/redeem ----
    //
    // Mounted on a NON-/api/screens/ path because there is no
    // paired-session token yet — the ticket itself is the proof. The
    // owner minted it via the gated /api/screens/companion/mint-ticket
    // endpoint; this is where the holder exchanges it for a
    // 4-hour companion paired-session.
    if (rawPath === "/api/companion/redeem" && req.method.toUpperCase() === "POST") {
      if (!deps.companion) return jerr(503, "companion dock not configured");
      return await handleRedeemTicket(deps.companion, req);
    }

    // The browser extension's one route (docs/browser-extension.md): its own session, nothing else.
    if (rawPath === "/api/companion/cert-pin") {
      if (!deps.companion) return jerr(503, "companion dock not configured");
      return handleCertPin(deps.companion, req);
    }

    // ---- P14 Phase 2 — companion-side write-relay endpoints ----
    //
    // These live OUTSIDE /api/screens/ (the companion's webapp/SDK
    // calls them with a companion paired-session token), but they are
    // STILL gated — the redeem endpoint is the only truly public
    // companion path. We explicitly run the paired-session gate here
    // before dispatching.
    if (
      (rawPath === "/api/companion/request-write" &&
        req.method.toUpperCase() === "POST") ||
      (rawPath === "/api/companion/my-pending" &&
        req.method.toUpperCase() === "GET")
    ) {
      if (!deps.companion) return jerr(503, "companion dock not configured");
      if (!deps.companion.writeRequestStore) {
        return jerr(503, "companion write-relay not configured");
      }
      const denied = deps.gate.check(req);
      if (denied) return denied;
      const relayDeps: CompanionWriteRelayDeps = {
        writeRequestStore: deps.companion.writeRequestStore,
        pairedSessions: deps.companion.pairedSessions,
      };
      if (deps.companion.now) relayDeps.now = deps.companion.now;
      if (deps.companion.randomBytes) relayDeps.randomBytes = deps.companion.randomBytes;
      if (typeof deps.companion.writeRequestTtlMs === "number") {
        relayDeps.ttlMs = deps.companion.writeRequestTtlMs;
      }
      if (rawPath === "/api/companion/request-write") {
        return await handleRequestWrite(relayDeps, req);
      }
      return await handleMyPending(relayDeps, req);
    }

    if (!req.path.startsWith("/api/screens/")) return null;
    const denied = deps.gate.check(req);
    if (denied) return denied;

    const path = rawPath;
    const method = req.method.toUpperCase();

    // ---- P14 companion-write guard ----
    //
    // Companions are read-only on destination endpoints. Any path
    // that mutates paired-session-bound state returns 403 with
    // `companion-write-not-allowed` — the webapp catches it and tells
    // the user to open their owner app to approve. Phase 2 (above)
    // adds an *opt-in* relay path (`/api/companion/request-write`)
    // companions take to queue an intent for the owner to sign +
    // dispatch; this 403 gate STAYS as the default.
    //
    // The list of representative write endpoints is the set that
    // performs signed-envelope mutations OR paired-session-authorized
    // mutations on this pod: peer-backup toggle, env-var set/unset, lineage-resolve POST,
    // app-backup/start, orders/send, url-controller/claim, and the
    // mint-ticket itself (a companion shouldn't be able to mint more
    // companions). The gate already authenticated; this is just the
    // companion-write check on top.
    if (method !== "GET" && isWriteScopedPath(path)) {
      const denied = denyCompanionWrite(deps.pairedSessions ?? null, req);
      if (denied) return denied;
    }

    // Share this server: the owner's share list, grants, revokes and the
    // activity log (a share session never gets here: the gate refuses it).
    if (deps.shares) {
      const r = await deps.shares.handleOwner(path, method, req);
      if (r) return r;
    }

    if (deps.accessAlerts && path === ACCESS_ALERTS_PATH) {
      const r = await buildAccessAlertSettingHttp({
        setting: deps.accessAlerts,
        denyCompanion: (r) => denyCompanionWrite(deps.pairedSessions ?? null, r),
      })(path, method, req);
      if (r) return r;
    }

    if (deps.accelerators && path.startsWith("/api/screens/accelerators")) {
      const r = await deps.accelerators(path, method, req);
      if (r) return r;
    }

    if (deps.localAi && path.startsWith("/api/screens/local-ai")) {
      const r = await deps.localAi(path, method, req);
      if (r) return r;
    }

    if (deps.serverOrder && path === SERVER_ORDER_PATH) {
      const r = await buildServerOrderHttp({
        holder: deps.serverOrder,
        denyCompanion: (r) => denyCompanionWrite(deps.pairedSessions ?? null, r),
      })(path, method, req);
      if (r) return r;
    }

    if (deps.serving && path === SERVING_PATH) {
      const r = await buildServingHttp({
        store: deps.serving,
        denyCompanion: (r) => denyCompanionWrite(deps.pairedSessions ?? null, r),
      })(path, method, req);
      if (r) return r;
    }

    if (deps.debugAccess && (path === DEBUG_PATH || path === DEBUG_REVOKE_PATH)) {
      const r = await buildDebugAccessHttp({
        controller: deps.debugAccess,
        denyCompanion: (r) => denyCompanionWrite(deps.pairedSessions ?? null, r),
      })(path, method, req);
      if (r) return r;
    }

    if (deps.boxRelease && path === BOX_RELEASE_PATH) {
      const r = await buildBoxReleaseHttp({
        consumer: deps.boxRelease,
        denyCompanion: (r) => denyCompanionWrite(deps.pairedSessions ?? null, r),
      })(path, method, req);
      if (r) return r;
    }

    if (deps.overlayPunch && path === OVERLAY_PUNCH_PATH) {
      const r = await buildOverlayPunchHttp({
        overlay: deps.overlayPunch(),
        denyCompanion: (r) => denyCompanionWrite(deps.pairedSessions ?? null, r),
      })(path, method, req);
      if (r) return r;
    }

    if (deps.strangerDirect && path === STRANGER_DIRECT_PATH) {
      const r = await buildStrangerDirectHttp({
        controller: deps.strangerDirect,
        denyCompanion: (r) => denyCompanionWrite(deps.pairedSessions ?? null, r),
      })(path, method, req);
      if (r) return r;
    }

    if (deps.directAccess && (path === DIRECT_ACCESS_PATH || path === DIRECT_ADDRESS_PATH || path === LAN_HINT_V2_PATH)) {
      const r = await buildDirectAccessHttp({
        ...deps.directAccess,
        denyCompanion: (r) => denyCompanionWrite(deps.pairedSessions ?? null, r),
      })(path, method, req);
      if (r) return r;
    }

    if (deps.serverWildcardGrant && path === SERVER_WILDCARD_GRANT_PATH) {
      const denied = method === "GET" ? null : denyCompanionWrite(deps.pairedSessions ?? null, req);
      if (denied) return denied;
      const r = await deps.serverWildcardGrant(path, method, req);
      if (r) return r;
    }

    if (deps.chatApprovals && isChatApprovalPath(path)) {
      const denied = method === "GET" ? null : denyCompanionWrite(deps.pairedSessions ?? null, req);
      if (denied) return denied;
      const r = await deps.chatApprovals(path, method, req);
      if (r) return r;
    }

    if (deps.outboundProxy && path === OUTBOUND_PROXY_PATH) {
      const companion = deps.pairedSessions?.isCompanionRequest?.(req) === true;
      const r = await deps.outboundProxy.handle(path, method, req, { companion });
      if (r) return r;
    }

    if (deps.appEgress && isAppAccessPath(path)) {
      const r = await deps.appEgress.handle(path, method, req);
      if (r) return r;
    }

    if (deps.appDb && isAppDbPath(path)) {
      const denied = denyCompanionWrite(deps.pairedSessions ?? null, req);
      if (denied) return denied;
      const r = await deps.appDb.handle(path, method, req);
      if (r) return r;
    }

    if (deps.memberRoles && isMemberRolesPath(path)) {
      const denied = denyCompanionWrite(deps.pairedSessions ?? null, req);
      if (denied) return denied;
      const r = await deps.memberRoles.handle(path, method, req);
      if (r) return r;
    }

    if (deps.listScope && isListScopePath(path)) {
      const denied = method === "GET" ? null : denyCompanionWrite(deps.pairedSessions ?? null, req);
      if (denied) return denied;
      const r = await deps.listScope.handle(path, method, req);
      if (r) return r;
    }

    if (deps.serverArchive && isServerArchivePath(path)) {
      const companion = deps.pairedSessions?.isCompanionRequest?.(req) === true;
      const r = await deps.serverArchive.handle(path, method, req, { companion });
      if (r) return r;
    }

    if (deps.restoreMerge && isRestoreMergePath(path)) {
      // A Remote browser session never restores into the server; share callers never get here (no share rule).
      if (deps.pairedSessions?.isCompanionRequest?.(req) === true) {
        return { status: 403, headers: { "content-type": "application/json" }, body: JSON.stringify({ error: "Only an admin device of this account can restore a backup.", code: "companion" }) };
      }
      const r = await deps.restoreMerge.handle(req);
      if (r) return r;
    }

    if (deps.backupPolicy && isBackupPolicyPath(path)) {
      const companion = deps.pairedSessions?.isCompanionRequest?.(req) === true;
      const r = await deps.backupPolicy.handle(path, method, req, { companion });
      if (r) return r;
    }

    if (deps.appCopy && isAppCopyPath(path)) {
      const companion = deps.pairedSessions?.isCompanionRequest?.(req) === true;
      const r = await deps.appCopy.handle(path, method, req, { companion });
      if (r) return r;
    }

    // API keys an app accepts (docs/app-apis.md §3). Companions may list them only.
    if (deps.appApiKeys && isAppApiKeysPath(path)) {
      const companion = deps.pairedSessions?.isCompanionRequest?.(req) === true;
      const r = await deps.appApiKeys.handle(path, method, req, { companion });
      if (r) return r;
    }

    // ---- P14 /api/screens/companion/* ----
    //
    // Owner-gated companion-dock administration. Mint a ticket the QR
    // code carries; list active companions; revoke by tokenPrefix.
    // The write-guard above already returned 403 if a companion is
    // calling mint-ticket / revoke.
    if (path === "/api/screens/companion/mint-ticket" && method === "POST") {
      if (!deps.companion) return jerr(503, "companion dock not configured");
      return await handleMintTicket(deps.companion, req);
    }
    if (path === "/api/screens/companion/mint-extension-ticket" && method === "POST") {
      if (!deps.companion) return jerr(503, "companion dock not configured");
      return await handleMintExtensionTicket(deps.companion, req);
    }
    if (path === "/api/screens/companion/list" && method === "GET") {
      if (!deps.companion) return jerr(503, "companion dock not configured");
      return await handleListCompanions(deps.companion);
    }
    if (path === "/api/screens/companion/revoke" && method === "POST") {
      if (!deps.companion) return jerr(503, "companion dock not configured");
      return await handleRevokeCompanion(deps.companion, req);
    }

    // ---- P14 Phase 2 — owner-side write-relay endpoints ----
    //
    // GET /pending-writes lists every unresolved+non-expired row;
    // POST /resolve-pending marks a row approved/denied. Both are
    // owner-gated (the write-scope guard above already 403'd a
    // companion calling /resolve-pending — see isWriteScopedPath()).
    //
    // PHASE 2.5 HOOK: the resolve-pending handler currently relies
    // on the companion to POLL /api/companion/my-pending for the
    // outcome. When push lands, fire a per-companion
    // `notifyCompanion(row.companionTokenPrefix, { kind: "write-resolved",
    // requestId, outcome })` from inside handleResolvePending.
    if (
      (path === "/api/screens/companion/pending-writes" && method === "GET") ||
      (path === "/api/screens/companion/resolve-pending" && method === "POST")
    ) {
      if (!deps.companion) return jerr(503, "companion dock not configured");
      if (!deps.companion.writeRequestStore) {
        return jerr(503, "companion write-relay not configured");
      }
      const relayDeps: CompanionWriteRelayDeps = {
        writeRequestStore: deps.companion.writeRequestStore,
        pairedSessions: deps.companion.pairedSessions,
      };
      if (deps.companion.now) relayDeps.now = deps.companion.now;
      if (deps.companion.randomBytes) relayDeps.randomBytes = deps.companion.randomBytes;
      if (typeof deps.companion.writeRequestTtlMs === "number") {
        relayDeps.ttlMs = deps.companion.writeRequestTtlMs;
      }
      if (path === "/api/screens/companion/pending-writes") {
        return await handlePendingWrites(relayDeps);
      }
      return await handleResolvePending(relayDeps, req);
    }

    // ---- WS-upgrade-only endpoints (P1.6 + P1.11)
    // These paths normally don't reach the HTTP dispatch at all — the
    // runtime's upgrade-handler chain detects WebSocket upgrades and
    // detaches the socket before this function is called. If a
    // non-WS GET lands here (e.g. a curl probe), respond 501 with a
    // hint. P1.6 vibe-code-stream is wired in screens/screensWs.ts;
    // P1.11 browser-tabs framebuffer is still unimplemented.
    if (path.startsWith("/api/screens/vibe-code/") && path.endsWith("/stream")) {
      return jerr(
        501,
        "use a WebSocket upgrade; or poll /api/screens/vibe-code/<id>",
      );
    }
    if (path.startsWith("/api/screens/browser-tabs/") && path.endsWith("/stream")) {
      return jerr(
        501,
        "framebuffer streaming not yet implemented; poll /api/screens/browser-tabs/list/<serviceId>",
      );
    }
    if (path.startsWith("/api/screens/install-events/") && method === "GET") {
      // P1.15 — JSON poll proxy for install events.
      //
      // The cycle plan calls for SSE here. The .com side returns
      // plain JSON (`GET /api/install-events/<serial>?since=N`), and
      // the daemon's HTTP handler chain doesn't currently support
      // streaming responses. So we ship a thin polling proxy: webapp
      // / mobile clients call this every ~2s during install and we
      // relay the upstream payload. SSE on top can land later as a
      // pure server-side optimisation without any client change.
      const f = deps.fetchImpl ?? (globalThis.fetch as unknown as FetchLike);
      if (!deps.controlPlaneBaseUrl) return jerr(503, "control plane not configured");
      const serial = decodeURIComponent(
        path.slice("/api/screens/install-events/".length),
      );
      if (!serial) return jerr(400, "serial required");
      const sinceParam = (() => {
        const qIdx = req.path.indexOf("?");
        if (qIdx < 0) return "0";
        return new URLSearchParams(req.path.slice(qIdx + 1)).get("since") ?? "0";
      })();
      const upstreamUrl =
        `${trimSlash(deps.controlPlaneBaseUrl)}/api/install-events/${encodeURIComponent(serial)}?since=${encodeURIComponent(sinceParam)}`;
      try {
        const r = await f(upstreamUrl, { method: "GET" });
        if (!r.ok) return jerr(502, `install-events upstream: ${r.status}`);
        const text = await r.text();
        return { status: 200, headers: { ...J, "cache-control": "no-store" }, body: text };
      } catch (e) {
        return jerr(502, `install-events fetch failed: ${(e as Error).message}`);
      }
    }
    if (path.startsWith("/api/screens/install-events/")) {
      return jerr(405, "method not allowed");
    }

    // ---- P1.1 GET /api/screens/server-detail
    if (path === "/api/screens/lan-hint" && method === "GET") {
      const signed = deps.lanHint?.() ?? null;
      if (!signed) return { status: 204, headers: {}, body: "" };
      return { status: 200, headers: { ...J, "cache-control": "no-store" }, body: JSON.stringify(signed) };
    }
    if (path === "/api/screens/server-detail" && method === "GET") {
      return jok(serverDetail(deps, now));
    }

    // ---- GET /api/screens/updates[?refresh=1] — releases this box verified.
    if (path === "/api/screens/updates" && method === "GET") {
      if (!deps.releaseCatalog) return jerr(503, "this server isn't running from a git checkout");
      const q = req.path.indexOf("?");
      const refresh = q >= 0 && new URLSearchParams(req.path.slice(q + 1)).get("refresh") === "1";
      try {
        return jok(await deps.releaseCatalog.get({ refresh }));
      } catch (e) {
        return jerr(502, `couldn't list releases: ${(e as Error).message}`);
      }
    }

    // ---- P1.2 GET /api/screens/apps-list
    if (path === "/api/screens/apps-list" && method === "GET") {
      const installed = deps.servicePlatform?.list() ?? [];
      const live = await liveStates(installed.map((a) => a.serviceId), deps);
      const apps = installed.map((a) => toSummary(a, deps.serverFqdn, deps.appEgress, live, deps.accessMode));
      if (deps.appCopy) {
        const have = new Set(apps.map((a) => a.serviceId));
        for (const row of deps.appCopy.inProgress(deps.username)) {
          if (!have.has(row.serviceId)) apps.push({ ...row, activity: { kind: "copying" } });
        }
      }
      const body: AppsListResponse = { apps };
      return jok(body);
    }

    // ---- P1.3 GET /api/screens/app-detail/:serviceId
    if (path.startsWith("/api/screens/app-detail/") && method === "GET") {
      const serviceId = decodeURIComponent(path.slice("/api/screens/app-detail/".length));
      if (!deps.servicePlatform) return jerr(503, "app-platform not configured");
      const app = deps.servicePlatform.byServiceId(serviceId);
      if (!app) return jerr(404, "app not found");
      return jok(await appDetail(app, deps));
    }

    // POST /api/screens/adapter-report/:serviceId {detail} — the owner says
    // the published adapter this service came from has a problem. Only the
    // adapter and their note leave the box; the page asks them to keep the
    // note free of anything identifying.
    if (path.startsWith("/api/screens/adapter-report/") && method === "POST") {
      const serviceId = decodeURIComponent(path.slice("/api/screens/adapter-report/".length));
      if (!deps.adapterReports?.originOf(serviceId)) return jerr(404, "this service wasn't built from a shared adaptation");
      const detail = (parseJson(req.body) as { detail?: unknown } | null)?.detail;
      if (typeof detail !== "string" || !detail.trim()) return jerr(400, "Describe the problem.");
      if (detail.length > 2000) return jerr(400, "Keep it under 2,000 characters.");
      if (!(await deps.adapterReports.report(serviceId, detail.trim()))) return jerr(502, "Couldn't send the report. Try again later.");
      return jok({ ok: true });
    }

    // ---- SEC-AUTH-002 /api/screens/companion-delegation: let one Remote session build or deploy one app
    if (path === "/api/screens/companion-delegation") {
      if (!deps.delegations) return jerr(503, "delegations not configured");
      if (method === "GET") {
        const sid = new URLSearchParams(req.path.split("?")[1] ?? "").get("sessionId") ?? "";
        return jok({ delegations: deps.delegations.forSession(sid) });
      }
      if (method === "POST") {
        const b = parseJson(req.body) as { delegation?: unknown; signature?: unknown } | null;
        if (!b || typeof b.signature !== "string") return jerr(400, "send the signed delegation");
        const r = await deps.delegations.grant(b.delegation, b.signature);
        return r.ok ? jok({ ok: true, expiresAt: r.expiresAt }) : jerr(r.status, r.reason);
      }
      if (method === "DELETE") {
        const b = parseJson(req.body) as { sessionId?: unknown; serviceRef?: unknown } | null;
        if (typeof b?.sessionId !== "string" || typeof b.serviceRef !== "string") return jerr(400, "name the session and the app");
        return jok({ ok: true, revoked: await deps.delegations.revoke(b.sessionId, b.serviceRef) });
      }
      return jerr(405, "method not allowed");
    }

    // ---- N09 /api/screens/restored-access[/discard]: permissions a restore held back, awaiting an admin
    if (path === "/api/screens/restored-access" && method === "GET") {
      return jok({ drafts: deps.restoredAccess?.list() ?? [] });
    }
    if (path === "/api/screens/restored-access/discard" && method === "POST") {
      if (!deps.restoredAccess) return jerr(404, "nothing restored is waiting");
      const ref = (parseJson(req.body) as { serviceRef?: unknown } | null)?.serviceRef;
      if (typeof ref !== "string") return jerr(400, "name the app");
      // Discarding removes an inert draft; it grants nothing, so a paired session may do it.
      if (!(await deps.restoredAccess.remove(ref))) return jerr(404, "nothing restored is waiting for this app");
      return jok({ ok: true });
    }

    // ---- N05 /api/screens/services/:id/permissions[/revoke]: what holds authority over this app, and the way to end it
    const permMatch = /^\/api\/screens\/services\/([^/]+)\/permissions(\/revoke)?$/.exec(path);
    if (permMatch) {
      const hub = deps.authorityHub;
      if (!hub) return jerr(503, "permissions not configured");
      const serviceId = decodeURIComponent(permMatch[1]!);
      const live = hub.grants.forService(serviceId, now());
      if (!permMatch[2] && method === "GET") {
        return jok({
          grants: live.map((g) => ({
            id: g.id,
            kind: g.kind,
            capability: g.capability,
            issuedAt: g.issuedAt,
            expiresAt: g.expiresAt,
            secretAccess: g.secretAccess,
            openWork: hub.openWorkFor(g.id),
          })),
          pendingOperations: hub.ops
            .list({ states: ["requested", "awaiting-approval", "authorized", "executing"] })
            .filter((o) => o.grantDeps.some((d) => live.some((g) => g.id === d)))
            .map((o) => ({ id: o.id, kind: o.kind, state: o.state })),
        });
      }
      if (permMatch[2] && method === "POST") {
        const b = parseJson(req.body) as { grantId?: unknown } | null;
        const targets = typeof b?.grantId === "string" ? live.filter((g) => g.id === b.grantId) : live;
        if (targets.length === 0) return jerr(404, typeof b?.grantId === "string" ? "that permission is not active for this app" : "nothing is active for this app");
        const reports = [];
        for (const g of targets) reports.push(await hub.revoke(g.id, "revoked by the owner"));
        return jok({
          ok: true,
          revoked: reports.reduce((n, r) => n + r.revoked.length, 0),
          stoppedWork: reports.flatMap((r) => r.stoppedWork),
          stuckWork: reports.flatMap((r) => r.stuckWork),
        });
      }
      return jerr(405, "method not allowed");
    }

    // ---- N14 GET /api/screens/security-sliver: every active issue and the recently resolved
    if (path === "/api/screens/security-sliver" && method === "GET") {
      if (!deps.securitySliver) return jerr(503, "security notices not configured");
      return jok({ lines: deps.securitySliver.lines(), lostHistory: deps.securitySliver.lostHistory });
    }

    // ---- N11 /api/screens/services/:id/publisher[...]: the pinned key and a key waiting for the owner
    const pubMatch = /^\/api\/screens\/services\/([^/]+)\/publisher(?:\/(trust|reject))?$/.exec(path);
    if (pubMatch) {
      if (!deps.publisherPins) return jerr(503, "publisher records not configured");
      const serviceId = decodeURIComponent(pubMatch[1]!);
      const action = pubMatch[2];
      if (!action && method === "GET") {
        const pin = deps.publisherPins.get(serviceId);
        const p = deps.publisherPins.pendingFor(serviceId);
        return jok({
          pinned: pin ? { fingerprint: keyFingerprint(pin.keyHex), epoch: pin.keyEpoch } : null,
          waiting: p
            ? {
                continuity: p.continuity,
                oldFingerprint: keyFingerprint(p.from.keyHex),
                newFingerprint: keyFingerprint(p.toKeyHex),
                newEpoch: p.toEpoch,
                rejected: p.rejectedAt !== undefined,
                trust: { serviceId, appId: p.from.appId, identityGeneration: p.from.identityGeneration, oldKeyHex: p.from.keyHex, newKeyHex: p.toKeyHex, newEpoch: p.toEpoch },
              }
            : null,
        });
      }
      if (action === "trust" && method === "POST") {
        const b = parseJson(req.body) as { trust?: PublisherTrust; signatureHex?: unknown } | null;
        if (!b?.trust || typeof b.signatureHex !== "string" || b.trust.serviceId !== serviceId) return jerr(400, "send the trust statement and its signature");
        const keys = deps.publisherTrustKeys?.() ?? [];
        let result: { ok: true } | { ok: false; reason: string } = { ok: false, reason: "the approval was not signed by the owner" };
        for (const k of keys) {
          result = await deps.publisherPins.approve(b.trust, b.signatureHex, k);
          if (result.ok) break;
        }
        if (!result.ok) return jerr(403, result.reason);
        await deps.securitySliver?.resolve(`publisher-key:${serviceId}`);
        return jok({ ok: true });
      }
      if (action === "reject" && method === "POST") {
        if (!(await deps.publisherPins.reject(serviceId, now()))) return jerr(404, "no key is waiting");
        return jok({ ok: true, updatesPaused: true });
      }
      return jerr(405, "method not allowed");
    }

    // ---- N06 POST /api/screens/ws-ticket: a single-use ticket for one stream route
    if (path === "/api/screens/ws-ticket" && method === "POST") {
      if (!deps.upgradeTickets) return jerr(503, "tickets not configured");
      const route = (parseJson(req.body) as { route?: unknown } | null)?.route;
      if (typeof route !== "string" || !isTicketableRoute(route)) return jerr(400, "that route does not take a ticket");
      const token = (deps.resolveCallerToken ?? defaultResolveCallerToken)(req);
      if (!token) return jerr(401, "missing paired-session token");
      const origin = req.headers["origin"];
      const ticket = deps.upgradeTickets.issue({ token, route, origin: typeof origin === "string" ? origin : null });
      return jok({ ticket, expiresInMs: TICKET_TTL_MS });
    }

    // ---- P1.12 GET /api/screens/paired-sessions/list
    if (path === "/api/screens/paired-sessions/list" && method === "GET") {
      if (!deps.pairedSessions) return jerr(503, "paired-sessions not configured");
      const callerToken = (deps.resolveCallerToken ?? defaultResolveCallerToken)(req);
      const nowMs = Date.now();
      const sessions: PairedSessionSummary[] = deps.pairedSessions
        .list()
        // An expired Remote session can no longer sign in; don't list it.
        .filter((s) => !(s.companion && typeof s.expiresAt === "number" && s.expiresAt <= nowMs))
        .map((s) => ({
          tokenPrefix: s.id,
          addedAt: s.addedAt,
          current: callerToken !== null && pairedSessionId(callerToken).startsWith(s.id),
          kind: s.extension ? "extension" : s.companion ? "remote" : "device",
          ...(s.companion && typeof s.expiresAt === "number" ? { expiresAt: s.expiresAt } : {}),
        }));
      const body: PairedSessionsListResponse = { sessions };
      return jok(body);
    }

    // ---- P1.13 DELETE /api/screens/paired-sessions/:tokenPrefix
    if (
      path.startsWith("/api/screens/paired-sessions/") &&
      method === "DELETE" &&
      path !== "/api/screens/paired-sessions/list"
    ) {
      if (!deps.pairedSessions) return jerr(503, "paired-sessions not configured");
      const prefix = decodeURIComponent(
        path.slice("/api/screens/paired-sessions/".length),
      );
      if (prefix.length < 8) return jerr(400, "tokenPrefix must be at least 8 chars");
      const outcome = await deps.pairedSessions.removeByIdPrefix(prefix);
      if (outcome === "none") return jerr(404, "no session matches that prefix");
      if (outcome === "ambiguous") return jerr(409, "ambiguous prefix; provide more chars");
      return jok({ ok: true });
    }

    // ---- P1.17 GET /api/screens/url-controller/owned
    if (path === "/api/screens/url-controller/owned" && method === "GET") {
      const fqdns = deps.urlController?.list() ?? [];
      const urls: OwnedUrl[] = [
        // The canonical FQDN is always owned implicitly.
        {
          fqdn: deps.serverFqdn,
          kind: "canonical",
          claimedAt: deps.startedAt,
        },
        ...fqdns.map((fqdn) => ({
          fqdn,
          kind: classifyClaimedFqdn(fqdn, deps.serverFqdn),
          claimedAt: deps.startedAt,
        })),
      ];
      const body: UrlControllerOwnedResponse = { urls };
      return jok(body);
    }

    // ---- P1.18 POST /api/screens/url-controller/claim
    if (path === "/api/screens/url-controller/claim" && method === "POST") {
      if (!deps.urlController) return jerr(503, "url-controller not configured");
      const body = parseJson(req.body) as UrlControllerClaimRequest | null;
      if (!body || typeof body.fqdn !== "string" || body.fqdn.length === 0) {
        return jerr(400, "fqdn required");
      }
      try {
        await deps.urlController.claim(body.fqdn);
      } catch (e) {
        return jerr(502, `claim failed: ${(e as Error).message}`);
      }
      return jok({ ok: true });
    }

    // ---- P1.22 POST /api/screens/url-controller/verify
    if (path === "/api/screens/url-controller/verify" && method === "POST") {
      const body = parseJson(req.body) as VerifyCustomDomainRequest | null;
      if (!body || typeof body.fqdn !== "string" || body.fqdn.length === 0) {
        return jerr(400, "fqdn required");
      }
      const result = await verifyCustomDomain({
        fqdn: body.fqdn,
        serverFqdn: deps.serverFqdn,
        resolver: deps.dnsResolver ?? null,
        fetchImpl: deps.fetchImpl ?? (globalThis.fetch as unknown as FetchLike),
      });
      const out: VerifyCustomDomainResponse = result;
      return jok(out);
    }

    // ---- P1.21 GET /api/screens/server-metrics/:podId
    if (path.startsWith("/api/screens/server-metrics/") && method === "GET") {
      const podId = decodeURIComponent(
        path.slice("/api/screens/server-metrics/".length),
      );
      if (!podId) return jerr(400, "podId required");
      const snapshot = await collectServerMetrics({
        provider: deps.serverMetrics ?? null,
        now,
      });
      const out: ServerMetricsResponse = snapshot;
      return jok(out);
    }

    // ---- P1.4 GET /api/screens/marketplace-browse (proxied to .com)
    if (path === "/api/screens/marketplace-browse" && method === "GET") {
      const f = deps.fetchImpl ?? (globalThis.fetch as unknown as FetchLike);
      if (!deps.controlPlaneBaseUrl) return jerr(503, "control plane not configured");
      const r = await f(
        `${trimSlash(deps.controlPlaneBaseUrl)}/api/marketplace/search`,
        { method: "GET" },
      );
      if (!r.ok) return jerr(502, `marketplace fetch failed: ${r.status}`);
      const upstream = (await r.json()) as { listings?: unknown[] };
      const installed = new Set(
        (deps.servicePlatform?.list() ?? []).map((a) => `${a.creator}/${a.slug}`),
      );
      const listings = (upstream.listings ?? []).map((raw) =>
        parseListing(raw, installed),
      );
      const body: MarketplaceBrowseResponse = { listings };
      return jok(body);
    }

    // ---- Task #28 POST /api/screens/marketplace/publish
    //
    // Publish an installed service to the marketplace FROM the box. The box
    // holds the manifest + its daemon identity key; the owner IRK is phone-held,
    // so the box signs the listing with its identity key. .com accepts it
    // because the box is a registered server of the creator's account (the
    // control-plane server-signer path).
    if (path === "/api/screens/marketplace/publish" && method === "POST") {
      return await handleMarketplacePublish(deps, req, now);
    }

    // ---- P1.16 GET /api/screens/tier-status (proxied to .com)
    if (path === "/api/screens/tier-status" && method === "GET") {
      const f = deps.fetchImpl ?? (globalThis.fetch as unknown as FetchLike);
      if (!deps.controlPlaneBaseUrl) {
        // No control plane → free tier with no quota visibility.
        const body: TierStatusResponse = { tier: "free", customDomains: [], reservedNames: [] };
        return jok(body);
      }
      try {
        const r = await f(
          `${trimSlash(deps.controlPlaneBaseUrl)}/api/tier/status`,
          { method: "GET" },
        );
        if (!r.ok) {
          // Treat as free tier on upstream failure rather than 502 — the
          // tier dashboard is a soft surface; we don't want a .com
          // outage to break the webapp's settings view.
          const body: TierStatusResponse = { tier: "free", customDomains: [], reservedNames: [] };
          return jok(body);
        }
        const upstream = (await r.json()) as TierStatusResponse;
        return jok(upstream);
      } catch {
        const body: TierStatusResponse = { tier: "free", customDomains: [], reservedNames: [] };
        return jok(body);
      }
    }

    // ---- P1.5 POST /api/screens/vibe-code/start
    if (path === "/api/screens/vibe-code/start" && method === "POST") {
      if (!deps.vibeCode) return jerr(503, "vibe-code not configured");
      const body = parseJson(req.body) as VibeCodeStartRequest | null;
      if (!body || typeof body.prompt !== "string" || body.prompt.length === 0) {
        return jerr(400, "prompt required");
      }
      const attach = await prepareAttachments(body.attachments, deps.vibeCode.pdfText ? { pdfText: deps.vibeCode.pdfText } : {});
      if (!attach.ok) return jerr(400, attach.reason);
      const cred = parseCredential((body as { credential?: unknown }).credential);
      if (cred === "invalid") return jerr(400, "malformed credential");
      // Owner choices from the Describe form (no longer fixed). `name` is a
      // slug hint — sanitize to the safe address charset; `visibility` is the
      // reach. Both optional (legacy clients omit them).
      const preferredName =
        typeof body.name === "string"
          ? body.name.toLowerCase().replace(/[^a-z0-9-]/g, "").slice(0, 63)
          : undefined;
      const visibility =
        body.visibility === "just-me" || body.visibility === "link"
          ? body.visibility
          : undefined;
      // Changing an installed service instead of building a new one.
      let edit: Extract<EditableService, { ok: true }> | null = null;
      if (typeof body.editServiceId === "string") {
        if (!deps.vibeCode.editableService) return jerr(503, "editing isn't available on this server");
        const r = await deps.vibeCode.editableService(body.editServiceId);
        if (!r.ok) return jerr(r.status, r.reason);
        const open = deps.vibeCode.registry
          .list()
          .find((m) => m.editsServiceId === r.serviceId && m.status !== "deployed" && m.status !== "cancelled");
        if (open) {
          const out: VibeCodeNameCheckResponse = {
            ok: false,
            kind: "session",
            sessionId: open.sessionId,
            name: r.slug,
            message: `A build session is already changing "${r.slug}".`,
          };
          return { status: 409, headers: J, body: JSON.stringify({ ...out, error: out.message }) };
        }
        if (r.bytes > EDIT_SOURCE_MAX_BYTES) {
          return jerr(413, `"${r.slug}" is too big to change in the AI chat. Connect your IDE to change it instead.`);
        }
        edit = r;
      }
      if (preferredName && !edit) {
        const check = checkServiceName(preferredName, nameDeps(deps.vibeCode));
        if (!check.ok) {
          const out: VibeCodeNameCheckResponse = { ...check, error: check.message };
          return { status: 409, headers: J, body: JSON.stringify(out) };
        }
      }
      const session = deps.vibeCode.registry.create({
        username: deps.vibeCode.username,
        serverFqdn: deps.vibeCode.serverFqdn,
        ...(edit
          ? { name: edit.slug, editsServiceId: edit.serviceId, files: edit.files }
          : {
              ...(preferredName ? { name: preferredName } : {}),
              ...(visibility ? { visibility } : {}),
            }),
      });
      // A build runs on the authority of the session that started it: ending that session stops it.
      const endTrack = deps.trackWork?.(req, `build ${session.meta.sessionId}`, () => session.cancel());
      if (endTrack) {
        const done = new Set(["ready-to-deploy", "deployed", "failed", "cancelled"]);
        const check = () => {
          if (done.has(session.meta.status)) {
            endTrack();
            session.off("persist", check);
          }
        };
        session.on("persist", check);
      }
      session.pushUserMessage(body.prompt, attach.attachments);
      session.addSamples(attach.samples);
      // Value-free journal: a short text preview + per-attachment
      // name/kind/size summaries (NEVER the content/base64). The
      // credential is NEVER journalled — at most the provider NAME, below.
      deps.vibeCode.recordScratchTurn?.({
        sessionId: session.meta.sessionId,
        text: body.prompt,
        attachmentSummaries: attach.attachments.map(summarizeAttachment),
        ...(edit ? { name: edit.slug } : preferredName ? { name: preferredName } : {}),
      });
      // Seal the delivered BYOK credential for the session, if one came
      // (and a store is wired). flagshipserver.com is never in this path —
      // the credential arrived over the pinned pipe and stays on the box.
      if (cred && deps.vibeCode.credentials) {
        try {
          await deps.vibeCode.credentials.put(session.meta.sessionId, cred);
        } catch {
          return jerr(500, "failed to store credential");
        }
        session.setProvider(cred.provider);
      }
      // Graceful absence: only stream if a model can actually drive the
      // session — startStreaming wired AND a credential available (just
      // delivered or already stored for this fresh session).
      const haveCredential =
        !!cred ||
        (!!deps.vibeCode.credentials && deps.vibeCode.credentials.has(session.meta.sessionId));
      if (deps.vibeCode.startStreaming && haveCredential) {
        // Fire-and-forget. Streaming consumers attach via P1.6 WS;
        // P1.7 replays whatever's been emitted so far.
        void deps.vibeCode.startStreaming({
          sessionId: session.meta.sessionId,
          prompt: body.prompt,
          model: typeof body.model === "string" && body.model.length > 0 ? body.model.slice(0, 200) : undefined,
          ...(typeof body.effort === "string" && /^[a-z]{1,16}$/.test(body.effort) ? { effort: body.effort } : {}),
          ...(attach.attachments.length > 0 ? { attachments: attach.attachments } : {}),
          ...(preferredName && !edit ? { preferredName } : {}),
          ...(visibility && !edit ? { visibility } : {}),
        }).catch((e: Error) => {
          session.fail(e.message ?? "stream failed", true);
        });
        const out: VibeCodeStartResponse = { sessionId: session.meta.sessionId };
        return jok(out);
      }
      // No model is driving the session — tell the client to add an AI key.
      // The session still exists; the owner can deliver a credential on a
      // /reply turn and resume.
      const out: VibeCodeStartResponse = {
        sessionId: session.meta.sessionId,
        needsCredential: true,
      };
      return jok(out);
    }

    // The model menu for a key (the chat header and Settings). The key is
    // used for this one call, never stored or logged.
    if (path === "/api/screens/ai/models" && method === "POST") {
      if (!deps.vibeCode?.aiModels) return jerr(503, "AI models aren't available on this server");
      const body = parseJson(req.body) as { credential?: unknown } | null;
      const cred = parseCredential(body?.credential);
      if (!cred || cred === "invalid") return jerr(400, "credential required");
      return jok(await deps.vibeCode.aiModels(cred));
    }

    if (path === "/api/screens/vibe-code/name-check" && method === "GET") {
      if (!deps.vibeCode) return jerr(503, "vibe-code not configured");
      const q = req.path.indexOf("?");
      const name = q >= 0 ? new URLSearchParams(req.path.slice(q + 1)).get("name") ?? "" : "";
      const out: VibeCodeNameCheckResponse = checkServiceName(name, nameDeps(deps.vibeCode));
      return jok(out);
    }

    // ---- P1.7 GET /api/screens/vibe-code/:id
    if (path.startsWith("/api/screens/vibe-code/") && method === "GET") {
      const id = decodeURIComponent(path.slice("/api/screens/vibe-code/".length));
      if (!deps.vibeCode) return jerr(503, "vibe-code not configured");
      const session = deps.vibeCode.registry.get(id);
      if (!session) return jerr(404, "session not found");
      const out: VibeCodeStatusResponse = {
        status: session.meta.status,
        ...(session.meta.deployPhase ? { deployPhase: session.meta.deployPhase } : {}),
        transcript: [...session.conversation()],
        files: session.files(),
        deployedUrl: session.meta.url,
        errorReason: session.meta.failureReason,
      };
      return jok(out);
    }

    // ---- P1.14 POST /api/screens/orders/send
    if (path === "/api/screens/orders/send" && method === "POST") {
      if (!deps.ordersDispatch) return jerr(503, "orders dispatcher not configured");
      const body = parseJson(req.body) as OrdersSendRequest | null;
      if (!body || typeof body.envelope !== "string" || body.envelope.length === 0) {
        return jerr(400, "envelope required");
      }
      let envelopeBytes: Buffer;
      try {
        envelopeBytes = Buffer.from(body.envelope, "base64");
      } catch {
        return jerr(400, "envelope must be base64");
      }
      try {
        const r = await deps.ordersDispatch.dispatch({ envelope: envelopeBytes });
        const out: OrdersSendResponse = r;
        return jok(out);
      } catch (e) {
        return jerr(502, `dispatch failed: ${(e as Error).message}`);
      }
    }

    // ---- P1.19 POST /api/screens/app-backup/start
    if (path === "/api/screens/app-backup/start" && method === "POST") {
      if (!deps.appBackup) return jerr(503, "app-backup not configured");
      const body = parseJson(req.body) as AppBackupStartRequest | null;
      if (!body || typeof body.serviceId !== "string" || body.serviceId.length === 0) {
        return jerr(400, "serviceId required");
      }
      const parsed = parseServiceId(body.serviceId);
      if (!parsed) return jerr(400, "serviceId must be '<creator>--<slug>'");
      const { creator, slug } = parsed;
      try {
        const record = await deps.appBackup.createBackup({
          creator,
          slug,
          includeUserData: !!body.includeUserData,
          password: body.password,
        });
        const out: AppBackupStartResponse = {
          backupId: record.backupId,
          fetchPath: record.fetchPath,
          expiresAt: record.expiresAt,
          bytes: record.bytes,
          encrypted: record.encrypted,
        };
        return jok(out);
      } catch (e) {
        return jerr(502, `backup failed: ${(e as Error).message}`);
      }
    }

    // ---- P1.20 GET /api/screens/app-backup/:backupId
    // Internal redirect to the existing /api/backups/<id> stream so the
    // webapp doesn't have to know about the legacy path. This keeps the
    // BFF discipline (one URL per view) intact.
    if (path.startsWith("/api/screens/app-backup/") && method === "GET") {
      const id = decodeURIComponent(path.slice("/api/screens/app-backup/".length));
      if (!/^[0-9a-f]+$/.test(id)) return jerr(400, "invalid backupId");
      // 307 keeps the method (GET) AND tells the client this is a
      // permanent location for fetches; the paired-session token has
      // already been verified by the gate, so the browser/webapp's
      // automatic redirect-follow re-uses its credentials.
      return {
        status: 307,
        headers: {
          ...J,
          location: `/api/backups/${encodeURIComponent(id)}`,
        },
        body: JSON.stringify({ redirect: `/api/backups/${id}` }),
      };
    }

    // ---- GET /api/screens/lineage-resolve
    //
    // List every app currently auto-paused by the update-pack lineage
    // verifier. The phone view renders one card per paused app showing
    // creator name, prior tip, new tip, and the verifier reason so the
    // user can investigate before tapping accept-or-revoke.
    if (path === "/api/screens/lineage-resolve" && method === "GET") {
      if (!deps.lineageResolver) {
        const empty: LineagePausedListResponse = { paused: [] };
        return jok(empty);
      }
      try {
        const paused = await deps.lineageResolver.list();
        const out: LineagePausedListResponse = { paused };
        return jok(out);
      } catch (e) {
        return jerr(502, `lineage-resolve list failed: ${(e as Error).message}`);
      }
    }

    // ---- POST /api/screens/lineage-resolve
    //
    // Phone tap on a paused app. `accept` rolls the lineage anchor
    // forward to the upstream tip the puller refused — subsequent
    // pulls will trust that chain going forward. `revoke` uninstalls
    // the app entirely. The paired-session gate has already
    // authenticated; in webapp world the token IS the PSK equivalent.
    if (path === "/api/screens/lineage-resolve" && method === "POST") {
      if (!deps.lineageResolver) return jerr(503, "lineage-resolver not configured");
      const body = parseJson(req.body) as LineageResolveRequest | null;
      if (!body || typeof body.serviceId !== "string" || body.serviceId.length === 0) {
        return jerr(400, "serviceId required");
      }
      if (body.decision !== "accept" && body.decision !== "revoke") {
        return jerr(400, "decision must be 'accept' or 'revoke'");
      }
      try {
        if (body.decision === "accept") {
          const r = await deps.lineageResolver.accept(body.serviceId);
          if (!r.ok) return jerr(502, r.reason ?? "accept failed");
          const out: LineageResolveResponse = { ok: true, outcome: r.outcome };
          return jok(out);
        }
        const r = await deps.lineageResolver.revoke(body.serviceId);
        if (!r.ok) return jerr(502, r.reason ?? "revoke failed");
        const out: LineageResolveResponse = { ok: true, outcome: "revoked" };
        return jok(out);
      } catch (e) {
        return jerr(502, `lineage-resolve failed: ${(e as Error).message}`);
      }
    }

    // ---- N11 /api/screens/services/:id/update-mode: manual, staged or automatic
    const modeMatch = /^\/api\/screens\/services\/([^/]+)\/update-mode$/.exec(path);
    if (modeMatch) {
      if (!deps.updateMode) return jerr(503, "update modes not configured");
      const serviceId = decodeURIComponent(modeMatch[1]!);
      if (method === "GET") {
        const mode = await deps.updateMode.get(serviceId);
        if (mode === null) return jerr(404, "this service does not update from a publisher");
        return jok({ mode, modes: UPDATE_POLICIES, stagedHoldDays: STAGED_HOLD_MS / 86_400_000 });
      }
      if (method === "POST") {
        const mode = (parseJson(req.body) as { mode?: unknown } | null)?.mode;
        if (typeof mode !== "string" || !(UPDATE_POLICIES as readonly string[]).includes(mode)) return jerr(400, "choose manual, staged, automatic or frozen");
        const r = await deps.updateMode.set(serviceId, mode as UpdatePolicy);
        return r.ok ? jok({ ok: true, mode }) : jerr(404, r.reason);
      }
      return jerr(405, "method not allowed");
    }

    // ---- GET /api/screens/release-status
    //
    // Offline-verified view of Flagship's own .maintainers/ folder.
    // The webapp + phone-app render this so users can see who is
    // currently authorized to ship Flagship updates, the most recent
    // valid release endorsement, and a takeover-alarm banner when the
    // release track changed hands.
    if (path === "/api/screens/release-status" && method === "GET") {
      if (!deps.releaseStatus) {
        const empty: ReleaseStatusResponse = {
          rootPolicyPresent: false,
          tracks: [],
          currentRelease: null,
          validEndorsements: [],
          endorsementErrors: [],
          pendingTakeoverAlarm: null,
        };
        return jok(empty);
      }
      try {
        const verdict = deps.releaseStatus.status();
        return jok(toReleaseStatusResponse(verdict));
      } catch (e) {
        return jerr(502, `release-status failed: ${(e as Error).message}`);
      }
    }

    // ---- P1.10 GET /api/screens/browser-tabs/list/:serviceId
    if (path.startsWith("/api/screens/browser-tabs/list/") && method === "GET") {
      const serviceId = decodeURIComponent(path.slice("/api/screens/browser-tabs/list/".length));
      if (!deps.servicePlatform) return jerr(503, "app-platform not configured");
      const app = deps.servicePlatform.byServiceId(serviceId);
      if (!app) return jerr(404, "app not found");
      const tabs: BrowserTab[] = (deps.tabRegistry?.tabsForApp(serviceId) ?? []).map(
        (tabId) => ({ tabId, serviceId }),
      );
      const out: BrowserTabsListResponse = { tabs };
      return jok(out);
    }

    // ---- J.4 GET /api/screens/post-recovery/status
    // Webapp's reattach-progress screen polls this every ~1s after a
    // recovery binds. Returns 200 + `{ report: null }` when no recovery
    // has run on this daemon since boot — the view treats that as "all
    // done, nothing to show."
    // Account master-key rotation (docs/account-key-rotation.md): what this box verified itself. Clients
    // read it here, from the box, to offer the rotation only on boxes that can follow it and to show
    // progress after one.
    if (path === "/api/screens/account-key/status" && method === "GET") {
      return jok({ status: deps.accountKeyStatus ? deps.accountKeyStatus() : null });
    }
    if (path === "/api/screens/post-recovery/status" && method === "GET") {
      const report = deps.postRecoveryStatus ? deps.postRecoveryStatus() : null;
      return jok({ report: report ?? null });
    }

    // ---- W10 — per-app env-var KV editor ------------------------------
    //
    // GET  /api/screens/services/:appId/env         → list NAMES (no values)
    // POST /api/screens/services/:appId/env/set     → IRK-signed set
    // POST /api/screens/services/:appId/env/unset   → IRK-signed unset
    //
    // Values flow ONLY over the request body of /set. The /get path
    // returns names only (the appEnvStore.names() accessor is the only
    // non-runtime accessor exposed by the sealed store). The response
    // shape NEVER echoes a value, and the error path never interpolates
    // one — defense in depth on the "values never leave" invariant.
    const envBaseM = /^\/api\/screens\/services\/([^/]+)\/env$/.exec(path);
    if (envBaseM && method === "GET") {
      if (!deps.appEnvStore) return jerr(503, "env store not configured");
      const appId = decodeURIComponent(envBaseM[1]!);
      try {
        const names = await deps.appEnvStore.names(appId);
        const out: ServiceEnvListResponse = { names };
        return jok(out);
      } catch {
        return jerr(502, "failed to list env names");
      }
    }
    // One signed change per call: the URL's op and :appId must be the ones
    // the signature names. A set's value rides beside the change; only its
    // hash is signed.
    const envChangeM = /^\/api\/screens\/services\/([^/]+)\/env\/(set|unset)$/.exec(path);
    if (envChangeM && method === "POST") {
      if (!deps.servicePlatform) return jerr(503, "service platform not configured");
      const appId = decodeURIComponent(envChangeM[1]!);
      const op = envChangeM[2] as "set" | "unset";
      const body = parseJson(req.body) as { change?: unknown; value?: unknown; signature?: unknown } | null;
      const change = parseServiceEnvChange(body?.change);
      if (!change) return jerr(400, "malformed env change");
      if (change.serviceId !== appId) return jerr(400, "the change names another app");
      if (change.op !== op) return jerr(400, `the change is not an ${op}`);
      if (typeof body!.signature !== "string") return jerr(400, "signature required");
      if (op === "set" ? typeof body!.value !== "string" : body!.value !== undefined) {
        return jerr(400, op === "set" ? "value required" : "an unset carries no value");
      }
      let signatureBytes: Uint8Array;
      try {
        signatureBytes = hexToBytesLocal(body!.signature);
      } catch {
        return jerr(400, "invalid hex signature");
      }
      const result = await deps.servicePlatform.changeEnv({
        change,
        ...(op === "set" ? { value: body!.value as string } : {}),
        signature: signatureBytes,
      });
      // Generic reasons only — never a value.
      if (!result.ok) return jerr(400, result.reason);
      const out: ServiceEnvOpResponse = { ok: true };
      return jok(out);
    }

    // ---- W10 — vibe-code session public state + reply -----------------
    //
    // GET  /api/screens/llm/sessions/:sessionId   → public state
    // POST /api/screens/llm/sessions/:sessionId/reply  → owner reply
    const sessionM = /^\/api\/screens\/llm\/sessions\/([^/]+)$/.exec(path);
    if (sessionM && method === "GET") {
      if (!deps.vibeCode) return jerr(503, "vibe-code not configured");
      const sessionId = decodeURIComponent(sessionM[1]!);
      const session = deps.vibeCode.registry.get(sessionId);
      if (!session) return jerr(404, "session not found");
      const out: VibeCodeSessionPublicState =
        toVibeCodePublicState(session, deps);
      return jok(out);
    }
    const replyM = /^\/api\/screens\/llm\/sessions\/([^/]+)\/reply$/.exec(path);
    if (replyM && method === "POST") {
      if (!deps.vibeCode) return jerr(503, "vibe-code not configured");
      const sessionId = decodeURIComponent(replyM[1]!);
      const session = deps.vibeCode.registry.get(sessionId);
      if (!session) return jerr(404, "session not found");
      const body = parseJson(req.body) as VibeCodeReplyRequest | null;
      if (!body) return jerr(400, "body required");
      // Any message may carry a BYOK credential: it seeds a session that has
      // none, or replaces the key (another provider, or another key of the
      // same one). Same box-only contract as the start path; sealed, never
      // echoed, never logged.
      const replyCred = parseCredential((body as { credential?: unknown }).credential);
      if (replyCred === "invalid") return jerr(400, "malformed credential");
      // The owner may switch model or effort between messages.
      const effortRaw = (body as { effort?: unknown }).effort;
      const modelRaw = (body as { model?: unknown }).model;
      if (
        (modelRaw !== undefined && (typeof modelRaw !== "string" || modelRaw.length > 200)) ||
        (effortRaw !== undefined && effortRaw !== null && (typeof effortRaw !== "string" || !/^[a-z]{0,16}$/.test(effortRaw)))
      ) {
        return jerr(400, "malformed model or effort");
      }
      // Answering the AI's question, or a new message on a chat that is ready
      // to deploy or failed. A chat that is running, deploying, deployed or
      // stopped takes none.
      const answering = session.meta.status === "awaiting-tool-response" ? session.pendingRequest() : null;
      if (!answering && !session.canContinue()) {
        return jerr(409, continueRefusal(session.meta.status) ?? "this chat can't take a message now");
      }
      if (!answering && (typeof body.text !== "string" || body.text.trim().length === 0)) return jerr(400, "text required");
      if (answering?.kind === "talkToUser" && typeof body.text !== "string") return jerr(400, "text required");
      if (
        answering?.kind === "requestEnvVar" &&
        body.envVarStatus !== "set" && body.envVarStatus !== "declined" && body.envVarStatus !== "deferred"
      ) {
        return jerr(400, "envVarStatus must be 'set' | 'declined' | 'deferred'");
      }
      const text = typeof body.text === "string" ? body.text : "";
      const attach = answering?.kind === "requestEnvVar"
        ? null
        : await prepareAttachments(body.attachments, deps.vibeCode.pdfText ? { pdfText: deps.vibeCode.pdfText } : {});
      if (attach && !attach.ok) return jerr(400, attach.reason);
      const pickedModel = typeof modelRaw === "string" && modelRaw.length > 0 ? modelRaw : undefined;
      let switched = pickedModel !== undefined && pickedModel !== session.meta.model;
      if (replyCred && deps.vibeCode.credentials) {
        try {
          await deps.vibeCode.credentials.put(session.meta.sessionId, replyCred);
        } catch {
          return jerr(500, "failed to store credential");
        }
        if (session.setProvider(replyCred.provider, { keepModel: pickedModel !== undefined })) {
          switched = true;
          deps.vibeCode.onProviderSwitched?.({ sessionId: session.meta.sessionId, provider: replyCred.provider });
        }
      }
      if (modelRaw !== undefined || effortRaw !== undefined) {
        session.setModel(modelRaw as string | undefined, effortRaw as string | null | undefined);
      }
      const resume = () => {
        if (!deps.vibeCode?.resumeStreaming) return;
        void deps.vibeCode.resumeStreaming(session.meta.sessionId, undefined, switched ? { switched: true } : {}).catch(
          (e: Error) => session.fail(e.message ?? "resume failed", true),
        );
      };
      if (attach?.ok && (!answering || answering.kind === "talkToUser")) {
        const r = answering
          ? session.pushUserReply({
              toolUseId: answering.toolUseId,
              text,
              ...(attach.attachments.length > 0 ? { attachments: attach.attachments } : {}),
            })
          : session.pushContinuation({
              text,
              ...(attach.attachments.length > 0 ? { attachments: attach.attachments } : {}),
            });
        if (!r.ok) return jerr(409, r.reason ?? "message rejected");
        session.addSamples(attach.samples);
        deps.vibeCode.recordScratchTurn?.({
          sessionId: session.meta.sessionId,
          text,
          attachmentSummaries: attach.attachments.map(summarizeAttachment),
        });
        // Resume the model so the conversation actually continues — the reply
        // alone only flips the session back to `streaming`; without this the
        // build stalls forever after the first clarifying question.
        resume();
        const out: VibeCodeReplyResponse = { ok: true };
        return jok(out);
      }
      // A requestEnvVar the owner answered.
      const pending = answering!;
      const status = body.envVarStatus!;
      const name = typeof pending.input.name === "string" ? pending.input.name : "";
      let currentlySet = false;
      if (deps.appEnvStore && deps.resolveSessionAppId) {
        const sid = deps.resolveSessionAppId(session);
        if (sid && name.length > 0) {
          try {
            const names = await deps.appEnvStore.names(sid);
            currentlySet = names.includes(name);
          } catch {
            currentlySet = false;
          }
        }
      }
      const ack = {
        acknowledged: true as const,
        name,
        status,
        currentlySet,
      };
      const r = session.pushEnvVarAck({ toolUseId: pending.toolUseId, ack });
      if (!r.ok) return jerr(409, r.reason ?? "ack rejected");
      // Resume the model so it incorporates the env-var ack and continues.
      resume();
      const out: VibeCodeReplyResponse = { ok: true };
      return jok(out);
    }

    // ---- P9 GET /api/screens/peer-backup/status ----
    //
    // Snapshot of the daemon's peer-backup participation, shard health,
    // peer topology, and repair history. Empty/zero values stand in for
    // any underlying state the daemon hasn't wired yet — never fabricated.
    if (path === "/api/screens/peer-backup/status" && method === "GET" && deps.peerNet) {
      return jok(await deps.peerNet.status());
    }

    // ---- POST /api/screens/peer-backup/root ----
    //
    // A device (holding the account key) sends a lost server's PBK; the box
    // fetches that server's sealed record from .com, opens it, and answers
    // what's there: the archive (with its small backup file, so the device
    // can open the account slot) and how its holders stand.
    if (path === "/api/screens/peer-backup/root" && method === "POST" && deps.peerNet) {
      const body = parseJson(req.body) as { serverId?: unknown; pbkHex?: unknown } | null;
      if (!body || typeof body.serverId !== "string" || !/^[a-z0-9.-]{1,253}$/.test(body.serverId)) {
        return jerr(400, "serverId is required");
      }
      if (typeof body.pbkHex !== "string" || !/^[0-9a-f]{64}$/.test(body.pbkHex)) return jerr(400, "pbkHex is required");
      try {
        return jok(await deps.peerNet.describeRoot(body.serverId, new Uint8Array(Buffer.from(body.pbkHex, "hex"))));
      } catch (e) {
        return jerr(404, (e as Error).message);
      }
    }

    if (path === "/api/screens/peer-backup/status" && method === "GET") {
      const out: PeerBackupStatusResponse = buildPeerBackupStatus(
        deps.peerBackup ?? {},
      );
      return jok(out);
    }

    // ---- P9 POST /api/screens/peer-backup/toggle ----
    //
    // Flips peer-backup participation. The paired-session gate has
    // already authenticated; in webapp world the session token IS the
    // PSK-equivalent (mirrors the lineage-resolve handler's design).
    // Returns the post-toggle full status payload so the webapp can
    // re-render without a second GET.
    if (path === "/api/screens/peer-backup/toggle" && method === "POST") {
      const loop: BackupLoop | null | undefined = deps.peerBackup?.backupLoop;
      if (!loop) return jerr(503, "peer-backup not configured");
      const body = parseJson(req.body) as PeerBackupToggleRequest | null;
      if (!body || typeof body.participate !== "boolean") {
        return jerr(400, "participate (boolean) required");
      }
      loop.setEnabled(body.participate, now());
      const out: PeerBackupStatusResponse = buildPeerBackupStatus(
        deps.peerBackup ?? {},
      );
      return jok(out);
    }

    return jerr(404, "screen route not found");
  };
}

function parseListing(
  raw: unknown,
  installed: Set<string>,
): MarketplaceBrowseResponse["listings"][number] {
  const r = (raw ?? {}) as Record<string, unknown>;
  const creator = typeof r.creator === "string" ? r.creator : "";
  const slug = typeof r.slug === "string" ? r.slug : "";
  return {
    creator,
    slug,
    title: typeof r.title === "string" ? r.title : slug,
    summary: typeof r.summary === "string" ? r.summary : "",
    screenshots: Array.isArray(r.screenshots)
      ? (r.screenshots as unknown[]).filter((s): s is string => typeof s === "string")
      : [],
    installCount: typeof r.installCount === "number" ? r.installCount : 0,
    requiresLlmKey: !!r.requiresLlmKey,
    // `.com` exposes the scan verdict as `scan_grade` (snake_case) and the
    // LLM env-var name as `llm_key_env_var`; accept either casing so a future
    // camelCase upstream still flows through. Absent ⇒ omitted (client shows
    // "ungraded" / falls back to the default env name).
    scanGrade: pickString(r.scanGrade) ?? pickString(r.scan_grade),
    llmKeyEnvVar: pickString(r.llmKeyEnvVar) ?? pickString(r.llm_key_env_var),
    alreadyInstalled: installed.has(`${creator}/${slug}`),
  };
}

function pickString(v: unknown): string | undefined {
  return typeof v === "string" && v.length > 0 ? v : undefined;
}

function trimSlash(s: string): string {
  return s.replace(/\/+$/, "");
}

function serverDetail(deps: ScreensHttpDeps, now: () => number): ServerDetailResponse {
  const cert = deps.certInfo?.() ?? null;
  const recentInstallEvents = deps.installEventLog?.recent() ?? [];
  return {
    serverFqdn: deps.serverFqdn,
    username: deps.username,
    daemonVersion: deps.daemonVersion,
    currentCommit: deps.currentCommit?.() ?? null,
    lastUpdate: deps.lastUpdate?.() ?? null,
    ...(deps.serving ? { serving: deps.serving.view() } : {}),
    ...(deps.debugAccess ? { debugAccess: deps.debugAccess.view() } : {}),
    ...(deps.boxRelease ? { retail: deps.boxRelease.view() } : {}),
    ...(deps.directAccess ? { directAccess: deps.directAccess.controller.view() } : {}),
    ...(deps.strangerDirect ? { overlay: { strangerDirect: deps.strangerDirect.view() } } : {}),
    appSandbox: appSandboxStatus(),
    ...(deps.outboundProxy ? { outboundProxy: deps.outboundProxy.summary() } : {}),
    startedAt: deps.startedAt,
    uptimeMs: now() - deps.startedAt,
    certNotAfter: cert?.notAfter,
    certNotBefore: cert?.notBefore,
    certSans: cert?.sans,
    serviceCount: deps.servicePlatform?.list().length ?? 0,
    pairedSessionCount: deps.pairedSessions?.list().length ?? 0,
    recentInstallEvents,
    ...(deps.storage ? { storage: deps.storage.server() } : {}),
    ...(() => {
      const runtime = deps.runtimeVerification?.view() ?? null;
      return runtime ? { runtime } : {};
    })(),
  };
}

interface LiveStates {
  status: Map<string, AppSummary["status"]>;
  activity: Map<string, ServiceActivityKind>;
}

/** Container state (one Docker call for all of them) and activity for these apps. */
async function liveStates(serviceIds: string[], deps: ScreensHttpDeps): Promise<LiveStates> {
  const status = deps.appStatus
    ? await deps.appStatus.statuses(serviceIds).catch(() => new Map<string, AppSummary["status"]>())
    : new Map<string, AppSummary["status"]>();
  let activity = new Map<string, ServiceActivityKind>();
  if (deps.appActivity) {
    try {
      activity = deps.appActivity(serviceIds);
    } catch {
      // the pill degrades to no activity
    }
  }
  return { status, activity };
}

function toSummary(
  app: InstalledService,
  serverFqdn: string,
  egress?: ScreensHttpDeps["appEgress"],
  live?: LiveStates,
  accessMode?: ScreensHttpDeps["accessMode"],
): AppSummary {
  const activity = live?.activity.get(app.serviceId);
  const mode = accessMode?.(app.serviceId);
  return {
    ...(mode ? { accessMode: mode } : {}),
    ...(egress ? { egress: egress.view(app.serviceId, app.manifest.network?.egress ?? []) } : {}),
    ...(egress?.access ? { access: egress.access(app.serviceId) } : {}),
    serviceId: app.serviceId,
    creator: app.creator,
    slug: app.slug,
    urlLabel: app.urlLabel,
    summary: typeof app.manifest.description === "string" ? app.manifest.description : undefined,
    url: `https://${app.urlLabel}.${serverFqdn}`,
    status: live?.status.get(app.serviceId) ?? "unknown",
    ...(activity ? { activity: { kind: activity } } : {}),
    version: app.manifest.version,
    installedAt: app.installedAt,
  };
}

async function appDetail(app: InstalledService, deps: ScreensHttpDeps): Promise<AppDetailResponse> {
  const dataLayerInstances = await collectDataLayerInstances(app, deps.filesBytes);
  const storage = deps.storage?.app(app.serviceId) ?? null;
  const members = collectMembers(app.membership);
  const browserTabs = (deps.tabRegistry?.tabsForApp(app.serviceId) ?? []).map((tabId) => ({
    tabId,
  }));
  return {
    app: toSummary(app, deps.serverFqdn, deps.appEgress, await liveStates([app.serviceId], deps), deps.accessMode),
    manifest: app.manifest as unknown as Record<string, unknown>,
    dataLayerInstances,
    ...(storage && (storage.files || storage.postgres) ? { storage } : {}),
    members,
    browserTabs,
    recentLogs: [],
    editable: deps.vibeCode?.canEdit?.(app.serviceId) ?? false,
    ...(deps.adapterReports?.originOf(app.serviceId) ? { adaptedFrom: deps.adapterReports.originOf(app.serviceId)! } : {}),
    ...(await importedFromOf(app.serviceId, deps)),
  };
}

async function importedFromOf(serviceId: string, deps: ScreensHttpDeps): Promise<{ importedFrom?: { repo: string; commit?: string; ref?: string } }> {
  const f = await deps.importedFrom?.(serviceId).catch(() => null);
  return f ? { importedFrom: f } : {};
}

/** The stores an app holds: each Postgres database, and its files folder with its size. */
async function collectDataLayerInstances(
  app: InstalledService,
  filesBytes?: ScreensHttpDeps["filesBytes"],
): Promise<AppDetailResponse["dataLayerInstances"]> {
  if (!app.data) return [];
  const out: AppDetailResponse["dataLayerInstances"] = [];
  for (const instanceName of Object.keys(app.data.postgres ?? {})) out.push({ store: "postgres", instanceName });
  const volume = app.data.files?.volume;
  if (volume) {
    const bytes = filesBytes ? await filesBytes(volume).catch(() => null) : null;
    out.push({ store: "files", instanceName: "default", ...(typeof bytes === "number" ? { bytes } : {}) });
  }
  return out;
}

function collectMembers(
  membership: AppMembership,
): Array<{ stableIdPrefix: string; role: string; addedAt: number }> {
  // AppMembership.members exposes list() returning IRK-pubkey-hex
  // entries. We surface only the first 12 chars so the view can render
  // an identicon without leaking the full handle.
  const list = membership.members.list();
  return list.map((m) => ({
    stableIdPrefix: m.irkPubHex.slice(0, 12),
    role: m.role,
    addedAt: m.addedAt,
  }));
}

function classifyClaimedFqdn(fqdn: string, serverFqdn: string): "alias" | "custom" {
  // Anything inside the user's flagship.services zone is an alias of
  // the canonical pod; anything else is a user-supplied custom domain.
  const userZone = serverFqdn.split(".").slice(1).join(".");
  if (userZone && fqdn.endsWith(`.${userZone}`)) return "alias";
  return "custom";
}

function defaultResolveCallerToken(req: HttpRequest): string | null {
  // Mirror PairedSessionGate's resolution rules:
  //   - Cookie: flagship_session=<token>
  //   - Query string: ?sessionToken=<token>
  //   - Header: x-flagship-session
  // We accept any of the three; the gate has already authenticated.
  const cookie = req.headers.cookie ?? req.headers.Cookie;
  if (typeof cookie === "string") {
    const m = /(?:^|;\s*)flagship_session=([^;]+)/.exec(cookie);
    if (m && typeof m[1] === "string") return m[1];
  }
  const qIdx = req.path.indexOf("?");
  if (qIdx >= 0) {
    const sp = new URLSearchParams(req.path.slice(qIdx + 1));
    const t = sp.get("sessionToken");
    if (t) return t;
  }
  const h = req.headers["x-flagship-session"];
  if (typeof h === "string" && h.length > 0) return h;
  return null;
}

function parseJson(buf: Buffer): unknown {
  if (buf.length === 0) return null;
  try {
    return JSON.parse(buf.toString("utf8"));
  } catch {
    return null;
  }
}

/**
 * Task #28 — build + submit a marketplace listing for a running service.
 *
 * Takes `{ serviceCanonical }` (the vibe-code deploy's canonical app name) OR
 * an explicit `{ creator, slug }`, resolves the installed service, derives the
 * listing metadata from its manifest, signs a `MarketplaceListRequest` with the
 * box's daemon identity key, and POSTs it to `.com`'s listing-upsert. The
 * manifest itself is carried on the listing (Blocker 1) so install clients can
 * verify it — the daemon commits to it via `manifestHashHex = sha256(json)`.
 */
async function handleMarketplacePublish(
  deps: ScreensHttpDeps,
  req: HttpRequest,
  now: () => number,
): Promise<HttpResponse> {
  const pub = deps.marketplacePublish;
  if (!pub) return jerr(503, "marketplace publish not configured");
  if (!deps.controlPlaneBaseUrl) return jerr(503, "control plane not configured");
  const platform = deps.servicePlatform;
  if (!platform) return jerr(503, "service platform not configured");

  const body = parseJson(req.body) as
    | { serviceCanonical?: unknown; creator?: unknown; slug?: unknown }
    | null;
  const serviceCanonical =
    typeof body?.serviceCanonical === "string" ? body.serviceCanonical : null;
  const wantCreator = typeof body?.creator === "string" ? body.creator : null;
  const wantSlug = typeof body?.slug === "string" ? body.slug : null;
  if (!serviceCanonical && !(wantCreator && wantSlug)) {
    return jerr(400, "serviceCanonical (or creator+slug) required");
  }

  // Resolve the installed service by any of its addressing forms.
  const installed = platform.list();
  const match = installed.find((s) => {
    if (wantCreator && wantSlug) return s.creator === wantCreator && s.slug === wantSlug;
    return (
      s.serviceId === serviceCanonical ||
      `${s.creator}--${s.slug}` === serviceCanonical ||
      `${s.creator}-${s.slug}` === serviceCanonical ||
      s.slug === serviceCanonical
    );
  });
  if (!match) return jerr(404, "service not found on this box");

  // The box only publishes apps IT authored — its identity key is a registered
  // server of `creatorUsername`, and .com's server-signer check pins the
  // listing's `creator` to a server owned by that account.
  if (match.creator !== pub.creatorUsername) {
    return jerr(403, "can only publish apps authored by this account");
  }

  const manifestJson = JSON.stringify(match.manifest);
  const manifestHashHex = Buffer.from(
    sha256(new TextEncoder().encode(manifestJson)),
  ).toString("hex");
  const description =
    typeof match.manifest.description === "string" ? match.manifest.description : "";
  const request: MarketplaceListRequest = {
    creator: match.creator,
    slug: match.slug,
    name: match.manifest.name || match.slug,
    tagline: description.slice(0, 30),
    descriptionMd: description,
    category: "other",
    tagsCsv: "",
    canonicalUrl: `${match.slug}.${match.creator}.flagship.services`,
    manifestHashHex,
    manifestJson,
    screenshotKeys: [],
    publicDistribution: match.manifest.distribution?.public ?? false,
    status: "listed",
    issuedAt: now(),
  };
  const signature = Buffer.from(signMarketplaceList(request, pub.signingKey)).toString("hex");

  const f = deps.fetchImpl ?? (globalThis.fetch as unknown as FetchLike);
  let r: Awaited<ReturnType<FetchLike>>;
  try {
    r = await f(`${trimSlash(deps.controlPlaneBaseUrl)}/api/marketplace/list`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ request, signature }),
    });
  } catch {
    return jerr(502, "couldn't reach the marketplace");
  }
  if (!r.ok) {
    const text = await r.text().catch(() => "");
    return jerr(502, `marketplace rejected the listing: ${r.status} ${text}`.trim());
  }
  return jok({ ok: true, slug: match.slug, creator: match.creator });
}

/**
 * Validate an optional BYOK credential off a request body.
 *   - absent / null / undefined → `null` (no credential delivered)
 *   - well-formed → the `LlmCredential` (provider + apiKey [+ baseUrl])
 *   - present-but-malformed → the sentinel string `"invalid"`
 * The value is NEVER logged here — only shape-checked.
 */
function parseCredential(raw: unknown): LlmCredential | null | "invalid" {
  if (raw === undefined || raw === null) return null;
  if (typeof raw !== "object" || Array.isArray(raw)) return "invalid";
  const o = raw as Record<string, unknown>;
  if (typeof o.provider !== "string" || o.provider.length === 0) return "invalid";
  if (typeof o.apiKey !== "string" || o.apiKey.length === 0) return "invalid";
  if (o.baseUrl !== undefined && typeof o.baseUrl !== "string") return "invalid";
  if (o.source !== undefined && o.source !== "byok" && o.source !== "promo") return "invalid";
  const relay = parseRelayFlag(o.relay);
  if (relay === "invalid") return "invalid";
  const out: LlmCredential = { provider: o.provider, apiKey: o.apiKey };
  if (typeof o.baseUrl === "string" && o.baseUrl.length > 0) out.baseUrl = o.baseUrl;
  if (o.source === "byok" || o.source === "promo") out.source = o.source;
  if (relay !== undefined) out.relay = relay;
  return out;
}

function jok(body: unknown): HttpResponse {
  return { status: 200, headers: J, body: JSON.stringify(body) };
}

function jerr(status: number, message: string): HttpResponse {
  return { status, headers: J, body: JSON.stringify({ error: message }) };
}

/**
 * P14 — predicate: does the given /api/screens/* path mutate
 * paired-session-bound state? Companions are blocked from these in
 * v1. Wave 9 will add the write-relay so the owner can approve
 * companion-initiated writes after the fact; until then, returning
 * 403 here is the honest user experience ("open your owner app").
 *
 * Conservative inclusion rule: anything that POSTs/PUTs/DELETEs
 * under /api/screens/ AND mutates pod state. Read endpoints
 * (GET) are not included — companions are read-only, not blind.
 *
 * Companion-dock paths themselves (mint-ticket / revoke) are gated
 * separately in the dispatcher above (a companion shouldn't mint
 * NEW companion sessions).
 */
function isWriteScopedPath(path: string): boolean {
  if (!path.startsWith("/api/screens/")) return false;
  // peer-backup toggle
  if (path === "/api/screens/peer-backup/toggle") return true;
  // env-var set + unset
  if (/^\/api\/screens\/services\/[^/]+\/env\/(set|unset)$/.test(path)) return true;
  // app internet approval (signed; companions can't relay it)
  if (/^\/api\/screens\/services\/[^/]+\/egress$/.test(path)) return true;
  // app access list (signed) and dismissing a request
  if (/^\/api\/screens\/services\/[^/]+\/access(\/dismiss|\/draft\/dismiss)?$/.test(path)) return true;
  // lineage-resolve POST
  if (path === "/api/screens/lineage-resolve") return true;
  // app-backup start
  if (path === "/api/screens/app-backup/start") return true;
  // orders/send
  if (path === "/api/screens/orders/send") return true;
  // copying an app onto this server (signed)
  if (path === "/api/screens/services/copy") return true;
  // marketplace publish — owner action; companions may not list apps.
  if (path === "/api/screens/marketplace/publish") return true;
  // url-controller claim
  if (path === "/api/screens/url-controller/claim") return true;
  // url-controller verify (POST, but it's a read-shaped network probe)
  // — explicitly EXCLUDED so companions can preview cert health.
  // vibe-code start + reply — mutate session state; companion-blocked
  // (Wave 9 will surface a companion-side compose UI that proxies through).
  if (path === "/api/screens/vibe-code/start") return true;
  if (/^\/api\/screens\/llm\/sessions\/[^/]+\/reply$/.test(path)) return true;
  // paired-session revoke (DELETE) — also written below as DELETE.
  if (path.startsWith("/api/screens/paired-sessions/")) return true;
  // companion mint-ticket itself — block here too as belt-and-braces
  // (the dispatcher above handles this before reaching here, but in
  // case the order ever changes).
  if (path === "/api/screens/companion/mint-ticket") return true;
  if (path === "/api/screens/companion/mint-extension-ticket") return true;
  if (path === "/api/screens/companion/revoke") return true;
  // P14 Phase 2 — resolve-pending is owner-only by definition (a
  // companion approving its own queued write would defeat the whole
  // relay). Block here belt-and-braces; the relay handler also
  // requires the resolver token to be a non-companion paired-session
  // implicitly (the gate accepts both, but a companion that POSTs to
  // /resolve-pending lands in this 403 before reaching the handler).
  if (path === "/api/screens/companion/resolve-pending") return true;
  return false;
}

function hexToBytesLocal(hex: string): Uint8Array {
  if (!/^[0-9a-fA-F]*$/.test(hex) || hex.length % 2 !== 0) throw new Error("invalid hex");
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function toVibeCodePublicState(
  session: VibeCodeSession,
  deps: ScreensHttpDeps,
): VibeCodeSessionPublicState {
  const pending = session.pendingRequest();
  const appId = (() => {
    if (deps.resolveSessionAppId) {
      try {
        return deps.resolveSessionAppId(session) ?? null;
      } catch {
        return null;
      }
    }
    // Fallback — if the session has emitted a manifest, derive from it.
    const mj = session.manifestJson();
    if (!mj) return null;
    try {
      const m = JSON.parse(mj) as { name?: unknown };
      if (typeof m.name === "string") {
        return `${session.meta.username}-${m.name}`;
      }
    } catch {
      // ignore
    }
    return null;
  })();
  const out: VibeCodeSessionPublicState = {
    id: session.meta.sessionId,
    appId,
    status: session.meta.status,
    ...(session.meta.deployPhase ? { deployPhase: session.meta.deployPhase } : {}),
    messages: session.messages(),
    ...(session.meta.model ? { model: session.meta.model } : {}),
    ...(session.meta.effort ? { effort: session.meta.effort } : {}),
    ...(session.isCompacted() ? { summarised: true } : {}),
    canContinue: session.canContinue(),
    conversationTokens: session.conversationTokens(),
  };
  const provider = session.meta.provider ?? deps.vibeCode?.credentials?.providerName(session.meta.sessionId) ?? null;
  if (provider) out.provider = provider;
  const takesMessage = session.canContinue() || (session.meta.status === "awaiting-tool-response" && pending !== null);
  if (takesMessage && deps.vibeCode?.credentials && !deps.vibeCode.credentials.has(session.meta.sessionId)) {
    out.needsCredential = true;
  }
  if (pending) {
    if (pending.kind === "talkToUser") {
      const message =
        typeof pending.input.message === "string" ? pending.input.message : "";
      out.pendingRequest = {
        kind: "talkToUser",
        toolUseId: pending.toolUseId,
        payload: { message },
      };
    } else {
      const name =
        typeof pending.input.name === "string" ? pending.input.name : "";
      const description =
        typeof pending.input.description === "string" ? pending.input.description : "";
      const why = typeof pending.input.why === "string" ? pending.input.why : "";
      const example =
        typeof pending.input.example === "string" ? pending.input.example : undefined;
      const secret =
        typeof pending.input.secret === "boolean" ? pending.input.secret : undefined;
      out.pendingRequest = {
        kind: "requestEnvVar",
        toolUseId: pending.toolUseId,
        payload: { name, description, why, example, secret },
      };
    }
  }
  if (session.meta.status === "failed" && session.meta.failureReason) {
    out.failureReason = session.meta.failureReason;
  }
  return out;
}
