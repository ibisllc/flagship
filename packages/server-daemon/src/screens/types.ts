import type { UpdateOutcomeRecord } from "../updateOutcome.js";
/**
 * BFF (Backend-For-Frontend) types for `/api/screens/*`.
 *
 * Each webapp view calls exactly one endpoint, and that endpoint is
 * shaped for the view. These types are also the authoritative mobile
 * contract — the iOS + Android apps mirror them in Swift / Kotlin
 * (P4 in the cycle plan).
 *
 * Conventions:
 *   - Response shapes are JSON-serializable (no Buffer, Date, etc.).
 *     Timestamps are unix-millis (number).
 *   - Wherever a field is a "snapshot of an underlying type," we copy
 *     in only the parts the view needs — so refactors in the
 *     implementation don't ripple to the wire.
 *   - Errors are `{ error: string }` with HTTP 4xx/5xx; the webapp
 *     surfaces them via the unified toast layer.
 */

// ---------- Shared shapes ----------------------------------------------

export interface AppSummary {
  /** The app's own definition turns sync on (`data.sync: true`, docs/app-sync-and-failover.md §2); the owner's switch wins. */
  syncRequested?: boolean;
  /** Composite id `<creator>-<slug>`. Immutable for the life of the
   *  package — survives re-deploys and URL-stem renames. */
  serviceId: string;
  creator: string;
  slug: string;
  /** Human label used in URLs: `<slug>` or `<slug>-<creator>`. */
  urlLabel: string;
  /** Manifest summary (one-liner). */
  summary?: string;
  /** Default URL the app lives at: `https://<urlLabel>.<serverFqdn>`. */
  url: string;
  /**
   * The app's container, read once per request for every app
   * (docs/app-placement.md §6): `starting` while Docker restarts it or its
   * health check hasn't passed yet; `unknown` only when Docker can't be asked.
   */
  status: "running" | "starting" | "stopped" | "unknown";
  /**
   * Present while something works on the app on this server: a new version
   * going live (`deploying`), a copy arriving (`copying`, alongside the
   * `copying` progress below), or an AI chat or IDE build open on it
   * (`editing`). Deploying wins over copying, copying over editing.
   */
  activity?: { kind: "deploying" | "copying" | "editing" };
  /** Manifest version, e.g. "0.1.0". */
  version?: string;
  /** Unix-ms; when the app was installed on this pod. */
  installedAt: number;
  /**
   * For older apps: the internet hosts the manifest declares
   * (`network.egress`) and the ones the app's access list opens (a subset of
   * declared). Absent on boxes without the egress gateway.
   */
  egress?: { declared: string[]; approved: string[] };
  /**
   * The app's access list (docs/ai-privacy-and-staging.md §3a): how many
   * rules it has and how many requests wait for the owner (`draft` while a
   * suggested list waits for review). Details on
   * GET /api/screens/services/:id/access.
   */
  access?: { rules: number; pending: number; draft?: true };
  /**
   * Who may open the app (docs/service-access-gating.md): anyone, or members
   * only. A co-manager of the server is an ordinary visitor here, so a
   * members-only app still needs an invite. Older boxes omit it.
   */
  accessMode?: "open" | "members-only";
  /** The app's name, on a row for a copy still underway (no manifest here yet). */
  name?: string;
  /**
   * Present while the app is being copied onto this server from another one
   * (docs/app-placement.md §5): the row is shown greyed out with "Copying…".
   * `progress` is 0..1 over the whole copy.
   */
  copying?: { state: "copying" | "installing"; progress: number };
}

export interface RecentInstallEvent {
  /** Unix-ms. */
  at: number;
  kind: "installed" | "uninstalled" | "deploy" | "update-pulled";
  serviceId: string;
  /** Human-friendly one-liner. */
  detail?: string;
}

// ---------- P1.1 — /api/screens/server-detail --------------------------

export interface ServerDetailResponse {
  serverFqdn: string;
  username: string;
  daemonVersion: string;
  /**
   * The box's own code-checkout HEAD (full git SHA, lowercase), or null
   * when the daemon isn't running from a git checkout / can't read it.
   * This is the applied-commit truth the self-update consumer enforces
   * `fromCommit` against — clients display it as the current version and
   * seed `fromCommit` in an UpdateOrder from it instead of guessing.
   */
  currentCommit: string | null;
  /**
   * Verdict of the most recent update order: applied, rolled back after the
   * new code failed its boot health gate, or refused (with the reason). Null
   * when the box has never received one. Older daemons omit the field.
   */
  lastUpdate?: UpdateOutcomeRecord | null;
  /**
   * The owner's serving time limit (servingStore.ts; the one dead-man setting): how long the server keeps serving
   * apps with no admin opening Flagship, what a lapse does, and the deadline (`until`, null = no time limit).
   * `scopeSha256` is what a policy edit signs. Older daemons omit the field.
   */
  serving?: import("../servingStore.js").ServingView;
  /**
   * Owner debug access (docs/recipe-delivery-and-remote-install.md): whether
   * an SSH key is let in as `debug`, until when, which key, and who signed
   * it (`admin` = the admin root or an admin device; `owner-key` = the IRK on
   * a box with no admin root pinned). Older daemons omit the field.
   */
  debugAccess?: {
    on: boolean;
    expiresAt: number | null;
    keyFingerprint: string | null;
    grantedBy: "admin" | "owner-key" | null;
    lastEnded?: { at: number; why: "expired" | "revoked" };
  };
  /**
   * A retail box (docs/retail-box-setup.md §8.2): the server key a "Release this box" order must
   * name. Absent on every other box.
   */
  retail?: { stkPubHex: string };
  /**
   * The sandbox every app runs in (gVisor, docs/app-runtimes.md §5.1):
   * `unavailable` means no app can start here, and says why. Older daemons
   * omit the field.
   */
  appSandbox?: { state: "off" | "starting" } | { state: "ready"; version: string } | { state: "unavailable"; reason: string };
  /**
   * The box's outbound proxy and whether it works (docs/outbound-proxy.md).
   * Older daemons omit the field; the apps then hide the section.
   */
  outboundProxy?: import("../outboundProxy/http.js").OutboundProxySummary;
  /** Unix-ms; when this daemon process started. */
  startedAt: number;
  uptimeMs: number;
  /** Unix-ms of the live cert's notAfter, if known. */
  certNotAfter?: number;
  /** Live cert's notBefore, if known. */
  certNotBefore?: number;
  /** SAN list from the live cert, if known. */
  certSans?: string[];
  serviceCount: number;
  pairedSessionCount: number;
  recentInstallEvents: RecentInstallEvent[];
  /**
   * Disk use and per-app limits (docs/app-runtimes.md §5.3). `capped`:
   * the backup policy sets a limit; otherwise only the disk brake applies
   * (`brake` "on": apps can't write more, "hard": their folders are
   * read-only). Older daemons omit the field.
   */
  storage?: ServerStorage;
  /**
   * The runtime verification view (release plan G2): the locked Node, its official source, the checksum Flagship
   * publishes for it, the one computed here from the running executable, and both signatures. Older daemons and
   * releases without a runtime lock omit the field.
   */
  runtime?: import("../runtimeVerification.js").RuntimeVerificationView;
}

/** One store's use and limit (`limitBytes` null: no limit but the disk). */
export interface StoreUsage {
  usedBytes: number;
  limitBytes: number | null;
  /** At its limit: new writes fail (ENOSPC, or Postgres refuses INSERT/UPDATE). */
  full: boolean;
  /** Files only: the folder is its own image, so the limit is enforced by the disk. */
  enforced?: boolean;
  /** Postgres only: INSERT and UPDATE are refused. */
  writesBlocked?: boolean;
  /** Postgres only: it grew past its limit while blocked, so its database is closed until it's under again. */
  stopped?: boolean;
}

export interface AppStorage {
  files?: StoreUsage & { enforced: boolean };
  postgres?: StoreUsage & { writesBlocked: boolean; stopped: boolean };
}

export interface ServerStorage {
  disk: { totalBytes: number; usedBytes: number } | null;
  brake: "off" | "on" | "hard";
  capped: boolean;
  apps: Array<{ serviceId: string } & AppStorage>;
}

// ---------- P1.2 — /api/screens/apps-list ------------------------------

export interface AppsListResponse {
  apps: AppSummary[];
}

// ---------- P1.3 — /api/screens/app-detail/:serviceId ----------------------

export interface AppDetailResponse {
  app: AppSummary;
  /** Full manifest JSON (parsed). */
  manifest: Record<string, unknown>;
  /**
   * The stores the app holds: one `postgres` entry per database (by store
   * name) and one `files` entry (`instanceName: "default"`) carrying the
   * folder's size in `bytes` when the box can tell.
   */
  dataLayerInstances: Array<{ store: string; instanceName: string; bytes?: number }>;
  /** The app's use and limits (docs/app-runtimes.md §5.3); absent until first measured and on older daemons. */
  storage?: AppStorage;
  /** App membership view (count + list of stable-id prefixes). */
  members: Array<{ stableIdPrefix: string; role: string; addedAt: number }>;
  /** Browser tab handles owned by this app (empty when no browser bundle). */
  browserTabs: Array<{ tabId: string }>;
  /** Most-recent backup record (if any). */
  lastBackup?: { backupId: string; createdAt: number; bytes: number };
  /** Recent log lines tailed from the container, when available. */
  recentLogs: string[];
  /**
   * Whether the owner can change its code from the phone: it was built on
   * this box and its source is here. Absent on boxes from before editing.
   */
  editable?: boolean;
  /**
   * Built from a published repo adapter: the repo, so the page can offer
   * "Report a problem with this adaptation". Absent otherwise.
   */
  adaptedFrom?: { repo: string };
  /**
   * Imported from a repo on this box and kept for upstream sync (buildmodes/appProvenance.ts): the
   * repo and the commit and ref it was imported at, so the page offers "Check for updates from <repo>".
   */
  importedFrom?: { repo: string; commit?: string; ref?: string };
}

// ---------- P1.4 — /api/screens/marketplace-browse ---------------------

export interface MarketplaceListing {
  creator: string;
  slug: string;
  title: string;
  summary: string;
  screenshots: string[];
  installCount: number;
  requiresLlmKey: boolean;
  /**
   * The env-var NAME an `requiresLlmKey` app reads its key from (e.g.
   * `OPENAI_API_KEY`). Carried so the client can deep-link the owner to
   * "Configure environment" with the right name PREFILLED after install —
   * the value itself is set on the box (sealed env store), never here.
   * Absent ⇒ the client falls back to `LLM_KEY_ENV_DEFAULT`.
   */
  llmKeyEnvVar?: string;
  /**
   * Marketplace scanner verdict: "A" | "B" | "C" | "D" | "F", or absent
   * when the listing hasn't been scanned yet (the scanner service is still
   * in flight — see CLAUDE.md "Current status & open work"). Relayed
   * verbatim from `.com`'s `scan_grade`; clients render an "ungraded" pill
   * when absent.
   */
  scanGrade?: string;
  alreadyInstalled: boolean;
  /** SHA-256 of the listing's code bundle: the client signs it into the install order, so the server installs
   *  exactly what the owner looked at (docs/marketplace.md). */
  bundleSha256?: string;
  /** `.com`'s install gate for the grade: allow | caution (never scanned) | block (failed its scan). */
  installGate?: "allow" | "caution" | "block";
  descriptionMd?: string;
}

/**
 * Fallback env-var name for an `requiresLlmKey` listing that doesn't carry
 * an explicit `llmKeyEnvVar`. Kept in sync byte-for-byte with the webapp
 * (`lib/marketplaceLlmKey.js`), iOS (`MarketplaceLlmKey`), and Android
 * (`MarketplaceLlmKey`) so the prefilled-name UX is identical everywhere.
 */
export const LLM_KEY_ENV_DEFAULT = "OPENAI_API_KEY";

export interface MarketplaceBrowseResponse {
  listings: MarketplaceListing[];
}

// ---------- P1.5 — /api/screens/vibe-code/start ------------------------

export interface VibeCodeStartRequest {
  prompt: string;
  /**
   * The model: a Flagship Inference catalog id ("low", "medium", …) or the
   * provider's own model id. The daemon picks a default if omitted.
   */
  model?: string;
  /** Reasoning effort in the provider's own words ("low", "high", …); absent ⇒ its default. */
  effort?: string;
  /**
   * Optional multimodal attachments on the opening user turn (a
   * screenshot/mockup or a text file the app should use). Inlined as
   * base64 — no separate upload endpoint. Server-validated: ≤6 per turn,
   * image ≤4 MB decoded, text ≤256 KB, common image/* + text only.
   * VALUE-FREE w.r.t. secrets by contract — the chat is not a secret
   * channel.
   */
  attachments?: VibeCodeAttachment[];
  /**
   * BYOK provider credential the box uses to drive this session's model
   * calls. Delivered ONCE here over the paired-session-gated pinned pipe
   * (the box terminates TLS); the daemon seals it for the session and
   * REUSES it on every subsequent turn — no re-send needed. flagshipserver
   * .com is NEVER in this path: the box calls the provider directly with
   * this key. The daemon never echoes it back, never logs it, and never
   * journals the value (the journal records only that a provider was set,
   * and at most the provider NAME).
   */
  credential?: LlmProviderCredential;
  /**
   * Owner-chosen service name/slug — the web-address label of the deployed
   * service. Decided on the Describe form (not fixed). A HINT: the daemon
   * sanitizes it and uses it as the deployed service's slug when the build
   * doesn't dictate one. Lowercased `[a-z0-9-]`. Absent ⇒ the build/manifest
   * names it.
   */
  /**
   * Change this installed service (`<creator>--<slug>`) instead of building a
   * new one: the session starts from its current code and deploying replaces
   * it in place. `name` and `visibility` are ignored.
   */
  editServiceId?: string;
  name?: string;
  /**
   * Owner-chosen reach for the built service: "just-me" (gated to the owner)
   * or "link" (anyone with the link). Applied at install time. Absent ⇒ the
   * box default (owner-only).
   */
  visibility?: "just-me" | "link";
}

/**
 * A BYOK LLM-provider credential. Travels phone/webapp → box ONLY. Never
 * relayed by .com, never echoed, never logged.
 */
export interface LlmProviderCredential {
  /** Provider name, e.g. "anthropic" | "openai" | "google". */
  provider: string;
  /** The owner's API key. SECRET. */
  apiKey: string;
  /** Optional override base URL for an OpenAI-compatible / proxy endpoint. */
  baseUrl?: string;
  /**
   * Send this key's calls through the Flagship relay (the provider sees
   * Flagship's address, not the box's). Absent ⇒ ON. Local endpoints are
   * always direct.
   */
  relay?: boolean;
  /**
   * "promo" marks a Flagship Inference pass (the box pins its calls to that
   * pass's own endpoint); absent or "byok" is the owner's own key.
   */
  source?: "byok" | "promo";
}

export type VibeCodeAttachment =
  | { kind: "image"; mediaType: string; dataBase64: string; name?: string }
  | { kind: "text"; text: string; name?: string }
  /**
   * Sample data (CSV or JSON, ≤ 2 MB): the model reads a preview, the whole
   * file goes into the app's private test copy only. Sent only; a session's
   * messages show it as a text attachment with the preview.
   */
  | { kind: "data"; name: string; mediaType: "text/csv" | "application/json"; text: string }
  /** A PDF (≤ 10 MB): the box extracts its text; messages show that text. */
  | { kind: "document"; name: string; mediaType: "application/pdf"; dataBase64: string };

/**
 * `GET /api/screens/vibe-code/name-check?name=…`, and the body of a 409 from
 * `start` when the name is taken. `kind` says what holds it: an installed
 * service (`serviceId`) or an open build session (`sessionId`), which the
 * owner stops from the build-sessions list.
 */
export interface VibeCodeNameCheckResponse {
  ok: boolean;
  name?: string;
  kind?: "invalid" | "app" | "session";
  serviceId?: string;
  sessionId?: string;
  message?: string;
  error?: string;
}

export interface VibeCodeStartResponse {
  sessionId: string;
  /**
   * Graceful-absence signal: `true` when the session was created but NO
   * model is driving it because no BYOK credential is available (none was
   * delivered on this request and none is stored for the session). The
   * client surfaces this as "add an AI key" — the session exists (the
   * owner can still deliver a credential + retry), it just isn't
   * streaming. Omitted / `false` when a model IS driving the session.
   */
  needsCredential?: boolean;
}

// ---------- P1.6 — /api/screens/vibe-code/:id/stream (WS frames) -------

export type VibeCodeFrame =
  | { kind: "token"; text: string }
  | { kind: "manifest-emit"; manifestJson: string }
  | { kind: "repo-create"; repoFullName: string }
  | { kind: "build-start" }
  | { kind: "build-log"; line: string }
  | { kind: "deploy"; serviceId: string; url: string }
  | { kind: "done" }
  | { kind: "error"; message: string };

// ---------- P1.7 — /api/screens/vibe-code/:id --------------------------

export interface VibeCodeStatusResponse {
  status:
    | "streaming"
    | "awaiting-tool-response"
    | "ready-to-deploy"
    | "deploying"
    | "deployed"
    | "failed"
    | "cancelled";
  /** While "deploying": "staging" | "fixing" (the AI fixing its test copy) | "going-live". */
  deployPhase?: "staging" | "fixing" | "going-live";
  transcript: Array<{ role: "user" | "assistant"; content: string }>;
  files: Record<string, string>;
  deployedUrl?: string;
  errorReason?: string;
}

// ---------- P1.10 / P1.11 — /api/screens/browser-tabs ------------------

export interface BrowserTab {
  tabId: string;
  serviceId: string;
  currentUrl?: string;
  title?: string;
  /** Object key in the browser-screenshot store, when available. */
  screenshotKey?: string;
  /**
   * If the daemon detected a focused field needing user input,
   * this is the input kind the phone should prompt for.
   */
  needsField?: "password" | "text" | "code";
}

export interface BrowserTabsListResponse {
  tabs: BrowserTab[];
}

// ---------- P1.12 / P1.13 — /api/screens/paired-sessions ---------------

export interface PairedSessionSummary {
  /** First 12 chars of the token; full token never returned. */
  tokenPrefix: string;
  addedAt: number;
  /** True if this is the calling client's own session. */
  current: boolean;
  /**
   * "remote": a browser docked through Remote (a companion session, read-only,
   * expires). "device": a session one of the account's own devices paired with
   * a signed order (its phone, tablet or webapp, listed under Trusted devices).
   * "extension": the Flagship browser extension (docs/browser-extension.md), which reads only
   * the box's signed certificate fingerprint. "remote" and "extension" are browser sessions.
   */
  kind: "remote" | "device" | "extension";
  /** When a remote session stops working (unix ms). */
  expiresAt?: number;
}

export interface PairedSessionsListResponse {
  sessions: PairedSessionSummary[];
}

// ---------- P1.14 — /api/screens/orders/send ---------------------------

export interface OrdersSendRequest {
  /** PhoneOrder envelope (base64) — the daemon dispatches it through orders. */
  envelope: string;
  /** Convenience: which order kind the envelope contains, for routing/UX. */
  kind: string;
}

export interface OrdersSendResponse {
  ok: boolean;
  /** Optional response payload from the executor. */
  response?: Record<string, unknown>;
}

// ---------- P1.15 — /api/screens/install-events/:serial (SSE) ----------

export type InstallEvent =
  | { kind: "registered"; serial: string; at: number }
  | { kind: "boot"; at: number }
  | { kind: "tunnel-online"; at: number }
  | { kind: "cert-issued"; at: number }
  | { kind: "ready"; serverFqdn: string; at: number }
  | { kind: "failed"; reason: string; at: number };

// ---------- P1.16 — /api/screens/tier-status ---------------------------

export interface TierStatusResponse {
  tier: "free" | "promo" | "byok";
  llmCreditsRemainingDay?: number;
  llmCreditsRemainingTotal?: number;
  dispatcherUsageGBmonth?: number;
  dispatcherFreeQuotaGBmonth?: number;
  customDomains: string[];
  reservedNames: string[];
}

// ---------- P1.17 / P1.18 — /api/screens/url-controller ----------------

export interface OwnedUrl {
  fqdn: string;
  kind: "canonical" | "alias" | "custom";
  claimedAt: number;
}

export interface UrlControllerOwnedResponse {
  urls: OwnedUrl[];
}

export interface UrlControllerClaimRequest {
  fqdn: string;
}

export interface UrlControllerClaimResponse {
  ok: boolean;
}

// ---------- P1.22 — /api/screens/url-controller/verify -----------------
//
// Phone asks the daemon to confirm a user-claimed custom FQDN is
// actually pointing at this pod. The daemon resolves
// `_flagship.<fqdn>` TXT records and matches the expected token. The
// expected token is a per-(serverFqdn, customFqdn) digest so the user
// can pre-publish the value before claiming.

export interface VerifyCustomDomainRequest {
  fqdn: string;
}

export interface VerifyCustomDomainResponse {
  fqdn: string;
  status: "pending" | "verified" | "failed";
  expectedTxtRecord: string;
  observedTxtRecord?: string;
  reason?: string;
}

// ---------- P1.21 — /api/screens/server-metrics/:podId -----------------
//
// CPU% / load / mem used / disk used / I/O + network rates with a
// 60-sample 1-min trailing window for each. Reads from /proc on Linux
// (the daemon's production substrate); falls back to a degraded zero-
// values response on darwin so the dev cycle still works.

export interface ServerMetricsTimedSample {
  at: number;
  value: number;
}

export interface ServerMetricsIOSample {
  at: number;
  read: number;
  write: number;
}

export interface ServerMetricsResponse {
  collectedAt: number;
  cpuPercent: number;
  loadAvg1: number;
  loadAvg5: number;
  loadAvg15: number;
  memUsedBytes: number;
  memTotalBytes: number;
  diskUsedBytes: number;
  diskTotalBytes: number;
  diskIOReadBytesPerSec: number;
  diskIOWriteBytesPerSec: number;
  netRxBytesPerSec: number;
  netTxBytesPerSec: number;
  cpuHistory: ServerMetricsTimedSample[];
  memHistory: ServerMetricsTimedSample[];
  ioHistory: ServerMetricsIOSample[];
  netHistory: ServerMetricsIOSample[];
}

// ---------- P1.19 / P1.20 — /api/screens/app-backup --------------------

export interface AppBackupStartRequest {
  serviceId: string;
  /** Optional symmetric password to encrypt the archive end-to-end. */
  password?: string;
  includeUserData?: boolean;
}

export interface AppBackupStartResponse {
  backupId: string;
  fetchPath: string;
  expiresAt: number;
  bytes: number;
  encrypted: boolean;
}

// ---------- /api/screens/lineage-resolve -------------------------------
//
// Resolves an update-pack lineage-break. The daemon's update-puller
// auto-pauses any app whose new pack fails the lineage check, then
// emits a phone alert with `kind: "lineage-break"`. The phone view
// shows the break context (creator, prior tip, new tip, verifier
// reason) and offers two choices:
//
//   accept — the user has verified the new chain is legitimate (e.g.
//            the creator publicly announced a key rotation). The
//            daemon rolls the lineage anchor forward to the new tip
//            and unpauses; subsequent pulls trust this lineage going
//            forward.
//
//   revoke — the user no longer trusts the canonical home; the app
//            is uninstalled (container stopped, data dropped, pull
//            state cleared) per the existing uninstall path.
//
// Both decisions require the paired-session token gate to be open.
// In webapp world, the paired-session token IS the PSK-equivalent;
// the same gate guards every /api/screens/* endpoint.

export interface LineagePauseSummary {
  serviceId: string;
  creator: string;
  slug: string;
  canonicalUrl: string;
  /** When the puller detected the break (unix-ms). */
  detectedAt: number;
  /** The trust root — what this pod anchored to at install time. */
  lineageAnchor: string;
  /** The commit the pod is currently running. */
  priorTip: string;
  /** The upstream tip the puller refused. */
  upstreamTip: string;
  /** Verifier reason (anchor-unreachable | prior-tip-not-ancestor | ...). */
  reason: string;
  /** Human-readable detail; safe to surface in the "more info" panel. */
  detail: string;
}

export interface LineagePausedListResponse {
  paused: LineagePauseSummary[];
}

export interface LineageResolveRequest {
  serviceId: string;
  /** "accept" rolls the anchor forward; "revoke" uninstalls. */
  decision: "accept" | "revoke";
}

export interface LineageResolveResponse {
  ok: boolean;
  outcome: "accepted" | "revoked" | "already-clear";
}

// ---------- /api/screens/release-status --------------------------------
//
// Surfaces the daemon's offline-verified view of Flagship's own
// `.maintainers/` folder (see packages/server-daemon/src/releaseVerifier.ts).
// The webapp + phone-app render this so users can see:
//   - which commit + semver tag the current authority has endorsed
//   - the list of valid endorsements (chain history)
//   - a takeover-alarm banner when the release track changed hands

export interface ReleaseStatusTrackSummary {
  track: string;
  hasPolicy: boolean;
  totalMandates: number;
  validMandates: number;
  currentHolderPubkey: string | null;
  currentMandateExpiresAt: string | null;
  /** First-12-chars-of-hex view, mirroring the cli's `status` UI. */
  successorPubkeyPrefixes: string[];
  rejectionReasons: string[];
}

export interface ReleaseStatusEndorsementSummary {
  releaseId: string;
  semverTag: string;
  commitHash: string;
  previousReleaseId: string | null;
  previousCommitHash: string | null;
  intermediateCount: number;
  issuedAt: string;
  signedByPubkey: string;
}

export interface ReleaseStatusTakeoverAlarm {
  track: string;
  previousMandateId: string;
  newMandateId: string;
  previousHolder: { displayName: string; email: string; pubkey: string };
  newHolder: { displayName: string; email: string; pubkey: string };
  detectedAt: string;
}

export interface ReleaseStatusResponse {
  /** True if `.maintainers/policy.json` was readable on disk. */
  rootPolicyPresent: boolean;
  /** Per-track summary. Always includes release/ca/ops when present. */
  tracks: ReleaseStatusTrackSummary[];
  /** Most-recent VALID endorsement, or null if none exists yet. */
  currentRelease: ReleaseStatusEndorsementSummary | null;
  /** Full chain of valid endorsements, oldest-first. */
  validEndorsements: ReleaseStatusEndorsementSummary[];
  /** Endorsements rejected during verification, with reason. */
  endorsementErrors: Array<{ releaseId: string; reason: string; detail?: string }>;
  /** Set when the release track changed hands; null otherwise. */
  pendingTakeoverAlarm: ReleaseStatusTakeoverAlarm | null;
}

// ---------- W10 — per-app env vars (KV editor) -------------------------
//
// /api/screens/services/:appId/env
//   - GET    → { names } — env var NAMES set on this app. NEVER values.
//   - POST  /set    body { change, value, signature }: `change` is a signed
//                    flagship/service-env-change/v1 with op "set" naming the
//                    one variable and the SHA-256 of `value`. On success the
//                    response is a bare { ok: true }; the value is NEVER echoed.
//   - POST  /unset  body { change, signature }: op "unset", no value.
//   Each change's nonce is spent once (a replay is refused).
//
// The values flow ONLY over the daemon's TLS surface; the phone never
// persists them and they never appear in any log.

export interface ServiceEnvListResponse {
  /** Sorted env var NAMES set on this app. */
  names: string[];
}

/** A signed flagship/service-env-change/v1 (@flagship/protocol serviceEnvChange.ts). */
export interface ServiceEnvChangeWire {
  serverId: string;
  /** `<creator>--<slug>`; must equal the URL's :appId. */
  serviceId: string;
  op: "set" | "unset";
  name: string;
  /** Lowercase hex SHA-256 of the value (set); "" (unset). */
  valueSha256: string;
  issuedAt: number;
  /** 32 lowercase hex, used once. */
  nonce: string;
}

export interface ServiceEnvSetRequest {
  change: ServiceEnvChangeWire;
  /** Env var value. NEVER logged. NEVER echoed by the daemon. */
  value: string;
  /** Hex Ed25519 signature over the change's canonical bytes. */
  signature: string;
}

export interface ServiceEnvUnsetRequest {
  change: ServiceEnvChangeWire;
  signature: string;
}

export interface ServiceEnvOpResponse {
  ok: boolean;
}

// ---------- W10 — vibe-code session public state + reply --------------
//
// /api/screens/llm/sessions/:sessionId  → { id, appId, status, messages,
//                                            pendingRequest? }
// /api/screens/llm/sessions/:sessionId/reply  body { text }
//   - If the chat is ready to deploy or failed (`canContinue`): a new owner
//     message; the chat runs again on its files (409 while it runs or
//     deploys, once deployed, or when stopped).
//   - If `pendingRequest.kind === "talkToUser"`: relays to pushUserReply.
//   - If `pendingRequest.kind === "requestEnvVar"`: the caller has
//     ALREADY POSTed `value` to /api/screens/services/<appId>/env/set
//     (which is what carries the secret). This endpoint then resolves
//     the tool-ack with status="set" and a value-FREE EnvVarAckPayload —
//     the value never traverses /reply.
//
// `pendingRequest.payload` for requestEnvVar surfaces only the metadata
// the model emitted (name, description, why, example, secret) — never a
// value.

export interface VibeCodeSessionMessage {
  role: "user" | "assistant";
  text: string;
  timestamp: number;
  /**
   * Multimodal attachments the owner sent on this turn (user messages
   * only). Surfaced so a reload re-renders the thumbnails/chips. The
   * chat is paired-session gated on the owner's own box and attachments
   * are value-free w.r.t. secrets by contract.
   */
  attachments?: VibeCodeAttachment[];
  /** Flagship Inference: credits this reply cost (assistant messages only). */
  credits?: number;
}

export interface VibeCodePendingTalkToUser {
  kind: "talkToUser";
  toolUseId: string;
  payload: { message: string };
}

export interface VibeCodePendingRequestEnvVar {
  kind: "requestEnvVar";
  toolUseId: string;
  payload: {
    name: string;
    description: string;
    why: string;
    example?: string;
    secret?: boolean;
  };
}

export type VibeCodePendingRequest =
  | VibeCodePendingTalkToUser
  | VibeCodePendingRequestEnvVar;

export interface VibeCodeSessionPublicState {
  id: string;
  /** App id the session is editing, when resolvable. Null pre-manifest. */
  appId: string | null;
  status:
    | "streaming"
    | "awaiting-tool-response"
    | "ready-to-deploy"
    | "deploying"
    | "deployed"
    | "failed"
    | "cancelled";
  /** While "deploying": "staging" | "fixing" (the AI fixing its test copy) | "going-live". */
  deployPhase?: "staging" | "fixing" | "going-live";
  messages: VibeCodeSessionMessage[];
  /** The tool the AI is waiting on, when status === "awaiting-tool-response". */
  pendingRequest?: VibeCodePendingRequest;
  /** Why the session failed, when status === "failed". */
  failureReason?: string;
  /**
   * The chat can take a message but the box holds no key for it (a deploy
   * forgets the key before going live; an old session may have none): the
   * next message must carry one.
   */
  needsCredential?: boolean;
  /** The model and effort the conversation uses now (the owner can change them per message). */
  model?: string;
  effort?: string;
  /**
   * The NAME of the provider whose key the chat uses ("flagship", "openai",
   * …), so a reopened chat shows the right group in the model menu. Never
   * the key.
   */
  provider?: string;
  /** Older turns were summarised to fit the model's context (show a muted marker). */
  summarised?: boolean;
  /**
   * The owner can send a new message that isn't an answer: the chat is
   * ready to deploy (it reopens) or failed. Absent on older boxes, which
   * take a message only while the AI is waiting on a question.
   */
  canContinue?: boolean;
  /**
   * A rough size of the conversation the model is sent now, in tokens. A
   * model whose context is smaller gets older turns summarised.
   */
  conversationTokens?: number;
}

export interface VibeCodeReplyRequest {
  /** Switch the model for this and later turns (same values as on start). */
  model?: string;
  /** Switch the reasoning effort; null or "" goes back to the provider's default. */
  effort?: string | null;
  /** Free-form text — relayed verbatim for talkToUser; ignored when
   *  the pending tool is requestEnvVar (the value flows through /env/set). */
  text?: string;
  /**
   * Optional multimodal attachments on a talkToUser reply turn — same
   * shape + caps as `VibeCodeStartRequest.attachments`. Ignored on the
   * requestEnvVar path. VALUE-FREE w.r.t. secrets by contract.
   */
  attachments?: VibeCodeAttachment[];
  /**
   * BYOK provider credential. The credential delivered on `start` is
   * reused for the whole session, so a reply need not carry one. One here
   * replaces the session's key: to switch provider (pick a model from
   * another key; without `model` the new provider's default is used and the
   * effort is dropped), to seed a chat that has none (`needsCredential`),
   * or a fresh Flagship Inference pass. Same box-only, sealed,
   * never-echoed, never-logged contract as the start path.
   */
  credential?: LlmProviderCredential;
  /**
   * When the pending tool is `requestEnvVar`, the phone signals the
   * outcome here. The value itself is NEVER carried by /reply — the
   * value MUST be POSTed to /api/screens/services/:appId/env/set
   * first. This endpoint only resolves the model-facing ack with
   * status "set" | "declined" | "deferred".
   */
  envVarStatus?: "set" | "declined" | "deferred";
}

export interface VibeCodeReplyResponse {
  ok: boolean;
}

// ---------- P9 — /api/screens/peer-backup ----------------------------------
//
// Two endpoints power the webapp / mobile peer-backup management view:
//   GET  /api/screens/peer-backup/status        → PeerBackupStatusResponse
//   POST /api/screens/peer-backup/toggle        → PeerBackupStatusResponse
//                                                 body { participate: boolean }
//
// Shape matches `apps/web/public/webapp/views/peer-backup.js` byte-for-byte.
// Fields the underlying daemon state does NOT yet capture (per-peer
// online/lastSeen, repair-tick history, per-shard byte size for "my"
// shards) are reported as honest empty/zero values — never fabricated.

export interface PeerBackupPeerHostingYou {
  /** Peer's serverId. Reused as the "fqdn" for display. */
  peerFqdn: string;
  /** Count of this server's shards the peer hosts. */
  shardsHosted: number;
  /** Last time we saw a successful challenge / placement (unix-ms). */
  lastSeenMs: number;
  /** Best-effort online signal (false when no recent activity). */
  online: boolean;
}

export interface PeerBackupPeerYouHost {
  peerFqdn: string;
  /** Count of distinct shards this server hosts for the peer. */
  shardsHosted: number;
  /** Sum of `sizeBytes` across all hosted shards for this peer. */
  bytesHosted: number;
  /** Last time the peer pulled / verified a shard (unix-ms). */
  lastFetchedMs: number;
}

export interface PeerBackupShardSummary {
  /** Hex of `encChunkId`; unique per chunk on this server. */
  shardId: string;
  /** Surviving replicas across all peers (challengeStreak < 3). */
  replicas: number;
  /** Erasure-coding k — the minimum required to reconstruct. */
  minReplicas: number;
  /** Best-effort size; 0 when not yet tracked at the my-shard layer. */
  bytes: number;
}

export interface PeerBackupRepairStatus {
  /** "idle" | "running" | "error" — current repair-daemon state. */
  state: "idle" | "running" | "error";
  /** Unix-ms of the last completed repair tick, or null. */
  lastTickMs: number | null;
  /** Shards queued for re-placement right now. */
  queued: number;
  /** Repairs successfully completed in the last 24h. */
  completed24h: number;
  /** Last error message (if any). */
  lastError?: string;
}

export interface PeerBackupStats {
  /** Total chunks this server has shards for. */
  total: number;
  /** Chunks with ≥ k surviving replicas. */
  durable: number;
  /** Chunks with < k surviving replicas. */
  atRisk: number;
  /** Bytes of this server's data currently placed on peers (best-effort). */
  yourBytesStored: number;
  /** Bytes this server hosts for peers (sum of theirShards.sizeBytes). */
  peerBytesHosted: number;
}

export interface PeerBackupStatusResponse {
  participating: boolean;
  peersBackingYouUp: PeerBackupPeerHostingYou[];
  peersYouBackUp: PeerBackupPeerYouHost[];
  shards: PeerBackupShardSummary[];
  repair: PeerBackupRepairStatus;
  stats: PeerBackupStats;
  // The v2 screen (docs/peer-backup.md, PeerBackupStatusV2 in peerNet/engine.ts).
  // The box sends it with the v1 fields above filled from it; a box still on
  // the pre-v2 engine sends none of these (then `v` is absent).
  v?: 2;
  /** waiting-for-peers | filling | placing | protected | at-risk | leaving | off */
  state?: "waiting-for-peers" | "filling" | "placing" | "protected" | "at-risk" | "leaving" | "off";
  reason?: string;
  policy?: "unset" | "phone" | "peer" | "none";
  lastPlacedAt?: number | null;
  healthyBricks?: number;
  totalBricks?: number;
  archiveCreatedAt?: number | null;
  /** Holders appear as "Server 1..n", never by name. */
  holderList?: Array<{ label: string; state: "ok" | "checking" | "failing" | "offline"; lastProofAt: number | null; bricks: number }>;
  keepUntil?: number | null;
  /** What this server keeps for others. */
  hosting?: { poolBytes: number; realBytes: number; fillerBytes: number; provenBytes: number; leases: number; bricks: number; reliability: number | null; leaving: boolean };
}

export interface PeerBackupToggleRequest {
  participate: boolean;
}


// ---------- /api/screens/ai/models -------------------------------------

/** Ask which models a key can use. The key is used for this one call. */
export interface AiModelsRequest {
  credential: LlmProviderCredential;
}

export type { AiModelsResponse } from "../llm/modelCatalog.js";
