/**
 * Pure routing logic for the flagshipserver.com Cloudflare Worker.
 *
 * Responsibilities:
 *   1. Host-aware: serves the apex (flagshipserver.com), the webapp
 *      origin (webapp.flagshipserver.com), and the browser-remote origin
 *      (remote.flagshipserver.com). www.flagshipserver.com is never
 *      served — it's a pure 308 redirect to the bare apex (see #10a).
 *   2. .com control-plane routes (username, auth-code, build-tickets,
 *      server registration, CA pubkey-cert) — served by Worker + D1.
 *   3. /build/iso/:filename — streams from R2.
 *   4. /api/_status/probe — Worker-resident probe of .services.
 *   5. /api/build/iso-info — base-ISO metadata.
 *   6. Anything else under /api/* not handled above — proxied to .services.
 *   7. On the apex: /webapp/* and /me/* 308-redirect to webapp.flagshipserver.com.
 *   8. On webapp.flagshipserver.com: /X is rewritten to ASSETS /webapp/X so
 *      the on-disk webapp source serves at the new origin's root. Files
 *      stay under apps/web/public/webapp/ — no churn.
 *   9. On remote.flagshipserver.com: the same shell assets, served from a
 *      separate origin so a keyless remote session is storage-isolated
 *      from the owner webapp.
 *  10a. www.flagshipserver.com — 308 to the bare apex, path+query kept.
 *  11. Anything else — static assets.
 *  12. fshp.tech — mirror domain (see mirrorDomains.ts); the bare fshp.app (the direct domain) → the site.
 */

import { RELEASES_PATH, handleReleases } from "./releaseCatalog.js";
import { localisedAssetPath, pickWebLocale } from "./localeRedirect.js";
import { GA_WEB_LOCALES } from "./localeTable.generated.js";
import { securityHeaders } from "./securityHeaders.js";
import { applyMirror, directApexRedirect, matchMirror, mirrorRedirect } from "./mirrorDomains.js";
import { DIRECT_APEX } from "@flagship/protocol";
import { tryControlPlane, tryBootHost, isAccountGoneResponse, buildOptionalPushForwarder } from "./controlPlaneRoutes.js";
import { handleAbuseRoute, isAbusePath, suspensionGuard } from "./abuseCases.js";
import { mayCommitRevocation, pokeServingFeed, type ServingFeedNamespace } from "./servingAuthority.js";
import { phoneEligibilityAccount } from "./phoneRoute.js";
import { endpointRelays, handleRelayAdmin, RELAY_ADMIN_PATH } from "./relayDirectory.js";
import { handleRelayBlessing, RELAY_BLESSING_PATH } from "./relayBlessing.js";
import { relayMeshOn, type RelayFeedBucket } from "./relayFeed.js";
import { noteRelayFallback, privateRelayForStatus, tryOhttp, type OhttpEnv } from "./ohttpRoutes.js";
import {
  handleAdapterIndex,
  isAdapterIndexPath,
  type AdapterBucketLike,
  type WaitUntilLike,
} from "./adapterIndex.js";
import { handleInferenceModelRoutes, isInferenceModelPath } from "./inferenceModelRoutes.js";
import { handleSecurityNotices, isSecurityNoticesPath } from "./securityNotices.js";
import { handleRuntimeManifest, isRuntimeManifestPath, isRuntimePagePath, redirectToRuntimePage } from "./runtimeManifest.js";
import { handlePeerBackupNetRoute, isPeerBackupNetPath } from "./peerBackupNetworkRoutes.js";
import { handleRateLimitReport, RATE_LIMIT_REPORT_PATH } from "./rateLimitReport.js";
import { handleTotpOutcomeReport, TOTP_OUTCOMES_PATH } from "./totpOutcomeLog.js";
import { CANARY_REPORT_PATH, UPDATE_RECEIPT_PATH, handleCanaryReport, handleUpdateReceipt } from "./updateReceipts.js";
import { SECURITY_REPORTS_ADMIN_PATH, handleSecurityReportRoute, isSecurityReportPath } from "./securityReports.js";
import { handleVoiciAbuseRoute, isVoiciAbusePath } from "./voiciAbuseRoutes.js";
import { handleOutboundHosts, isOutboundHostsPath } from "./outboundHosts.js";
import { handleReapRoute, REAP_PATH_PREFIX } from "./prodReap.js";
import { brokerZoneOf } from "./brokerZone.js";
import { refuseOutdatedStudio, studioOutdated } from "./builderRelay.js";
import { handleVoiciApi, isVoiciApiPath, isVoiciHost, serveVoiciHost, voiciCorsHeaders, type VoiciEnv } from "./voiciRoutes.js";
import { CloudflareDnsClient } from "@flagship/control-plane";
import { createUpCloudClient } from "./upcloud.js";
import {
  recordRateLimited,
  recordUpgrade,
  readRecent as readRelayMetrics,
} from "./qrPipeMetrics.js";
import {
  checkPipeUpgrade,
  accountNameInApiPath,
  chargeAccountGone,
  bindingSubject,
  checkRateLimit,
  clientIp,
  clientKey,
  endpointFor,
  extractIrkPub,
  extractUsernameHash,
  markRelayed,
  rateLimitedResponse,
  type RateLimitNamespace,
} from "./rateLimit.js";

const WEBAPP_HOST = "webapp.flagshipserver.com";
const WEBAPP_ORIGIN = `https://${WEBAPP_HOST}`;

/** Control-apex paths the native apps claim as universal links / App Links. */
export const APP_LINK_PATHS: ReadonlySet<string> = new Set(
  ["/join", "/share", "/transfer", "/remote", "/builder", "/access", "/invite", "/invite-accept", "/voici-sign-in", "/pair-extension", "/org-join"]
    .flatMap((p) => [p, `${p}/`]),
);

/**
 * remote.flagshipserver.com — the browser-remote surface.
 *
 * "Remote" is the desktop-initiated, phone-approved companion session:
 * the browser asks a server to let it in, the phone approves, and the
 * browser then drives that server read-mostly for a bounded window. It
 * serves the SAME shell assets as the webapp host, but from its OWN
 * origin, so a remote session's storage (its keyless companion profile
 * + session token) can never be read by — or leak into — the owner
 * webapp's origin. Root (`/`) on this host enters the remote flow; the
 * shell then stays here for the life of the session.
 */
const REMOTE_HOST = "remote.flagshipserver.com";
const REMOTE_ORIGIN = `https://${REMOTE_HOST}`;

/**
 * `www.flagshipserver.com` is a redirect-only alias, never a served
 * origin. The bare apex is canonical everywhere else in this codebase
 * (CONTROL_APEX, every doc/share link, WebAuthn origins, canonical
 * bytes), so www. exists purely to catch the "typed www out of habit"
 * case and send it to the one real origin — the same
 * one-canonical-origin discipline the webapp./remote. split follows rather
 * than serving one host in place of another. Piping www. straight into the
 * same Worker instead (so it silently double-serves identical content)
 * would mean every future absolute-URL / CSP / CORS / WebAuthn-rpId
 * assumption in this file has to account for two live serving origins
 * forever, for a host nobody is meant to actually use.
 */
const WWW_HOST = "www.flagshipserver.com";

/** Assets that live at the SITE root (apps/web/public/<file>) and are shared
 *  with the marketing landing page, yet are imported by the webapp via an
 *  absolute path. On the webapp host these must be served from root (NOT
 *  rewritten under /webapp/, where they don't exist → SPA HTML fallback →
 *  failed dynamic import). Keep this list tight: only genuinely root-shared,
 *  webapp-imported assets belong here. */
const WEBAPP_SHARED_ROOT_ASSETS: ReadonlySet<string> = new Set(["/qrEncoder.js"]);
/** Whole folders shared the same way: the webapp's stylesheet loads the
 *  site's fonts from /fonts/, which has no /webapp/ copy (it got the HTML
 *  fallback, so the webapp never had its fonts). */
const WEBAPP_SHARED_ROOT_PREFIXES: readonly string[] = ["/fonts/"];

/** The webapp host for THIS env: `webapp.flagshipserver.com` in prod, or
 *  `webapp.<CONTROL_APEX>` under a test env (the gym serves the webapp at
 *  webapp.gym.flagshipserver.com). Prod-preserving — equals WEBAPP_HOST when
 *  CONTROL_APEX is unset. apex.js retargets the app's backend off the served
 *  origin, so recognising + serving this host is all the gym webapp needs. */
function webappHost(env: RouteEnv): string {
  return env.CONTROL_APEX ? `webapp.${env.CONTROL_APEX}` : WEBAPP_HOST;
}

/** The remote host for THIS env — same env-awareness as `webappHost`. */
function remoteHost(env: RouteEnv): string {
  return env.CONTROL_APEX ? `remote.${env.CONTROL_APEX}` : REMOTE_HOST;
}

/** The `www.` host for THIS env. Only ever redirected, never served — see
 *  the routeImpl block below for why it's kept separate from the apex
 *  rather than served in place. */
function wwwHost(env: RouteEnv): string {
  return env.CONTROL_APEX ? `www.${env.CONTROL_APEX}` : WWW_HOST;
}

/** The bare apex for THIS env: `flagshipserver.com` in prod, or
 *  `CONTROL_APEX` itself under a test env (e.g. `gym.flagshipserver.com`) —
 *  CONTROL_APEX already names a bare apex, not a `webapp./remote.`-style
 *  subhost. www. redirects here. */
function apexHost(env: RouteEnv): string {
  return env.CONTROL_APEX ?? "flagshipserver.com";
}


/**
 * Dedicated origin for the WebAuthn-PRF recovery flow (Tasks #73 + #74).
 *
 * The passkey credential lives at rpId = "recovery.flagshipserver.com",
 * which is a different origin from both the marketing apex and the
 * webapp. WebAuthn's same-origin policy enforces that a passkey created
 * here can only be exercised by a page served from this same origin —
 * so an XSS on flagshipserver.com or webapp.flagshipserver.com cannot
 * silently call `navigator.credentials.get()` and exfiltrate the UMK.
 *
 * Disk layout: apps/web/public/recovery/* serves at the root of this
 * origin (same trick we use for the /webapp tree). Only the
 * single-purpose recovery page lives here — no shared JS, no shared
 * fonts (except via 'self'), no analytics.
 */
const RECOVERY_HOST = "recovery.flagshipserver.com";
const RECOVERY_ORIGIN = `https://${RECOVERY_HOST}`;

/**
 * boot.flagshipserver.com — the box/phone-facing BOOT operations
 * (auto-unlock lease release + the phone-gated approval relay). Historically
 * a SEPARATE worker (apps/boot) with its own D1 + a shared-secret notify
 * bridge back to this identity plane; that bridge silently 401'd in prod when
 * the secret drifted, hanging the LUKS unlock with no visible error. The boot
 * operations now run HERE, host-dispatched, backed by `flagship-state`, with
 * the directory + owner push resolved in-process — no second worker, no second
 * mailbox, no shared secret. The hostname + the `/api/boot/*` contract are
 * unchanged, so the box, builder, and phone need no change. apps/boot stays as
 * an optional cloneable target for an enterprise running its own identity
 * plane. See docs/boot-worker-consolidation.md.
 */
const BOOT_HOST = "boot.flagshipserver.com";

/** The boot host for THIS env: `boot.<CONTROL_APEX>` on a parallel env (the
 *  gym), else prod's. A hard-coded prod name left `boot.gym.` falling through
 *  to the `.services` proxy, which answered a Fastify 404 for /api/boot/*. */
function bootHost(env: RouteEnv): string {
  return env.CONTROL_APEX ? `boot.${env.CONTROL_APEX}` : BOOT_HOST;
}

/** The recovery host for THIS env, same rule as `bootHost`. */
function recoveryHost(env: RouteEnv): string {
  return env.CONTROL_APEX ? `recovery.${env.CONTROL_APEX}` : RECOVERY_HOST;
}

/**
 * CSP applied to every response served from `recovery.flagshipserver.com`.
 *
 * - `default-src 'self'`: no third-party anything.
 * - `script-src 'self'`: no inline scripts, no eval. Argon2 ships as a
 *   self-hosted module.
 * - `style-src 'self'`: no inline styles either; the CSS is self-hosted.
 * - `connect-src` is locked to flagshipserver.com (where the
 *   `/api/recovery/*` endpoints live) plus self.
 * - `frame-ancestors 'none'`: this origin cannot be iframed, full stop.
 * - `form-action 'self'`: no submit-to-attacker tricks.
 * - `base-uri 'none'`: prevents <base> injection from re-pointing
 *   relative URLs.
 */
const recoveryCsp = (apexOrigin: string) =>
  "default-src 'self'; " +
  "script-src 'self'; " +
  "style-src 'self'; " +
  "img-src 'self' data:; " +
  "font-src 'self'; " +
  `connect-src 'self' ${apexOrigin}; ` +
  "frame-ancestors 'none'; " +
  "form-action 'self'; " +
  "base-uri 'none'; " +
  "object-src 'none'";
const RECOVERY_CSP = recoveryCsp("https://flagshipserver.com");

/**
 * Headers on every response the Worker sends. No page on these hosts is meant
 * to sit in a frame (recovery opens as a popup), and a framed webapp or remote
 * session could have its clicks steered by an overlay, so framing is refused
 * everywhere. A response that already carries a CSP (recovery) keeps it.
 *
 * The shell CSP goes by the host the request really arrived on: local dev and
 * the e2e harness reach the shell through `x-flagship-effective-host` and fake
 * box hosts, which it would block.
 */
function withSecurityHeaders(res: Response, requestUrl: URL, env: RouteEnv): Response {
  if (res.status === 101) return res;
  const isShellHost =
    requestUrl.hostname === webappHost(env) || requestUrl.hostname === remoteHost(env);
  const headers = new Headers(res.headers);
  const list = securityHeaders(isShellHost ? "shell" : "site", {
    apex: apexHost(env),
    services: env.SERVICES_APEX ?? "flagship.services",
    https: requestUrl.protocol === "https:",
  });
  for (const [name, value] of list) {
    // A response that already carries one (recovery's CSP) keeps it; HSTS is always set.
    if (name === "strict-transport-security" || !headers.has(name)) headers.set(name, value);
  }
  return new Response(res.body, {
    status: res.status,
    statusText: res.statusText,
    headers,
  });
}

/**
 * Origins allowed to call /api/* on the apex via cross-origin XHR.
 * The webapp lives on webapp.flagshipserver.com; the marketing/identity
 * site on flagshipserver.com is same-origin (no preflight); local dev
 * runs against http://localhost.
 *
 * All sensitive endpoints (lease deposit, recovery upload) are
 * signature-gated, so the CORS allowlist is a defense-in-depth layer
 * — relaxing it doesn't bypass auth, but a tight list reduces
 * accidental cross-tab attack surface.
 */
const CORS_ALLOWED_ORIGINS = new Set<string>([
  WEBAPP_ORIGIN,
  REMOTE_ORIGIN,
  RECOVERY_ORIGIN,
  "https://flagshipserver.com",
  // NOTE: no "https://www.flagshipserver.com" — www. is redirect-only
  // (see WWW_HOST), so no page ever executes JS from that origin and
  // no XHR can ever originate from it.
  "http://localhost:8787",
  "http://localhost:5173",
]);

export interface RouteEnv extends OhttpEnv {
  SERVICES_BASE_URL: string;
  /** The direct domain (docs/direct-access-and-domains.md §2). Default `fshp.app`. */
  DIRECT_APEX?: string;
  /** The Worker assets binding. Tests pass a stub. */
  ASSETS: { fetch(req: Request): Promise<Response> };
  /**
   * Public-launch kill-switch for the coming-soon stealth gate. When "1"/"true"
   * the marketing surface is served to everyone (open beta); unset/absent keeps
   * the pre-launch gate armed (only the /wip_ preview cookie sees the site).
   */
  SITE_PUBLIC?: string;
  /** The marketplace switch: "on" opens its public routes, anything else answers them 404
   *  `marketplace-off` (0.4 ships "off"). See ControlPlaneEnv.MARKETPLACE. */
  MARKETPLACE?: string;
  /** "1": voi.ci sends every link (random code or custom name) to the service's
   *  canonical address, `https://<label>.<user>.flagship.services`. Off until the
   *  gym proves that address always reaches a running instance (docs/named-links.md);
   *  until then a visit goes to the box that runs the app now. */
  VOICI_CANONICAL?: string;
  /** Raises GitHub's rate limit for the release list (any token reads a public repo). */
  ADAPTERS_GITHUB_TOKEN?: string;
  /** Optional base-ISO override for /api/build/iso-info. */
  BASE_ISO_URL?: string;
  BASE_ISO_VERSION?: string;
  BASE_ISO_SHA256?: string;
  /** R2 bucket holding the base ISO(s). Streams via /build/iso/:filename. */
  ISO_BUCKET?: R2BucketLike;
  /**
   * R2 key of the pre-built reproducible Alpine base ISO that
   * POST /api/personalize-iso streams + appends the recipe trailer to (#12).
   * Defaults to "flagship-alpine-base.iso"; the build CI uploads it.
   */
  ALPINE_BASE_ISO_KEY?: string;
  /** D1 binding for the .com control-plane state. */
  DB?: import("@flagship/storage").D1Database;
  /** CA private key for /api/users/:username/pubkey-cert (Worker secret). */
  FLAGSHIP_CA_PRIV_HEX?: string;
  FLAGSHIP_CA_ISSUER?: string;
  /**
   * Blessed Debian base-ISO manifest (JSON string) served by
   * POST /api/iso-manifest. See ControlPlaneEnv.FLAGSHIP_ISO_MANIFEST.
   */
  FLAGSHIP_ISO_MANIFEST?: string;
  /**
   * Blessed in-house inference endpoint (JSON `{baseUrl, model}`) that
   * backs the free-credits `flagship` provider. See
   * ControlPlaneEnv.FLAGSHIP_INFERENCE_ENDPOINT.
   */
  FLAGSHIP_INFERENCE_ENDPOINT?: string;
  /** HMAC secret the promo minter signs scoped inference tokens with, and
   *  the metering shim verifies + reports usage under. See ControlPlaneEnv. */
  FLAGSHIP_INFERENCE_TOKEN_SECRET?: string;
  /** The free AI promotion's numbers. See ControlPlaneEnv.AI_PROMO_*. */
  AI_PROMO_STARTER_TOKENS?: string;
  AI_PROMO_WEEKLY_TOKENS?: string;
  AI_PROMO_DAILY_CAP_TOKENS?: string;
  AI_PROMO_INPUT_WEIGHT?: string;
  AI_PROMO_OUTPUT_WEIGHT?: string;
  AI_PROMO_ENDS_AT?: string;
  /** Peer backup between accounts (peerBackupNetworkRoutes.ts). */
  PB_TOKEN_RSA_JWK?: string;
  PB_FILLER_SECRET?: string;
  PB_TAG_SECRET?: string;
  PB_NETWORK?: string;
  /** WebSocket URL daemons dial for the tunnel hub (discovery endpoint). */
  TUNNEL_HUB_URL?: string;
  /** Control-plane apex — a test env (gym) sets "gym.flagshipserver.com"; unset
   *  in prod. The webapp host is `webapp.<CONTROL_APEX>`, so this makes the
   *  webapp-host routing apex-aware (without it the gym webapp host 307s to the
   *  prod webapp origin). apex.js already retargets the app's backend off the
   *  served origin, so serving the webapp on webapp.gym.flagshipserver.com is all
   *  that's needed for the live web e2e. */
  CONTROL_APEX?: string;
  /** Data-plane apex (`flagship.services`, gym `gym.flagship.services`); the
   *  shell CSP lets the webapp reach the account's servers under it. */
  SERVICES_APEX?: string;
  /** SNI passthrough anycast IPs (also used by serverRegister to publish DNS). */
  SERVICES_PASSTHROUGH_IPV4?: string;
  SERVICES_PASSTHROUGH_IPV6?: string;
  /** RateLimitCounter Durable Objects: every budget in rateLimit.ts, the
   *  /qr-pipe and /builder-pipe upgrade caps included. */
  RATE_LIMITS?: RateLimitNamespace;
  /** Multiplies every rate limit; the gym only. */
  RATE_LIMIT_SCALE?: string;
  /**
   * Build-relay Durable Object namespace (task #59). Tests pass a
   * lightweight stub; production wiring is in wrangler.toml.
   */
  BUILD_RELAY?: BuildRelayNamespaceLike;
  /**
   * Builder-pairing Durable Object namespace — the phone↔desktop-builder
   * live session (sibling of BUILD_RELAY). Tests pass a stub; production
   * wiring is in wrangler.toml.
   */
  BUILDER_RELAY?: BuildRelayNamespaceLike;
  /** R2 bucket holding queued repo adapters until they are published (adapterIndex.ts). */
  ADAPTERS_BUCKET?: AdapterBucketLike;
  /** Worker secret, 64 hex: the adapter attestation key boxes pin (adapterVetting.ts). */
  ADAPTER_ATTESTATION_SIGNING_KEY?: string;
  /** Worker secret: keys the per-adapter hash of a complaint's network. */
  ADAPTER_COMPLAINT_SALT?: string;
  /** Shared secret gating /api/admin/* (see ControlPlaneEnv). */
  FLAGSHIP_ADMIN_SECRET?: string;
  /** The serving authority's revocation-log seed and feed (servingAuthority.ts, servingFeed.ts). */
  SERVING_REVOCATION_SEED?: string;
  SERVING_FEED?: ServingFeedNamespace;
  /** The relay mesh (relay-mesh.md; relayFeed.ts, relayDirectory.ts, relayBlessing.ts): "on" publishes the feed. */
  RELAY_MESH?: string;
  /** Worker secret, 64 hex: the mesh-key epochs are derived from it. */
  RELAY_MESH_KEY_SEED?: string;
  /** R2 bucket served on feed.<controlApex> (flagship-relay-feed; gym: flagship-relay-feed-gym). */
  RELAY_FEED?: RelayFeedBucket;
  /** Worker secret: Resend's API key for the security-report notification (securityReports.ts). Unset = no email. */
  RESEND_API_KEY?: string;
  /** [vars]: who gets the notification (comma-separated) and the sender Resend has verified. */
  SECURITY_REPORT_NOTIFY_TO?: string;
  SECURITY_REPORT_NOTIFY_FROM?: string;
  /** [vars] Turnstile site key + Worker secret TURNSTILE_SECRET_KEY: the form's spam check while both are set. */
  TURNSTILE_SITE_KEY?: string;
  TURNSTILE_SECRET_KEY?: string;
  /** [vars] optional AI-triage recipient (armored public key) and the fingerprint that pins it. */
  SECURITY_REPORT_TRIAGE_KEY?: string;
  SECURITY_REPORT_TRIAGE_FINGERPRINT?: string;
}

export interface BuildRelayNamespaceLike {
  newUniqueId(): { toString(): string };
  idFromName(name: string): { toString(): string };
  idFromString(id: string): { toString(): string };
  get(id: { toString(): string }): { fetch(req: Request): Promise<Response> };
}

export interface R2BucketLike {
  get(key: string): Promise<R2ObjectLike | null>;
}

export interface R2ObjectLike {
  body: ReadableStream<Uint8Array> | null;
  size: number;
  httpEtag?: string;
  checksums?: { sha256?: ArrayBuffer };
  writeHttpMetadata?(headers: Headers): void;
}

const PROXY_PREFIX = "/api/";

// Endpoints removed on purpose. They are answered at the edge, ahead of the
// rate limiter, the D1 control plane, and the .services proxy, so their
// absence never depends on the upstream also lacking them. The path is
// normalized first (percent-escapes, case, duplicate and trailing slashes)
// because an upstream router may be more forgiving than an exact match.
// 2026-10-08: the legacy username rename let any account take an arbitrary
// or reserved handle; paid name changes will be a new route.
const RETIRED_API_PATHS = [/^\/api\/username\/rename$/, /^\/api\/username\/alias(\/.*)?$/];

function isRetiredApiPath(pathname: string): boolean {
  let p = pathname;
  try {
    p = decodeURIComponent(p);
  } catch {
    // Malformed escapes: match the raw path.
  }
  p = p.toLowerCase().replace(/\/{2,}/g, "/").replace(/\/+$/, "");
  return RETIRED_API_PATHS.some((re) => re.test(p));
}

// Flagship Studio installer targets, keyed by the OS slug used in
// /download/<os>. Public download surfaces link to /download/<os> (on-brand,
// so the storage URL never shows in the UI); we 302 to wherever the binary
// actually lives (GitHub Releases asset, R2 object, …) — swappable here without
// touching the page. Empty → the /docs#burn explainer ("get the Builder",
// i.e. coming soon). Set each once that platform's build is published.
const INSTALLER_DOWNLOADS: Record<string, string> = {
  mac: "/downloads/FlagshipStudio.dmg",
  windows: "https://github.com/ibisllc/flagship/releases/download/studio-v0.4.0/FlagshipStudio-Windows-x64-0.4.0.zip",
  linux: "https://github.com/ibisllc/flagship/releases/download/studio-v0.4.0/FlagshipStudio-Linux-x86_64-0.4.0.AppImage",
};

const STATUS_PROBE_PATH = "/api/_status/probe";
const STATUS_RELAY_PATH = "/api/_status/relay";
const BUILD_ISO_INFO_PATH = "/api/build/iso-info";
const HEALTH_PATH = "/api/health";
const SERVICES_ENDPOINTS_PATH = "/api/services/endpoints";
const BUILD_ISO_STREAM_PREFIX = "/build/iso/";
const PERSONALIZE_ISO_PATH = "/api/personalize-iso";
/**
 * Legacy POST endpoint for v1 of the build-relay protocol. v2 is
 * WebSocket-only and uses client-derived session IDs; this endpoint
 * exists only as a graceful 410 for old clients that still POST here.
 */
const BUILD_RELAY_SESSIONS_PATH = "/api/build-relay/sessions";
/** v2: WebSocket pipe for the QR relay. /qr-pipe/<sid>?role=browser|phone */
const QR_PIPE_WS_PREFIX = "/qr-pipe/";
/** Phone↔desktop-builder live session. /builder-pipe/<sid>?role=builder|phone */
const BUILDER_PIPE_WS_PREFIX = "/builder-pipe/";

/**
 * Default tunnel hub URL when TUNNEL_HUB_URL env var isn't set. Matches
 * the hardcoded fallback in `packages/server-daemon/src/index.ts` so a
 * daemon that can't reach the discovery endpoint still works.
 */
const DEFAULT_TUNNEL_HUB_URL = "wss://flagship-services.fly.dev:8443/tunnel";

/**
 * Schema version for /api/services/endpoints. Bump when we make a
 * non-additive change so daemons can refuse to act on a response they
 * don't understand.
 */
const SERVICES_ENDPOINTS_VERSION = 1;

/**
 * Default placeholder ISO. We don't yet host a real personalizable installer
 * — when we do, this URL points at the canonical R2 (or GH Releases) object
 * and `version`/`sha256` get pinned to that artifact.
 */
const DEFAULT_BASE_ISO_URL =
  "https://flagshipserver.com/build/placeholder-base.iso";
const DEFAULT_BASE_ISO_VERSION = "0.0.0-placeholder";
const DEFAULT_BASE_ISO_SHA256 = "";

/**
 * Headers the edge sets on every request that should NOT be forwarded
 * upstream as-is. Stripping `host` so Fly sees the right virtual host;
 * stripping `cf-*` because the Fly app doesn't speak Cloudflare-isms.
 */
const STRIP_REQ_HEADERS = new Set([
  "host",
  "content-length",
  "transfer-encoding",
  "connection",
]);

const STRIP_RES_HEADERS = new Set([
  "content-length",
  "transfer-encoding",
  "connection",
]);

/**
 * Asset names that exist exclusively under apps/web/public/webapp/ on
 * disk. Any apex request for one of these paths in local dev is
 * almost certainly the webapp's SW or PWA-shell asset — fetched
 * before the host override hooks have a chance to fire (SW
 * registration in particular bypasses page.route).
 *
 * Production never sees these on the apex (the webapp lives on its
 * own origin) so the helper is a no-op there.
 */
const WEBAPP_SHELL_PATHS = new Set([
  "/service-worker.js",
  "/manifest.json",
  "/icon.svg",
  "/icon-maskable.svg",
  "/app.js",
  "/keystore.js",
  "/providers.js",
  "/qrScanner.js",
]);
const WEBAPP_SHELL_PREFIXES = ["/lib/", "/views/"];

function isWebappShellPath(pathname: string): boolean {
  if (WEBAPP_SHELL_PATHS.has(pathname)) return true;
  for (const p of WEBAPP_SHELL_PREFIXES) {
    if (pathname.startsWith(p)) return true;
  }
  return false;
}

/**
 * The Worker's entry. No exception leaves it: a throw anywhere below becomes a
 * JSON 500 that still carries the CORS and security headers, so a browser on
 * the webapp origin reads a server failure instead of a CORS-blocked "network
 * error" (docs/security/F2-2fa-enrolment-investigation.md). The log line names
 * the method, the first two path segments, the error class and the request id:
 * nothing about the caller, the account or the body.
 */
export async function route(
  request: Request,
  env: RouteEnv,
  ctx?: WaitUntilLike,
): Promise<Response> {
  try {
    return await routeUnguarded(request, env, ctx);
  } catch (err) {
    return internalErrorResponse(request, env, err);
  }
}

/** The request id an internal-error answer and its log line share: Cloudflare's ray id, else a fresh one. */
function requestIdOf(request: Request): string {
  const ray = request.headers.get("cf-ray");
  if (ray && /^[A-Za-z0-9-]{1,64}$/.test(ray)) return ray;
  return crypto.randomUUID();
}

/** `/api/users/…/3`: the first two path segments and how many follow, so no name or id is logged. */
export function coarsePath(pathname: string): string {
  const parts = pathname.split("/").filter(Boolean);
  const head = parts.slice(0, 2).map((p) => (/^[a-z][a-z0-9-]{0,31}$/.test(p) ? p : "…"));
  const rest = parts.length - head.length;
  return "/" + head.join("/") + (rest > 0 ? `/…/${rest}` : "");
}

function internalErrorResponse(request: Request, env: RouteEnv, err: unknown): Response {
  const requestId = requestIdOf(request);
  let url: URL;
  try {
    url = new URL(request.url);
  } catch {
    url = new URL(`https://${apexHost(env)}/`);
  }
  const kind = err instanceof Error ? err.name : typeof err;
  console.error(`internal-error ${request.method} ${coarsePath(url.pathname)} ${kind} ${requestId}`);
  const res = new Response(JSON.stringify({ error: "internal-error", code: "internal-error", requestId }), {
    status: 500,
    headers: { "content-type": "application/json", "cache-control": "no-store" },
  });
  try {
    return withSecurityHeaders(applyCors(request, url, res, env), url, env);
  } catch {
    return res;
  }
}

async function routeUnguarded(
  request: Request,
  env: RouteEnv,
  ctx?: WaitUntilLike,
): Promise<Response> {
  const requestUrl = new URL(request.url);

  // ---- fshp.app: the direct domain's bare apex only points at the site ----
  const directApex = directApexRedirect(requestUrl.hostname, env.DIRECT_APEX ?? DIRECT_APEX, apexHost(env));
  if (directApex) return directApex;

  // ---- fshp.tech mirror domain ----
  // The bare mirror apex is served exactly as the control apex, then
  // re-skinned to name the mirror; every other mirror host redirects.
  const mirror = matchMirror(requestUrl.hostname);
  if (mirror) {
    const servicesApex = env.SERVICES_APEX ?? "flagship.services";
    const redirect = mirrorRedirect(mirror, requestUrl, apexHost(env), servicesApex);
    if (redirect) return redirect;
    const apexUrl = new URL(requestUrl);
    apexUrl.hostname = apexHost(env);
    const res = await route(new Request(apexUrl, request), env, ctx);
    return applyMirror(res, mirror.apex, apexHost(env), servicesApex);
  }

  // Workerd (wrangler dev) replaces the Host header with the route's
  // configured zone, so `request.url` always reports the apex hostname
  // and the webapp host-rewrite below never fires. For the e2e harness
  // we accept an `x-flagship-effective-host` header (set by the
  // pod-sim fixture's per-page route) and reroute against it. The
  // header is never emitted by real browsers, and the production
  // Worker happily ignores it since the canonical Host already
  // matches the URL it would resolve to. So this is a no-op on prod.
  //
  // ServiceWorker registration fetches and cross-origin font requests
  // bypass the per-page route, so we add a second escape hatch: when
  // the request lands on a localhost dev origin AND the path is
  // unambiguously a webapp-shell asset (paths that exist only under
  // /webapp/ on disk), treat it as webapp. Production never serves
  // these paths from the apex — they're only fetched by the webapp
  // origin — so this is also a no-op there.
  let url = requestUrl;
  const override = request.headers.get("x-flagship-effective-host");
  if (override) {
    const lowered = override.split(":")[0]?.toLowerCase() ?? "";
    if (lowered === webappHost(env) ||
        lowered === remoteHost(env) ||
        lowered === wwwHost(env) ||
        lowered === recoveryHost(env) ||
        lowered === bootHost(env) ||
        lowered === apexHost(env)) {
      url = new URL(
        `https://${lowered}${requestUrl.pathname}${requestUrl.search}${requestUrl.hash}`,
      );
    }
  } else if (isWebappShellPath(requestUrl.pathname)) {
    // Path is unambiguously a webapp asset (these files exist only
    // under apps/web/public/webapp/ on disk). The marketing apex
    // never requests them in production, so rewriting unconditionally
    // is safe — and it's the only way to serve them correctly under
    // wrangler dev, where workerd reports the apex hostname even
    // when the request really came from the SW registration on the
    // webapp origin.
    url = new URL(
      `https://${webappHost(env)}${requestUrl.pathname}${requestUrl.search}${requestUrl.hash}`,
    );
  }

  // A proxy box's setup call that the private relay couldn't carry
  // (docs/outbound-proxy.md §OHTTP): counted, never refused.
  noteRelayFallback(request, env, ctx);

  // ---- CORS preflight ----
  // Cross-origin POSTs from the webapp (on webapp.flagshipserver.com) to
  // /api/* on the apex trigger a preflight. Answer it directly so the
  // actual request can proceed.
  if (request.method === "OPTIONS" && url.pathname.startsWith("/api/")) {
    const voici = voiciCorsHeaders(request, url, env as VoiciEnv);
    return voici ? new Response(null, { status: 204, headers: voici }) : corsPreflight(request, env);
  }

  const res = await routeImpl(request, env, url, ctx);
  return withSecurityHeaders(applyCors(request, url, res, env), requestUrl, env);
}

/** Internal — the actual routing logic. `route` wraps this with CORS. */
async function routeImpl(
  request: Request,
  env: RouteEnv,
  url: URL,
  ctx?: WaitUntilLike,
): Promise<Response> {
  if (isRetiredApiPath(url.pathname)) {
    return jsonResponse({ error: "not found" }, 404);
  }

  // ---- www.flagshipserver.com ----
  // Pure 308 to the bare apex, path + query preserved. Placed FIRST so
  // nothing else on this host is ever served. See the WWW_HOST comment
  // for why this is a redirect rather than a second serving origin.
  if (url.hostname === wwwHost(env)) {
    const target = `https://${apexHost(env)}${url.pathname}${url.search}`;
    return new Response(null, { status: 308, headers: { location: target } });
  }

  // ---- webapp.flagshipserver.com ----
  // The owner webapp lives at this dedicated origin. Files on disk are
  // under apps/web/public/webapp/, but on this host we serve them at
  // root — so /X is rewritten to ASSETS /webapp/X. Everything on this
  // host is either a webapp asset or the SPA fallback; the apex's
  // /api/* and /og + control-plane routes are NOT exposed here. The
  // webapp itself talks to the user's pod for /api/screens/* and to the
  // apex for anything .com-resident — never to webapp. directly.
  // No `/dock` special-case here: this host is brand new, so no bookmark
  // or link ever pointed at `webapp./dock`. The one URL people actually
  // held is `web./dock`, and that gets its own direct 308 above. Typing
  // `webapp./dock` just boots the ordinary webapp — which is the point:
  // the remote ceremony must not be reachable on the owner origin, or the
  // storage isolation the split exists for is gone.
  if (url.hostname === webappHost(env)) {
    return serveWebapp(request, url, env);
  }

  // ---- remote.flagshipserver.com ----
  // The browser-remote surface. Same shell assets, separate origin (see
  // REMOTE_HOST). The shell reads its own hostname to decide that `/`
  // means "start a remote session" rather than "open my account".
  if (url.hostname === remoteHost(env)) {
    return serveWebapp(request, url, env);
  }

  // ---- recovery.flagshipserver.com ----
  // Single-purpose sub-origin for the WebAuthn-PRF recovery flow. Every
  // response carries the strict CSP defined in RECOVERY_CSP plus a
  // X-Frame-Options: DENY belt-and-braces against legacy browsers that
  // ignore frame-ancestors. Disk path: apps/web/public/recovery/*.
  if (url.hostname === recoveryHost(env)) {
    return serveRecovery(request, url, env);
  }

  // ---- boot.flagshipserver.com ----
  // The box/phone-facing BOOT operations (`/api/boot/*`). Served here now
  // instead of by a separate worker; backed by `flagship-state`, with the
  // directory + owner push resolved in-process. The hostname + every path/
  // shape are byte-identical to the old standalone worker, so clients are
  // wire-transparent. A non-boot path on this host 404s (boot is a tiny,
  // single-purpose surface — never the marketing/webapp/proxy fallthrough).
  if (url.hostname === bootHost(env)) {
    const res = await tryBootHost(request, env as unknown as Parameters<typeof tryBootHost>[1]);
    return res ?? jsonResponse({ error: "not found" }, 404);
  }

  // ---- voi.ci ----
  // One namespace for people, link names and codes (docs/voici-namespace-spec.md), resolved by one function
  // (voiciRoutes.ts serveVoiciHost → resolveVoiciPath). Its APIs live on the apex (/api/voici/*), never here; the
  // site's own files and pages are under voi.ci/-/ (D11).
  if (isVoiciHost(url.hostname, env as VoiciEnv)) {
    return serveVoiciHost(request, url, env as VoiciEnv);
  }

  // Worker-resident probe: never forwarded upstream as-is. The Worker does
  // the timed fetch itself so /status/ shows what flagshipserver.com sees,
  // not what the user's browser sees.
  if (url.pathname === STATUS_PROBE_PATH) {
    return statusProbe(env);
  }

  // The private relay's gateway (docs/outbound-proxy.md §OHTTP). Decrypted
  // requests run through this same router, limited to the setup and
  // boot-unlock paths.
  {
    const res = await tryOhttp(request, url, env, { apex: apexHost(env), boot: BOOT_HOST }, (inner) =>
      route(markRelayed(inner), env, ctx),
    );
    if (res) return res;
  }

  // The repo adapter index. Served before the rate limiter and the .services
  // proxy: it takes no identity, and an unknown /api/adapters/* path must 404
  // here rather than reach an upstream.
  if (isAdapterIndexPath(url.pathname)) {
    return handleAdapterIndex(request, env, ctx);
  }

  // The maintainer-signed security notice (docs/security-notices.md). One
  // static document for everybody, so it takes nothing from the caller and is
  // answered before the rate limiter, which keys on the caller.
  if (isSecurityNoticesPath(url.pathname)) {
    return handleSecurityNotices(request, env, ctx);
  }

  // The signed runtime manifest (release plan G2) and its page: static, keyed to nobody, signed offline.
  if (isRuntimeManifestPath(url.pathname)) {
    return handleRuntimeManifest(request);
  }
  if (isRuntimePagePath(url.pathname)) {
    return redirectToRuntimePage(url);
  }

  // AI model menus: Flagship Inference's catalog and the capability table.
  // Public, cacheable, keyed to nobody; the admin view checks its secret.
  if (url.pathname === RATE_LIMIT_REPORT_PATH) {
    return handleRateLimitReport(request, env);
  }
  // How code protection enrolments end, hourly (x-admin-secret; totpOutcomeLog.ts, npm run totp-outcomes).
  if (url.pathname === TOTP_OUTCOMES_PATH) {
    return handleTotpOutcomeReport(request, env);
  }
  // Vulnerability reports, stored encrypted (x-admin-secret; securityReports.ts, npm run security-reports).
  if (url.pathname === SECURITY_REPORTS_ADMIN_PATH) {
    return handleSecurityReportRoute(request, env);
  }
  // Canary update receipts, the operator's view (x-admin-secret; updateReceipts.ts, npm run canary).
  if (url.pathname === CANARY_REPORT_PATH) {
    return handleCanaryReport(request, env);
  }
  // Which hosts boxes' AI calls may leave through the hub: the hub asks and reports
  // (x-usage-secret); the owner reads and blocks (x-admin-secret). docs/outbound-hosts.md.
  if (isOutboundHostsPath(url.pathname)) {
    return handleOutboundHosts(request, env);
  }
  // Owner-run prod reap of what the pre-GA scrub leaves (DNS + demo servers);
  // docs/runbooks/pre-ga-scrub.md. Admin secret; classifies, deletes one item.
  if (url.pathname.startsWith(REAP_PATH_PREFIX)) {
    return handleReapRoute(request, env, {
      // Through the DNS broker when configured: zone-health and the plan read; deletes of anything but a challenge
      // record are refused there (the zone token is off `.com`, 0.4 F6).
      makeDns: (e) =>
        brokerZoneOf(e) ??
        (e.CLOUDFLARE_DNS_API_TOKEN && e.CLOUDFLARE_SERVICES_ZONE_ID
          ? new CloudflareDnsClient({ apiToken: e.CLOUDFLARE_DNS_API_TOKEN, zoneId: e.CLOUDFLARE_SERVICES_ZONE_ID })
          : undefined),
      makeCloud: (e) => (e.UPCLOUD_TOKEN ? createUpCloudClient({ token: e.UPCLOUD_TOKEN }) : undefined),
    });
  }
  if (isInferenceModelPath(url.pathname)) {
    return handleInferenceModelRoutes(request, env);
  }

  // Peer backup between accounts: every call but the root read is signed by
  // the box's STK; filler is capped per server per day in the handler.
  if (isPeerBackupNetPath(url.pathname)) {
    return handlePeerBackupNetRoute(request, env);
  }

  if (url.pathname === STATUS_RELAY_PATH) {
    return statusRelay(url, env);
  }

  if (url.pathname === BUILD_ISO_INFO_PATH) {
    return buildIsoInfo(env);
  }

  if (url.pathname === HEALTH_PATH) {
    return jsonHealth();
  }

  if (url.pathname === RELEASES_PATH && request.method === "GET") {
    return handleReleases(url, {
      fetch: (input, init) => fetch(input, init),
      ...(env.ADAPTERS_GITHUB_TOKEN ? { token: env.ADAPTERS_GITHUB_TOKEN } : {}),
      ...(typeof caches !== "undefined" ? { cache: caches.default } : {}),
    });
  }

  if (url.pathname === SERVICES_ENDPOINTS_PATH) {
    return jsonServicesEndpoints(env, await endpointRelays(env.DB, Date.now()));
  }

  // The relay mesh: a relay's proof-of-key blessing renewal (its only call to .com) and the owner's relay admin.
  if (url.pathname === RELAY_BLESSING_PATH) {
    return handleRelayBlessing(request, env, ctx ? { waitUntil: (p) => ctx.waitUntil(p) } : {});
  }
  if (url.pathname === RELAY_ADMIN_PATH) {
    return handleRelayAdmin(request, env);
  }

  // Universal Links — Apple insists on Content-Type: application/json for
  // /.well-known/apple-app-site-association even though the file has no
  // extension. Cloudflare's assets binding serves it as
  // application/octet-stream by default; we fetch it ourselves and rewrite
  // the response headers so iOS accepts the bind on first install.
  if (url.pathname === "/.well-known/apple-app-site-association") {
    return serveAasa(env);
  }

  if (url.pathname.startsWith(BUILD_ISO_STREAM_PREFIX)) {
    return streamIsoFromR2(url.pathname.slice(BUILD_ISO_STREAM_PREFIX.length), env);
  }

  if (url.pathname === PERSONALIZE_ISO_PATH) {
    return personalizeIsoRoute(request, env);
  }

  // v1 mint endpoint — kept as a 410 for graceful failure of any old
  // client that still tries to POST here. v2 is WebSocket-only.
  if (url.pathname === BUILD_RELAY_SESSIONS_PATH) {
    return jsonResponse(
      { error: "v1 relay retired; use ws://<host>/qr-pipe/<sid> directly" },
      410,
    );
  }

  // v2 QR-relay WS upgrade. /qr-pipe/<sid>?role=browser|phone forwards
  // the upgrade to the DO addressed by the CLIENT-DERIVED sid. The DO
  // is looked up by name (idFromName), so any string the client picks
  // (a base64url random ~22 chars) resolves to a stable DO.
  if (url.pathname.startsWith(QR_PIPE_WS_PREFIX)) {
    return forwardQrPipeUpgrade(request, env, url);
  }

  // Phone↔desktop-builder live session WS upgrade.
  // /builder-pipe/<sid>?role=builder|phone → the DO addressed by idFromName(sid).
  if (url.pathname.startsWith(BUILDER_PIPE_WS_PREFIX)) {
    return forwardBuilderPipeUpgrade(request, env, url);
  }

  // P3.6 — /og?title=...&subtitle=...
  // Returns an SVG poster with the title baked in. SVG is acceptable
  // for Twitter / Discord previews; some OG validators want PNG —
  // when that becomes a concern we'll rasterize via the existing
  // build pipeline rather than pulling a runtime renderer into the
  // Worker.
  if (url.pathname === "/og") {
    return ogImage(url);
  }

  // P3.7 — `/me` and `/me/*` redirect to the webapp on its dedicated
  // origin. 308 keeps method semantics for any future POSTs from
  // bookmarks. Query and hash are preserved by the browser.
  if (url.pathname === "/me" || url.pathname.startsWith("/me/")) {
    return new Response(null, {
      status: 308,
      headers: { location: `${WEBAPP_ORIGIN}/${url.search}` },
    });
  }

  // `/recovery/*` paths on the apex 308-redirect to the dedicated
  // sub-origin. The recovery page must only ever be served from
  // `recovery.flagshipserver.com` — that's the whole point of putting
  // the WebAuthn passkey behind a different rpId. Without this redirect
  // the asset binding would happily serve the same HTML at
  // flagshipserver.com/recovery/, and a user who landed there could
  // create a passkey scoped to the apex rpId — defeating the isolation.
  if (url.pathname === "/recovery" || url.pathname.startsWith("/recovery/")) {
    const tail = url.pathname.slice("/recovery".length); // "" or "/X"
    const target = `https://${recoveryHost(env)}${tail || "/"}${url.search}`;
    return new Response(null, {
      status: 308,
      headers: { location: target },
    });
  }

  // Legacy `/webapp/*` paths on the apex 308-redirect to the new origin.
  // Path tail and query string are preserved so deep links survive the
  // move (`/webapp/foo?x=1` → `https://webapp.flagshipserver.com/foo?x=1`).
  // PWA installs made on the apex are now broken — that's accepted,
  // since the migration ran before any meaningful install base existed.
  if (url.pathname === "/webapp" || url.pathname.startsWith("/webapp/")) {
    const tail = url.pathname.slice("/webapp".length); // "" or "/X"
    const target = `${WEBAPP_ORIGIN}${tail || "/"}${url.search}`;
    return new Response(null, {
      status: 308,
      headers: { location: target },
    });
  }

  // App links (`APP_LINK_PATHS`: add a device, share or take over a server,
  // remote sign-in, Studio pairing, app sign-in, app invites and their replies; `/app/<route>`
  // for any other screen in the app, e.g. from a notification). With the app
  // installed the OS opens them in it (AASA + Android App Links) and the
  // request never gets here. Otherwise the browser gets the open-in-app page
  // AT THE SAME URL: store buttons first, the webapp as an opt-in link. Never
  // a redirect into the webapp origin: on Android an installed webapp claims
  // every navigation into its origin, so the redirect opened it unasked.
  // Before the coming-soon gate, so a real recipient always gets the page.
  // In the visitor's language (serveLocalisedPage).
  if (APP_LINK_PATHS.has(url.pathname) || url.pathname.startsWith("/app/")) {
    return serveLocalisedPage(request, env, url, "/open/index.html");
  }

  // The standalone "how to assemble your server" explainer was folded into
  // /docs (the #certificate / #recommended-linux / #booting-process anchors
  // live there now). Both `/how-to` and `/how-to.html` 302 to /docs. We
  // deliberately do NOT append a fragment to the Location: the browser
  // preserves the request's own `#fragment`, so an old deep link like
  // `/how-to#recommended-linux` lands at `/docs#recommended-linux`.
  if (url.pathname === "/how-to" || url.pathname === "/how-to.html") {
    return new Response(null, { status: 302, headers: { location: "/docs" } });
  }

  // The homepage-mediated recipe relay and its /ready landing are retired.
  // Keep old bookmarks useful while making the memorable no-slash URL the
  // canonical place to install and pair Flagship Studio.
  if (url.pathname === "/ready" || url.pathname === "/ready/" ||
      url.pathname === "/build" || url.pathname === "/build/") {
    return new Response(null, { status: 308, headers: { location: "/studio" } });
  }
  if (url.pathname === "/studio/") {
    return new Response(null, { status: 308, headers: { location: "/studio" } });
  }
  if (url.pathname === "/studio") {
    return serveLocalisedPage(request, env, url, "/studio/index.html");
  }

  // Pre-launch stealth gate: the public marketing surface is replaced by
  // a "coming soon" page so operational detail (build flow, dev tools,
  // status, docs, etc.) isn't exposed before the mobile apps ship.
  //
  // `/wip_` (and the friendlier alias `/alpha`) plus their `/*` subpaths
  // strip the prefix, serve the real asset, and drop a `flagship_preview`
  // cookie so internal links (which point at un-prefixed paths like
  // /faq.html) continue to resolve to the real pages on subsequent
  // navigations. /api/*, /og, /me/*, /webapp/*, /recovery/*,
  // /build/iso/*, and /.well-known/* are handled above and never hit
  // this gate — the apps keep working unchanged.
  const previewPrefix = matchedPreviewPrefix(url.pathname);
  if (previewPrefix) {
    return serveWipPreview(request, url, env, previewPrefix);
  }

  // Rate-limit the control-plane endpoints (rateLimit.ts). Runs BEFORE
  // dispatch but AFTER body buffering so we can pull the IRK pubkey
  // out of signed requests for the per-IRK axis. When the limit trips
  // we 429 immediately — never reach the D1 handler or the upstream.
  //
  // The body is buffered once here and re-attached to a fresh Request
  // so downstream readers (tryControlPlane, proxyToServices) see the
  // same payload. This duplicates the body parse but each endpoint's
  // payload is small JSON, so the cost is negligible compared to
  // protecting D1 from a tight-loop attacker.
  const rlEndpoint = endpointFor(request.method, url.pathname);
  let buffered = request;
  if (rlEndpoint) {
    let bodyText: string | undefined;
    if (request.method !== "GET" && request.method !== "HEAD") {
      bodyText = await request.text();
      buffered = new Request(request.url, {
        method: request.method,
        headers: request.headers,
        body: bodyText && bodyText.length > 0 ? bodyText : undefined,
      });
    }
    let parsed: unknown;
    if (bodyText) {
      try {
        parsed = JSON.parse(bodyText);
      } catch {
        parsed = undefined;
      }
    }
    const irkPub = extractIrkPub(rlEndpoint, parsed);
    const usernameHash = extractUsernameHash(url.pathname);
    const subject = bindingSubject(rlEndpoint, url.pathname);
    const rl = await checkRateLimit(env, {
      endpoint: rlEndpoint,
      ip: clientKey(request, rlEndpoint, url.pathname, irkPub, parsed),
      ...(irkPub ? { irkPub } : {}),
      ...(usernameHash ? { usernameHash } : {}),
      ...(subject ? { subject } : {}),
    }, ctx);
    if (rl.limited) return rateLimitedResponse(rl);
  }

  // voi.ci Messages attestations, reports and the owner's abuse tools (voiciAbuseRoutes.ts; metered above).
  if (isVoiciAbusePath(url.pathname)) return handleVoiciAbuseRoute(buffered, env, ctx);

  // Abuse reports of links and apps, notices and suspensions (abuseCases.ts, docs/abuse-handling.md; metered above).
  if (isAbusePath(url.pathname)) {
    return handleAbuseRoute(buffered, env, { forward: buildOptionalPushForwarder(env), ...(ctx ? { waitUntil: (p) => ctx.waitUntil(p) } : {}) });
  }
  // A suspended account's names stay held and its servers down: no name release, transfer or new server.
  const suspended = await suspensionGuard(buffered, env.DB);
  if (suspended) return suspended;

  // voi.ci pages and Messages (voiciRoutes.ts): their own budgets, 404 until VOICI_ENABLED is "on".
  if (isVoiciApiPath(url.pathname)) {
    return handleVoiciApi(buffered, env as VoiciEnv, ctx);
  }

  // The website's vulnerability report form (securityReports.ts): metered above, encrypted before it is stored.
  if (isSecurityReportPath(url.pathname)) {
    return handleSecurityReportRoute(buffered, env, ctx ? { waitUntil: (p) => ctx.waitUntil(p) } : {});
  }

  // A box's content-free update receipt (updateReceipts.ts): metered above, stored as counts only.
  if (url.pathname === UPDATE_RECEIPT_PATH) {
    return handleUpdateReceipt(buffered, env);
  }

  // .com control-plane routes (D1-backed). When DB binding is present,
  // these are served locally; otherwise fall through to the upstream proxy
  // (e.g. for the dev wrangler-without-d1 case).
  if (url.pathname.startsWith(PROXY_PREFIX) && env.DB) {
    const cp = await tryControlPlane(buffered, env, ctx ? { waitUntil: (p) => ctx.waitUntil(p) } : {});
    if (cp) {
      // A committed revocation is signed and pushed to the relays now, not at the feed's next beat.
      if (cp.status < 300 && mayCommitRevocation(request.method, url.pathname)) {
        const kick = pokeServingFeed(env, { type: "flush" });
        if (ctx) ctx.waitUntil(kick);
        else await kick;
        // A removed device or revoked grant may end an admin phone's bare-name route (phoneRoute.ts).
        const phoneAccount = phoneEligibilityAccount(request.method, url.pathname);
        if (phoneAccount) {
          const poke = pokeServingFeed(env, { type: "phone-eligibility", username: phoneAccount });
          if (ctx) ctx.waitUntil(poke);
          else await poke;
        }
      }
      // An account-not-found answer costs the caller what an account/resolve
      // lookup does (docs/account-gone.md).
      if (isAccountGoneResponse(cp)) {
        const rl = await chargeAccountGone(env, { ip: clientIp(request), name: accountNameInApiPath(url.pathname) }, ctx);
        if (rl.limited) return rateLimitedResponse(rl);
      }
      return cp;
    }
  }

  if (url.pathname.startsWith(PROXY_PREFIX)) {
    return proxyToServices(buffered, env, url);
  }

  // /download/<os> → the Flagship Studio installer for that OS. The
  // Public Studio surfaces link here so the storage URL never shows in the UI; we
  // 302 to wherever the binary lives. Placed BEFORE the coming-soon gate
  // so the download link works regardless of the preview cookie / launch
  // state. Unset or unknown OS → the /docs#burn "get the Builder"
  // explainer (coming soon) rather than a dead 404.
  if (url.pathname === "/download" || url.pathname.startsWith("/download/")) {
    const os = url.pathname.slice("/download/".length).replace(/\/+$/, "");
    const target = (Object.hasOwn(INSTALLER_DOWNLOADS, os) && INSTALLER_DOWNLOADS[os]) || "/docs#burn";
    return new Response(null, { status: 302, headers: { location: target } });
  }

  // Pre-launch stealth gate. By this point every explicit Worker handler
  // (api, build/iso, og, me/webapp/recovery redirects, .well-known/aasa)
  // has already returned — so the only requests reaching here are
  // static-asset fallbacks (marketing HTML, /docs, /blog, /status,
  // CSS/JS/fonts). Show coming-soon to those unless the request
  // carries the preview cookie set by /wip_.
  //
  // SITE_PUBLIC=1 lifts the gate entirely for the public open-beta launch;
  // an env kill-switch (not a code deletion) so the stealth gate can be
  // re-armed by unsetting the var without a code change.
  const sitePublic = env.SITE_PUBLIC === "1" || env.SITE_PUBLIC === "true";
  if (!sitePublic && !hasPreviewCookie(request) && !isComingSoonExempt(url.pathname)) {
    return serveComingSoon(env);
  }

  // First visit to the marketing root: send a browser that prefers a live translation to it once
  // (apps/com/src/localeRedirect.ts). The fs-lang cookie, set by the footer switcher, always wins.
  if (url.pathname === "/" && request.method === "GET" && GA_WEB_LOCALES.length > 0) {
    const pick = pickWebLocale(request.headers.get("accept-language"), request.headers.get("cookie"));
    const res = pick
      ? new Response(null, { status: 302, headers: { location: `/${pick.webPath}/${url.search}` } })
      : notFoundForMissingAsset(url.pathname, await env.ASSETS.fetch(request));
    const out = new Response(res.body, res);
    out.headers.append("vary", "Accept-Language, Cookie");
    return out;
  }

  // Static asset path — let the assets binding handle it.
  return notFoundForMissingAsset(url.pathname, await env.ASSETS.fetch(request));
}

/**
 * A page the Worker serves at a fixed URL (the open-in-app page, /studio), in the visitor's
 * language: the copy scripts/i18n-web.mjs built under /<lang>/ when the browser or the fs-lang
 * cookie picks a live language (localeRedirect.ts), the English file otherwise. Same URL either way.
 */
async function serveLocalisedPage(request: Request, env: RouteEnv, url: URL, path: string): Promise<Response> {
  const file = localisedAssetPath(path, request.headers.get("accept-language"), request.headers.get("cookie"));
  const res = await env.ASSETS.fetch(new Request(new URL(file, url), {
    method: request.method,
    headers: request.headers,
  }));
  const out = new Response(res.body, res);
  out.headers.append("vary", "Accept-Language, Cookie");
  return out;
}

/**
 * Deploy-flash guard: the assets binding runs `not_found_handling =
 * "single-page-application"`, so a MISSING file falls back to index.html
 * (200 + text/html). For a stylesheet/script that's the wrong answer —
 * the browser tries to parse the HTML as CSS/JS, flashing the page
 * unstyled mid-deploy. A `.css`/`.js` miss must read as a real 404 so the
 * browser treats it as a failed asset, not a document. Applies on every
 * host that serves assets (apex, webapp, remote, recovery, previews).
 */
function notFoundForMissingAsset(pathname: string, assetResponse: Response): Response {
  if (/\.(?:css|js|mjs)$/.test(pathname)) {
    const contentType = assetResponse.headers.get("content-type") ?? "";
    if (assetResponse.ok && contentType.includes("text/html")) {
      return new Response("Not found", {
        status: 404,
        headers: { "content-type": "text/plain; charset=utf-8", "cache-control": "no-store" },
      });
    }
  }
  return assetResponse;
}

interface ProbeResult {
  reachable: boolean;
  statusCode: number | null;
  latencyMs: number;
  upstream: string;
  checkedAt: string;
  error?: string;
  health?: unknown;
  /** Is the private relay carrying proxy servers' setup calls? (docs/outbound-proxy.md) */
  privateRelay?: import("@flagship/control-plane").PrivateRelayStatus;
}

/**
 * Serve the apple-app-site-association file for Universal Link binding.
 *
 * The file lives on disk at apps/web/public/.well-known/apple-app-site-association
 * with no extension (Apple is finicky about that). Cloudflare's assets
 * binding serves it but defaults to application/octet-stream because
 * there's no extension to dispatch on. iOS rejects anything that isn't
 * application/json on first install — so we fetch from the binding and
 * rewrite the response headers ourselves.
 */
async function serveAasa(env: RouteEnv): Promise<Response> {
  const upstream = await env.ASSETS.fetch(
    new Request("https://flagshipserver.com/.well-known/apple-app-site-association"),
  );
  if (!upstream.ok) {
    return new Response(upstream.body, {
      status: upstream.status,
      headers: { "content-type": "application/json" },
    });
  }
  const body = await upstream.text();
  return new Response(body, {
    status: 200,
    headers: {
      "content-type": "application/json",
      // AASA is allowed to be cached aggressively by clients;
      // Apple's CDN poll uses a 24h interval. 5 minutes is a sensible
      // operator-side cap so we can re-roll quickly during setup.
      "cache-control": "public, max-age=300",
    },
  });
}

/**
 * /api/_status/relay — daily /qr-pipe upgrade counts.
 *
 * Returns up to ?days=N (default 14, max 90) most-recent buckets from
 * the `qr_pipe_metrics` table. Each row carries `upgrades` (requests
 * that materialised a DO) and `rateLimited` (requests turned away at
 * the IP gate before reaching the DO). The /status/ page renders this
 * so a duration-runaway is visible before it trips the ceiling.
 *
 * Returns an empty array when DB isn't bound — the endpoint is
 * deliberately tolerant of dev/test environments.
 */
async function statusRelay(url: URL, env: RouteEnv): Promise<Response> {
  const requested = Number(url.searchParams.get("days") ?? "14");
  const days = Number.isFinite(requested) ? requested : 14;
  const records = await readRelayMetrics(env.DB, days);
  return jsonResponse(
    {
      buckets: records.map((r) => ({
        day: r.bucketDay,
        upgrades: r.upgradeCount,
        rateLimited: r.rateLimitedCount,
        updatedAt: r.updatedAt,
      })),
      now: new Date().toISOString(),
    },
    200,
  );
}

async function statusProbe(env: RouteEnv): Promise<Response> {
  let base: URL;
  try {
    base = new URL(env.SERVICES_BASE_URL);
  } catch {
    return jsonResponse(
      { error: "SERVICES_BASE_URL is not configured" },
      500,
    );
  }

  const target = new URL("/api/health", base).toString();
  const startedAt = Date.now();
  let result: ProbeResult;
  try {
    // 5s ceiling — anything slower than that is functionally down for a
    // status page.
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), 5_000);
    const resp = await fetch(target, { signal: ctrl.signal, redirect: "manual" });
    clearTimeout(timer);
    const latencyMs = Date.now() - startedAt;
    let body: unknown = undefined;
    try {
      body = await resp.json();
    } catch {
      // ignore parse errors — non-JSON response still counts as reachable
    }
    result = {
      reachable: resp.ok,
      statusCode: resp.status,
      latencyMs,
      upstream: target,
      checkedAt: new Date().toISOString(),
      health: body,
    };
  } catch (e) {
    result = {
      reachable: false,
      statusCode: null,
      latencyMs: Date.now() - startedAt,
      upstream: target,
      checkedAt: new Date().toISOString(),
      error: String((e as Error).message ?? e),
    };
  }
  const relay = await privateRelayForStatus(env);
  if (relay) result.privateRelay = relay;
  return jsonResponse(result, 200);
}

async function streamIsoFromR2(filename: string, env: RouteEnv): Promise<Response> {
  if (!/^[a-zA-Z0-9._-]+$/.test(filename)) {
    return jsonResponse({ error: "invalid iso filename" }, 400);
  }
  if (!env.ISO_BUCKET) {
    return jsonResponse({ error: "ISO_BUCKET not bound" }, 500);
  }
  const obj = await env.ISO_BUCKET.get(filename);
  if (!obj || !obj.body) {
    return jsonResponse({ error: "iso not found" }, 404);
  }
  const headers = new Headers({
    "content-type": "application/octet-stream",
    "content-length": String(obj.size),
    // The CF edge cache hangs on to `immutable` even after R2
    // delete+reupload (the cache-control directive says "never
    // revalidate"). Drop `immutable` and shorten max-age to 60s so
    // each new R2 PUT propagates within a minute. Switch back to a
    // long immutable lifetime once ISO filenames carry a build hash.
    "cache-control": "public, max-age=60, must-revalidate",
    "content-disposition": `attachment; filename="${filename}"`,
  });
  if (obj.httpEtag) headers.set("etag", obj.httpEtag);
  if (obj.writeHttpMetadata) obj.writeHttpMetadata(headers);
  return new Response(obj.body, { status: 200, headers });
}

/**
 * POST /api/personalize-iso (#12, dumb-flash default). Body = the signed recipe
 * envelope the /ready/ page holds. We stream the pre-built Alpine base ISO from
 * R2 with the recipe appended as a trailer (control-plane buildPersonalizedIso →
 * iso-personalizer streamPersonalize). The builder then just flashes the result;
 * the box reads the trailer back via the ISO9660-volume-size find.
 */
async function personalizeIsoRoute(request: Request, env: RouteEnv): Promise<Response> {
  if (request.method !== "POST") {
    return jsonResponse({ error: "POST a signed recipe envelope" }, 405);
  }
  if (!env.ISO_BUCKET) {
    return jsonResponse({ error: "ISO_BUCKET not bound" }, 500);
  }
  const key = env.ALPINE_BASE_ISO_KEY || "flagship-alpine-base.iso";
  const base = await env.ISO_BUCKET.get(key);
  if (!base || !base.body) {
    // The reproducible base ISO hasn't been built+uploaded yet (ops/CI step).
    return jsonResponse({ error: `base ISO "${key}" not provisioned` }, 503);
  }
  // Accept the recipe as a raw JSON body (fetch) OR a `recipe` form field — the
  // latter lets /ready/ use a plain form POST so the browser streams the ~250 MB
  // ISO straight to disk (no multi-hundred-MB in-memory blob).
  let recipeText: string;
  const ct = request.headers.get("content-type") || "";
  if (ct.includes("application/x-www-form-urlencoded")) {
    recipeText = new URLSearchParams(await request.text()).get("recipe") || "";
  } else {
    recipeText = await request.text();
  }
  const { buildPersonalizedIso } = await import("@flagship/control-plane");
  const res = buildPersonalizedIso(recipeText, { size: base.size });
  if (!res.ok) {
    return jsonResponse({ error: res.error }, res.status);
  }
  const headers = new Headers({
    "content-type": "application/octet-stream",
    "content-length": String(res.totalBytes),
    "content-disposition": `attachment; filename="${res.filename}"`,
    // Per-user, single-use; never cache.
    "cache-control": "no-store",
  });
  // Stream base-ISO bytes + the ~1 KB trailer RUNTIME-NATIVELY. Piping the R2
  // body through a FixedLengthStream lets the Cloudflare runtime move the
  // ~240 MB without a per-chunk JS `pull` loop. The previous hand-rolled
  // ReadableStream ran every chunk through Worker JS on the request's
  // execution budget, so the runtime terminated it mid-download — truncating
  // the ISO at a throughput-dependent point (37%/77% in the wild). base.size +
  // trailer === totalBytes, so the FixedLengthStream closes exactly.
  const out = new FixedLengthStream(res.totalBytes);
  void (async () => {
    try {
      await base.body!.pipeTo(out.writable, { preventClose: true });
      const w = out.writable.getWriter();
      await w.write(res.trailerBytes);
      await w.close();
    } catch {
      try {
        await out.writable.abort();
      } catch {
        /* writable already errored (client aborted / upstream cut) */
      }
    }
  })();
  return new Response(out.readable, { status: 200, headers });
}

/**
 * v2 QR relay: forward a /qr-pipe/<sid>?role=… upgrade to the DO
 * addressed by `idFromName(sid)`. Any well-formed sid works; the
 * Cloudflare runtime hashes the name into a stable DO id, so the
 * same sid from two different clients always lands on the same DO.
 *
 * Validation is intentionally minimal: we enforce a length range and
 * a URL-safe alphabet, but we don't restrict the value beyond that —
 * the DO itself arbitrates "already taken" and "already consumed".
 */
async function forwardQrPipeUpgrade(
  request: Request,
  env: RouteEnv,
  url: URL,
): Promise<Response> {
  if (!env.BUILD_RELAY) {
    return jsonResponse({ error: "qr-pipe not configured" }, 503);
  }
  if (request.headers.get("upgrade")?.toLowerCase() !== "websocket") {
    return jsonResponse({ error: "websocket upgrade required" }, 426);
  }
  const sid = url.pathname.slice(QR_PIPE_WS_PREFIX.length).split("/")[0] ?? "";
  if (!/^[A-Za-z0-9_-]{16,64}$/.test(sid)) {
    return jsonResponse({ error: "sid must be 16-64 base64url chars" }, 400);
  }
  // P2 — bound DO spawns per client IP. Each accepted upgrade
  // materialises a Durable Object; without this gate any unauth'd
  // source can fan out enough DOs to refill the free-tier duration
  // bucket before throttling notices.
  const rl = await checkPipeUpgrade(env, "qr-pipe-upgrade", clientIp(request));
  if (rl.limited) {
    // P3 — count it so /status/ can flag a runaway before the next
    // billing email. recordRateLimited is awaited so the row commits;
    // the D1 hit is ~ms and a 429 response is already an error path.
    await recordRateLimited(env.DB);
    return rateLimitedResponse(rl);
  }
  // P3 — count successful spawns. This is the canary for free-tier
  // duration runaway: /status/ surfaces the daily totals so we see a
  // climb before it trips the ceiling.
  await recordUpgrade(env.DB);
  const id = env.BUILD_RELAY.idFromName(sid);
  const stub = env.BUILD_RELAY.get(id);
  return stub.fetch(request);
}

/**
 * Phone↔desktop-builder live session: forward a /builder-pipe/<sid>?role=…
 * upgrade to the BuilderRelaySession DO addressed by idFromName(sid). Same
 * shape as the QR-relay forwarder (length-bounded URL-safe sid, per-IP
 * upgrade gate, spawn metric); the DO arbitrates roles + presence.
 */
async function forwardBuilderPipeUpgrade(
  request: Request,
  env: RouteEnv,
  url: URL,
): Promise<Response> {
  if (!env.BUILDER_RELAY) {
    return jsonResponse({ error: "builder-pipe not configured" }, 503);
  }
  if (request.headers.get("upgrade")?.toLowerCase() !== "websocket") {
    return jsonResponse({ error: "websocket upgrade required" }, 426);
  }
  const sid = url.pathname.slice(BUILDER_PIPE_WS_PREFIX.length).split("/")[0] ?? "";
  if (!/^[A-Za-z0-9_-]{16,64}$/.test(sid)) {
    return jsonResponse({ error: "sid must be 16-64 base64url chars" }, 400);
  }
  // An outdated Studio is answered here, before the budget and the session object (builderRelay.ts).
  if (studioOutdated(url, (env as { STUDIO_PIPE_MIN?: unknown }).STUDIO_PIPE_MIN)) return refuseOutdatedStudio();
  const rl = await checkPipeUpgrade(env, "builder-pipe-upgrade", clientIp(request));
  if (rl.limited) {
    await recordRateLimited(env.DB);
    return rateLimitedResponse(rl);
  }
  await recordUpgrade(env.DB);
  const id = env.BUILDER_RELAY.idFromName(sid);
  const stub = env.BUILDER_RELAY.get(id);
  return stub.fetch(request);
}

async function buildIsoInfo(env: RouteEnv): Promise<Response> {
  const url = env.BASE_ISO_URL ?? DEFAULT_BASE_ISO_URL;
  const version = env.BASE_ISO_VERSION ?? DEFAULT_BASE_ISO_VERSION;
  const sha256 = env.BASE_ISO_SHA256 ?? DEFAULT_BASE_ISO_SHA256;
  return jsonResponse(
    {
      url,
      version,
      sha256,
      placeholder: version === DEFAULT_BASE_ISO_VERSION,
    },
    200,
  );
}

/**
 * P3.6 — generate an OG-poster SVG with the provided title (and
 * optional subtitle). Worker-rendered so we don't need to pre-build
 * one image per page. Cached at the edge for 1h since the title-set
 * is small + slow-changing.
 *
 * Inputs:
 *   ?title=<text>     required, ≤120 chars
 *   ?subtitle=<text>  optional, ≤200 chars
 *
 * Returns image/svg+xml.
 */
function ogImage(url: URL): Response {
  const title = (url.searchParams.get("title") ?? "Flagship").slice(0, 120);
  const subtitle = (url.searchParams.get("subtitle")
    ?? "Your stuff, on hardware you own.").slice(0, 200);
  const titleLines = wordWrap(title, 18).slice(0, 3);
  const titleSvg = titleLines.map((line, i) => {
    return `<text x="80" y="${300 + i * 96}" fill="#14130E" font-family="Georgia, 'Times New Roman', serif" font-style="italic" font-weight="400" font-size="104" letter-spacing="-3">${escapeXml(line)}</text>`;
  }).join("");
  const subtitleY = 300 + titleLines.length * 96 + 36;
  const svg = `<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" width="1200" height="630" viewBox="0 0 1200 630" role="img">
  <defs>
    <radialGradient id="bg" cx="0.85" cy="0.15" r="1.2">
      <stop offset="0%" stop-color="#EFE9D6"/>
      <stop offset="55%" stop-color="#F4F1E8"/>
      <stop offset="100%" stop-color="#EDE9DC"/>
    </radialGradient>
  </defs>
  <rect width="1200" height="630" fill="url(#bg)"/>
  <!-- Hairline frame -->
  <rect x="32" y="32" width="1136" height="566" fill="none" stroke="#DAD5C5" stroke-width="1"/>
  <!-- Brand mark, top-left: rounded square + disc -->
  <g transform="translate(80,80)">
    <rect x="0" y="2" width="54" height="54" rx="13" fill="#14B8A6"/>
    <circle cx="27" cy="29" r="19" fill="#FFFFFF"/>
    <text x="70" y="24" fill="#14130E" font-family="ui-sans-serif, system-ui, sans-serif" font-weight="600" font-size="22" letter-spacing="-0.3">Flagship</text>
    <text x="70" y="44" fill="#6C685D" font-family="ui-monospace, monospace" font-size="13" letter-spacing="0.18em">A PERSONAL CLOUD</text>
  </g>
  ${titleSvg}
  <text x="80" y="${subtitleY}" fill="#5A5B5E" font-family="ui-sans-serif, -apple-system, system-ui, sans-serif" font-weight="500" font-size="28" letter-spacing="-0.3">${escapeXml(subtitle)}</text>
  <!-- Bottom rule -->
  <line x1="80" y1="540" x2="1120" y2="540" stroke="#DAD5C5" stroke-width="1"/>
  <text x="80" y="572" fill="#6C685D" font-family="ui-monospace, monospace" font-size="16" letter-spacing="0.12em">FLAGSHIPSERVER.COM</text>
  <text x="1120" y="572" fill="#6C685D" font-family="ui-monospace, monospace" font-size="16" letter-spacing="0.12em" text-anchor="end">YOU HOLD THE KEYS</text>
</svg>`;
  return new Response(svg, {
    status: 200,
    headers: {
      "content-type": "image/svg+xml; charset=utf-8",
      "cache-control": "public, max-age=3600",
    },
  });
}

function wordWrap(text: string, maxChars: number): string[] {
  const words = text.split(/\s+/).filter((w) => w.length > 0);
  if (words.length === 0) return [text];
  const lines: string[] = [];
  let current = "";
  for (const w of words) {
    const candidate = current ? `${current} ${w}` : w;
    if (candidate.length > maxChars && current) {
      lines.push(current);
      current = w;
    } else {
      current = candidate;
    }
  }
  if (current) lines.push(current);
  return lines;
}

function escapeXml(s: string): string {
  return s
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&apos;");
}

function jsonResponse(body: unknown, status: number): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "content-type": "application/json",
      "cache-control": "no-store",
    },
  });
}

/**
 * Worker-served health endpoint. Returns directly without proxying to
 * .services so the answer doesn't depend on the Fly app being up — the
 * Worker is the canonical "is the control plane alive?" answer.
 */
function jsonHealth(): Response {
  return jsonResponse(
    {
      ok: true,
      service: "flagshipserver.com",
      surface: "com",
      now: new Date().toISOString(),
    },
    200,
  );
}

/**
 * Service-discovery payload daemons fetch on startup so they can dial
 * the tunnel hub without any hardcoded host. Also surfaces the SNI
 * passthrough IPs (informational; daemons don't dial these directly,
 * but tooling and the status page benefit).
 *
 * `siblings` is reserved for future inter-`.services` peer routing
 * (see future_inter_services_peering.md). Today we always emit `[]`;
 * daemons must ignore unknown fields, and a future Worker deploy can
 * populate the array without any daemon-side change.
 */
function jsonServicesEndpoints(env: RouteEnv, relays: Array<{ relayId: string; tunnelHost: string; ipv4: string[]; ipv6: string[] }>): Response {
  // With the mesh on, the default hub is the load-balanced name every full relay answers (relay-mesh.md §2);
  // TUNNEL_HUB_URL, when set, still wins (rollout step 4 sets it to the same name).
  const meshHub = `wss://tunnel.${(env.SERVICES_APEX ?? "flagship.services").toLowerCase()}:8443/tunnel`;
  const body = {
    version: SERVICES_ENDPOINTS_VERSION,
    tunnelHub: env.TUNNEL_HUB_URL ?? (relayMeshOn(env) ? meshHub : DEFAULT_TUNNEL_HUB_URL),
    passthroughIPv4: env.SERVICES_PASSTHROUGH_IPV4 ?? null,
    passthroughIPv6: env.SERVICES_PASSTHROUGH_IPV6 ?? null,
    // Every relay in the newest CA-signed directory; phones test each with the echo (docs/relay-addresses.md).
    relays,
    siblings: [] as Array<{ wsUrl: string; pubKeyHex: string }>,
    issuedAt: new Date().toISOString(),
  };
  return new Response(JSON.stringify(body), {
    status: 200,
    headers: {
      "content-type": "application/json",
      // 60s cache: daemons fetch on startup + reconnect; this keeps
      // edge load low while making infra moves visible within ~1 min.
      "cache-control": "public, max-age=60",
    },
  });
}

async function proxyToServices(
  request: Request,
  env: RouteEnv,
  url: URL,
): Promise<Response> {
  // Refuse if the configured target is not an absolute URL — guards against
  // a misconfigured deploy turning the Worker into an open redirect.
  let base: URL;
  try {
    base = new URL(env.SERVICES_BASE_URL);
  } catch {
    return new Response(
      JSON.stringify({ error: "SERVICES_BASE_URL is not configured" }),
      { status: 500, headers: { "content-type": "application/json" } },
    );
  }

  const target = new URL(url.pathname + url.search, base);

  const reqHeaders = new Headers();
  for (const [k, v] of request.headers) {
    if (!STRIP_REQ_HEADERS.has(k.toLowerCase())) reqHeaders.set(k, v);
  }
  // Telemetry-friendly: surface the original host so .services can log
  // / disambiguate per surface.
  reqHeaders.set("x-forwarded-host", url.host);
  reqHeaders.set("x-forwarded-proto", url.protocol.replace(/:$/, ""));

  // Body is read once and re-attached. Cloudflare's runtime forwards
  // streams natively; Node's undici needs `duplex: "half"` when streaming
  // a body and complains otherwise — using arrayBuffer() sidesteps that
  // and is fine for the small JSON payloads our API uses.
  const hasBody = requestHasBody(request.method);
  const bodyBytes = hasBody ? await request.arrayBuffer() : undefined;
  const upstream = new Request(target.toString(), {
    method: request.method,
    headers: reqHeaders,
    body: hasBody && bodyBytes && bodyBytes.byteLength > 0 ? bodyBytes : undefined,
    redirect: "manual",
  });

  let resp: Response;
  try {
    resp = await fetch(upstream);
  } catch (e) {
    return new Response(
      JSON.stringify({ error: "upstream unreachable", message: String((e as Error).message ?? e) }),
      { status: 502, headers: { "content-type": "application/json" } },
    );
  }

  const resHeaders = new Headers();
  for (const [k, v] of resp.headers) {
    if (!STRIP_RES_HEADERS.has(k.toLowerCase())) resHeaders.set(k, v);
  }
  return new Response(resp.body, {
    status: resp.status,
    statusText: resp.statusText,
    headers: resHeaders,
  });
}

function requestHasBody(method: string): boolean {
  const m = method.toUpperCase();
  return m !== "GET" && m !== "HEAD" && m !== "OPTIONS";
}

/** Origin sniffing — null when missing or not an http(s) URL. */
function originHeader(request: Request): string | null {
  const o = request.headers.get("origin");
  if (!o) return null;
  try {
    const u = new URL(o);
    return `${u.protocol}//${u.host}`;
  } catch {
    return null;
  }
}

/**
 * Add CORS headers to /api/* responses when the request origin is
 * allow-listed. Same-origin requests have no `Origin` header; we no-op
 * for those (and for non-/api paths). Sensitive endpoints are signed,
 * so this CORS layer is defense-in-depth, not the primary auth gate.
 */
/** Is this Origin allowed to make cross-origin /api/* calls? The static prod set
 *  plus, under a test env, the env-derived webapp origin (webapp.<CONTROL_APEX>) —
 *  the gym webapp at webapp.gym.flagshipserver.com calls gym.flagshipserver.com
 *  cross-origin and the static set can't know it. Prod-preserving: CONTROL_APEX
 *  unset ⇒ only the static set. Surfaced by the live web e2e (CORS-blocked
 *  username check / claim). */
function isCorsAllowed(origin: string, env: RouteEnv): boolean {
  if (CORS_ALLOWED_ORIGINS.has(origin)) return true;
  if (!env.CONTROL_APEX) return false;
  return (
    origin === `https://${webappHost(env)}` || origin === `https://${remoteHost(env)}` || origin === `https://${recoveryHost(env)}`
  );
}

function applyCors(request: Request, url: URL, res: Response, env: RouteEnv): Response {
  if (!url.pathname.startsWith("/api/")) return res;
  const voici = voiciCorsHeaders(request, url, env as VoiciEnv);
  if (voici) {
    const headers = new Headers(res.headers);
    for (const [k, v] of voici) headers.set(k, v);
    return new Response(res.body, { status: res.status, statusText: res.statusText, headers });
  }
  const origin = originHeader(request);
  if (!origin || !isCorsAllowed(origin, env)) return res;
  // Headers on a Response are immutable when sourced from fetch(); clone
  // into a fresh Response with the merged header set.
  const headers = new Headers(res.headers);
  headers.set("access-control-allow-origin", origin);
  headers.append("vary", "origin");
  return new Response(res.body, {
    status: res.status,
    statusText: res.statusText,
    headers,
  });
}

/** Preflight handler — answers OPTIONS for /api/* without touching downstream. */
function corsPreflight(request: Request, env: RouteEnv): Response {
  const origin = originHeader(request);
  const headers = new Headers({
    "access-control-allow-methods": "GET, HEAD, POST, PUT, DELETE, OPTIONS",
    "access-control-allow-headers": "content-type, x-flagship-session, authorization, x-flagship-effective-host, x-flagship-device-id, x-flagship-device-pub, x-flagship-request-id, x-flagship-issued-at, x-flagship-signature, x-flagship-share-token, x-flagship-page-id, x-flagship-sha256, x-flagship-size, x-flagship-signer-pub",
    "access-control-max-age": "600",
    vary: "origin",
  });
  if (origin && isCorsAllowed(origin, env)) {
    headers.set("access-control-allow-origin", origin);
  }
  return new Response(null, { status: 204, headers });
}

/**
 * Is this webapp-host path a client-side route the SPA owns (rather than
 * a real file under apps/web/public/webapp/)?
 *
 * The webapp is a single-page app: routes like `/join`, `/home`,
 * `/settings` have no on-disk file — the router reads `window.location`
 * after index.html boots and dispatches in-app (e.g. the `/join?sid&pk`
 * cross-device pairing receiver → `enterJoin`). Every real webapp asset
 * has a file extension (`/manifest.json`, `/lib/api.js`, `/style.css`),
 * so an extensionless path is the unambiguous signal for "client route".
 *
 * Why this matters: the assets binding's `not_found_handling =
 * "single-page-application"` falls back to the SITE-ROOT index.html
 * (`apps/web/public/index.html` — the MARKETING page) on a miss. So a
 * naive `/join` → `/webapp/join` rewrite misses (no such file) and the
 * binding serves the marketing page instead of the webapp — the PWA
 * never boots and `enterJoin` never runs. Mapping client routes to the
 * webapp's OWN index.html is the per-`/webapp/`-root SPA fallback.
 *
 * The last path segment is what's inspected so a route under a directory
 * (`/x/join`) is still treated as a route; a dotfile asset (`/.well-known/…`)
 * never reaches here (the webapp serves none).
 *
 * `/api/*` is excluded: the webapp talks to the user's POD for data, never to
 * its own origin, so an /api/* path here is a no-such-thing the binding maps
 * literally under /webapp/ (preserving the long-standing not-proxied contract)
 * rather than masquerading as a client route.
 */
function isWebappClientRoute(pathname: string): boolean {
  if (pathname === "/") return true;
  if (pathname === PROXY_PREFIX || pathname.startsWith(PROXY_PREFIX)) return false;
  const lastSegment = pathname.split("/").pop() ?? "";
  return !lastSegment.includes(".");
}

/**
 * Serve a request to webapp.flagshipserver.com by rewriting `/X` to
 * `/webapp/X` and handing off to the assets binding. The on-disk file
 * tree is unchanged (apps/web/public/webapp/...); the user-visible
 * origin sees those files at root paths so the manifest's start_url
 * and the service-worker scope can both be `/`.
 *
 * Client-side routes (extensionless paths like `/join`, plus `/`) have
 * no on-disk file, so they're served the webapp's OWN index.html — a
 * per-`/webapp/`-root SPA fallback. Without it the assets binding's
 * site-root SPA fallback serves the marketing page for `/join`, so the
 * PWA never boots its cross-device-pairing receiver. Real asset files
 * (anything with an extension) keep the literal `/webapp<path>` rewrite.
 *
 * Apex-aware: this fires for whatever `webappHost(env)` is —
 * `webapp.flagshipserver.com` in prod, `webapp.<CONTROL_APEX>` (e.g.
 * webapp.gym.flagshipserver.com) in a test env. The CONTROL apex
 * (flagshipserver.com / gym.flagshipserver.com) never reaches here:
 * there `/join` is the native universal link and falls through to the
 * marketing asset fallback, unchanged.
 *
 * Anything not a GET/HEAD on this host falls through to a 405 — the
 * webapp's data-plane writes (orders, paired-session adds) go to the
 * user's pod (`<server>.<user>.flagship.services`), never to .com.
 */
async function serveWebapp(
  request: Request,
  url: URL,
  env: RouteEnv,
): Promise<Response> {
  const method = request.method.toUpperCase();
  if (method !== "GET" && method !== "HEAD") {
    return new Response(
      JSON.stringify({ error: "method not allowed", host: WEBAPP_HOST }),
      { status: 405, headers: { "content-type": "application/json", allow: "GET, HEAD" } },
    );
  }

  // Disk layout:  apps/web/public/webapp/<file>
  // Public root:  /                      -> ASSETS /webapp/  (binding serves index.html)
  // Shared root:  /qrEncoder.js ...       -> SITE ROOT. A few files live at apps/web/public/<file>
  //   and are imported by BOTH the marketing page AND the webapp (e.g. qrEncoder.js, which the
  //   add-device + companion views `import("/qrEncoder.js")`). They have no /webapp/ copy, so the
  //   normal rewrite hits the SPA HTML fallback and the dynamic import() fails (pairing QR never
  //   renders). Serve from root: one copy, no drift, real JS. (Affected prod too.)
  // Client route: /join | /home ...       -> ASSETS /webapp/index.html so the PWA boots + its router
  //   runs. Extensionless paths are client routes, NOT files; else the SPA fallback serves the
  //   site-root marketing index.html and the receiver never boots.
  // Asset file:   /style.css | /lib/x.js  -> rewrite to /webapp/<file> for ASSETS
  const rewrittenPath =
    url.pathname === "/"
      ? "/webapp/"
      : WEBAPP_SHARED_ROOT_ASSETS.has(url.pathname) || WEBAPP_SHARED_ROOT_PREFIXES.some((p) => url.pathname.startsWith(p))
        ? url.pathname
        : isWebappClientRoute(url.pathname)
          ? "/webapp/index.html"
          : `/webapp${url.pathname}`;
  const rewritten = new URL(rewrittenPath + url.search, "https://flagshipserver.com");
  // Preserve method + headers; body is empty for GET/HEAD.
  const assetReq = new Request(rewritten.toString(), {
    method,
    headers: request.headers,
  });
  return notFoundForMissingAsset(rewrittenPath, await env.ASSETS.fetch(assetReq));
}

/**
 * Serve `recovery.flagshipserver.com` from `apps/web/public/recovery/*`.
 *
 * Method is GET/HEAD only — every recovery write (POST upload, POST
 * fetch, DELETE) goes cross-origin to the apex `/api/recovery/*`
 * endpoints. The page itself is pure static HTML + a small JS module.
 *
 * Every response gets the strict CSP + framing protections. This is the
 * single line of defense against an attacker getting their page injected
 * into the recovery origin via, e.g., a future asset-binding bug.
 */
async function serveRecovery(
  request: Request,
  url: URL,
  env: RouteEnv,
): Promise<Response> {
  const method = request.method.toUpperCase();
  if (method !== "GET" && method !== "HEAD") {
    return withRecoveryHeaders(env,
      new Response(
        JSON.stringify({ error: "method not allowed", host: RECOVERY_HOST }),
        { status: 405, headers: { "content-type": "application/json", allow: "GET, HEAD" } },
      ),
    );
  }
  // Disk layout:  apps/web/public/recovery/<file>
  // Public root:  /           → ASSETS /recovery/  (binding serves index.html)
  // Public path:  /<file>     → ASSETS /recovery/<file>
  const rewrittenPath = url.pathname === "/" ? "/recovery/" : `/recovery${url.pathname}`;
  const rewritten = new URL(rewrittenPath + url.search, "https://flagshipserver.com");
  const assetReq = new Request(rewritten.toString(), {
    method,
    headers: request.headers,
  });
  const asset = notFoundForMissingAsset(rewrittenPath, await env.ASSETS.fetch(assetReq));
  return withRecoveryHeaders(env, asset);
}

/**
 * Wrap a Response with the strict-CSP + framing-protection headers used
 * on the recovery sub-origin. Asset-binding responses come back with
 * immutable headers; we copy into a fresh Response to attach ours.
 */
function withRecoveryHeaders(env: RouteEnv, res: Response): Response {
  const headers = new Headers(res.headers);
  headers.set("content-security-policy", env.CONTROL_APEX ? recoveryCsp(`https://${env.CONTROL_APEX}`) : RECOVERY_CSP);
  headers.set("x-frame-options", "DENY");
  headers.set("referrer-policy", "no-referrer");
  headers.set("x-content-type-options", "nosniff");
  // Recovery is a one-shot interactive flow; never let an intermediary
  // cache the HTML and serve a stale-credential version to a different
  // user. Static assets (favicon, fonts) can still cache via their own
  // headers — we only set this on the wrapped Response, which the asset
  // binding may override with its own asset-level cache directives.
  if (!headers.has("cache-control")) {
    headers.set("cache-control", "no-store");
  }
  return new Response(res.body, {
    status: res.status,
    statusText: res.statusText,
    headers,
  });
}

/**
 * Pre-launch stealth gate.
 *
 * - WIP_PREVIEW_COOKIE: set by `/wip_` so that a tester who lands on the
 *   preview path can navigate the real marketing surface (links from
 *   the original landing point at un-prefixed paths like /faq.html).
 *   Path=/ so it covers every apex path; SameSite=Lax keeps it off
 *   third-party iframes; Max-Age caps the bypass at 7 days.
 * - COMING_SOON_EXEMPT_PATHS / COMING_SOON_EXEMPT_PREFIXES: paths that
 *   reach the static-asset fallback but must always serve their real
 *   content (favicon, AT icon, the coming-soon page itself, /404.html,
 *   `/.well-known/*` for security.txt and friends).
 */
const WIP_PREVIEW_COOKIE_NAME = "flagship_preview";
const WIP_PREVIEW_COOKIE = `${WIP_PREVIEW_COOKIE_NAME}=1; Path=/; SameSite=Lax; Max-Age=604800`;
// Original stealth path. `/alpha` is a friendlier public-facing alias —
// `/wip_` looked unserious in shared links. Both behave identically and
// `/wip_` stays so links already in the wild don't break.
const WIP_PREFIX = "/wip_";
const WIP_PREFIXES = [WIP_PREFIX, "/alpha"] as const;
const COMING_SOON_PATH = "/coming-soon.html";

/**
 * Return the preview prefix the pathname is under, or null.
 *
 * A prefix matches only on an exact hit (`/alpha`) or a true segment
 * boundary (`/alpha/...`) — `/alphabet` and `/wipx` are NOT previews
 * and stay behind the coming-soon gate.
 */
function matchedPreviewPrefix(pathname: string): string | null {
  for (const p of WIP_PREFIXES) {
    if (pathname === p || pathname.startsWith(`${p}/`)) return p;
  }
  return null;
}

const COMING_SOON_EXEMPT_PATHS = new Set<string>([
  COMING_SOON_PATH,
  "/favicon.ico",
  "/favicon.svg",
  "/apple-touch-icon.svg",
  "/apple-touch-icon.png",
  "/404.html",
  "/robots.txt",
  // Shared assets used by public utility pages remain available through the
  // pre-launch gate. Download/API routes are handled before static fallback.
  "/site.css",
  "/tokens.css",
  "/components.css",
  "/theme-ui.css",
  "/theme.js",
  "/motion.js",
  "/app-stores.js",
]);
const COMING_SOON_EXEMPT_PREFIXES = ["/.well-known/", "/downloads/"];

function hasPreviewCookie(request: Request): boolean {
  const header = request.headers.get("cookie");
  if (!header) return false;
  for (const part of header.split(/;\s*/)) {
    const [name, value] = part.split("=");
    if (name === WIP_PREVIEW_COOKIE_NAME && value === "1") return true;
  }
  return false;
}

function isComingSoonExempt(pathname: string): boolean {
  if (COMING_SOON_EXEMPT_PATHS.has(pathname)) return true;
  for (const p of COMING_SOON_EXEMPT_PREFIXES) {
    if (pathname.startsWith(p)) return true;
  }
  return false;
}

/**
 * Serve the coming-soon page. The asset binding holds the HTML at
 * /coming-soon.html; we fetch it through the binding so any future
 * branding tweak is a pure static-file change.
 *
 * `cache-control: no-store` so the moment the gate is lifted the
 * cached preview doesn't linger in clients.
 */
async function serveComingSoon(env: RouteEnv): Promise<Response> {
  const upstream = await env.ASSETS.fetch(
    new Request(`https://flagshipserver.com${COMING_SOON_PATH}`),
  );
  const headers = new Headers(upstream.headers);
  if (!headers.get("content-type")) {
    headers.set("content-type", "text/html; charset=utf-8");
  }
  headers.set("cache-control", "no-store");
  return new Response(upstream.body, {
    status: 200,
    statusText: "OK",
    headers,
  });
}

/**
 * `/wip_` / `/alpha` and their `/<path>` subpaths serve the real
 * marketing assets. The matched `prefix` is stripped before handing
 * off to the asset binding so the underlying file tree is unchanged —
 * `/alpha/faq.html` reads from apps/web/public/faq.html.
 *
 * Sets the preview cookie on the response so the next navigation
 * (to un-prefixed paths the original index.html links at) bypasses
 * the coming-soon gate too. Without this the tester would land back
 * on coming-soon as soon as they clicked any link.
 */
async function serveWipPreview(
  request: Request,
  url: URL,
  env: RouteEnv,
  prefix: string,
): Promise<Response> {
  const tail = url.pathname.slice(prefix.length); // "" or "/X"
  const realPath = !tail || tail === "/" ? "/" : tail;
  const rewritten = new URL(realPath + url.search, "https://flagshipserver.com");
  const assetReq = new Request(rewritten.toString(), {
    method: request.method,
    headers: request.headers,
  });
  const upstream = notFoundForMissingAsset(realPath, await env.ASSETS.fetch(assetReq));
  const headers = new Headers(upstream.headers);
  headers.append("set-cookie", WIP_PREVIEW_COOKIE);
  return new Response(upstream.body, {
    status: upstream.status,
    statusText: upstream.statusText,
    headers,
  });
}

export const _internal = {
  PROXY_PREFIX,
  STATUS_PROBE_PATH,
  STATUS_RELAY_PATH,
  BUILD_ISO_INFO_PATH,
  HEALTH_PATH,
  SERVICES_ENDPOINTS_PATH,
  BUILD_ISO_STREAM_PREFIX,
  BUILD_RELAY_SESSIONS_PATH,
  QR_PIPE_WS_PREFIX,
  DEFAULT_BASE_ISO_URL,
  DEFAULT_BASE_ISO_VERSION,
  DEFAULT_TUNNEL_HUB_URL,
  SERVICES_ENDPOINTS_VERSION,
  STRIP_REQ_HEADERS,
  STRIP_RES_HEADERS,
  WEBAPP_HOST,
  WEBAPP_ORIGIN,
  REMOTE_HOST,
  REMOTE_ORIGIN,
  RECOVERY_HOST,
  RECOVERY_ORIGIN,
  RECOVERY_CSP,
  WIP_PREFIX,
  WIP_PREFIXES,
  WIP_PREVIEW_COOKIE_NAME,
  COMING_SOON_PATH,
  WEBAPP_SHARED_ROOT_ASSETS,
  WEBAPP_SHARED_ROOT_PREFIXES,
};
