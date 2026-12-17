/**
 * The certificate issuance service (plan H1/H9/H7; docs/architecture-v2/issuance-service.md for the API).
 *
 *   POST /api/certificates/orders          a device's signed certificate-order/v1 + its CSR
 *   GET  /api/certificates/orders/:id      advances the order one step and answers its state (the chain once issued)
 *   GET  /api/certificates/account         the service's ACME account URL (the apex CAA pins it)
 *   POST /api/certificates/admin/revoke    (x-admin-secret) revoke a certificate another account issued for our names
 *
 * The `direct` class is one name on the direct domain (`fshp.app`, docs/direct-access-and-domains.md §4): the request
 * says which of the box's names (`directName`), the registry decides whether the box holds it (the owner's signed
 * name order names this box and is on), and the DNS-01 records go into the direct zone. One certificate per name.
 *
 * `.com` owns the ACME account and the DNS-01 records. A device never names what it gets: the names come from the
 * class and `.com`'s own records, the CSR must ask for exactly those, and authorization is checked again before the
 * challenges are answered, before finalizing and once the chain is back. Each poll does a bounded number of CA calls
 * so a request never waits on validation (the Worker's CPU and wall-clock budget).
 */
import {
  AcmeClient,
  AcmeError,
  adminDeviceIds,
  base64ToBytes,
  bytesToBase64Url,
  checkChain,
  checkCsr,
  CloudflareDnsClient,
  constantTimeEqual,
  parseCertificate,
  CLOCK_SKEW_MS,
  dns01Value,
  importAccountKey,
  ISSUANCE_LIMITS,
  issuanceNames,
  LETS_ENCRYPT_PRODUCTION,
  namesKey,
  ORDER_TIMEOUT_MS,
  parseCsr,
  pemBlocks,
  renewalDueAt,
  serverLabelOf,
  toHex,
  WEEK_MS,
  type AcmeAccountKey,
  type IssuanceRefusal,
} from "@flagship/control-plane";
import {
  boxNameList,
  canonicalCertificateOrder,
  DIRECT_APEX,
  directLabelOf,
  nameListSha256,
  emptyRevocationState,
  serverWildcardGrantInDate,
  servingDecision,
  deskHostname,
  verifyServerWildcardGrant,
  verifyServingRecord,
  type CertificateOrder,
} from "@flagship/protocol";
import type { D1Database, DeviceCapabilityGrantStorage, UsernameRecord, UsernameStorage } from "@flagship/storage";
import { servingBundle } from "./servingAuthority.js";
import { brokerZoneOf } from "./brokerZone.js";

export interface IssuanceEnv {
  DB?: D1Database;
  /** Worker secret: the service's ACME account key, PKCS#8 PEM, ECDSA P-256. */
  ISSUANCE_ACME_ACCOUNT_KEY?: string;
  /** Default: Let's Encrypt production. */
  ISSUANCE_ACME_DIRECTORY?: string;
  /** e.g. `mailto:ops@flagship.services`. */
  ISSUANCE_ACME_CONTACT?: string;
  CLOUDFLARE_DNS_API_TOKEN?: string;
  CLOUDFLARE_SERVICES_ZONE_ID?: string;
  /** The DNS broker (brokerZone.ts): with both set, challenge records go through it and the token is not used. */
  DNS_BROKER_URL?: string;
  DNS_BROKER_SECRET?: string;
  SERVICES_APEX?: string;
  FLAGSHIP_ADMIN_SECRET?: string;
  /** The direct domain's zone (docs/direct-access-and-domains.md): its own token, allowed only that zone's records. */
  CLOUDFLARE_DIRECT_DNS_API_TOKEN?: string;
  CLOUDFLARE_DIRECT_ZONE_ID?: string;
  /** Default `fshp.app`. */
  DIRECT_APEX?: string;
}

export interface IssuanceDns {
  /** `token` is the ACME challenge token: the broker checks the value answers the pinned account's challenge. */
  createTxt(opts: { name: string; value: string; ttl?: number; token?: string }): Promise<{ id: string }>;
  deleteById(id: string): Promise<unknown>;
}

export interface IssuanceDeps {
  usernames: Pick<UsernameStorage, "get">;
  grants: Pick<DeviceCapabilityGrantStorage, "listForUser">;
  /** Default: the DNS broker when configured, else Cloudflare with the Worker's DNS token. */
  dns?: IssuanceDns;
  /** The direct zone's records (the `direct` class). Default: Cloudflare with the direct zone's token. */
  directDns?: IssuanceDns;
  fetchImpl?: typeof fetch;
  now?: () => number;
  /** Wait between publishing the TXT records and answering the challenges (Let's Encrypt caches NXDOMAIN). */
  propagationMs?: number;
  /** Quiet spell after an order sharing a challenge name ends (CHALLENGE_QUIET_MS). */
  challengeQuietMs?: number;
  waitUntil?(p: Promise<unknown>): void;
  /**
   * Whether `server` may hold the certificate of the direct name `label` because the app is in a cluster
   * (control-plane `mayHoldClusterDirectName`): every direct-capable copy holds one ahead of taking the crown.
   */
  directCluster?(label: string, server: string, now: number): Promise<boolean>;
}

const RE_ORDER = /^\/api\/certificates\/orders\/([0-9a-f]{32})$/;
export const ISSUANCE_ORDERS_PATH = "/api/certificates/orders";
export const ISSUANCE_ACCOUNT_PATH = "/api/certificates/account";
export const ISSUANCE_ADMIN_REVOKE_PATH = "/api/certificates/admin/revoke";
/** Which of a device's certificates the service revoked: the box drops one it still serves (§6). */
export const ISSUANCE_REVOKED_PATH = "/api/certificates/revoked";
export function isIssuancePath(path: string): boolean {
  return path === ISSUANCE_ORDERS_PATH || path === ISSUANCE_ACCOUNT_PATH || path === ISSUANCE_ADMIN_REVOKE_PATH || path === ISSUANCE_REVOKED_PATH || RE_ORDER.test(path);
}

const POLL_MS = 5_000;
const DEFAULT_PROPAGATION_MS = 10_000;
/** After an order sharing a challenge name ends: past the records' 60 s TTL, so no resolver still holds its value. */
const CHALLENGE_QUIET_MS = 90_000;
/** A pending order no poll has touched for this long is not in flight (its device polls every few seconds). */
const ABANDONED_ORDER_MS = 120_000;
/** The order right after `f` from the same device and class was issued (only that one order is forgiven). */
// A failed order is forgiven when the same device and class got a certificate within an hour after it, with fewer than
// FORGIVEN_BEFORE_ISSUED other orders in between: a new box's daemon restarts during first boot and replaces its
// order each time (2026-11-06: 3 to 5 restarts; 3 boxes filled the abandoned cap). Bounded, so one certificate can't
// wash away a run of abandoned orders (B2 review: the shared Let's Encrypt order budget).
const FORGIVEN_BEFORE_ISSUED = 3;
const LATER_ISSUED =
  "EXISTS (SELECT 1 FROM certificate_orders i WHERE i.device_pub = f.device_pub AND i.class = f.class AND i.status = 'issued' AND i.created_at > f.created_at " +
  "AND i.created_at <= f.created_at + 3600000 " +
  "AND (SELECT COUNT(*) FROM certificate_orders m WHERE m.device_pub = f.device_pub AND m.class = f.class AND m.order_id <> f.order_id AND m.order_id <> i.order_id " +
  `AND m.created_at >= f.created_at AND m.created_at <= i.created_at) < ${FORGIVEN_BEFORE_ISSUED - 1})`;
const LOCK_MS = 30_000;
const HEX64 = /^[0-9a-f]{64}$/;
const HEX128 = /^[0-9a-f]{128}$/;
const MAX_CSR_BYTES = 8192;

const SENTENCES: Record<IssuanceRefusal, string> = {
  "issuance-malformed": "This certificate request could not be read.",
  "issuance-clock": "This device's clock is off. Check its date and time, then try again.",
  "issuance-signature": "This certificate request is not signed by the device that sent it.",
  "issuance-unknown-device": "This device isn't one of this account's servers or devices.",
  "issuance-revoked": "This server was removed from the account, so it can't get certificates any more.",
  "issuance-reg-gen": "This server was set up again since. Restart it and try again.",
  "issuance-not-admin": "Only an admin device of this account can get the account's own certificate.",
  "issuance-no-serving": "This server isn't allowed to serve apps right now, so it can't get a certificate for them. An admin opening Flagship renews that.",
  "issuance-wildcard-grant": "The permission for this server to serve the account's app names doesn't check out.",
  "issuance-csr-signature": "The certificate request's signature doesn't check out.",
  "issuance-csr-key": "The certificate request uses a key type that isn't supported.",
  "issuance-csr-names": "The certificate request asks for names this device may not have.",
  "issuance-request-reused": "This request id was already used for a different request.",
  "issuance-not-due": "This device's certificate isn't due for renewal yet.",
  "issuance-rate-limited": "Too many certificates were requested. Try again later.",
  "issuance-not-configured": "Certificates can't be issued right now.",
  "issuance-acme-failed": "The certificate authority didn't issue the certificate.",
  "issuance-timeout": "The certificate took too long. Try again.",
  "issuance-revoked-during-order": "This device lost its permission while the certificate was being made.",
  "issuance-chain-mismatch": "The certificate that came back was not the one requested.",
  "issuance-superseded": "A newer request from this device replaced this one.",
  "issuance-direct-name": "This server doesn't hold that direct name. Its owner turns the name on for this server first.",
};

const STATUS: Partial<Record<IssuanceRefusal, number>> = {
  "issuance-malformed": 400,
  "issuance-reg-gen": 409,
  "issuance-request-reused": 409,
  "issuance-not-due": 429,
  "issuance-rate-limited": 429,
  "issuance-not-configured": 503,
};

const HEADERS = { "content-type": "application/json", "cache-control": "private, no-store" };
const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: HEADERS });
function refuse(code: IssuanceRefusal, extra: Record<string, unknown> = {}): Response {
  return json({ error: SENTENCES[code], code, ...extra }, STATUS[code] ?? 403);
}

// ── state ────────────────────────────────────────────────────────────────

interface OrderRow {
  order_id: string;
  request_id: string;
  device_pub: string;
  username: string;
  server_domain: string | null;
  class: CertificateOrder["class"];
  reg_gen: number;
  names: string;
  zone: string;
  csr_b64: string;
  csr_spki_sha256: string;
  order_json: string;
  signature: string;
  status: "pending" | "issued" | "failed";
  step: "new" | "published" | "validating" | "finalizing" | "done";
  acme_order_url: string | null;
  acme_json: string | null;
  published_at: number | null;
  acme_ordered_at: number | null;
  chain_pem: string | null;
  not_before: number | null;
  not_after: number | null;
  error_code: string | null;
  error: string | null;
  created_at: number;
  updated_at: number;
}

interface AcmeState {
  finalize: string;
  authz: Array<{ url: string; identifier: string; status: string; challengeUrl?: string; recordId?: string }>;
  /** The wildcard grant the request carried, so later re-checks see the same names. */
  grant?: { issuedAt: number; signature: string } | null;
  /** A due renewal of a certificate the device holds: it may use the part of the service budget kept for renewals. */
  renewal?: boolean;
  /** The `direct` class: the label of the name on the direct domain. */
  direct?: string | null;
}

// ── authorization (checked at the request, before answering, before finalizing and after issuance) ──

interface Authorized {
  names: string[];
}
type AuthResult = { ok: true; value: Authorized } | { ok: false; code: IssuanceRefusal; extra?: Record<string, unknown> };

interface ServerRow {
  username: string;
  identity_pubkey_hex: string;
  reg_gen: number;
  revoked_at: number | null;
}

/** A desk phone orders for its own name only, on the strength of its org's admin-signed record (orgDesks.ts). */
async function authorizeDesk(
  db: D1Database,
  apex: string,
  now: number,
  r: { device: string; regGen: number; account: string; server: string | null; grant: AcmeState["grant"] },
): Promise<AuthResult> {
  if (r.server !== null || r.regGen !== 0 || r.grant) return { ok: false, code: "issuance-malformed" };
  const row = await db
    .prepare(
      "SELECT x.object_key AS desk, json_extract(x.body_json, '$.record.expiresAt') AS expires_at FROM org_objects x JOIN orgs a ON a.org_id = x.org_id " +
        "WHERE a.name = ? AND x.kind = 'desk' AND json_extract(x.body_json, '$.record.deskPub') = ? " +
        "AND NOT EXISTS (SELECT 1 FROM org_objects v WHERE v.org_id = x.org_id AND v.kind = 'desk-revoke' AND v.object_key = x.object_key)",
    )
    .bind(r.account, r.device)
    .first<{ desk: string; expires_at: number }>();
  if (!row || row.expires_at <= now) return { ok: false, code: "issuance-unknown-device" };
  return { ok: true, value: { names: [deskHostname(row.desk, r.account, apex)] } };
}

async function authorize(
  db: D1Database,
  deps: IssuanceDeps,
  apex: string,
  now: number,
  r: { class: CertificateOrder["class"]; device: string; regGen: number; account: string; server: string | null; grant: AcmeState["grant"]; direct?: { label: string; apex: string } | null },
  /** The grant's age limit applies to ordering; the sweep re-checks an issued certificate without it (its own
   *  lifetime bounds it). */
  opts: { grantAge: boolean } = { grantAge: true },
): Promise<AuthResult> {
  if (r.class === "desk") return authorizeDesk(db, apex, now, r);
  const user = await deps.usernames.get(r.account);
  if (!user) return { ok: false, code: "issuance-unknown-device" };
  if (r.class === "phone") return authorizePhone(db, deps, apex, now, user, r);
  if (!r.server) return { ok: false, code: "issuance-malformed" };
  const label = serverLabelOf(r.server, r.account, apex);
  const row = await db
    .prepare("SELECT username, identity_pubkey_hex, reg_gen, revoked_at FROM servers WHERE server_domain = ?")
    .bind(r.server.toLowerCase())
    .first<ServerRow>();
  if (!label || !row || row.username.toLowerCase() !== r.account || row.identity_pubkey_hex.toLowerCase() !== r.device) {
    return { ok: false, code: "issuance-unknown-device" };
  }
  if (row.revoked_at != null) return { ok: false, code: "issuance-revoked" };
  if (row.reg_gen !== r.regGen) return { ok: false, code: "issuance-reg-gen" };
  if (r.class === "control") return { ok: true, value: { names: issuanceNames({ class: "control", account: r.account, apex, server: label }) } };
  if (r.class === "direct") {
    const own = await authorizeDirect(db, r);
    if (own.ok || !r.direct || !deps.directCluster) return own;
    return (await deps.directCluster(r.direct.label, r.server, now).catch(() => false))
      ? { ok: true, value: { names: [`${r.direct.label}.${r.direct.apex}`] } }
      : own;
  }

  let accountWildcard = false;
  if (r.grant) {
    const signer = user.adminRootPubHex ?? user.irkPubHex;
    const valid =
      !!signer &&
      Number.isSafeInteger(r.grant.issuedAt) &&
      HEX128.test(r.grant.signature) &&
      verifyServerWildcardGrant(
        { username: r.account, serverDomain: r.server.toLowerCase(), stkPubHex: r.device, issuedAt: r.grant.issuedAt },
        hexBytes(r.grant.signature),
        hexBytes(signer),
      );
    if (!valid) return { ok: false, code: "issuance-wildcard-grant" };
    if (opts.grantAge && !serverWildcardGrantInDate(r.grant.issuedAt, now)) return { ok: false, code: "issuance-wildcard-grant" };
    // Bound to the registration generation: a grant signed before the box was last revoked (an earlier generation,
    // since un-revoking starts a new one) does not carry over.
    const lastRevoked = await db
      .prepare("SELECT MAX(revoked_at) AS t FROM revocation_log WHERE kind = 'box' AND account = ? AND subject = ?")
      .bind(r.account, r.device)
      .first<{ t: number | null }>();
    if (lastRevoked?.t != null && r.grant.issuedAt <= lastRevoked.t) return { ok: false, code: "issuance-wildcard-grant" };
    accountWildcard = true;
  }
  const bundle = await servingBundle(db, r.account, r.device);
  if (!bundle || bundle.revoked) return { ok: false, code: "issuance-revoked" };
  const admin = (user.adminRootPubHex ?? user.irkPubHex).toLowerCase();
  const d = servingDecision({
    account: r.account,
    box: r.device,
    regGen: row.reg_gen,
    adminKeyFromCom: admin,
    adminKeyFromBox: admin,
    policies: bundle.policy ? [bundle.policy] : [],
    leases: bundle.leases,
    revocations: emptyRevocationState(),
    now,
  });
  if (!d.apps) return { ok: false, code: "issuance-no-serving", extra: { reason: d.reason } };
  if (bundle.policy && !policyScopeCovers(bundle.policy.record.scopeSha256, label, r.account, apex, accountWildcard)) {
    return { ok: false, code: "issuance-no-serving", extra: { reason: "scope" } };
  }
  return { ok: true, value: { names: issuanceNames({ class: "apps", account: r.account, apex, server: label, accountWildcard }) } };
}

/**
 * The policy's signed scope is the box's canonical name list (boxNameList: its control name and the app wildcards
 * under it and under the account). A policy whose scope leaves out the account wildcard (control name and the
 * server wildcard only) covers a certificate without it; any other scope covers nothing.
 */
function policyScopeCovers(scopeSha256: string, label: string, account: string, apex: string, accountWildcard: boolean): boolean {
  const full = boxNameList(label, account, apex);
  if (scopeSha256 === nameListSha256(full)) return true;
  return !accountWildcard && scopeSha256 === nameListSha256(full.filter((n) => n.name !== `*.${account}.${apex}`));
}

async function authorizePhone(
  db: D1Database,
  deps: IssuanceDeps,
  apex: string,
  now: number,
  user: UsernameRecord,
  r: { device: string; account: string; server: string | null },
): Promise<AuthResult> {
  if (r.server) return { ok: false, code: "issuance-malformed" };
  if (!user.adminRootPubHex) return { ok: false, code: "issuance-not-admin" };
  const device = await db
    .prepare("SELECT device_id, revoked_at FROM device_identities WHERE account_id = ? AND device_pub_hex = ?")
    .bind(r.account, r.device)
    .first<{ device_id: string; revoked_at: number | null }>();
  if (!device) return { ok: false, code: "issuance-not-admin" };
  if (device.revoked_at != null) return { ok: false, code: "issuance-revoked" };
  const admins = await adminDeviceIds(deps.grants, r.account, user.adminRootPubHex, now);
  if (!admins.has(device.device_id)) return { ok: false, code: "issuance-not-admin" };
  return { ok: true, value: { names: issuanceNames({ class: "phone", account: r.account, apex }) } };
}

/** Registry reasons that mean the owner's authority over the name no longer checks out (directAccess.ts). */
const DIRECT_AUTHORITY_LOST = new Set(["order-unverified", "server-gone", "account-gone", "suspended"]);

/**
 * A box may have a certificate for a direct name while the owner's newest name order names this box and is on, and
 * the registry's last check found the order still verifying. Reachability doesn't matter (DNS-01 works before the
 * box is reachable from outside).
 */
async function authorizeDirect(
  db: D1Database,
  r: { account: string; server: string | null; direct?: { label: string; apex: string } | null },
): Promise<AuthResult> {
  if (!r.direct || !r.server) return { ok: false, code: "issuance-malformed" };
  const row = await db
    .prepare("SELECT username, server_domain, enabled, suspended_at, publish_reason FROM direct_names WHERE name = ?")
    .bind(r.direct.label)
    .first<{ username: string; server_domain: string; enabled: number; suspended_at: number | null; publish_reason: string | null }>();
  if (
    !row ||
    row.username !== r.account ||
    row.server_domain !== r.server.toLowerCase() ||
    row.enabled !== 1 ||
    row.suspended_at != null ||
    (row.publish_reason != null && DIRECT_AUTHORITY_LOST.has(row.publish_reason))
  ) {
    return { ok: false, code: "issuance-direct-name" };
  }
  return { ok: true, value: { names: [`${r.direct.label}.${r.direct.apex}`] } };
}

function hexBytes(h: string): Uint8Array {
  const out = new Uint8Array(h.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(h.slice(i * 2, i * 2 + 2), 16);
  return out;
}

// ── the ACME side ─────────────────────────────────────────────────────────

interface Service {
  db: D1Database;
  dns: IssuanceDns;
  directDns: IssuanceDns | null;
  directApex: string;
  key: AcmeAccountKey;
  directory: string;
  contact: string | null;
  apex: string;
  deps: IssuanceDeps;
  now: number;
}

const accountKeys = new Map<string, Promise<AcmeAccountKey>>();

function service(env: IssuanceEnv, deps: IssuanceDeps, now: number): Promise<Service> | null {
  const db = env.DB;
  const pem = env.ISSUANCE_ACME_ACCOUNT_KEY;
  const dns =
    deps.dns ??
    brokerZoneOf(env, deps.fetchImpl) ??
    (env.CLOUDFLARE_DNS_API_TOKEN && env.CLOUDFLARE_SERVICES_ZONE_ID
      ? new CloudflareDnsClient({ apiToken: env.CLOUDFLARE_DNS_API_TOKEN, zoneId: env.CLOUDFLARE_SERVICES_ZONE_ID })
      : null);
  if (!db || !pem || !dns) return null;
  const directDns =
    deps.directDns ??
    (env.CLOUDFLARE_DIRECT_DNS_API_TOKEN && env.CLOUDFLARE_DIRECT_ZONE_ID
      ? new CloudflareDnsClient({ apiToken: env.CLOUDFLARE_DIRECT_DNS_API_TOKEN, zoneId: env.CLOUDFLARE_DIRECT_ZONE_ID })
      : null);
  let key = accountKeys.get(pem);
  if (!key) {
    key = importAccountKey(pem);
    key.catch(() => accountKeys.delete(pem));
    accountKeys.set(pem, key);
  }
  return key.then((k) => ({
    db,
    dns,
    directDns,
    directApex: (env.DIRECT_APEX ?? DIRECT_APEX).toLowerCase(),
    key: k,
    directory: env.ISSUANCE_ACME_DIRECTORY || LETS_ENCRYPT_PRODUCTION,
    contact: env.ISSUANCE_ACME_CONTACT || null,
    apex: (env.SERVICES_APEX ?? "flagship.services").toLowerCase(),
    deps,
    now,
  }));
}

async function acmeClient(s: Service): Promise<AcmeClient> {
  const row = await s.db
    .prepare("SELECT account_url FROM issuance_acme_accounts WHERE directory = ? AND thumbprint = ?")
    .bind(s.directory, s.key.thumbprint)
    .first<{ account_url: string }>();
  const client = new AcmeClient({
    directoryUrl: s.directory,
    key: s.key,
    kid: row?.account_url ?? null,
    contact: s.contact,
    ...(s.deps.fetchImpl ? { fetchImpl: s.deps.fetchImpl } : {}),
    onAccountReplaced: async (kid, staleKid) => {
      console.warn(JSON.stringify({ event: "issuance-acme-account-replaced", directory: s.directory, changed: kid !== staleKid }));
      await s.db
        .prepare("UPDATE issuance_acme_accounts SET account_url = ?, created_at = ? WHERE directory = ? AND thumbprint = ? AND account_url = ?")
        .bind(kid, s.now, s.directory, s.key.thumbprint, staleKid)
        .run();
    },
  });
  if (!row) {
    const kid = await client.ensureAccount();
    await s.db
      .prepare("INSERT OR IGNORE INTO issuance_acme_accounts (directory, thumbprint, account_url, created_at) VALUES (?, ?, ?, ?)")
      .bind(s.directory, s.key.thumbprint, kid, s.now)
      .run();
  }
  return client;
}

// ── routes ────────────────────────────────────────────────────────────────

export async function tryIssuanceRoute(request: Request, env: IssuanceEnv, deps: IssuanceDeps): Promise<Response | null> {
  const url = new URL(request.url);
  const path = url.pathname;
  if (!isIssuancePath(path)) return null;
  const method = request.method.toUpperCase();
  const now = (deps.now ?? Date.now)();
  const svcP = service(env, deps, now);
  if (!svcP) return refuse("issuance-not-configured");
  let s: Service;
  try {
    s = await svcP;
  } catch (e) {
    console.error(JSON.stringify({ event: "issuance-key-unusable", error: e instanceof Error ? e.message : String(e) }));
    return refuse("issuance-not-configured");
  }

  if (path === ISSUANCE_ACCOUNT_PATH && method === "GET") {
    try {
      const client = await acmeClient(s);
      return json({ directory: s.directory, accountUri: client.kid, thumbprint: s.key.thumbprint });
    } catch (e) {
      return json({ error: SENTENCES["issuance-not-configured"], code: "issuance-not-configured", detail: errText(e) }, 503);
    }
  }
  if (path === ISSUANCE_ORDERS_PATH && method === "POST") return postOrder(s, request);
  if (path === ISSUANCE_ADMIN_REVOKE_PATH && method === "POST") {
    const secret = request.headers.get("x-admin-secret") ?? "";
    if (!env.FLAGSHIP_ADMIN_SECRET || !constantTimeEqual(secret, env.FLAGSHIP_ADMIN_SECRET)) return json({ error: "Not authorized.", code: "unauthorized" }, 401);
    return adminRevoke(s, request);
  }
  if (path === ISSUANCE_REVOKED_PATH && method === "POST") return revokedCertificates(s, request);
  const m = path.match(RE_ORDER);
  if (m && method === "GET") return getOrder(s, m[1]!);
  return null;
}

/**
 * `POST /api/certificates/revoked` `{ device, sha256: [leaf SHA-256 hex, ≤ 4] }` → `{ revoked: [...] }`: which of the
 * leaves the box serves this service revoked (or queued to revoke) for that device. Unsigned like a CRL: it says only
 * whether a certificate the caller already holds is revoked. The box drops one that is and orders anew.
 */
async function revokedCertificates(s: Service, request: Request): Promise<Response> {
  const body = (await request.json().catch(() => null)) as { device?: unknown; sha256?: unknown } | null;
  const hashes = Array.isArray(body?.sha256) ? body.sha256 : null;
  if (typeof body?.device !== "string" || !/^[0-9a-f]{64}$/.test(body.device) || !hashes || hashes.length > 4 || !hashes.every((h) => typeof h === "string" && /^[0-9a-f]{64}$/.test(h))) {
    return json({ error: "Expected { device, sha256: [hex] }.", code: "issuance-malformed" }, 400);
  }
  const rows = await s.db
    .prepare(
      "SELECT r.leaf_b64 FROM certificate_revocations r JOIN certificate_orders o ON o.order_id = r.order_id " +
        "WHERE o.device_pub = ? AND r.status IN ('queued', 'revoked') ORDER BY r.created_at DESC LIMIT 50",
    )
    .bind(body.device)
    .all<{ leaf_b64: string }>();
  const want = new Set(hashes as string[]);
  const revoked: string[] = [];
  for (const r of rows.results ?? []) {
    const h = toHex(new Uint8Array(await crypto.subtle.digest("SHA-256", base64ToBytes(r.leaf_b64))));
    if (want.has(h) && !revoked.includes(h)) revoked.push(h);
  }
  return json({ revoked }, 200);
}

function parseOrder(v: unknown): CertificateOrder | null {
  if (!v || typeof v !== "object") return null;
  const o = v as Record<string, unknown>;
  const order = {
    class: o.class,
    device: o.device,
    regGen: o.regGen,
    csrSha256: o.csrSha256,
    requestId: o.requestId,
    issuedAt: o.issuedAt,
  } as CertificateOrder;
  try {
    canonicalCertificateOrder(order);
    return order;
  } catch {
    return null;
  }
}

async function postOrder(s: Service, request: Request): Promise<Response> {
  let body: Record<string, unknown>;
  try {
    const raw = (await request.json()) as unknown;
    if (!raw || typeof raw !== "object") return refuse("issuance-malformed");
    body = raw as Record<string, unknown>;
  } catch {
    return refuse("issuance-malformed");
  }
  const order = parseOrder(body.order);
  const account = typeof body.account === "string" ? body.account.toLowerCase() : null;
  const server = body.server === undefined || body.server === null ? null : typeof body.server === "string" ? body.server.toLowerCase() : undefined;
  const signature = typeof body.signature === "string" ? body.signature : null;
  const csrText = typeof body.csr === "string" ? body.csr : null;
  const g = body.serverWildcardGrant as { issuedAt?: unknown; signature?: unknown } | undefined | null;
  if (!order || !account || server === undefined || !signature || !csrText || csrText.length > (MAX_CSR_BYTES * 4) / 3 + 4) return refuse("issuance-malformed");
  if (g != null && (typeof g !== "object" || order.class !== "apps")) return refuse("issuance-malformed");
  const directRaw = body.directName;
  if ((directRaw !== undefined && directRaw !== null) !== (order.class === "direct")) return refuse("issuance-malformed");
  let direct: { label: string; apex: string } | null = null;
  if (order.class === "direct") {
    const raw = typeof directRaw === "string" ? directRaw.toLowerCase() : "";
    const label = directLabelOf(raw, s.directApex) ?? raw;
    if (!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label)) return refuse("issuance-malformed");
    if (!s.directDns) return refuse("issuance-not-configured");
    direct = { label, apex: s.directApex };
  }
  const grant = g ? { issuedAt: g.issuedAt as number, signature: String(g.signature ?? "") } : null;
  if (Math.abs(s.now - order.issuedAt) > CLOCK_SKEW_MS) return refuse("issuance-clock");
  if (!verifyServingRecord("certificate-order", order, signature, order.device)) return refuse("issuance-signature");

  const orderJson = JSON.stringify(order);
  const existing = await s.db
    .prepare("SELECT * FROM certificate_orders WHERE device_pub = ? AND request_id = ?")
    .bind(order.device, order.requestId)
    .first<OrderRow>();
  if (existing) {
    if (existing.order_json !== orderJson || existing.signature !== signature) return refuse("issuance-request-reused");
    return json(view(existing), existing.status === "pending" ? 202 : 200);
  }

  const auth = await authorize(s.db, s.deps, s.apex, s.now, { class: order.class, device: order.device, regGen: order.regGen, account, server, grant, direct });
  if (!auth.ok) return refuse(auth.code, auth.extra);
  const names = auth.value.names;

  let csrDer: Uint8Array;
  try {
    csrDer = base64ToBytes(csrText);
  } catch {
    return refuse("issuance-malformed");
  }
  if (csrDer.length === 0 || csrDer.length > MAX_CSR_BYTES) return refuse("issuance-malformed");
  const csr = await checkCsr(csrDer, order.csrSha256, names);
  if (!csr.ok) return refuse(csr.code);

  const key = namesKey(names);
  // Let's Encrypt counts certificates per registered domain: `<user>.<apex>` (the services apex is a public suffix),
  // but the whole direct domain until it is on the Public Suffix List.
  const zone = direct ? s.directApex : `${account}.${s.apex}`;
  const limited = await limits(s, { device: order.device, cls: order.class, key, zone, account, spki: csr.spkiSha256, server, grant });
  if (limited instanceof Response) return limited;

  await supersedePending(s, order.device, order.class, key);
  const orderId = toHex(crypto.getRandomValues(new Uint8Array(16)));
  await s.db
    .prepare(
      "INSERT INTO certificate_orders (order_id, request_id, device_pub, username, server_domain, class, reg_gen, names, zone, csr_b64, csr_spki_sha256, " +
        "order_json, signature, status, step, acme_json, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', 'new', ?, ?, ?)",
    )
    .bind(
      orderId,
      order.requestId,
      order.device,
      account,
      server,
      order.class,
      order.regGen,
      key,
      zone,
      bytesToBase64Url(csrDer),
      csr.spkiSha256,
      orderJson,
      signature,
      JSON.stringify({ finalize: "", authz: [], grant, renewal: limited.renewal, ...(direct ? { direct: direct.label } : {}) } satisfies AcmeState),
      s.now,
      s.now,
    )
    .run();
  await housekeeping(s);
  return json({ orderId, status: "pending", step: "new", class: order.class, names, pollAfterMs: POLL_MS }, 202);
}

/** H7: refuse what is not due, and stay under the CA's limits. A refusal, or whether the order is a due renewal. */
async function limits(
  s: Service,
  o: { device: string; cls: string; key: string; zone: string; account: string; spki: string; server: string | null; grant: AcmeState["grant"] },
): Promise<Response | { renewal: boolean }> {
  const backoff = await s.db.prepare("SELECT until FROM issuance_backoff WHERE scope = 'ca' AND until > ?").bind(s.now).first<{ until: number }>();
  if (backoff) return refuse("issuance-rate-limited", { retryAfterMs: backoff.until - s.now });

  const prev = await s.db
    .prepare(
      "SELECT names, server_domain, acme_json, csr_spki_sha256, not_before, not_after FROM certificate_orders o WHERE device_pub = ? AND class = ? AND status = 'issued' AND not_after > ? " +
        "AND (class <> 'direct' OR names = ?) " +
        "AND NOT EXISTS (SELECT 1 FROM certificate_revocations r WHERE r.order_id = o.order_id) ORDER BY not_after DESC LIMIT 1",
    )
    .bind(o.device, o.cls, s.now, o.key)
    .first<{ names: string; server_domain: string | null; acme_json: string | null; csr_spki_sha256: string; not_before: number; not_after: number }>();
  const renewal = !!prev && s.now >= renewalDueAt({ notBefore: prev.not_before, notAfter: prev.not_after });
  if (prev && !nameSetMayChange(prev, o, s.now)) {
    const dueAt = renewalDueAt({ notBefore: prev.not_before, notAfter: prev.not_after });
    if (s.now < dueAt) {
      const rekeyed = await s.db
        .prepare("SELECT COUNT(*) AS n FROM certificate_orders WHERE device_pub = ? AND class = ? AND (class <> 'direct' OR names = ?) AND status = 'issued' AND created_at > ?")
        .bind(o.device, o.cls, o.key, s.now - ISSUANCE_LIMITS.rekeyWindowMs)
        .first<{ n: number }>();
      if (prev.csr_spki_sha256 === o.spki || (rekeyed?.n ?? 0) > 1) return refuse("issuance-not-due", { dueAt });
    }
  }

  const [nameSet, zone, [service, serviceNew], account, abandoned, failures] = await Promise.all([
    count(s, "SELECT COUNT(*) AS n FROM certificate_orders WHERE names = ? AND status = 'issued' AND created_at > ?", o.key, s.now - WEEK_MS),
    count(s, "SELECT COUNT(*) AS n FROM certificate_orders WHERE zone = ? AND status = 'issued' AND created_at > ?", o.zone, s.now - WEEK_MS),
    serviceBudget(s),
    // An order the same device followed with a certificate is not held against the account: every new box's first
    // order is routinely superseded by its second, so three servers would otherwise spend the day's abandoned budget.
    count(s, `SELECT COUNT(*) AS n FROM certificate_orders f WHERE username = ? AND created_at > ? AND NOT (status = 'failed' AND ${LATER_ISSUED})`, o.account, s.now - 86_400_000),
    count(s, `SELECT COUNT(*) AS n FROM certificate_orders f WHERE username = ? AND status = 'failed' AND acme_ordered_at > ? AND NOT ${LATER_ISSUED}`, o.account, s.now - 86_400_000),
    count(s, "SELECT COUNT(*) AS n FROM certificate_orders WHERE names = ? AND status = 'failed' AND error_code = 'issuance-acme-failed' AND updated_at > ?", o.key, s.now - 3_600_000),
  ]);
  const over =
    nameSet >= ISSUANCE_LIMITS.perNameSetPerWeek
      ? WEEK_MS
      : zone >= ISSUANCE_LIMITS.perZonePerWeek
        ? WEEK_MS
        : failures >= ISSUANCE_LIMITS.failuresPerNameSetPerHour
          ? 3_600_000
          : serviceFull(service, serviceNew, renewal)
            ? 3 * 3_600_000
            : account >= ISSUANCE_LIMITS.perAccountPerDay || abandoned >= ISSUANCE_LIMITS.perAccountAbandonedOrdersPerDay
              ? 86_400_000
              : 0;
  if (over > 0) {
    console.warn(JSON.stringify({ event: "issuance-limit", nameSet, zone, service, serviceNew, renewal, account, abandoned, failures }));
    // The window slides, so the earliest it can clear is not known without the rows; tell the device the window's
    // length as an upper bound (devices also back off on their own).
    return refuse("issuance-rate-limited", { retryAfterMs: over });
  }
  return { renewal };
}

/**
 * A device's names change only when what grants them did: the server's name, or its account wildcard grant (a newer
 * one, or the old one aged out). Leaving a still-valid grant off, or sending an older one, does not start a new
 * renewal window.
 */
function nameSetMayChange(
  prev: { names: string; server_domain: string | null; acme_json: string | null },
  o: { key: string; server: string | null; grant: AcmeState["grant"] },
  now: number,
): boolean {
  if (prev.names === o.key) return false;
  if ((prev.server_domain ?? null) !== o.server) return true;
  let prevGrant: AcmeState["grant"] = null;
  try {
    prevGrant = prev.acme_json ? ((JSON.parse(prev.acme_json) as Partial<AcmeState>).grant ?? null) : null;
  } catch {
    prevGrant = null;
  }
  if (o.grant) return !prevGrant || o.grant.issuedAt > prevGrant.issuedAt;
  return !!prevGrant && !serverWildcardGrantInDate(prevGrant.issuedAt, now);
}

/** ACME orders the CA saw in the last 3 hours: all of them, and those that were not a due renewal. */
async function serviceBudget(s: Service): Promise<[number, number]> {
  const r = await s.db
    .prepare(
      "SELECT COUNT(*) AS n, SUM(CASE WHEN json_valid(acme_json) AND json_extract(acme_json, '$.renewal') = 1 THEN 0 ELSE 1 END) AS fresh " +
        "FROM certificate_orders WHERE acme_ordered_at > ?",
    )
    .bind(s.now - 3 * 3_600_000)
    .first<{ n: number; fresh: number | null }>();
  return [r?.n ?? 0, r?.fresh ?? 0];
}

function serviceFull(total: number, fresh: number, renewal: boolean): boolean {
  return total >= ISSUANCE_LIMITS.serviceOrdersPer3h || (!renewal && fresh >= ISSUANCE_LIMITS.serviceNewOrdersPer3h);
}

async function count(s: Service, sql: string, ...args: unknown[]): Promise<number> {
  return (await s.db.prepare(sql).bind(...args).first<{ n: number }>())?.n ?? 0;
}

/** A device's newer order of a class replaces its pending one; a direct order replaces only one for the same name. */
async function supersedePending(s: Service, device: string, cls: string, names: string): Promise<void> {
  const r = await s.db
    .prepare("SELECT * FROM certificate_orders WHERE device_pub = ? AND class = ? AND (class <> 'direct' OR names = ?) AND status = 'pending'")
    .bind(device, cls, names)
    .all<OrderRow>();
  for (const row of r.results ?? []) await fail(s, row, "issuance-superseded", null);
}

/** Old pending orders whose device stopped polling still hold DNS records; clear a few per request (and per sweep). */
async function housekeeping(s: Service, max = { stale: 3, orphaned: 2 }): Promise<void> {
  const stale = await s.db
    .prepare("SELECT * FROM certificate_orders WHERE status = 'pending' AND created_at < ? LIMIT ?")
    .bind(s.now - ORDER_TIMEOUT_MS, max.stale)
    .all<OrderRow>();
  for (const row of stale.results ?? []) await fail(s, row, "issuance-timeout", null);
  // A removed box or device keeps no certificate: the service ordered it, so the service revokes it at the CA
  // (the relay's revocation already ended its routes; this ends its Web PKI authority too).
  const orphaned = await s.db
    .prepare(
      "SELECT o.order_id, o.chain_pem, o.class FROM certificate_orders o " +
        "LEFT JOIN servers sv ON o.class NOT IN ('phone', 'desk') AND sv.server_domain = o.server_domain " +
        "LEFT JOIN device_identities d ON o.class = 'phone' AND d.account_id = o.username AND d.device_pub_hex = o.device_pub " +
        "WHERE o.status = 'issued' AND o.not_after > ? AND o.chain_pem IS NOT NULL " +
        "AND NOT EXISTS (SELECT 1 FROM certificate_revocations r WHERE r.order_id = o.order_id) " +
        "AND ((o.class NOT IN ('phone', 'desk') AND (sv.server_domain IS NULL OR sv.revoked_at IS NOT NULL OR lower(sv.identity_pubkey_hex) <> o.device_pub OR sv.reg_gen <> o.reg_gen)) " +
        "  OR (o.class = 'phone' AND (d.device_id IS NULL OR d.revoked_at IS NOT NULL)) " +
        "  OR (o.class = 'desk' AND NOT EXISTS (SELECT 1 FROM org_objects x JOIN orgs a ON a.org_id = x.org_id " +
        "    WHERE a.name = o.username AND x.kind = 'desk' AND json_extract(x.body_json, '$.record.deskPub') = o.device_pub " +
        "    AND NOT EXISTS (SELECT 1 FROM org_objects v WHERE v.org_id = x.org_id AND v.kind = 'desk-revoke' AND v.object_key = x.object_key)))) LIMIT ?",
    )
    .bind(s.now, max.orphaned)
    .all<{ order_id: string; chain_pem: string }>();
  for (const o of orphaned.results ?? []) {
    const leaf = pemBlocks(o.chain_pem)[0];
    if (leaf) await queueRevocation(s, o.order_id, leaf, "revoked-during-order");
  }
  const queued = await s.db
    .prepare("SELECT order_id, leaf_b64, reason FROM certificate_revocations WHERE status = 'queued' AND updated_at < ? LIMIT 1")
    .bind(s.now - 10 * 60_000)
    .first<{ order_id: string; leaf_b64: string; reason: string }>();
  if (queued) await revokeAtCa(s, queued.order_id, base64ToBytes(queued.leaf_b64), queued.reason);
}

function view(row: OrderRow): Record<string, unknown> {
  const names = row.names.split("\n");
  const base = { orderId: row.order_id, status: row.status, class: row.class, names };
  if (row.status === "issued") return { ...base, chainPem: row.chain_pem, notBefore: row.not_before, notAfter: row.not_after };
  if (row.status === "failed") {
    const code = (row.error_code ?? "issuance-acme-failed") as IssuanceRefusal;
    return { ...base, code, error: SENTENCES[code] ?? SENTENCES["issuance-acme-failed"] };
  }
  return { ...base, step: row.step, pollAfterMs: POLL_MS };
}

async function getOrder(s: Service, orderId: string): Promise<Response> {
  let row = await s.db.prepare("SELECT * FROM certificate_orders WHERE order_id = ?").bind(orderId).first<OrderRow>();
  if (!row) return json({ error: "No such order.", code: "issuance-unknown-order" }, 404);
  if (row.status === "pending") {
    await advance(s, row);
    row = (await s.db.prepare("SELECT * FROM certificate_orders WHERE order_id = ?").bind(orderId).first<OrderRow>()) ?? row;
  }
  return json(view(row));
}

// ── the order's steps ─────────────────────────────────────────────────────

/** Writes the order's columns and releases the step lock (`keepLock` for a write in the middle of a step). */
async function save(s: Service, row: OrderRow, set: Partial<OrderRow>, keepLock = false): Promise<void> {
  const cols = Object.keys(set);
  await s.db
    .prepare(`UPDATE certificate_orders SET ${cols.map((c) => `${c} = ?, `).join("")}updated_at = ?${keepLock ? "" : ", lock_until = NULL"} WHERE order_id = ?`)
    .bind(...cols.map((c) => (set as Record<string, unknown>)[c] ?? null), s.now, row.order_id)
    .run();
}

function stateOf(row: OrderRow): AcmeState {
  try {
    return JSON.parse(row.acme_json ?? "") as AcmeState;
  } catch {
    return { finalize: "", authz: [] };
  }
}

async function reauthorize(s: Service, row: OrderRow, st: AcmeState): Promise<IssuanceRefusal | null> {
  const a = await authorize(s.db, s.deps, s.apex, s.now, {
    class: row.class,
    device: row.device_pub,
    regGen: row.reg_gen,
    account: row.username,
    server: row.server_domain,
    grant: st.grant ?? null,
    direct: directOf(s, row, st),
  });
  if (!a.ok) return a.code === "issuance-no-serving" ? "issuance-no-serving" : "issuance-revoked-during-order";
  return namesKey(a.value.names) === row.names ? null : "issuance-revoked-during-order";
}

function directOf(s: Service, row: Pick<OrderRow, "class">, st: AcmeState): { label: string; apex: string } | null {
  return row.class === "direct" && st.direct ? { label: st.direct, apex: s.directApex } : null;
}

/** The zone an order's challenge records go into. */
function dnsFor(s: Service, st: AcmeState): IssuanceDns {
  if (!st.direct) return s.dns;
  if (!s.directDns) throw new AcmeError(400, "direct-zone-not-configured", "the direct zone has no DNS client");
  return s.directDns;
}

async function advance(s: Service, row: OrderRow): Promise<void> {
  if (s.now - row.created_at > ORDER_TIMEOUT_MS) {
    await fail(s, row, "issuance-timeout", null);
    return;
  }
  const lock = await s.db
    .prepare("UPDATE certificate_orders SET lock_until = ? WHERE order_id = ? AND status = 'pending' AND (lock_until IS NULL OR lock_until < ?)")
    .bind(s.now + LOCK_MS, row.order_id, s.now)
    .run();
  if ((lock.meta?.changes ?? 0) !== 1) return;
  const st = stateOf(row);
  try {
    const client = await acmeClient(s);
    if (row.step === "new") return await stepNew(s, row, st, client);
    if (row.step === "published") return await stepAnswer(s, row, st, client);
    if (row.step === "validating") return await stepValidate(s, row, st, client);
    if (row.step === "finalizing") return await stepFinish(s, row, st, client);
  } catch (e) {
    if (e instanceof AcmeError && e.rateLimited) {
      const until = s.now + Math.max(e.retryAfterMs ?? 0, ISSUANCE_LIMITS.caBackoffMinMs);
      await s.db
        .prepare("INSERT INTO issuance_backoff (scope, until, reason) VALUES ('ca', ?, ?) ON CONFLICT(scope) DO UPDATE SET until = MAX(until, excluded.until), reason = excluded.reason")
        .bind(until, e.message.slice(0, 300))
        .run();
      await fail(s, row, "issuance-rate-limited", e.message, st);
      return;
    }
    if (e instanceof AcmeError && e.status >= 400 && e.status < 500) {
      await fail(s, row, "issuance-acme-failed", e.message, st);
      return;
    }
    // A network error or the CA's 5xx: release the lock, the next poll tries again (the timeout bounds it).
    console.warn(JSON.stringify({ event: "issuance-step-retry", orderId: row.order_id, step: row.step, error: errText(e) }));
    await s.db.prepare("UPDATE certificate_orders SET lock_until = NULL WHERE order_id = ?").bind(row.order_id).run();
  }
}

async function stepNew(s: Service, row: OrderRow, st: AcmeState, client: AcmeClient): Promise<void> {
  const denied = await reauthorize(s, row, st);
  if (denied) return fail(s, row, denied, null, st);
  // A retried first step: what the interrupted attempt published goes first.
  if (st.authz.length > 0) await cleanup(s, st, client, true);
  const names = row.names.split("\n");
  if (await challengeNameBusy(s, row, names)) {
    await save(s, row, {});
    return;
  }
  // Orders queue while the budget is open; the CA only sees one while it still is.
  const [total, fresh] = await serviceBudget(s);
  if (serviceFull(total, fresh, st.renewal === true)) return fail(s, row, "issuance-rate-limited", "the service's order budget is spent", st);
  const order = await client.newOrder(names);
  await save(s, row, { acme_order_url: order.url, acme_ordered_at: s.now }, true);
  const next: AcmeState = { finalize: order.finalize, authz: [], grant: st.grant ?? null, ...(st.renewal ? { renewal: true } : {}), ...(st.direct ? { direct: st.direct } : {}) };
  try {
    for (const url of order.authorizations) {
      const a = await client.get<{ identifier: { value: string }; status: string; wildcard?: boolean; challenges: Array<{ type: string; url: string; token: string }> }>(url);
      const identifier = a.wildcard ? `*.${a.identifier.value}` : a.identifier.value;
      // Only the names this order asked for get a record, whatever the CA lists.
      if (!names.includes(identifier.toLowerCase()) && !names.includes(a.identifier.value.toLowerCase())) throw new AcmeError(400, "unexpected-identifier", identifier);
      if (a.status === "valid") {
        next.authz.push({ url, identifier, status: "valid" });
        continue;
      }
      const ch = a.challenges.find((c) => c.type === "dns-01");
      if (!ch) throw new AcmeError(400, "no-dns01", `no DNS-01 challenge for ${identifier}`);
      const value = await dns01Value(ch.token, s.key.thumbprint);
      const record = await dnsFor(s, next).createTxt({ name: `_acme-challenge.${a.identifier.value.replace(/^\*\./, "")}`, value, ttl: 60, token: ch.token });
      next.authz.push({ url, identifier, status: a.status, challengeUrl: ch.url, recordId: record.id });
    }
  } catch (e) {
    await save(s, row, { acme_json: JSON.stringify(next) });
    throw e;
  }
  await save(s, row, { step: "published", published_at: s.now, acme_json: JSON.stringify(next) });
}

/**
 * One order at a time per _acme-challenge name, and a quiet spell after the last one ended. Two orders sharing a name
 * (a box's control and apps certificates, sibling boxes' `*.<user>`) put records there at different times, and a CA
 * vantage point that cached the name's records a moment earlier sees only the other order's value (gym 20: "Incorrect
 * TXT record found ... during secondary validation").
 */
async function challengeNameBusy(s: Service, row: OrderRow, names: string[]): Promise<boolean> {
  const hosts = new Set(names.map(challengeHost));
  const others = await s.db
    .prepare(
      "SELECT order_id, names, status, step, updated_at, created_at FROM certificate_orders WHERE zone = ? AND order_id != ? AND (status = 'pending' OR updated_at > ?)",
    )
    .bind(row.zone, row.order_id, s.now - (s.deps.challengeQuietMs ?? CHALLENGE_QUIET_MS))
    .all<{ order_id: string; names: string; status: string; step: string; updated_at: number; created_at: number }>();
  return (others.results ?? []).some((o) => {
    if (!o.names.split("\n").some((n) => hosts.has(challengeHost(n)))) return false;
    if (o.status !== "pending") return true;
    // An order its device stopped polling holds nothing up past a quiet spell (gym 22: an apps order the harness
    // abandoned at "new" kept the box's control order waiting until the order timeout).
    if (o.updated_at <= s.now - ABANDONED_ORDER_MS) return false;
    // A pending order still at "new" has published nothing: the older of two such orders goes first.
    if (o.step === "new") return o.created_at < row.created_at || (o.created_at === row.created_at && o.order_id < row.order_id);
    return true;
  });
}

const challengeHost = (name: string): string => name.replace(/^\*\./, "").toLowerCase();

async function stepAnswer(s: Service, row: OrderRow, st: AcmeState, client: AcmeClient): Promise<void> {
  if (s.now < (row.published_at ?? 0) + (s.deps.propagationMs ?? DEFAULT_PROPAGATION_MS)) {
    await save(s, row, {});
    return;
  }
  const denied = await reauthorize(s, row, st);
  if (denied) return fail(s, row, denied, null, st);
  for (const a of st.authz) if (a.status !== "valid" && a.challengeUrl) await client.respond(a.challengeUrl);
  await save(s, row, { step: "validating" });
}

async function stepValidate(s: Service, row: OrderRow, st: AcmeState, client: AcmeClient): Promise<void> {
  for (const a of st.authz) {
    if (a.status === "valid") continue;
    const now = await client.get<{ status: string; challenges?: Array<{ error?: { detail?: string } }> }>(a.url);
    a.status = now.status;
    if (now.status === "invalid") {
      const detail = now.challenges?.find((c) => c.error)?.error?.detail ?? "validation failed";
      return fail(s, row, "issuance-acme-failed", `${a.identifier}: ${detail}`, st);
    }
  }
  if (st.authz.some((a) => a.status !== "valid")) {
    await save(s, row, { acme_json: JSON.stringify(st) });
    return;
  }
  const denied = await reauthorize(s, row, st);
  if (denied) return fail(s, row, denied, null, st);
  await client.finalize(st.finalize, base64ToBytes(row.csr_b64));
  await save(s, row, { step: "finalizing", acme_json: JSON.stringify(st) });
}

async function stepFinish(s: Service, row: OrderRow, st: AcmeState, client: AcmeClient): Promise<void> {
  const order = await client.get<{ status: string; certificate?: string }>(row.acme_order_url!);
  if (order.status === "invalid") return fail(s, row, "issuance-acme-failed", "the order became invalid", st);
  if (order.status !== "valid" || !order.certificate) {
    await save(s, row, {});
    return;
  }
  const pem = await client.download(order.certificate);
  const csrSpki = parseCsr(base64ToBytes(row.csr_b64)).publicKey.spki;
  const chain = await checkChain(pem, row.names.split("\n"), csrSpki, s.now);
  if (!chain.ok) {
    if (chain.leafDer) await queueRevocation(s, row.order_id, chain.leafDer, "chain-mismatch");
    return fail(s, row, "issuance-chain-mismatch", chain.why, st);
  }
  // Revocation can win the race with the CA: then the certificate exists but is never delivered, and is revoked.
  const denied = await reauthorize(s, row, st);
  if (denied) {
    await queueRevocation(s, row.order_id, chain.leafDer, "revoked-during-order");
    return fail(s, row, "issuance-revoked-during-order", null, st);
  }
  await cleanup(s, st, client, false);
  await save(s, row, { status: "issued", step: "done", chain_pem: pem, not_before: chain.notBefore, not_after: chain.notAfter });
}

async function cleanup(s: Service, st: AcmeState, client: AcmeClient | null, deactivate: boolean): Promise<void> {
  for (const a of st.authz) {
    if (a.recordId) {
      try {
        await dnsFor(s, st).deleteById(a.recordId);
        delete a.recordId;
      } catch (e) {
        console.warn(JSON.stringify({ event: "issuance-dns-cleanup-failed", record: a.recordId, error: errText(e) }));
      }
    }
    // A failed order's pending authorizations are closed so nothing can finish them later.
    if (deactivate && client && a.status === "pending") {
      try {
        await client.deactivateAuthorization(a.url);
        a.status = "deactivated";
      } catch {
        /* the authorization expires on its own */
      }
    }
  }
}

async function fail(s: Service, row: OrderRow, code: IssuanceRefusal, detail: string | null, st = stateOf(row)): Promise<void> {
  let client: AcmeClient | null = null;
  if (st.authz.some((a) => a.status === "pending")) client = await acmeClient(s).catch(() => null);
  await cleanup(s, st, client, true);
  if (detail) console.warn(JSON.stringify({ event: "issuance-order-failed", orderId: row.order_id, code, detail: detail.slice(0, 300) }));
  await save(s, row, { status: "failed", step: "done", error_code: code, error: detail?.slice(0, 500) ?? null, acme_json: JSON.stringify(st) });
}

async function queueRevocation(s: Service, orderId: string, leaf: Uint8Array, reason: string): Promise<void> {
  await s.db
    .prepare(
      "INSERT OR IGNORE INTO certificate_revocations (order_id, leaf_b64, reason, status, attempts, created_at, updated_at) VALUES (?, ?, ?, 'queued', 0, ?, ?)",
    )
    .bind(orderId, bytesToBase64Url(leaf), reason, s.now, s.now)
    .run();
  await revokeAtCa(s, orderId, leaf, reason);
}

/** RFC 5280 reasons: 5 cessationOfOperation for a device that lost its permission, 4 superseded otherwise. */
async function revokeAtCa(s: Service, orderId: string, leaf: Uint8Array, reason: string): Promise<void> {
  try {
    const client = await acmeClient(s);
    await client.revoke(leaf, reason === "revoked-during-order" || reason === "authority-lost" ? 5 : 4);
    await s.db.prepare("UPDATE certificate_revocations SET status = 'revoked', attempts = attempts + 1, updated_at = ? WHERE order_id = ?").bind(s.now, orderId).run();
  } catch (e) {
    const done = e instanceof AcmeError && e.type === "urn:ietf:params:acme:error:alreadyRevoked";
    await s.db
      .prepare("UPDATE certificate_revocations SET status = ?, attempts = attempts + 1, last_error = ?, updated_at = ? WHERE order_id = ?")
      .bind(done ? "revoked" : "queued", errText(e).slice(0, 300), s.now, orderId)
      .run();
    if (!done) console.error(JSON.stringify({ event: "issuance-ca-revocation-failed", orderId, error: errText(e) }));
  }
}

function errText(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

// ── the sweep (cron) ──────────────────────────────────────────────────────

/** Issued certificates the sweep re-authorizes per run (each is a few D1 reads; a revocation adds CA calls). */
export const SWEEP_CERTS_PER_RUN = 8;
/** At most this many CA revocations per run (each is a few subrequests). */
const SWEEP_REVOCATIONS_PER_RUN = 3;
/** An apps certificate outlives a lapsed serving lease this long before it is revoked (the owner may come back). */
export const LAPSED_LEASE_REVOKE_MS = 30 * 86_400_000;
const SWEEP_CURSOR = "sweep-cursor";
const LEASE_LAPSE: ReadonlySet<string> = new Set(["no-lease", "lease-expired", "policy-stale", "policy-signature", "scope"]);

/**
 * Why an issued certificate's holder lost the authority it was issued under, or null while it still has it. A box that
 * was removed, re-registered or moved to another key, a phone that is no longer an admin device, an account wildcard
 * grant that no longer verifies, and an app lease gone for LAPSED_LEASE_REVOKE_MS all end it.
 */
async function lostAuthority(s: Service, row: OrderRow): Promise<string | null> {
  const st = stateOf(row);
  const a = await authorize(
    s.db,
    s.deps,
    s.apex,
    s.now,
    { class: row.class, device: row.device_pub, regGen: row.reg_gen, account: row.username, server: row.server_domain, grant: st.grant ?? null, direct: directOf(s, row, st) },
    { grantAge: false },
  );
  if (a.ok) return null;
  // A direct name turned off or moved keeps its certificate until it expires (docs/direct-access-and-domains.md §5):
  // no record points at the box any more, and the box's own removal still revokes it (above).
  if (a.code === "issuance-direct-name") return null;
  if (a.code !== "issuance-no-serving") return a.code === "issuance-malformed" ? null : a.code;
  const reason = String(a.extra?.reason ?? "");
  if (!LEASE_LAPSE.has(reason)) return `issuance-no-serving:${reason}`;
  const lease = await s.db
    .prepare("SELECT MAX(not_after) AS t FROM serving_leases WHERE username = ? AND box_pub = ?")
    .bind(row.username, row.device_pub)
    .first<{ t: number | null }>();
  const since = Math.max(row.created_at, lease?.t ?? 0);
  return s.now - since > LAPSED_LEASE_REVOKE_MS ? `issuance-no-serving:${reason}` : null;
}

/**
 * The cron half of the service (cronPlan "issuance-sweep"): time out abandoned orders, revoke at the CA the
 * certificates of removed boxes and devices, retry a queued revocation, and re-authorize a window of issued
 * certificates (walking all of them over successive runs), revoking those whose holder lost its authority. It used to
 * run only inside other people's orders, so a quiet service never revoked anything.
 */
export async function runIssuanceSweep(env: IssuanceEnv, deps: IssuanceDeps): Promise<{ checked: number; revoked: number } | null> {
  const now = (deps.now ?? Date.now)();
  const svcP = service(env, deps, now);
  if (!svcP) return null;
  const s = await svcP;
  await housekeeping(s, { stale: 10, orphaned: SWEEP_REVOCATIONS_PER_RUN });
  const cursor =
    (await s.db.prepare("SELECT reason FROM issuance_backoff WHERE scope = ?").bind(SWEEP_CURSOR).first<{ reason: string | null }>())?.reason ?? "";
  const rows =
    (
      await s.db
        .prepare(
          "SELECT * FROM certificate_orders o WHERE o.status = 'issued' AND o.not_after > ? AND o.chain_pem IS NOT NULL AND o.order_id > ? " +
            "AND NOT EXISTS (SELECT 1 FROM certificate_revocations r WHERE r.order_id = o.order_id) ORDER BY o.order_id LIMIT ?",
        )
        .bind(s.now, cursor, SWEEP_CERTS_PER_RUN)
        .all<OrderRow>()
    ).results ?? [];
  let revoked = 0;
  let last: string | null = null;
  for (const row of rows) {
    if (revoked >= SWEEP_REVOCATIONS_PER_RUN) break;
    last = row.order_id;
    const why = await lostAuthority(s, row);
    if (!why) continue;
    const leaf = pemBlocks(row.chain_pem ?? "")[0];
    if (!leaf) continue;
    console.warn(JSON.stringify({ event: "issuance-authority-lost", orderId: row.order_id, class: row.class, why }));
    await queueRevocation(s, row.order_id, leaf, "authority-lost");
    revoked++;
  }
  // Start again from the top once a run reached the end; otherwise carry on after the last row looked at.
  const next = rows.length < SWEEP_CERTS_PER_RUN && last === (rows.at(-1)?.order_id ?? null) ? "" : (last ?? cursor);
  await s.db
    .prepare("INSERT INTO issuance_backoff (scope, until, reason) VALUES (?, 0, ?) ON CONFLICT(scope) DO UPDATE SET reason = excluded.reason")
    .bind(SWEEP_CURSOR, next)
    .run();
  return { checked: rows.length, revoked };
}

// ── residual authority (docs/runbooks/issuance-migration.md) ──────────────

/**
 * Revoke a certificate some other ACME account got for names under our apex (a box's old account, before this service
 * existed). RFC 8555 §7.6 lets any account revoke a certificate when it holds valid authorizations for every name in
 * it, so the service authorizes those names itself (DNS-01 in the zone it controls) and revokes. Admin only; runs in
 * one request (a rare operation: up to about a minute).
 */
async function adminRevoke(s: Service, request: Request): Promise<Response> {
  let pem: string;
  let reason = 1;
  try {
    const b = (await request.json()) as { certificatePem?: unknown; reason?: unknown };
    pem = String(b.certificatePem ?? "");
    if (typeof b.reason === "number" && [0, 1, 3, 4, 5].includes(b.reason)) reason = b.reason;
  } catch {
    return refuse("issuance-malformed");
  }
  const leaf = pemBlocks(pem)[0];
  if (!leaf) return refuse("issuance-malformed");
  let names: string[];
  try {
    const sans = parseCertificate(leaf).sans;
    if (sans.some((x) => x.type !== "dns")) return json({ error: "The certificate names something other than DNS names.", code: "issuance-malformed" }, 400);
    names = [...new Set(sans.map((x) => (x as { value: string }).value.toLowerCase()))];
  } catch {
    return refuse("issuance-malformed");
  }
  if (names.length === 0 || names.some((n) => !n.replace(/^\*\./, "").endsWith(`.${s.apex}`))) {
    return json({ error: "Only certificates for names under the services apex can be revoked here.", code: "issuance-malformed" }, 400);
  }
  const client = await acmeClient(s);
  const st: AcmeState = { finalize: "", authz: [] };
  try {
    const order = await client.newOrder(names);
    for (const url of order.authorizations) {
      const a = await client.get<{ identifier: { value: string }; status: string; challenges: Array<{ type: string; url: string; token: string }> }>(url);
      if (a.status === "valid") {
        st.authz.push({ url, identifier: a.identifier.value, status: "valid" });
        continue;
      }
      const ch = a.challenges.find((c) => c.type === "dns-01");
      if (!ch) throw new AcmeError(400, "no-dns01", a.identifier.value);
      const record = await s.dns.createTxt({ name: `_acme-challenge.${a.identifier.value}`, value: await dns01Value(ch.token, s.key.thumbprint), ttl: 60, token: ch.token });
      st.authz.push({ url, identifier: a.identifier.value, status: a.status, challengeUrl: ch.url, recordId: record.id });
    }
    if (st.authz.some((a) => a.status !== "valid")) {
      await sleep(s.deps.propagationMs ?? DEFAULT_PROPAGATION_MS);
      for (const a of st.authz) if (a.status !== "valid" && a.challengeUrl) await client.respond(a.challengeUrl);
      for (let i = 0; i < 30 && st.authz.some((a) => a.status !== "valid"); i++) {
        for (const a of st.authz) {
          if (a.status === "valid") continue;
          a.status = (await client.get<{ status: string }>(a.url)).status;
          if (a.status === "invalid") throw new AcmeError(400, "validation", `${a.identifier} did not validate`);
        }
        if (st.authz.some((a) => a.status !== "valid")) await sleep(2000);
      }
      if (st.authz.some((a) => a.status !== "valid")) throw new AcmeError(504, "timeout", "the names did not validate in time");
    }
    await client.revoke(leaf, reason);
    return json({ revoked: true, names });
  } catch (e) {
    const already = e instanceof AcmeError && e.type === "urn:ietf:params:acme:error:alreadyRevoked";
    return already ? json({ revoked: true, already: true, names }) : json({ error: errText(e), code: "issuance-acme-failed" }, 502);
  } finally {
    await cleanup(s, st, client, true);
  }
}

function sleep(ms: number): Promise<void> {
  return ms > 0 ? new Promise((r) => setTimeout(r, ms)) : Promise.resolve();
}
