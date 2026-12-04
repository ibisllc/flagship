import type {
  AuditEventStorage,
  DemoUserRecord,
  DemoUsersStorage,
  SecretMailboxStorage,
  ServerStorage,
} from "@flagship/storage";
import {
  canonicalUpdateOrder,
  hybridSign,
  messagePurpose,
  signPhoneOrder,
  signShareKeyAttestationRequest,
  signUpdateOrder,
  type ShareKeyAttestationRequest,
  type PhoneOrder,
  type UpdateOrder,
} from "@flagship/protocol";
import { deriveDemoAdminRoot, deriveDemoAdminRootMldsaSeed, deriveDemoDelegatedKey } from "./demoIdentity.js";
import { bytesToHex, HEX64 } from "./hex.js";
import {
  conflict,
  malformed,
  notFound,
  ok,
  type HandlerResponseWithHeaders,
} from "./types.js";

export const DEMO_PAIRED_SESSION_CAP = 3;

export interface DemoProviderStatusClient {
  getServerStatus(
    serverId: string,
  ): Promise<{ status: string; ipv4: string | null }>;
}

export interface DemoUsersDeps {
  storage: DemoUsersStorage;
  hetzner: DemoProviderStatusClient;
  audit?: AuditEventStorage;
  now?: () => number;
}

export interface DemoPairingDeps {
  storage: DemoUsersStorage;
  demoIrkKek: Uint8Array;
  postOrder: (
    fqdn: string,
    envelope: { request: PhoneOrder; signature: string },
  ) => Promise<{ status: number }>;
  now?: () => number;
}

export interface DemoPairingBody {
  token?: unknown;
}

function nowMs(deps: DemoUsersDeps): number {
  return (deps.now ?? Date.now)();
}

function publicStatus(row: DemoUserRecord): "none" | "provisioning" | "up" {
  if (row.state === "ready") return row.activeServerId ? "up" : "none";
  if (row.state === "cleanup-only" || row.state === "failed") return "none";
  return "provisioning";
}

export function demoServerFqdn(username: string): string {
  return `home.${username.toLowerCase()}.flagship.services`;
}

export async function handleGetDemoUser(
  deps: DemoUsersDeps,
  username: string,
): Promise<HandlerResponseWithHeaders> {
  const row = await deps.storage.get(username.toLowerCase());
  if (!row) return notFound("no such demo user");
  let provider: { status: string; ipv4: string | null } | null = null;
  if (row.activeServerId) {
    try {
      provider = await deps.hetzner.getServerStatus(row.activeServerId);
    } catch {
      provider = null;
    }
  }
  return ok({
    username: row.username,
    idempotencyKey: row.idempotencyKey,
    state: row.state,
    activeServerId: row.activeServerId,
    activeServerFqdn: row.activeServerFqdn,
    region: row.region,
    size: row.size,
    createdAt: row.createdAt,
    provider,
  });
}

export async function handleListDemoUsers(
  deps: DemoUsersDeps,
): Promise<HandlerResponseWithHeaders> {
  const rows = await deps.storage.list();
  return ok({
    demoUsers: rows.map((row) => ({
      username: row.username,
      idempotencyKey: row.idempotencyKey,
      state: row.state,
      activeServerId: row.activeServerId,
      activeServerFqdn: row.activeServerFqdn,
      createdAt: row.createdAt,
    })),
  });
}

/**
 * Mint one ordinary paired session on a live demo box. Demo usernames are a
 * public capability, but the deterministic demo delegated key remains
 * Worker-held; this endpoint signs only the non-sensitive add-paired-session
 * order and forwards it directly to the demo box. The cloud-config pins that
 * delegated public key as FLAGSHIP_PSK_PUB_HEX. Real-account rows can never
 * enter this path.
 */
export interface DemoShareAcceptDeps {
  storage: DemoUsersStorage;
  demoIrkKek: Uint8Array;
  now?: () => number;
}

/**
 * `POST /api/dev/sample-user/:u/share-key-attestation` — a demo account's
 * device holds no admin root (the operator runs the account; its root is
 * derived here), so `.com` signs that account's request for a per-share key
 * attestation (`flagship/share-key-attestation-request/v1`) with the derived
 * root, and the route hands it to the same handler a real admin device's
 * request goes through (docs/share-a-server.md §5.1). The device derives the
 * per-share admin key and signs #12 itself. Knowing a demo username is the
 * capability, as for pairing; the attestation only ever vouches for a share
 * key. Body `{ keyPubHex }`. Returns the signed request, or a refusal.
 */
export async function demoShareKeyAttestationRequest(
  deps: DemoShareAcceptDeps,
  username: string,
  body: { keyPubHex?: unknown } | undefined,
): Promise<{ ok: true; request: ShareKeyAttestationRequest; signature: string } | { ok: false; response: HandlerResponseWithHeaders }> {
  const row = await deps.storage.get(username.toLowerCase());
  if (!row) return { ok: false, response: notFound("no such demo user") };
  const keyPubHex = body?.keyPubHex;
  if (typeof keyPubHex !== "string" || !/^[0-9a-f]{64}$/.test(keyPubHex)) {
    return { ok: false, response: malformed("keyPubHex must be 64 lowercase hex") };
  }
  const request: ShareKeyAttestationRequest = { username: row.username, keyPubHex, issuedAt: (deps.now ?? Date.now)() };
  const root = deriveDemoAdminRoot(deps.demoIrkKek, row.username);
  return { ok: true, request, signature: bytesToHex(signShareKeyAttestationRequest(request, root)) };
}

export async function handlePairDemoUser(
  deps: DemoPairingDeps,
  username: string,
  body: DemoPairingBody | undefined,
): Promise<HandlerResponseWithHeaders> {
  const token = typeof body?.token === "string" ? body.token.toLowerCase() : "";
  if (!HEX64.test(token)) {
    return malformed("token must be 64-hex");
  }
  const row = await deps.storage.get(username.toLowerCase());
  if (!row) return notFound("no such demo user");
  if (row.state !== "ready" || !row.activeServerFqdn) {
    return conflict("demo server is not ready");
  }

  const issuedAt = (deps.now ?? Date.now)();
  const request: Extract<PhoneOrder, { type: "add-paired-session" }> = {
    type: "add-paired-session",
    serverId: row.activeServerFqdn,
    token,
    issuedAt,
  };
  const signature = bytesToHex(
    signPhoneOrder(request, deriveDemoDelegatedKey(deps.demoIrkKek, row.username)),
  );
  let upstream: { status: number };
  try {
    upstream = await deps.postOrder(row.activeServerFqdn, { request, signature });
  } catch {
    return { status: 502, body: { error: "demo server pairing failed" } };
  }
  if (upstream.status < 200 || upstream.status >= 300) {
    return {
      status: 502,
      body: { error: "demo server rejected the pairing request" },
    };
  }
  await deps.storage.update(row.username, { lastActivityAt: issuedAt });
  return {
    ...ok({ ok: true, fqdn: row.activeServerFqdn }),
    headers: { "cache-control": "private, no-store" },
  };
}

export interface DemoUpdateDeps {
  storage: DemoUsersStorage;
  servers: ServerStorage;
  secretMailbox: SecretMailboxStorage;
  demoIrkKek: Uint8Array;
  now?: () => number;
  ttlMs?: number;
}

export interface DemoUpdateBody {
  targetCommit?: unknown;
  fromCommit?: unknown;
}

/** 14 days — matches the update-deposit lane's TTL. */
const DEMO_UPDATE_TTL_MS = 14 * 24 * 60 * 60 * 1000;
const SHA_RE = /^[0-9a-f]{7,64}$/;

function randomHex(bytes: number): string {
  const b = new Uint8Array(bytes);
  crypto.getRandomValues(b);
  return bytesToHex(b);
}

/**
 * Admin-driven "Update this server" order for a DEMO box.
 *
 * A demo account's admin authority (admin master root + the primary-device
 * `admin` grant) is entirely KEK-derived and Worker-held — demo pairing only
 * ever hands a device a keyless SESSION, never admin authority. So no phone or
 * webapp can sign an `UpdateOrder` for a demo box (the box pins the demo admin
 * root and the update consumer rejects a bare owner-IRK order). This handler is
 * the sanctioned admin path: with the KEK it re-derives the demo account's admin
 * root, signs the order, and deposits the PUBLIC carrier on the box's update
 * lane exactly as `handlePostUpdateDeposit` would — the box then re-verifies the
 * admin signature under its pinned root AND confirms the target commit is
 * maintainer-endorsed (the ReleaseGate) before applying. Admin-gated at the
 * route; it is a dev/demo tool (remove with the other `/api/dev/*` routes at GA).
 *
 * Real USER accounts are unaffected: their phone holds the admin root and signs
 * the order directly — this handler is only for the Worker-custodied demo boxes.
 */
export async function handleOrderDemoUpdate(
  deps: DemoUpdateDeps,
  username: string,
  body: DemoUpdateBody | undefined,
): Promise<HandlerResponseWithHeaders> {
  const now = (deps.now ?? Date.now)();
  const uname = username.toLowerCase();
  const row = await deps.storage.get(uname);
  if (!row) return notFound("no such demo user");
  if (row.state !== "ready" || !row.activeServerId) {
    return conflict("demo server is not ready");
  }

  const targetCommit =
    typeof body?.targetCommit === "string" ? body.targetCommit.trim().toLowerCase() : "";
  const fromCommit =
    typeof body?.fromCommit === "string" ? body.fromCommit.trim().toLowerCase() : "";
  if (!SHA_RE.test(targetCommit)) return malformed("targetCommit must be a git sha (7-64 hex)");
  if (!SHA_RE.test(fromCommit)) return malformed("fromCommit must be a git sha (7-64 hex)");
  if (targetCommit === fromCommit) return malformed("targetCommit equals fromCommit (no-op)");

  const serverDomain = demoServerFqdn(uname);
  const reg = await deps.servers.get(serverDomain);
  if (!reg) return conflict("demo server is not registered");
  if (reg.revokedAt) return conflict("demo server is revoked");

  const admin = deriveDemoAdminRoot(deps.demoIrkKek, uname);
  const order: UpdateOrder = {
    serverDomain,
    targetCommit,
    fromCommit,
    nonce: randomHex(16),
    issuedAt: now,
  };
  const signature = bytesToHex(signUpdateOrder(order, admin));
  // Every box is strict from genesis (0.5 PQ gate B-1): the order carries the demo admin root's hybrid half, under the
  // ML-DSA key demo provisioning bound for it.
  const canonical = canonicalUpdateOrder(order);
  const adminHybrid = new Uint8Array([...admin.privateKey, ...deriveDemoAdminRootMldsaSeed(deps.demoIrkKek, uname)]);
  const pqSignature = { suite: "hybrid-ed25519-mldsa65/v1", signature: bytesToHex(hybridSign(adminHybrid, messagePurpose(canonical), canonical)) };
  const carrierHex = bytesToHex(
    new TextEncoder().encode(JSON.stringify({ order, signature, pqSignature })),
  );
  const expiresAt = now + (deps.ttlMs ?? DEMO_UPDATE_TTL_MS);

  const put = await deps.secretMailbox.putUpdateDeposit({
    serverDomain,
    username: reg.username,
    requestNonceHex: randomHex(32),
    stkPubHex: reg.identityPubKeyHex.toLowerCase(),
    sealedHex: carrierHex,
    issuedAt: now,
    expiresAt,
  });
  if (!put.ok) return conflict(put.reason);

  return {
    ...ok({
      ok: true,
      serverDomain,
      order,
      signerAdminRootPubHex: bytesToHex(admin.publicKey),
      expiresAt,
    }),
    headers: { "cache-control": "private, no-store" },
  };
}

export async function runDemoProvisioningPoller(
  deps: DemoUsersDeps,
  isRegistered: (fqdn: string, createdAt: number) => Promise<boolean>,
): Promise<{ promoted: number }> {
  let promoted = 0;
  for (const row of await deps.storage.list()) {
    if (row.state !== "provisioning" || !row.activeServerId) continue;
    let live: { status: string; ipv4: string | null };
    try {
      live = await deps.hetzner.getServerStatus(row.activeServerId);
    } catch {
      continue;
    }
    if (live.status !== "running") continue;
    const fqdn = row.activeServerFqdn ?? demoServerFqdn(row.username);
    if (!(await isRegistered(fqdn, row.createdAt))) continue;
    const ready = await deps.storage.transition(
      row.username,
      "provisioning",
      "ready",
      {
        activeServerFqdn: fqdn,
        activeServerIp: live.ipv4,
        lastActivityAt: nowMs(deps),
        // The install is over. Leaving the last in-flight phase behind makes a
        // running server advertise mid-install progress forever — especially
        // when the provider server was ADOPTED and never replayed the later
        // phases at all.
        provisionPhase: null,
        provisionPhaseAt: null,
      },
    );
    if (!ready) continue;
    promoted += 1;
    try {
      await deps.audit?.append({
        username: row.username,
        eventKind: "demo-vps-provisioned",
        detail: `serverId=${row.activeServerId} fqdn=${fqdn}`,
        devicePrefix: "",
        postedAt: nowMs(deps),
      });
    } catch {
      // Provisioning remains ready when optional audit storage is unavailable.
    }
  }
  return { promoted };
}

export interface DemoServerBlock {
  fqdn: string;
  status: "none" | "provisioning" | "up";
  ttlIdleMinutes: number;
  phase: string | null;
  phaseAt: number | null;
  lastError?: string;
  ip?: string;
  region?: string;
  serverType?: string;
  image?: string;
}

export function demoServerBlockFromRow(row: DemoUserRecord): DemoServerBlock {
  const status = publicStatus(row);
  return {
    fqdn: row.activeServerFqdn ?? demoServerFqdn(row.username),
    status,
    ttlIdleMinutes: row.ttlIdleMinutes,
    // `phase` describes provisioning PROGRESS. Once the server is up it is
    // meaningless, and reporting a stale one contradicts the status beside it.
    // Suppressed defensively here too, so rows written before the transition
    // learned to clear it don't keep lying.
    phase: status === "up" ? null : (row.provisionPhase ?? null),
    phaseAt: status === "up" ? null : (row.provisionPhaseAt ?? null),
    ...(row.provisionLastError ? { lastError: row.provisionLastError } : {}),
    ...(row.activeServerIp ? { ip: row.activeServerIp } : {}),
    ...(row.region ? { region: row.region } : {}),
    ...(row.size ? { serverType: row.size } : {}),
    ...(row.image ? { image: row.image } : {}),
  };
}
