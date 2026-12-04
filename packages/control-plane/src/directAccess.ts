/**
 * Direct access on `.com` (docs/direct-access-and-domains.md §6 step 3; LOCKED 2026-11-08).
 *
 *   POST /api/accounts/<u>/direct-access          the owner's `direct-access/v1` order for one of its boxes
 *   POST /api/direct-access/address               the box's `direct-address/v1` update (+ the order it sits in)
 *   POST /api/accounts/<u>/direct-names           the owner's `direct-name/v1` order for one name on the direct domain
 *   GET  /api/accounts/<u>/direct-access          (read token) the account's orders, names, zone state, probes
 *   POST /api/accounts/<u>/direct-names/<n>/probe (read token) the outside reachability diagnostic
 *
 * `.com` publishes exactly the records the owner signed and nothing else: no relay fallback for IPv4 visitors, no
 * repointing when a box is down, no health check that changes a record. Orders verify under the account's
 * sensitive-order key (the admin root, or an admin-granted device; the IRK only on an account that pins none), the
 * same rule the box applies. An address update verifies under the registered box's STK and must sit inside the
 * box's newest order. A name follows the box's addresses (the newest accepted update, or before any update the
 * order's exact addresses) unless its own order lists addresses. Each name gets a CAA record pinned to the issuance
 * service's ACME account unless its order turns CAA off.
 *
 * The zone is reconciled per name (`reconcileDirectName`): what the rows say against what the zone holds, by
 * (type, content). Every check is redone at reconcile time, so an admin-root rotation, a removed or transferred box
 * or a deleted account withdraws the records on the next pass.
 *
 * An app in a cluster (live sync: its crown renewed within a day, docs/app-sync-and-failover.md §10) has its direct
 * name follow the crown (owner, 2026-12-04): the records hold the crowned server's own verified direct addresses, and
 * none while the crown is on a server that isn't direct-capable (never the relay). `.com` repoints the name when it
 * moves the crown, and prefers a direct-capable sibling when the crown fails over (`directCrownPreference`).
 */
import {
  canonicalIp,
  checkDirectAddressUpdate,
  DIRECT_APEX,
  directAccessOrderProblem,
  directAccessOrderSha256,
  directLabelOf,
  directNameKind,
  directNameOrderProblem,
  parseDirectAccessOrder,
  parseDirectNameOrder,
  verifyDirectAccessOrder,
  verifyDirectNameOrder,
  type DirectAccessOrder,
  type DirectAddressUpdate,
  type DirectNameOrder,
} from "@flagship/protocol";
import { buildCaaIssueValue } from "@flagship/services-zone";
import { parseServiceId } from "@flagship/protocol";
import type {
  DaemonStatusStorage,
  DeviceCapabilityGrantStorage,
  DirectCertificate,
  DirectAccessRecord,
  DirectAccessStorage,
  DirectNameRecord,
  ServerStorage,
  SyncCrownRow,
  SyncCrownStorage,
  UsernameRecord,
  UsernameStorage,
} from "@flagship/storage";
import { authorizeSensitiveComOp } from "./adminAuthorityGate.js";
import { hexToBytes } from "./hex.js";
import { ok, type HandlerResponseWithHeaders } from "./types.js";

const CLOCK_SKEW_MS = 5 * 60_000;
const HEX_SIG = /^[0-9a-f]{128}$/;
/** TTL of every direct record: the owner's address changes reach resolvers quickly (some ignore TTLs). */
export const DIRECT_RECORD_TTL = 60;
/** How often one name may be probed from outside. */
export const DIRECT_PROBE_MIN_INTERVAL_MS = 60_000;
/** Names one cron run reconciles (each is one list and a few creates/deletes). */
export const DIRECT_NAMES_PER_RUN = 4;
/** A name nothing marked is looked at again after this long (an admin-root rotation announces nothing). */
export const DIRECT_RECHECK_MS = 24 * 3_600_000;

export interface DirectAccessDeps {
  usernames: UsernameStorage;
  servers: ServerStorage;
  directAccess: DirectAccessStorage;
  grants?: DeviceCapabilityGrantStorage;
  /** The boxes' heartbeats: which apps each one runs and when it last reported (the crown's failover preference). */
  daemonStatus?: Pick<DaemonStatusStorage, "get">;
  /** Live sync's crowns: a name of an app in a cluster follows the crowned server. Absent: no app is in a cluster. */
  crowns?: Pick<SyncCrownStorage, "get" | "listForHolder">;
  now?: () => number;
  /** The direct domain. Default `fshp.app`. */
  directApex?: string;
}

/** One record as the zone holds it. */
export interface DirectZoneRecord {
  id: string;
  type: string;
  name: string;
  content: string;
}

/** What reconciling needs from the direct zone's DNS provider (CloudflareDnsClient satisfies it). */
export interface DirectZoneDns {
  list(name: string): Promise<DirectZoneRecord[]>;
  createRecord(r: { name: string; type: "A" | "AAAA" | "CAA"; content: string; data?: { flags: number; tag: string; value: string }; ttl?: number }): Promise<{ id: string }>;
  deleteById(id: string): Promise<unknown>;
}

export interface DesiredRecord {
  type: "A" | "AAAA" | "CAA";
  content: string;
  data?: { flags: number; tag: string; value: string };
}

type Refusal = { status: number; code: string; error: string };
const refuse = (status: number, code: string, error: string): HandlerResponseWithHeaders => ({ status, body: { error, code } });
const fromRefusal = (r: Refusal) => refuse(r.status, r.code, r.error);

function nowOf(deps: { now?: () => number }): number {
  return (deps.now ?? Date.now)();
}

function apexOf(deps: { directApex?: string }): string {
  return (deps.directApex ?? DIRECT_APEX).toLowerCase();
}

interface SignedBody<T> {
  order: T;
  signatureHex: string;
  pqSignature?: unknown;
}

function readSigned<T>(body: unknown, parse: (raw: unknown) => T | null): SignedBody<T> | null {
  if (!body || typeof body !== "object" || Array.isArray(body)) return null;
  const b = body as Record<string, unknown>;
  const order = parse(b.order);
  if (!order || typeof b.signatureHex !== "string") return null;
  const signatureHex = b.signatureHex.toLowerCase();
  if (!HEX_SIG.test(signatureHex)) return null;
  return { order, signatureHex, ...(b.pqSignature !== undefined ? { pqSignature: b.pqSignature } : {}) };
}

/** The sensitive-order rule the box applies (authorizeSensitiveOrder): admin root or admin-granted device, the IRK only when none is pinned. */
export async function authorizeDirectOrder(deps: DirectAccessDeps, user: UsernameRecord, verify: (pub: Uint8Array) => boolean, now: number): Promise<boolean> {
  const a = await authorizeSensitiveComOp(
    { grants: deps.grants, now: () => now },
    { username: user.username, userRec: user, verifyWith: (pub) => verify(hexToBytes(pub)) },
  );
  return a.ok;
}

/** The box, when it is a live server of `username`. */
async function liveServer(deps: DirectAccessDeps, username: string, serverDomain: string) {
  const s = await deps.servers.get(serverDomain.toLowerCase());
  return s && !s.revokedAt && s.username.toLowerCase() === username.toLowerCase() ? s : null;
}

// ── the owner's direct-access order ───────────────────────────────────────

async function takeAccessOrder(deps: DirectAccessDeps, username: string, signed: SignedBody<DirectAccessOrder>, now: number): Promise<{ ok: true; stored: boolean } | Refusal> {
  const { order } = signed;
  const problem = directAccessOrderProblem(order);
  if (problem) return { status: 422, code: problem, error: "That direct access order isn't valid." };
  if (order.issuedAt > now + CLOCK_SKEW_MS) return { status: 422, code: "not-yet-valid", error: "That direct access order is dated in the future." };
  const user = await deps.usernames.get(username);
  if (!user) return { status: 404, code: "unknown-account", error: "No such account." };
  if (!(await liveServer(deps, username, order.serverDomain))) {
    return { status: 403, code: "not-your-server", error: "That server isn't one of this account's servers." };
  }
  if (!(await authorizeDirectOrder(deps, user, (pub) => verifyDirectAccessOrder(order, hexToBytes(signed.signatureHex), pub), now))) {
    return { status: 403, code: "not-admin", error: "Direct access orders must be signed by an admin device of this account." };
  }
  const put = await deps.directAccess.putOrderIfNewer({
    serverDomain: order.serverDomain,
    username,
    orderJson: JSON.stringify(order),
    signatureHex: signed.signatureHex,
    pqSignatureJson: signed.pqSignature !== undefined ? JSON.stringify(signed.pqSignature) : null,
    orderSha256: directAccessOrderSha256(order),
    enabled: order.enabled,
    issuedAt: order.issuedAt,
    updatedAt: now,
  });
  if (put.ok) {
    await markServerNames(deps, order.serverDomain, now);
    return { ok: true, stored: true };
  }
  // The same order again is no replay: the box hands .com the owner's off order too, so the app's own post of that
  // order often arrives second.
  const held = await deps.directAccess.getOrder(order.serverDomain);
  return { ok: true, stored: !!held && held.username === username && held.orderSha256 === directAccessOrderSha256(order) };
}

async function markServerNames(deps: DirectAccessDeps, serverDomain: string, now: number): Promise<void> {
  const names = (await deps.directAccess.listNamesForServer(serverDomain)).map((n) => n.name);
  // The names of the apps this server holds the crown for follow it too, wherever their order points.
  for (const c of deps.crowns ? await deps.crowns.listForHolder(serverDomain.toLowerCase()).catch(() => []) : []) {
    const label = directLabelForService(c.serviceId);
    if (label && !names.includes(label)) names.push(label);
  }
  await deps.directAccess.markPending(names, now);
}

export async function handlePostDirectAccessOrder(deps: DirectAccessDeps, username: string, body: unknown): Promise<HandlerResponseWithHeaders> {
  const u = username.toLowerCase();
  const now = nowOf(deps);
  const signed = readSigned(body, parseDirectAccessOrder);
  if (!signed) return refuse(400, "malformed", "That direct access order can't be read.");
  const r = await takeAccessOrder(deps, u, signed, now);
  if (!("ok" in r)) return fromRefusal(r);
  if (!r.stored) return refuse(409, "replayed", "A newer direct access order is already stored for this server.");
  return ok({ ok: true });
}

// ── the box's address update ──────────────────────────────────────────────

export function parseAddressUpdate(raw: unknown): DirectAddressUpdate | null {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  const u = raw as Record<string, unknown>;
  const keys = ["serverDomain", "orderSha256", "addresses", "port", "issuedAt"];
  const have = Object.keys(u);
  if (have.length !== keys.length || !keys.every((k) => have.includes(k))) return null;
  if (
    typeof u.serverDomain !== "string" ||
    typeof u.orderSha256 !== "string" ||
    !Array.isArray(u.addresses) ||
    !u.addresses.every((a) => typeof a === "string") ||
    typeof u.port !== "number" ||
    typeof u.issuedAt !== "number"
  ) {
    return null;
  }
  return { serverDomain: u.serverDomain, orderSha256: u.orderSha256, addresses: [...(u.addresses as string[])], port: u.port, issuedAt: u.issuedAt };
}

/**
 * `{update, signatureHex, directAccess?: {order, signatureHex, pqSignature?}}`: the shape the box serves at
 * `GET /api/screens/direct-access/address`. The bundled order is taken first when it is newer (the box forwards the
 * order its owner gave it); the update must then sit inside the order `.com` holds.
 */
export async function handlePostDirectAddress(deps: DirectAccessDeps, body: unknown): Promise<HandlerResponseWithHeaders> {
  const now = nowOf(deps);
  const b = body && typeof body === "object" && !Array.isArray(body) ? (body as Record<string, unknown>) : null;
  const update = b ? parseAddressUpdate(b.update) : null;
  const sigHex = b && typeof b.signatureHex === "string" ? b.signatureHex.toLowerCase() : "";
  if (!update || !HEX_SIG.test(sigHex)) return refuse(400, "malformed", "That address update can't be read.");
  const server = await deps.servers.get(update.serverDomain.toLowerCase());
  if (!server || server.revokedAt) return refuse(403, "unknown-server", "That server isn't registered.");
  const username = server.username.toLowerCase();
  if (b!.directAccess !== undefined) {
    const signed = readSigned(b!.directAccess, parseDirectAccessOrder);
    if (!signed) return refuse(400, "malformed", "That direct access order can't be read.");
    const r = await takeAccessOrder(deps, username, signed, now);
    if (!("ok" in r)) return fromRefusal(r);
  }
  const held = await deps.directAccess.getOrder(update.serverDomain);
  const order = held && held.username === username ? parseDirectAccessOrder(safeJson(held.orderJson)) : null;
  if (!order) return refuse(409, "no-order", "This server has no direct access order on record.");
  const check = checkDirectAddressUpdate(update, hexToBytes(sigHex), hexToBytes(server.identityPubKeyHex), order, { serverDomain: server.serverDomain, now });
  if (!check.ok) return refuse(check.reason === "bad-signature" ? 403 : 422, check.reason, "That address update doesn't fit this server's direct access order.");
  const put = await deps.directAccess.putUpdateIfNewer(update.serverDomain, update.orderSha256, {
    updateJson: JSON.stringify(update),
    updateSignatureHex: sigHex,
    updateIssuedAt: update.issuedAt,
    updatedAt: now,
  });
  if (put.ok) await markServerNames(deps, update.serverDomain, now);
  return ok({ ok: true, stored: put.ok, serverDomain: server.serverDomain });
}

// ── the owner's name order ────────────────────────────────────────────────

export async function handlePostDirectName(deps: DirectAccessDeps, username: string, body: unknown): Promise<HandlerResponseWithHeaders> {
  const u = username.toLowerCase();
  const now = nowOf(deps);
  const apex = apexOf(deps);
  const signed = readSigned(body, parseDirectNameOrder);
  if (!signed) return refuse(400, "malformed", "That direct name order can't be read.");
  const { order } = signed;
  const problem = directNameOrderProblem(order, apex);
  if (problem) return refuse(422, problem, "That direct name order isn't valid.");
  if (order.issuedAt > now + CLOCK_SKEW_MS) return refuse(422, "not-yet-valid", "That direct name order is dated in the future.");
  const label = directLabelOf(order.name, apex)!;
  const kind = directNameKind(label)!;
  if (kind.kind === "vanity") return refuse(403, "vanity-not-available", "Chosen names on the direct domain aren't available yet.");
  if (kind.creator !== u) return refuse(403, "not-your-name", "A derived direct name must end in this account's own name.");
  const user = await deps.usernames.get(u);
  if (!user) return refuse(404, "unknown-account", "No such account.");
  if (!(await liveServer(deps, u, order.serverDomain))) return refuse(403, "not-your-server", "That server isn't one of this account's servers.");
  if (!(await authorizeDirectOrder(deps, user, (pub) => verifyDirectNameOrder(order, hexToBytes(signed.signatureHex), pub, apex), now))) {
    return refuse(403, "not-admin", "Direct name orders must be signed by an admin device of this account.");
  }
  const put = await deps.directAccess.putNameIfNewer({
    name: label,
    username: u,
    kind: kind.kind,
    serverDomain: order.serverDomain,
    enabled: order.enabled,
    orderJson: JSON.stringify(order),
    signatureHex: signed.signatureHex,
    pqSignatureJson: signed.pqSignature !== undefined ? JSON.stringify(signed.pqSignature) : null,
    issuedAt: order.issuedAt,
    now,
  });
  if (!put.ok) {
    return put.reason === "taken"
      ? refuse(409, "taken", "That direct name belongs to another account.")
      : refuse(409, "replayed", "A newer order for this direct name is already stored.");
  }
  return ok({ ok: true, name: order.name });
}

// ── the crown: a direct name in a cluster ─────────────────────────────────

/** An app counts as in a cluster (live sync on) while its crown was renewed within this long (as for `sync.apps`). */
export const DIRECT_CLUSTER_ACTIVE_MS = 24 * 3_600_000;
/** A sibling counts as alive for the crown's preference while its last heartbeat (every 5 min) is this recent. */
export const DIRECT_SIBLING_ALIVE_MS = 11 * 60_000;
/**
 * How long after the crown went stale `.com` keeps it from a server that isn't direct-capable while a direct-capable
 * sibling is alive: enough for the claimant to stand down and the sibling to win the name and ask (manager.ts).
 * After it, anyone may take the crown, so a sibling that never asks can't keep the app down.
 */
export const DIRECT_PREFER_WINDOW_MS = 120_000;

/** The direct label of an app (`<slug>--<creator>`), or null for a malformed service id. */
export function directLabelForService(serviceId: string): string | null {
  const id = parseServiceId(serviceId);
  return id ? `${id.slug}--${id.creator}`.toLowerCase() : null;
}

/** The app (service id `<creator>--<slug>`) a derived direct label names, or null. */
export function serviceForDirectLabel(label: string): string | null {
  const kind = directNameKind(label);
  return kind && kind.kind === "derived" ? `${kind.creator}--${kind.slug}` : null;
}

/** Whether the account has a live (on, not suspended) direct name for the app. */
export async function appHasDirectName(directAccess: Pick<DirectAccessStorage, "getName"> | undefined, username: string, serviceId: string): Promise<boolean> {
  const label = directLabelForService(serviceId);
  if (!directAccess || !label) return false;
  const rec = await directAccess.getName(label);
  return !!rec && rec.enabled && !rec.suspendedAt && rec.username.toLowerCase() === username.toLowerCase();
}

/** The crown an app in a cluster holds (renewed within DIRECT_CLUSTER_ACTIVE_MS), or null. */
export async function activeCrown(deps: Pick<DirectAccessDeps, "crowns">, username: string, serviceId: string, now: number): Promise<SyncCrownRow | null> {
  const c = deps.crowns ? await deps.crowns.get(username.toLowerCase(), serviceId).catch(() => null) : null;
  return c && now - c.confirmedAt <= DIRECT_CLUSTER_ACTIVE_MS ? c : null;
}

/**
 * A server's verified direct-access state (`verifiedAccess`), when it is a live server of the account. Direct-capable
 * (it can carry the direct name) = the owner's order is on and gives addresses (the box's newest update inside it, or
 * the order's exact addresses): what direct mode publishes.
 */
export async function serverDirectAccess(
  deps: DirectAccessDeps,
  user: UsernameRecord,
  serverDomain: string,
  now: number,
): Promise<DesiredInput["access"]> {
  const s = await liveServer(deps, user.username, serverDomain);
  if (!s) return null;
  return verifiedAccess(deps, user, s.identityPubKeyHex, await deps.directAccess.getOrder(s.serverDomain.toLowerCase()), now);
}

export function accessAddresses(access: DesiredInput["access"]): string[] {
  if (!access || !access.order.enabled) return [];
  return access.update ? access.update.addresses : access.order.addresses;
}

async function heartbeat(deps: Pick<DirectAccessDeps, "daemonStatus">, serverDomain: string): Promise<{ at: number; runs: string[] | null }> {
  const row = await deps.daemonStatus?.get(serverDomain).catch(() => undefined);
  let runs: string[] | null = null;
  try {
    const r = row?.reportJson ? (JSON.parse(row.reportJson) as { runsServices?: unknown }) : {};
    if (Array.isArray(r.runsServices)) runs = r.runsServices.filter((x): x is string => typeof x === "string");
  } catch {
    /* a corrupt row says nothing */
  }
  return { at: row?.lastReported ?? 0, runs };
}

/**
 * The crown's failover preference (owner, 2026-12-04): for an app with a direct name, a server that isn't
 * direct-capable doesn't take the crown from a stale holder while a direct-capable sibling of the account that has
 * the app is alive (heartbeat within DIRECT_SIBLING_ALIVE_MS). Returns that sibling, or null when the claim may go
 * ahead. The holder and the claimant are never the sibling.
 */
export function directCrownPreference(deps: DirectAccessDeps) {
  return {
    async preferredOver(username: string, serviceId: string, claimant: string, holder: string, now: number): Promise<string | null> {
      if (!(await appHasDirectName(deps.directAccess, username, serviceId))) return null;
      const user = await deps.usernames.get(username.toLowerCase());
      if (!user) return null;
      if (accessAddresses(await serverDirectAccess(deps, user, claimant, now)).length > 0) return null;
      const slug = parseServiceId(serviceId)?.slug;
      const others = (await deps.servers.listForUser(username.toLowerCase())).filter(
        (s) => !s.revokedAt && ![claimant.toLowerCase(), holder.toLowerCase()].includes(s.serverDomain.toLowerCase()),
      );
      for (const s of others) {
        const hb = await heartbeat(deps, s.serverDomain);
        if (now - hb.at > DIRECT_SIBLING_ALIVE_MS || !slug || !hb.runs?.includes(slug)) continue;
        if (accessAddresses(await serverDirectAccess(deps, user, s.serverDomain, now)).length > 0) return s.serverDomain.toLowerCase();
      }
      return null;
    },
  };
}

export type DirectCrownPreference = ReturnType<typeof directCrownPreference>;

/**
 * Whether a server may hold a certificate for an app's direct name because the app is in a cluster (owner,
 * 2026-12-04: each direct-capable copy serves the name at once after taking the crown, so it holds the certificate
 * ahead): the name is live and the owner's order verifies, the app's crown is active, and the server is a live server
 * of the account with direct access on that reports the app.
 */
export async function mayHoldClusterDirectName(deps: DirectAccessDeps, label: string, serverDomain: string, now: number): Promise<boolean> {
  const row = await deps.directAccess.getName(label.toLowerCase());
  const serviceId = serviceForDirectLabel(label.toLowerCase());
  if (!row || !serviceId || !row.enabled || row.suspendedAt) return false;
  if (!(await activeCrown(deps, row.username, serviceId, now))) return false;
  const user = await deps.usernames.get(row.username);
  if (!user) return false;
  const name = parseDirectNameOrder(safeJson(row.orderJson));
  if (!name || !(await authorizeDirectOrder(deps, user, (pub) => verifyDirectNameOrder(name, hexToBytes(row.signatureHex), pub, apexOf(deps)), now))) return false;
  const access = await serverDirectAccess(deps, user, serverDomain, now);
  if (!access || !access.order.enabled) return false;
  const slug = parseServiceId(serviceId)?.slug;
  return !!slug && !!(await heartbeat(deps, serverDomain.toLowerCase())).runs?.includes(slug);
}

// ── what the zone should hold ─────────────────────────────────────────────

export type DesiredReason =
  | "off"
  | "suspended"
  | "account-gone"
  | "server-gone"
  | "order-unverified"
  | "direct-access-off"
  | "no-addresses"
  | "caa-account-unknown"
  /** The app is in a cluster and its crown is on a server that isn't direct-capable: the name answers nothing. */
  | "crown-not-direct";

export interface DesiredInput {
  name: DirectNameOrder;
  suspended: boolean;
  /** The box's direct-access state, already verified, or null. */
  access: { order: DirectAccessOrder; update: DirectAddressUpdate | null } | null;
  /** The issuance service's ACME account URL, for the pinned CAA. */
  caaAccountUri: string | null;
  /**
   * The app is in a cluster: the name follows the crowned server, whose verified state `access` is (its order's own
   * addresses are not used), and has no record while that server isn't direct-capable.
   */
  crownHolder?: string;
}

/** The records a name should have, or the reason it has none. Pure. */
export function desiredDirectRecords(i: DesiredInput): { records: DesiredRecord[]; reason: DesiredReason | null } {
  const none = (reason: DesiredReason) => ({ records: [], reason });
  if (i.suspended) return none("suspended");
  if (!i.name.enabled) return none("off");
  let addresses = i.crownHolder ? accessAddresses(i.access) : i.name.addresses;
  if (i.crownHolder && addresses.length === 0) return none("crown-not-direct");
  if (addresses.length === 0) {
    if (!i.access || !i.access.order.enabled) return none("direct-access-off");
    addresses = i.access.update ? i.access.update.addresses : i.access.order.addresses;
  }
  addresses = [...new Set(addresses.filter((a) => canonicalIp(a) === a))].sort();
  if (addresses.length === 0) return none("no-addresses");
  if (i.name.caa === "pin" && !i.caaAccountUri) return none("caa-account-unknown");
  const records: DesiredRecord[] = addresses.map((a) => ({ type: a.includes(":") ? "AAAA" : "A", content: a }));
  if (i.name.caa === "pin") {
    const value = buildCaaIssueValue({ accountUri: i.caaAccountUri! });
    records.push({ type: "CAA", content: caaContent(0, "issue", value), data: { flags: 0, tag: "issue", value } });
    records.push({ type: "CAA", content: caaContent(0, "issuewild", ";"), data: { flags: 0, tag: "issuewild", value: ";" } });
  }
  return { records, reason: null };
}

const caaContent = (flags: number, tag: string, value: string) => `${flags} ${tag} "${value}"`;

function safeJson(s: string | null | undefined): unknown {
  try {
    return s ? JSON.parse(s) : null;
  } catch {
    return null;
  }
}

/**
 * Re-verify a name's state as of now: the account and box still stand, and both orders and the box's update still
 * verify under today's keys. Returns the input for `desiredDirectRecords`, or the reason nothing may be published.
 */
export async function directNameState(
  deps: DirectAccessDeps,
  row: DirectNameRecord,
  caaAccountUri: string | null,
): Promise<{ input: DesiredInput } | { reason: DesiredReason }> {
  const now = nowOf(deps);
  const apex = apexOf(deps);
  const name = parseDirectNameOrder(safeJson(row.orderJson));
  if (!name) return { reason: "order-unverified" };
  const user = await deps.usernames.get(row.username);
  if (!user) return { reason: "account-gone" };
  if (!name.enabled && !row.suspendedAt) return { input: { name, suspended: false, access: null, caaAccountUri } };
  // An app in a cluster: the name follows the crown (the order's own server may be gone or a copy now).
  const serviceId = serviceForDirectLabel(row.name);
  const crown = serviceId ? await activeCrown(deps, row.username, serviceId, now) : null;
  const server = crown ? null : await liveServer(deps, row.username, name.serverDomain);
  if (!crown && !server) return { reason: "server-gone" };
  if (!(await authorizeDirectOrder(deps, user, (pub) => verifyDirectNameOrder(name, hexToBytes(row.signatureHex), pub, apex), now))) {
    return { reason: "order-unverified" };
  }
  if (crown) {
    const access = await serverDirectAccess(deps, user, crown.holder, now);
    return { input: { name, suspended: !!row.suspendedAt, access, caaAccountUri, crownHolder: crown.holder } };
  }
  if (!server) return { reason: "server-gone" };
  let access: DesiredInput["access"] = null;
  if (name.addresses.length === 0) access = await verifiedAccess(deps, user, server.identityPubKeyHex, await deps.directAccess.getOrder(name.serverDomain), now);
  return { input: { name, suspended: !!row.suspendedAt, access, caaAccountUri } };
}

async function verifiedAccess(
  deps: DirectAccessDeps,
  user: UsernameRecord,
  stkHex: string,
  held: DirectAccessRecord | null,
  now: number,
): Promise<DesiredInput["access"]> {
  if (!held || held.username !== user.username.toLowerCase()) return null;
  const order = parseDirectAccessOrder(safeJson(held.orderJson));
  if (!order) return null;
  if (!(await authorizeDirectOrder(deps, user, (pub) => verifyDirectAccessOrder(order, hexToBytes(held.signatureHex), pub), now))) return null;
  let update: DirectAddressUpdate | null = null;
  const u = parseAddressUpdate(safeJson(held.updateJson));
  if (u && held.updateSignatureHex && HEX_SIG.test(held.updateSignatureHex)) {
    const check = checkDirectAddressUpdate(u, hexToBytes(held.updateSignatureHex), hexToBytes(stkHex), order, { serverDomain: order.serverDomain, now });
    if (check.ok) update = u;
  }
  return { order, update };
}

// ── publishing ────────────────────────────────────────────────────────────

export interface PublishDeps extends DirectAccessDeps {
  dns: DirectZoneDns;
  caaAccountUri: string | null;
}

/**
 * Make the zone hold exactly what one name should: delete records at the name that aren't wanted (any type the
 * publisher writes), create the missing ones, record the outcome. A name whose account is gone is withdrawn and its
 * row dropped, which releases it.
 */
export async function reconcileDirectName(
  deps: PublishDeps,
  row: DirectNameRecord,
  attempt = 0,
): Promise<{ state: "published" | "empty" | "pending"; reason: string | null }> {
  const now = nowOf(deps);
  const fqdn = `${row.name}.${apexOf(deps)}`;
  const st = await directNameState(deps, row, deps.caaAccountUri);
  const want = "input" in st ? desiredDirectRecords(st.input) : { records: [], reason: st.reason };
  try {
    const held = (await deps.dns.list(fqdn)).filter((r) => r.name.toLowerCase() === fqdn && (r.type === "A" || r.type === "AAAA" || r.type === "CAA"));
    const key = (t: string, c: string) => `${t} ${c}`;
    const wanted = new Set(want.records.map((r) => key(r.type, r.content)));
    for (const r of held) if (!wanted.has(key(r.type, r.content))) await deps.dns.deleteById(r.id);
    const have = new Set(held.map((r) => key(r.type, r.content)));
    for (const r of want.records) {
      if (have.has(key(r.type, r.content))) continue;
      await deps.dns.createRecord({ name: fqdn, type: r.type, content: r.content, ...(r.data ? { data: r.data } : {}), ttl: DIRECT_RECORD_TTL });
    }
  } catch (e) {
    const error = e instanceof Error ? e.message.slice(0, 300) : String(e);
    await deps.directAccess.setPublished(row.name, row.updatedAt, { publishedJson: row.publishedJson, state: "pending", reason: want.reason, error, now });
    return { state: "pending", reason: want.reason };
  }
  const state = want.records.length > 0 ? "published" : "empty";
  const publishedJson = JSON.stringify(want.records.map((r) => ({ type: r.type, content: r.content })));
  if (want.reason === "account-gone") {
    await deps.directAccess.delete(row.name);
  } else if (!(await deps.directAccess.setPublished(row.name, row.updatedAt, { publishedJson, state, reason: want.reason, error: null, now }))) {
    // The row changed while this pass wrote the zone (an order's own reconcile overlapping another, or the cron), so
    // these writes may have landed after a newer pass finished: go again from the row as it is now.
    const fresh = await deps.directAccess.getName(row.name);
    if (!fresh) return { state, reason: want.reason };
    if (attempt < 2) return reconcileDirectName(deps, fresh, attempt + 1);
    await deps.directAccess.markPending([row.name], nowOf(deps));
    return { state: "pending", reason: want.reason };
  }
  return { state, reason: want.reason };
}

/** The cron pass: reconcile the oldest pending names, then names not checked for a day. */
export async function runDirectNamesPublish(deps: PublishDeps, limit = DIRECT_NAMES_PER_RUN): Promise<{ reconciled: number; failed: number }> {
  const rows = await deps.directAccess.listPending(limit, nowOf(deps) - DIRECT_RECHECK_MS);
  let failed = 0;
  for (const row of rows) {
    const r = await reconcileDirectName(deps, row);
    if (r.state === "pending") failed++;
  }
  return { reconciled: rows.length, failed };
}

// ── reading it back, and the outside probe ────────────────────────────────

function nameView(row: DirectNameRecord, apex: string, certificates: DirectCertificate[]) {
  const order = parseDirectNameOrder(safeJson(row.orderJson));
  const fqdn = `${row.name}.${apex}`;
  const cert = certificates.find((c) => c.fqdn === fqdn && c.serverDomain === row.serverDomain.toLowerCase());
  return {
    name: `${row.name}.${apex}`,
    kind: row.kind,
    serverDomain: row.serverDomain,
    enabled: row.enabled,
    caa: order?.caa ?? "pin",
    addresses: order?.addresses ?? [],
    issuedAt: row.issuedAt,
    state: row.publishState,
    reason: row.publishReason ?? null,
    error: row.publishError ?? null,
    published: safeJson(row.publishedJson) ?? [],
    publishedAt: row.publishedAt ?? null,
    suspended: row.suspendedAt ? { at: row.suspendedAt, reason: row.suspendedReason ?? null } : null,
    probe: row.probeJson ? { at: row.probeAt ?? null, ...(safeJson(row.probeJson) as object) } : null,
    // The box's certificate for the name, issued as soon as the owner's order verified, before any record exists.
    certificate: cert ? { notAfter: cert.notAfter } : null,
    // Every server of the account holding a certificate for the name: in a cluster each direct-capable copy holds one
    // ahead of the crown (mayHoldClusterDirectName).
    holders: certificates.filter((c) => c.fqdn === fqdn).map((c) => ({ serverDomain: c.serverDomain, notAfter: c.notAfter })),
    // The signed order itself, so a box (and an app) checks the owner's signature instead of trusting this list.
    order,
    signatureHex: row.signatureHex,
    ...(row.pqSignatureJson ? { pqSignature: safeJson(row.pqSignatureJson) } : {}),
  };
}

/** The account's direct-access state for its apps (the read token gates the route). */
export async function handleGetDirectAccess(deps: DirectAccessDeps, username: string): Promise<HandlerResponseWithHeaders> {
  const u = username.toLowerCase();
  const apex = apexOf(deps);
  const [orders, names, certificates] = await Promise.all([
    deps.directAccess.listOrdersForUser(u),
    deps.directAccess.listNamesForUser(u),
    deps.directAccess.directCertificatesForUser(u, nowOf(deps)),
  ]);
  return ok({
    apex,
    servers: orders.map((o) => {
      const order = parseDirectAccessOrder(safeJson(o.orderJson));
      const update = parseAddressUpdate(safeJson(o.updateJson));
      return {
        serverDomain: o.serverDomain,
        on: o.enabled,
        addresses: order?.addresses ?? [],
        prefixes: order?.prefixes ?? [],
        port: order?.port ?? null,
        issuedAt: o.issuedAt,
        boxAddresses: update?.addresses ?? null,
        boxReportedAt: update?.issuedAt ?? null,
        // The owner's signed order itself, so a box that missed it (off, or still under its old name after a rename)
        // picks it up and verifies it there.
        ...(order ? { signed: { order, signatureHex: o.signatureHex, ...(o.pqSignatureJson ? { pqSignature: safeJson(o.pqSignatureJson) } : {}) } } : {}),
      };
    }),
    names: names.map((n) => nameView(n, apex, certificates)),
  });
}

export interface DirectProbeResult {
  /** Did an HTTPS request to the name finish a TLS handshake valid for the name? */
  ok: boolean;
  status?: number;
  error?: string;
}

/** Reaches a direct name from outside the owner's network (the Worker's `fetch`, in production). */
export interface DirectProber {
  https(fqdn: string, port: number): Promise<DirectProbeResult>;
}

/**
 * The outside reachability diagnostic (§5): an HTTPS request to the published name. A diagnostic, never a gate:
 * the answer is stored for the owner's apps and changes no record. With the default CAA only the owner's box can
 * hold a valid certificate for the name, so an answer that completes TLS came from it (or, with CAA off, from the
 * host the owner chose).
 */
export async function handleProbeDirectName(
  deps: DirectAccessDeps & { prober: DirectProber },
  username: string,
  label: string,
): Promise<HandlerResponseWithHeaders> {
  const now = nowOf(deps);
  const apex = apexOf(deps);
  const row = await deps.directAccess.getName(label.toLowerCase());
  if (!row || row.username !== username.toLowerCase()) return refuse(404, "unknown-name", "No such direct name on this account.");
  if (row.probeAt && now - row.probeAt < DIRECT_PROBE_MIN_INTERVAL_MS) {
    return refuse(429, "probe-too-soon", "This name was checked a moment ago. Try again in a minute.");
  }
  const published = (safeJson(row.publishedJson) as Array<{ type: string; content: string }> | null) ?? [];
  const addresses = published.filter((r) => r.type === "A" || r.type === "AAAA").map((r) => r.content);
  let result: { reachable: boolean | null; addresses: string[]; https?: DirectProbeResult; why?: string };
  if (addresses.length === 0) {
    result = { reachable: null, addresses, why: "not-published" };
  } else {
    const access = await deps.directAccess.getOrder(row.serverDomain);
    const port = parseDirectAccessOrder(safeJson(access?.orderJson))?.port ?? 443;
    let https: DirectProbeResult;
    try {
      https = await deps.prober.https(`${row.name}.${apex}`, port);
    } catch (e) {
      https = { ok: false, error: e instanceof Error ? e.message.slice(0, 200) : String(e) };
    }
    result = { reachable: https.ok, addresses, https };
  }
  await deps.directAccess.setProbe(row.name, JSON.stringify(result), now);
  return ok({ name: `${row.name}.${apex}`, at: now, ...result });
}
