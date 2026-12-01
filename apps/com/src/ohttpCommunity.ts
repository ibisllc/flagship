/**
 * Community OHTTP relays (docs/outbound-proxy.md "Community relays"): volunteers register relays, `.com` checks them,
 * and the healthy ones go into a list signed by the online CA key that phones and boxes pick from.
 *
 *   POST /api/ohttp/relays/register     a volunteer's signed registration (rateLimit.ts "ohttp-relay-register")
 *   GET  /api/ohttp/relays/<relayId>    the relay's state and last check, for its operator
 *   POST /api/admin/ohttp-relays        (x-admin-secret) {op: list | pause | resume | ban | unban}; `npm run ohttp-relays`
 *   cron "ohttp-community"              checks a few relays, then re-signs the list
 *
 * `OHTTP_COMMUNITY`: "off" (default: none of this), "register" (registration and checks, no list served), "on".
 * Nothing here can break a payment or a box: a missing or stale list only means clients use the listed relays.
 */
import {
  afterCheck,
  asnFromCymruTxt,
  authorizeAdmin,
  caKeypairFromEnv,
  CLOUDFLARE_ASN,
  communityRelayWeight,
  cymruQueryName,
  ipPrefixOf,
  isRelayHealthy,
  ohttpGatewayKeysFromEnv,
  OHTTP_GATEWAY_PATH,
  OHTTP_PROBE_PATH,
  PENDING_DROP_AFTER_MS,
  PLACEMENT_MAX_AGE_MS,
  RELAYS_PER_OPERATOR,
  selectCommunityList,
  type CommunityRelayRow,
  type CommunityRelayState,
} from "@flagship/control-plane";
import {
  COMMUNITY_LIST_TTL_MS,
  communityRelayId,
  decapsulateOhttpResponse,
  decodeBhttpResponse,
  encapsulateOhttpRequest,
  encodeBhttpRequest,
  OHTTP_RELAY_CANARY_HEADER,
  OHTTP_RELAY_HEALTH_PATH,
  OHTTP_REQUEST_MEDIA_TYPE,
  OHTTP_RESPONSE_MEDIA_TYPE,
  signCommunityList,
  verifyCommunityHealth,
  verifyCommunityRegistration,
  type CommunityRelayList,
  type OhttpKeyConfig,
} from "@flagship/protocol";
import type { D1Database } from "@flagship/storage";
import { gymCommunityListRows, type GymSeamEnv } from "./gymSeams05.js";

export interface OhttpCommunityEnv extends GymSeamEnv {
  DB?: D1Database;
  OHTTP_COMMUNITY?: string;
  OHTTP_GATEWAY_KEYS?: string;
  FLAGSHIP_ADMIN_SECRET?: string;
  FLAGSHIP_CA_PRIV_HEX?: string;
  FLAGSHIP_CA_ISSUER?: string;
  CONTROL_APEX?: string;
}

export const COMMUNITY_REGISTER_PATH = "/api/ohttp/relays/register";
export const COMMUNITY_STATUS_RE = /^\/api\/ohttp\/relays\/([0-9a-f]{32})$/;
export const COMMUNITY_ADMIN_PATH = "/api/admin/ohttp-relays";
/** Relays one cron run checks (each: two fetches, a D1 write, and three DNS lookups once a day). */
export const COMMUNITY_CHECKS_PER_RUN = 5;
const CHECK_TIMEOUT_MS = 10_000;
/** An active relay is checked again before any pending one once its last check is this old. */
export const ACTIVE_RECHECK_MS = 12 * 3_600_000;
/** New registrations are refused while this many relays wait for their first pass. */
export const PENDING_MAX = 100;
const DOH = "https://cloudflare-dns.com/dns-query";

export type CommunityMode = "off" | "register" | "on";
export function communityMode(env: { OHTTP_COMMUNITY?: string }): CommunityMode {
  const v = (env.OHTTP_COMMUNITY ?? "").trim().toLowerCase();
  return v === "on" ? "on" : v === "register" ? "register" : "off";
}

const json = (body: unknown, status = 200, extra: Record<string, string> = {}) =>
  new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json", "cache-control": "no-store", ...extra } });

const hexOf = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
const randomHex = (n: number) => hexOf(crypto.getRandomValues(new Uint8Array(n)));

interface DbRow {
  relay_id: string;
  url: string;
  operator_key: string;
  contact: string;
  policy: string;
  registered_at: number;
  state: CommunityRelayState;
  last_check_at: number | null;
  last_check_ok: number | null;
  last_check_detail: string | null;
  consecutive_failures: number;
  healthy_since: number | null;
  checks_ok: number;
  checks_failed: number;
  ip_prefix: string | null;
  asn: string | null;
  placed_at: number | null;
}

function rowOf(r: DbRow): CommunityRelayRow {
  return {
    relayId: r.relay_id,
    url: r.url,
    operatorKey: r.operator_key,
    state: r.state,
    lastCheckAt: r.last_check_at === null ? null : Number(r.last_check_at),
    lastCheckOk: r.last_check_ok === null ? null : Number(r.last_check_ok) === 1,
    consecutiveFailures: Number(r.consecutive_failures) || 0,
    healthySince: r.healthy_since === null ? null : Number(r.healthy_since),
    ipPrefix: r.ip_prefix,
    asn: r.asn,
  };
}

const apexOf = (env: OhttpCommunityEnv) => env.CONTROL_APEX ?? "flagshipserver.com";
const gatewayUrlOf = (apex: string) => `https://${apex}${OHTTP_GATEWAY_PATH}`;

// ── the list ─────────────────────────────────────────────────────────────

/** The signed list for `GET /api/ohttp/config` (`community`), or undefined: not "on", none signed yet, or expired. */
export async function communityListForConfig(env: OhttpCommunityEnv, now = Date.now()): Promise<CommunityRelayList | undefined> {
  if (communityMode(env) !== "on" || !env.DB) return undefined;
  try {
    const r = await env.DB.prepare("SELECT expires_at, body FROM ohttp_community_list WHERE id = 1").first<{ expires_at: number; body: string }>();
    if (!r || Number(r.expires_at) <= now) return undefined;
    return JSON.parse(r.body) as CommunityRelayList;
  } catch {
    return undefined;
  }
}

/** Select, sign with the online CA key and store the list (only in "on"). */
export async function publishCommunityList(env: OhttpCommunityEnv, now: number): Promise<CommunityRelayList | null> {
  if (communityMode(env) !== "on" || !env.DB) return null;
  const rows = await env.DB.prepare("SELECT * FROM ohttp_community_relays WHERE state = 'active'").all<DbRow>();
  // GYM BRANCH: gymCommunityListRows lists a relay after one passed check on the gym Worker (gymSeams05.ts).
  const relays = selectCommunityList(gymCommunityListRows(env, (rows.results ?? []).map(rowOf)), now);
  const ca = caKeypairFromEnv({ FLAGSHIP_CA_PRIV_HEX: env.FLAGSHIP_CA_PRIV_HEX, FLAGSHIP_CA_ISSUER: env.FLAGSHIP_CA_ISSUER });
  const list = signCommunityList({ issuedAt: now, expiresAt: now + COMMUNITY_LIST_TTL_MS, relays }, ca.keypair.privateKey);
  await env.DB.prepare(
    `INSERT INTO ohttp_community_list (id, issued_at, expires_at, body) VALUES (1, ?1, ?2, ?3)
     ON CONFLICT(id) DO UPDATE SET issued_at = excluded.issued_at, expires_at = excluded.expires_at, body = excluded.body`,
  )
    .bind(list.issuedAt, list.expiresAt, JSON.stringify(list))
    .run();
  return list;
}

// ── public routes ────────────────────────────────────────────────────────

/** The community routes, or null for any other path. */
export async function tryOhttpCommunity(request: Request, url: URL, env: OhttpCommunityEnv, now = Date.now()): Promise<Response | null> {
  if (url.pathname === COMMUNITY_ADMIN_PATH) return handleCommunityAdmin(request, env, now);
  const isRegister = url.pathname === COMMUNITY_REGISTER_PATH;
  const status = COMMUNITY_STATUS_RE.exec(url.pathname);
  if (!isRegister && !status) return null;
  if (communityMode(env) === "off" || !env.DB) return json({ error: "Community relays aren't open yet.", code: "community-relays-off" }, 404);
  const db = env.DB;
  if (isRegister) {
    if (request.method !== "POST") return json({ error: "method not allowed" }, 405);
    let body: unknown;
    try {
      body = await request.json();
    } catch {
      return json({ error: "body must be JSON", code: "bad-shape" }, 400);
    }
    const v = verifyCommunityRegistration(body, { controlApex: apexOf(env), now });
    if (!v.ok) return json({ error: "The registration was refused.", code: v.code }, 400);
    const reg = v.reg;
    const banned = await db.prepare("SELECT 1 AS b FROM ohttp_banned_operators WHERE operator_key = ?1").bind(reg.operatorKey).first<{ b: number }>();
    if (banned) return json({ error: "This operator key is banned.", code: "operator-banned" }, 403);
    const relayId = communityRelayId(reg.url);
    const existing = await db.prepare("SELECT operator_key, state FROM ohttp_community_relays WHERE relay_id = ?1").bind(relayId).first<{ operator_key: string; state: CommunityRelayState }>();
    if (existing) {
      if (existing.operator_key !== reg.operatorKey) return json({ error: "Another operator key registered this URL.", code: "url-taken" }, 409);
      if (existing.state === "banned") return json({ error: "This relay is banned.", code: "relay-banned" }, 403);
      await db.prepare("UPDATE ohttp_community_relays SET contact = ?2, policy = ?3 WHERE relay_id = ?1").bind(relayId, reg.contact, reg.policy).run();
      return json({ relayId, state: existing.state });
    }
    const pending = await db.prepare("SELECT COUNT(*) AS n FROM ohttp_community_relays WHERE state = 'pending'").first<{ n: number }>();
    if (Number(pending?.n ?? 0) >= PENDING_MAX) {
      return json({ error: "Too many relays are waiting for their first check. Try again tomorrow.", code: "registrations-full" }, 503);
    }
    const count = await db
      .prepare("SELECT COUNT(*) AS n FROM ohttp_community_relays WHERE operator_key = ?1 AND state != 'banned'")
      .bind(reg.operatorKey)
      .first<{ n: number }>();
    if (Number(count?.n ?? 0) >= RELAYS_PER_OPERATOR) {
      return json({ error: `One operator key may register at most ${RELAYS_PER_OPERATOR} relays.`, code: "operator-cap" }, 409);
    }
    await db
      .prepare(
        `INSERT INTO ohttp_community_relays (relay_id, url, operator_key, contact, policy, registered_at, state)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'pending')`,
      )
      .bind(relayId, reg.url, reg.operatorKey, reg.contact, reg.policy, now)
      .run();
    return json({ relayId, state: "pending" }, 201);
  }
  if (request.method !== "GET") return json({ error: "method not allowed" }, 405);
  const r = await db.prepare("SELECT * FROM ohttp_community_relays WHERE relay_id = ?1").bind(status![1]).first<DbRow>();
  if (!r) return json({ error: "No such relay.", code: "not-found" }, 404);
  const row = rowOf(r);
  const list = await communityListForConfig(env, now);
  const listed = list?.relays.find((x) => x.url === r.url);
  return json({
    relayId: r.relay_id,
    url: r.url,
    state: r.state,
    healthy: isRelayHealthy(row, now),
    healthySince: row.healthySince,
    listed: !!listed,
    weight: listed?.weight ?? null,
    lastCheck: row.lastCheckAt === null ? null : { at: row.lastCheckAt, ok: row.lastCheckOk, detail: r.last_check_detail },
  });
}

// ── checks ───────────────────────────────────────────────────────────────

type FetchFn = (url: string, init?: RequestInit) => Promise<Response>;

async function timed(f: FetchFn, url: string, init: RequestInit = {}): Promise<Response> {
  const ctrl = new AbortController();
  const t = setTimeout(() => ctrl.abort(), CHECK_TIMEOUT_MS);
  try {
    return await f(url, { ...init, signal: ctrl.signal, redirect: "manual" });
  } finally {
    clearTimeout(t);
  }
}

async function dohAnswers(f: FetchFn, name: string, type: "A" | "AAAA" | "TXT"): Promise<string[]> {
  const r = await timed(f, `${DOH}?name=${encodeURIComponent(name)}&type=${type}`, { headers: { accept: "application/dns-json" } });
  if (!r.ok) throw new Error(`dns ${r.status}`);
  const j = (await r.json()) as { Answer?: Array<{ type: number; data: string }> };
  const want = type === "A" ? 1 : type === "AAAA" ? 28 : 16;
  return (j.Answer ?? []).filter((a) => a.type === want).map((a) => a.data);
}

class RelayPlacementError extends Error {
  constructor(readonly stage: "address" | "asn") {
    super(`dns-${stage}`);
  }
}

/** Where a relay runs: its first address's prefix and ASN. Throws when it can't be found. */
export async function placeRelay(f: FetchFn, host: string): Promise<{ ipPrefix: string; asn: string }> {
  let addr: string | undefined;
  try {
    addr = (await dohAnswers(f, host, "A"))[0];
    if (!addr) addr = (await dohAnswers(f, host, "AAAA"))[0];
  } catch {
    throw new RelayPlacementError("address");
  }
  if (!addr) throw new RelayPlacementError("address");
  const ipPrefix = ipPrefixOf(addr);
  const q = cymruQueryName(addr);
  if (!ipPrefix || !q) throw new RelayPlacementError("address");
  let asn: string | undefined;
  try {
    asn = (await dohAnswers(f, q, "TXT")).map(asnFromCymruTxt).find((x): x is string => !!x);
  } catch {
    throw new RelayPlacementError("asn");
  }
  if (!asn) throw new RelayPlacementError("asn");
  return { ipPrefix, asn };
}

export interface RelayCheckResult {
  ok: boolean;
  detail: string;
  placement?: { ipPrefix: string; asn: string };
}

/** One full check of one relay (docs "Community relays" 2). */
export async function checkCommunityRelay(
  r: { url: string; operatorKey: string; placedAt: number | null; ipPrefix: string | null; asn: string | null },
  deps: { fetch: FetchFn; keyConfig: OhttpKeyConfig; apex: string; now: number },
): Promise<RelayCheckResult> {
  const u = new URL(r.url);
  let placement: { ipPrefix: string; asn: string } | undefined;
  if (!r.placedAt || deps.now - r.placedAt > PLACEMENT_MAX_AGE_MS || !r.ipPrefix || !r.asn) {
    try {
      placement = await placeRelay(deps.fetch, u.hostname);
    } catch (error) {
      return { ok: false, detail: error instanceof RelayPlacementError ? error.message : "dns" };
    }
  }
  const asn = placement?.asn ?? r.asn;
  const withPlace = (x: RelayCheckResult): RelayCheckResult => (placement ? { ...x, placement } : x);
  if (asn === CLOUDFLARE_ASN) return withPlace({ ok: false, detail: "cloudflare" });

  const gateway = gatewayUrlOf(deps.apex);
  const challenge = randomHex(16);
  try {
    const res = await timed(deps.fetch, `${u.origin}${OHTTP_RELAY_HEALTH_PATH}?c=${challenge}`, { headers: { accept: "application/json" } });
    if (!res.ok) return withPlace({ ok: false, detail: `health-${res.status}` });
    const v = verifyCommunityHealth(await res.json(), { url: r.url, challenge, gateway, operatorKey: r.operatorKey, now: deps.now });
    if (!v.ok) return withPlace({ ok: false, detail: `health-${v.code}` });
  } catch {
    return withPlace({ ok: false, detail: "health-unreachable" });
  }

  const nonce = randomHex(16);
  const inner = encodeBhttpRequest({ method: "GET", scheme: "https", authority: deps.apex, path: `${OHTTP_PROBE_PATH}?n=${nonce}`, headers: [], body: new Uint8Array(0) });
  const { encapsulated, context } = encapsulateOhttpRequest(deps.keyConfig, inner);
  let res: Response;
  try {
    res = await timed(deps.fetch, r.url, {
      method: "POST",
      headers: { "content-type": OHTTP_REQUEST_MEDIA_TYPE, [OHTTP_RELAY_CANARY_HEADER]: randomHex(8), ...(deps.apex === "gym.flagshipserver.com" ? { "x-real-ip": "192.0.2.203" } : {}) },
      body: encapsulated,
    });
  } catch {
    return withPlace({ ok: false, detail: "forward-unreachable" });
  }
  if (!res.ok) return withPlace({ ok: false, detail: `forward-${res.status}` });
  if ((res.headers.get("content-type") ?? "").split(";")[0]!.trim().toLowerCase() !== OHTTP_RESPONSE_MEDIA_TYPE) {
    return withPlace({ ok: false, detail: "forward-bad-response" });
  }
  try {
    const answer = decodeBhttpResponse(decapsulateOhttpResponse(context, new Uint8Array(await res.arrayBuffer())));
    const j = JSON.parse(new TextDecoder().decode(answer.body)) as { ok?: boolean; n?: string; leak?: boolean; leakDetails?: string };
    if (answer.status !== 200 || j.ok !== true || j.n !== nonce) return withPlace({ ok: false, detail: "forward-wrong-answer" });
    if (j.leak === true) {
      const details = deps.apex === "gym.flagshipserver.com" && typeof j.leakDetails === "string" &&
        /^(canary|forwarded|real-ip|real-ip-canary|forwarded-chain)(,(canary|forwarded|real-ip|real-ip-canary|forwarded-chain))*$/.test(j.leakDetails)
        ? `:${j.leakDetails}` : "";
      return withPlace({ ok: false, detail: `leaks-headers${details}` });
    }
  } catch {
    return withPlace({ ok: false, detail: "forward-bad-response" });
  }
  return withPlace({ ok: true, detail: "ok" });
}

/** The cron job: drop stale pending relays, check the least recently checked few, re-sign the list. */
export async function runOhttpCommunityCron(
  env: OhttpCommunityEnv,
  now: Date,
  fetchImpl: FetchFn = (u, i) => fetch(u, i),
): Promise<{ checked: number; listed: number | null } | null> {
  if (communityMode(env) === "off" || !env.DB) return null;
  const db = env.DB;
  const t = now.getTime();
  await db
    .prepare("DELETE FROM ohttp_community_relays WHERE state = 'pending' AND checks_ok = 0 AND registered_at < ?1")
    .bind(t - PENDING_DROP_AFTER_MS)
    .run();
  const key = ohttpGatewayKeysFromEnv(env.OHTTP_GATEWAY_KEYS)[0];
  let checked = 0;
  if (key) {
    const due = await db
      .prepare(
        `SELECT * FROM ohttp_community_relays WHERE state IN ('pending', 'active')
         ORDER BY CASE WHEN state = 'active' AND COALESCE(last_check_at, 0) < ?2 THEN 0 ELSE 1 END, COALESCE(last_check_at, 0) ASC
         LIMIT ?1`,
      )
      // Active relays due a check go first, so a pile of new registrations can't starve the listed ones.
      .bind(COMMUNITY_CHECKS_PER_RUN, t - ACTIVE_RECHECK_MS)
      .all<DbRow>();
    for (const d of due.results ?? []) {
      const res = await checkCommunityRelay(
        { url: d.url, operatorKey: d.operator_key, placedAt: d.placed_at === null ? null : Number(d.placed_at), ipPrefix: d.ip_prefix, asn: d.asn },
        { fetch: fetchImpl, keyConfig: key, apex: apexOf(env), now: t },
      ).catch((): RelayCheckResult => ({ ok: false, detail: "check-failed" }));
      const streak = afterCheck(rowOf(d), res.ok, t);
      await db
        .prepare(
          `UPDATE ohttp_community_relays SET
             state = CASE WHEN state = 'pending' AND ?2 = 1 THEN 'active' ELSE state END,
             last_check_at = ?3, last_check_ok = ?2, last_check_detail = ?4,
             consecutive_failures = ?5, healthy_since = ?6,
             checks_ok = checks_ok + ?2, checks_failed = checks_failed + (1 - ?2),
             ip_prefix = COALESCE(?7, ip_prefix), asn = COALESCE(?8, asn), placed_at = COALESCE(?9, placed_at)
           WHERE relay_id = ?1`,
        )
        .bind(
          d.relay_id,
          res.ok ? 1 : 0,
          t,
          res.detail.slice(0, 80),
          streak.consecutiveFailures,
          streak.healthySince,
          res.placement?.ipPrefix ?? null,
          res.placement?.asn ?? null,
          res.placement ? t : null,
        )
        .run();
      checked++;
    }
  }
  const list = await publishCommunityList(env, t);
  return { checked, listed: list ? list.relays.length : null };
}

// ── admin ────────────────────────────────────────────────────────────────

export async function handleCommunityAdmin(request: Request, env: OhttpCommunityEnv, now = Date.now()): Promise<Response> {
  if (request.method !== "POST") return json({ error: "method not allowed" }, 405);
  const auth = authorizeAdmin({ expected: env.FLAGSHIP_ADMIN_SECRET, provided: request.headers.get("x-admin-secret") });
  if (auth) return json(auth.body, auth.status);
  if (!env.DB) return json({ error: "unavailable" }, 503);
  const db = env.DB;
  let body: Record<string, unknown>;
  try {
    body = (await request.json()) as Record<string, unknown>;
  } catch {
    return json({ error: "body must be JSON" }, 400);
  }
  const op = body?.op;
  const relayId = typeof body.relayId === "string" && /^[0-9a-f]{32}$/.test(body.relayId) ? body.relayId : null;
  const operatorKey = typeof body.operatorKey === "string" && /^[0-9a-f]{64}$/.test(body.operatorKey) ? body.operatorKey : null;
  const reason = typeof body.reason === "string" ? body.reason.slice(0, 200) : "";

  if (op === "list") {
    const rows = (await db.prepare("SELECT * FROM ohttp_community_relays ORDER BY registered_at").all<DbRow>()).results ?? [];
    const banned = (await db.prepare("SELECT operator_key, at, reason FROM ohttp_banned_operators ORDER BY at").all<{ operator_key: string; at: number; reason: string }>()).results ?? [];
    const listRow = await db.prepare("SELECT issued_at, expires_at, body FROM ohttp_community_list WHERE id = 1").first<{ issued_at: number; expires_at: number; body: string }>();
    const listed = listRow ? ((JSON.parse(listRow.body) as CommunityRelayList).relays ?? []) : [];
    const totals: Record<string, number> = { pending: 0, active: 0, paused: 0, banned: 0, healthy: 0, listed: listed.length };
    const relays = rows.map((r) => {
      const row = rowOf(r);
      totals[r.state] = (totals[r.state] ?? 0) + 1;
      const healthy = isRelayHealthy(row, now);
      if (healthy) totals.healthy = (totals.healthy ?? 0) + 1;
      const l = listed.find((x) => x.url === r.url);
      return {
        relayId: r.relay_id,
        url: r.url,
        operatorKey: r.operator_key,
        contact: r.contact,
        state: r.state,
        healthy,
        healthySince: row.healthySince,
        weightIfListed: row.healthySince === null ? null : communityRelayWeight(row.healthySince, now),
        listed: !!l,
        checksOk: Number(r.checks_ok),
        checksFailed: Number(r.checks_failed),
        lastCheck: row.lastCheckAt === null ? null : { at: row.lastCheckAt, ok: row.lastCheckOk, detail: r.last_check_detail },
        ipPrefix: r.ip_prefix,
        asn: r.asn,
        registeredAt: Number(r.registered_at),
      };
    });
    return json({
      mode: communityMode(env),
      totals,
      list: listRow ? { issuedAt: Number(listRow.issued_at), expiresAt: Number(listRow.expires_at), count: listed.length } : null,
      relays,
      bannedOperators: banned.map((b) => ({ operatorKey: b.operator_key, at: Number(b.at), reason: b.reason })),
    });
  }

  if (op === "pause" || op === "resume") {
    if (!relayId) return json({ error: "relayId required" }, 400);
    const from = op === "pause" ? "'pending', 'active'" : "'paused'";
    // A resumed relay comes back as pending: it is listed again only after it passes a check.
    const to = op === "pause" ? "paused" : "pending";
    const r = await db.prepare(`UPDATE ohttp_community_relays SET state = ?2 WHERE relay_id = ?1 AND state IN (${from})`).bind(relayId, to).run();
    const changed = Number((r as { meta?: { changes?: number } }).meta?.changes ?? 0);
    if (changed === 0) return json({ error: "no relay in a state that allows that", code: "no-change" }, 409);
    await publishCommunityList(env, now);
    return json({ ok: true, relayId, state: to });
  }

  if (op === "ban") {
    if (operatorKey) {
      await db
        .prepare("INSERT INTO ohttp_banned_operators (operator_key, at, reason) VALUES (?1, ?2, ?3) ON CONFLICT(operator_key) DO UPDATE SET reason = excluded.reason")
        .bind(operatorKey, now, reason)
        .run();
      await db.prepare("UPDATE ohttp_community_relays SET state = 'banned' WHERE operator_key = ?1").bind(operatorKey).run();
    } else if (relayId) {
      await db.prepare("UPDATE ohttp_community_relays SET state = 'banned' WHERE relay_id = ?1").bind(relayId).run();
    } else {
      return json({ error: "relayId or operatorKey required" }, 400);
    }
    await publishCommunityList(env, now);
    return json({ ok: true });
  }

  if (op === "unban") {
    if (operatorKey) {
      await db.prepare("DELETE FROM ohttp_banned_operators WHERE operator_key = ?1").bind(operatorKey).run();
      await db.prepare("UPDATE ohttp_community_relays SET state = 'pending', healthy_since = NULL WHERE operator_key = ?1 AND state = 'banned'").bind(operatorKey).run();
    } else if (relayId) {
      await db
        .prepare(
          `UPDATE ohttp_community_relays SET state = 'pending', healthy_since = NULL WHERE relay_id = ?1 AND state = 'banned'
           AND operator_key NOT IN (SELECT operator_key FROM ohttp_banned_operators)`,
        )
        .bind(relayId)
        .run();
    } else {
      return json({ error: "relayId or operatorKey required" }, 400);
    }
    return json({ ok: true });
  }

  return json({ error: "op must be list, pause, resume, ban or unban" }, 400);
}
