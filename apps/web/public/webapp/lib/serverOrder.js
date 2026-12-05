// The owner's server order (docs/server-order.md; Q01 P29).
//
// The owner ranks their servers on Home by dragging them; the first one that
// is up is the leader, and the role passes down the list while it is down.
// The order is a `server.order` command v1 (pq-suites.md §29.5: account
// target, `order:lifecycle`, F) listing serverIds of the authorization state.
// The browser deposits it in `.com`'s command lane, which keeps the newest per
// account and returns it on `/pods` as `serverOrder: { command }`, and hands it
// to every online box (`POST /api/commands`); each box verifies it itself.
// Home works in STKs (`podStk`), mapped to serverIds through the session's head.

import { podStk } from "./serverPins.js";
import { getSession } from "./state.js";
import { getActiveProfile } from "./profiles.js";
import { isDemoProfile } from "./demoAccount.js";
import { depositBoxCommand, postCommandToBox, signBoxCommand } from "./boxCommand.js";

import { tr } from "./i18n.js";
export const SERVER_ORDER_MAX = 64;
const STORAGE_PREFIX = "flagship.serverOrder.";
const HEX64 = /^[0-9a-f]{64}$/;

/** serverIds → STKs through the session's head (unknown ids are dropped). */
function stksOfServerIds(session, ids) {
  const servers = session?.authState?.body?.servers ?? [];
  return ids.map((id) => servers.find((s) => s.serverId === id)?.stkEd).filter((x) => typeof x === "string");
}

/** STKs → serverIds through the session's head; throws when one is not a server of the account's state. */
function serverIdsOfStks(session, stks) {
  const servers = session?.authState?.body?.servers ?? [];
  return stks.map((stk) => {
    const id = servers.find((s) => s.stkEd === stk)?.serverId;
    if (!id) throw new ServerOrderError(tr("A server in this order isn't in the account yet. Try again in a minute."), 422);
    return id;
  });
}

// ── The order this browser knows, per account ─────────────────────────

/** @type {Map<string, { stks: string[], issuedAt: number }>} */
const known = new Map();
const listeners = new Set();

/** Hear every change to a known order (Home repaints from it, so a server
 *  made leader elsewhere is already first, and moves back on a failure). */
export function onServerOrderChange(fn) {
  listeners.add(fn);
  return () => listeners.delete(fn);
}

function changed(username) {
  for (const fn of listeners) {
    try {
      fn(username);
    } catch {
      /* a listener's failure never blocks the save */
    }
  }
}

function storage(deps) {
  return deps?.storage ?? globalThis.localStorage;
}

function readStored(username, deps) {
  try {
    const raw = storage(deps)?.getItem(STORAGE_PREFIX + username);
    const v = raw ? JSON.parse(raw) : null;
    if (v && Array.isArray(v.stks) && typeof v.issuedAt === "number") return v;
  } catch {
    /* private mode / junk */
  }
  return null;
}

function writeStored(username, v, deps) {
  try {
    if (v) storage(deps)?.setItem(STORAGE_PREFIX + username, JSON.stringify(v));
    else storage(deps)?.removeItem(STORAGE_PREFIX + username);
  } catch {
    /* the in-memory copy still holds */
  }
}

function knownOrder(username, deps) {
  const u = String(username ?? "").toLowerCase();
  if (!u) return null;
  if (!known.has(u)) {
    const stored = readStored(u, deps);
    if (stored) known.set(u, stored);
  }
  return known.get(u) ?? null;
}

/** Record the order `.com` returned (`/pods` `serverOrder: { command }`); the newest wins. */
export function rememberServerOrder(username, wire, deps = {}) {
  const u = String(username ?? "").toLowerCase();
  const c = wire?.command;
  const ids = c?.payload?.order;
  if (!u || !c || c.op !== "server.order" || !Array.isArray(ids) || typeof c.issuedAt !== "number") return;
  const session = deps.session ?? getSession();
  if (c.accountId !== session?.accountId) return;
  const current = knownOrder(u, deps);
  if (current && current.issuedAt >= c.issuedAt) return;
  const v = { stks: stksOfServerIds(session, ids), issuedAt: c.issuedAt };
  known.set(u, v);
  writeStored(u, v, deps);
  changed(u);
}

/** Replace the known order outright (a local reorder, or putting one back). */
export function setKnownServerOrder(username, v, deps = {}) {
  const u = String(username ?? "").toLowerCase();
  if (!u) return;
  if (v) known.set(u, { stks: [...v.stks], issuedAt: v.issuedAt });
  else known.delete(u);
  writeStored(u, v, deps);
  changed(u);
}

/** The account's order as `{stks, issuedAt}`, or null. */
export function serverOrderOf(username, deps = {}) {
  const v = knownOrder(username, deps);
  return v ? { stks: [...v.stks], issuedAt: v.issuedAt } : null;
}

/** The signed-in account's order (STKs, first = leader), [] when none. */
export function currentServerOrder(deps = {}) {
  return serverOrderOf(getSession()?.username, deps)?.stks ?? [];
}

export function _resetServerOrdersForTests() {
  known.clear();
  acks.clear();
}

// ── Which order each box holds ─────────────────────────────────────────

/** @type {Map<string, number>} box FQDN → the newest `issuedAt` it said it holds. */
const acks = new Map();

/** Record that a box holds the order issued at `issuedAt`. Acks only move
 *  forward; a newer one repaints whoever listens to order changes. */
export function recordServerOrderAck(fqdn, issuedAt) {
  const f = String(fqdn ?? "").trim().toLowerCase();
  if (!f || !Number.isSafeInteger(issuedAt) || issuedAt <= 0) return;
  if ((acks.get(f) ?? 0) >= issuedAt) return;
  acks.set(f, issuedAt);
  changed(getSession()?.username ?? "");
}

/** The `issuedAt` of the newest order a `/pods` row's box is known to hold:
 *  the larger of its `/pods` `orderIssuedAt` and what it answered directly. */
export function orderAckOf(pod) {
  const fromPods = typeof pod?.orderIssuedAt === "number" ? pod.orderIssuedAt : 0;
  const direct = acks.get(String(pod?.serverDomain ?? pod?.fqdn ?? "").trim().toLowerCase()) ?? 0;
  const best = Math.max(fromPods, direct);
  return best > 0 ? best : null;
}

const RECENT_REPORT_MS = 15 * 60_000;

function deliveryTargets(pods, now) {
  const seen = new Set();
  const out = [];
  for (const p of Array.isArray(pods) ? pods : []) {
    const fqdn = String(p?.serverDomain ?? p?.fqdn ?? "").trim().toLowerCase();
    if (!fqdn || p?.revokedAt != null || seen.has(fqdn)) continue;
    const online = p?.liveness != null
      ? p.liveness === "live"
      : p?.lastReported != null && now - p.lastReported <= RECENT_REPORT_MS;
    if (!online) continue;
    seen.add(fqdn);
    out.push(fqdn);
  }
  return out;
}

/**
 * Hand a saved order to every online box, so each acts on it now rather than at
 * its next read of `.com`'s lane. Failures are ignored; a box that took it (or
 * already held it) is recorded as acknowledging the order.
 *
 * @param {object} command the signed `server.order`
 * @param {object[]} pods `/pods` rows
 * @returns {Promise<Array<{fqdn: string, heldIssuedAt: number | null}>>}
 */
export async function deliverServerOrder(command, pods, deps = {}) {
  const session = deps.session ?? getSession();
  const post = deps.post ?? ((fqdn) => postCommandToBox(session, fqdn, command, deps.boxFetch ? { fetchImpl: deps.boxFetch } : {}));
  const now = (deps.now ?? Date.now)();
  const sends = deliveryTargets(pods, now).map(async (fqdn) => {
    let heldIssuedAt = null;
    try {
      const answer = await post(fqdn);
      if (answer?.ok) heldIssuedAt = command.issuedAt;
    } catch {
      /* the lane still delivers it */
    }
    if (heldIssuedAt != null) recordServerOrderAck(fqdn, heldIssuedAt);
    return { fqdn, heldIssuedAt };
  });
  return (await Promise.all(sends)).filter(Boolean);
}

// ── Ranking ────────────────────────────────────────────────────────────

/**
 * Rank rows by the order: listed ones in list order, then the rest oldest
 * first, then by domain. Each row gives `{stk, birthDate, domain}` through
 * `key(row)`. Returns a new sorted array.
 */
export function rankByServerOrder(rows, stks, key = (r) => r) {
  const pos = new Map((stks ?? []).map((s, i) => [String(s).toLowerCase(), i]));
  const rank = (r) => pos.get(String(key(r).stk ?? "").toLowerCase()) ?? Number.MAX_SAFE_INTEGER;
  return [...rows].sort((a, b) => {
    const ka = key(a);
    const kb = key(b);
    return rank(a) - rank(b)
      || (ka.birthDate ?? 0) - (kb.birthDate ?? 0)
      || (ka.domain < kb.domain ? -1 : ka.domain > kb.domain ? 1 : 0);
  });
}

/** `/pods` rows ranked by the order. */
export function rankPods(pods, stks) {
  return rankByServerOrder(pods, stks, (p) => ({
    stk: podStk(p),
    birthDate: p?.registeredAt ?? 0,
    domain: String(p?.serverDomain ?? p?.fqdn ?? "").toLowerCase(),
  }));
}

/**
 * Leader and line positions for an already-ranked list. `isOnline(row)` says
 * whether a row is up. Returns `{ leaderIndex, standingInFor }`: the first
 * online row (-1 when none), and the rows above it that are down.
 */
export function leadershipOf(ranked, isOnline) {
  const leaderIndex = ranked.findIndex((r) => isOnline(r));
  return { leaderIndex, standingInFor: leaderIndex > 0 ? ranked.slice(0, leaderIndex) : [] };
}

/**
 * Whether the Leader badge is confirmed: no drag is in progress, and the
 * leader reports holding the order on screen (`/pods` `orderIssuedAt` is the
 * `issuedAt` of the order that box last reported). With no order ever saved
 * (`orderIssuedAt` 0) there is nothing to confirm.
 *
 * @param {{ dragging?: boolean, orderIssuedAt?: number, leaderOrderIssuedAt?: number | null }} args
 */
export function isLeaderConfirmed({ dragging = false, orderIssuedAt = 0, leaderOrderIssuedAt = null } = {}) {
  if (dragging) return false;
  if (!orderIssuedAt) return true;
  return typeof leaderOrderIssuedAt === "number" && leaderOrderIssuedAt >= orderIssuedAt;
}

/** Move `stk` to the top of `stks` (adding it when absent). */
export function moveToTop(stks, stk) {
  const s = String(stk).toLowerCase();
  return [s, ...stks.filter((x) => x !== s)];
}

/** Move the item at `from` to `to` in a copy of `list`. */
export function moveItem(list, from, to) {
  const out = [...list];
  if (from < 0 || from >= out.length || to < 0 || to >= out.length || from === to) return out;
  const [item] = out.splice(from, 1);
  out.splice(to, 0, item);
  return out;
}

/** Make `stk` the leader: move it to the top of the known order (servers not
 *  yet listed follow in `ranked`, the current Home order) and save it. */
export async function makeLeader(stk, rankedStks = currentServerOrder(), deps = {}) {
  return saveServerOrder({ stks: moveToTop(rankedStks, stk) }, deps);
}

// ── Saving ─────────────────────────────────────────────────────────────

export class ServerOrderError extends Error {
  constructor(message, status) {
    super(message);
    this.status = status;
  }
}

/** The server order is a sensitive order (admin root, docs/server-order.md):
 *  `.com` refuses it from a device that doesn't hold the admin root, so such a
 *  device sees the order without the controls to change it. */
export const SERVER_ORDER_ADMIN_ONLY = tr("Only an admin device can change the server order.");

/** The toast for a failed save: a newer order saved on another device says
 *  so in its own words; anything else gets the caller's usual copy. */
export function serverOrderFailureText(e, fallback) {
  return e instanceof ServerOrderError && e.status === 409 ? e.message : fallback(e);
}

/**
 * Save the owner's new order. The browser shows it at once; a demo account
 * keeps it here only. A real account signs `server.order` and deposits it in
 * `.com`'s command lane; on any failure the previous order is put back and the
 * error says why. Once `.com` takes it, the order goes on to the online boxes
 * in `deps.pods` without holding up the save (`delivered` settles when they've
 * answered).
 *
 * @param {{ stks: string[] }} args
 * @returns {Promise<{ ok: true, local: boolean, stks: string[], delivered?: Promise<unknown> }>}
 */
export async function saveServerOrder({ stks }, deps = {}) {
  const session = deps.session ?? getSession();
  const username = String(session?.username ?? "").toLowerCase();
  if (!username) throw new Error("sign in first");
  const list = stks.map((s) => String(s).toLowerCase()).filter((s) => HEX64.test(s));
  if (!list.length) throw new Error("there are no servers to order yet");
  if (list.length > SERVER_ORDER_MAX) throw new Error(`at most ${SERVER_ORDER_MAX} servers`);
  const previous = serverOrderOf(username, deps);
  const now = (deps.now ?? Date.now)();
  const demo = deps.demo ?? isDemoProfile(getActiveProfile());
  setKnownServerOrder(username, { stks: list, issuedAt: now }, deps);
  if (demo) return { ok: true, local: true, stks: list };
  try {
    const sign = deps.sign ?? ((payload) => signBoxCommand(session, { op: "server.order", payload, now: () => now }));
    const command = await sign({ order: serverIdsOfStks(session, list) });
    await (deps.deposit ?? ((c) => depositBoxCommand(session, c, { fetchImpl: deps.fetch ?? fetch, apex: deps.comBase })))(command);
    setKnownServerOrder(username, { stks: list, issuedAt: command.issuedAt }, deps);
    const delivered = deliverServerOrder(command, deps.pods ?? [], { ...deps, session }).catch(() => []);
    return { ok: true, local: false, stks: list, delivered };
  } catch (e) {
    setKnownServerOrder(username, previous, deps);
    throw e;
  }
}
