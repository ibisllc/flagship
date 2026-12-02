// Live app sync (docs/app-sync-and-failover.md): keep an app running when one of its servers goes down.
//
//   §3 the owner's order, signed with the sensitive-order key (admin root when held, else the IRK), as the
//      app-copy order is, and sent to every server it names:
//
//        flagship/app-sync/v1|<serviceId>|<on|off>|<servers, comma list, preferred primary first>|<issuedAt ms>
//
//   §7 each server's own status: its role (primary, standby, cloning, demoting, off), the primary it follows,
//      and its last error.
//
// Must pass packages/protocol/test-vectors/app-sync/vectors.json.

import { boxClient, currentPodFqdn, sessionTokenForPod } from "./api.js";
import { podShortName } from "./podSwitcher.js";
import { escapeHtml } from "./util.js";
import { tr } from "./i18n.js";

export const TAG_APP_SYNC = "flagship/app-sync/v1";
export const APP_SYNC_MAX_SERVERS = 8;

export const SYNC_TITLE = tr("Keep running if a server goes down");
export const SYNC_NOTE = tr("Your other servers keep a live copy of this app's data. If the server it runs on goes down, another one takes over and the app's address follows it.");
export const SYNC_PLAN_LINE = tr("Part of Pro (one app) and Pro Max (every app).");
export const SYNC_SWITCH = tr("Keep a live copy on my other servers");
export const SYNC_REQUEST_TITLE = tr("This app asks to keep running if a server goes down");
export const SYNC_REQUEST_NOTE = tr("Its builder asked for a live copy of its data on your other servers. Nothing is copied until you turn it on.");
export const SYNC_REQUEST_GO = tr("Set it up");
export const SYNC_NEEDS_TWO = tr("Put this app on at least two servers first: tick them under Runs on.");
export const SYNC_COMPANION = tr("Only the owner's devices can change this.");
export const SYNC_ADMIN_ONLY = tr("Only an admin device can change this.");
export const SYNC_PRIMARY = tr("Main server");
export const SYNC_PLAN_REFUSED = tr("Live sync is part of Pro (one app) and Pro Max (every app).");
export const SYNC_OWN_DATABASE = tr("This app keeps its data in the server's shared database. Give it its own database first.");
export const SYNC_NEEDS_UPDATE = tr("This server needs an update for live sync.");
export const SYNC_NOT_PAIRED = tr("This device isn't paired with that server.");
export const SYNC_MIRROR_NOTE = tr("A live copy mirrors every change, mistakes included. Backups are what protect you from a bad change.");

const FQDN_RE = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$/;
const ROLES = new Set(["off", "primary", "standby", "cloning", "demoting"]);

function toHex(bytes) {
  let s = "";
  for (const b of bytes) s += b.toString(16).padStart(2, "0");
  return s;
}

// ---------------------------------------------------------------------------
// §3 The order
// ---------------------------------------------------------------------------

export function canonicalAppSyncBytes({ serviceId, enabled, servers, issuedAt }) {
  if (typeof serviceId !== "string" || serviceId.length === 0) throw new Error("app-sync: empty serviceId");
  for (let i = 0; i < serviceId.length; i++) {
    const c = serviceId.charCodeAt(i);
    if (c === 0x7c || c <= 0x1f || c === 0x7f) throw new Error("app-sync: bad character in serviceId");
  }
  if (typeof enabled !== "boolean") throw new Error("app-sync: enabled must be true or false");
  if (!Array.isArray(servers) || servers.length < 2 || servers.length > APP_SYNC_MAX_SERVERS) {
    throw new Error(`app-sync: name 2 to ${APP_SYNC_MAX_SERVERS} servers`);
  }
  for (const s of servers) {
    if (typeof s !== "string" || !FQDN_RE.test(s)) throw new Error(`app-sync: bad server ${JSON.stringify(s)}`);
  }
  if (new Set(servers).size !== servers.length) throw new Error("app-sync: a server is named twice");
  if (!Number.isSafeInteger(issuedAt) || issuedAt < 0) throw new Error("app-sync: bad issuedAt");
  return new TextEncoder().encode([TAG_APP_SYNC, serviceId, enabled ? "on" : "off", servers.join(","), String(issuedAt)].join("|"));
}

/** Resolves to the POST body `{order, signature}`. */
export async function signAppSync({ serviceId, enabled, servers, issuedAt, umk, signWithIrk, bytesToHex = toHex }) {
  const order = { serviceId, enabled, servers: [...servers], issuedAt };
  const sig = await signWithIrk(umk, canonicalAppSyncBytes(order));
  return { order, signature: bytesToHex(sig) };
}

function boxSays(e) {
  const reason = e?.body && typeof e.body === "object" ? e.body.error : null;
  return typeof reason === "string" && reason ? reason : null;
}

/** The owner-facing words for one server's refusal. */
export function syncRefusalMessage(e) {
  const code = e?.body && typeof e.body === "object" ? e.body.code : null;
  if (e?.status === 402 || code === "sync-plan") return SYNC_PLAN_REFUSED;
  if (code === "sync-needs-own-database") return SYNC_OWN_DATABASE;
  if (e?.status === 0) return SYNC_NOT_PAIRED;
  if (e?.status === 404) return SYNC_NEEDS_UPDATE;
  return boxSays(e) ?? (e instanceof Error && e.message ? e.message : String(e));
}

/**
 * Sign one order and send it to every server it names. Resolves to `{order, results}`, one result per server in
 * the order's order: `{fqdn, name, ok, view}` or `{fqdn, name, ok: false, error}`.
 */
export async function sendAppSyncOrder({ serviceId, enabled, servers, umk, signWithIrk, clientFor = boxClient, now = Date.now }) {
  if (!umk) throw new Error("unlock the webapp first");
  const body = await signAppSync({ serviceId, enabled, servers, issuedAt: now(), umk, signWithIrk });
  const payload = JSON.stringify(body);
  const results = await Promise.all(
    body.order.servers.map(async (fqdn) => {
      const name = podShortName(fqdn);
      try {
        const view = await clientFor(fqdn).fetch("/api/screens/app-sync/order", { method: "POST", body: payload });
        return { fqdn, name, ok: true, view: readView(view) };
      } catch (e) {
        return { fqdn, name, ok: false, error: syncRefusalMessage(e) };
      }
    }),
  );
  return { order: body.order, results };
}

export function resultsSummary(results) {
  const ok = results.filter((r) => r.ok);
  const refused = results.filter((r) => !r.ok);
  return {
    message: ok.length ? tr("Accepted by {0}.", ok.map((r) => r.name).join(", ")) : "",
    errors: refused.map((r) => tr("{0}: {1}", r.name, r.error)),
  };
}

// ---------------------------------------------------------------------------
// §7 Status
// ---------------------------------------------------------------------------

function readView(v) {
  if (!v || typeof v !== "object" || typeof v.serviceId !== "string") return null;
  return {
    serviceId: v.serviceId,
    enabled: v.enabled === true,
    servers: Array.isArray(v.servers) ? v.servers.filter((s) => typeof s === "string") : [],
    orderIssuedAt: typeof v.orderIssuedAt === "number" ? v.orderIssuedAt : 0,
    role: ROLES.has(v.role) ? v.role : "off",
    term: typeof v.term === "number" ? v.term : 0,
    primary: typeof v.primary === "string" ? v.primary : null,
    cloned: v.cloned === true,
    lastError: typeof v.lastError === "string" && v.lastError ? v.lastError : null,
    changedAt: typeof v.changedAt === "number" ? v.changedAt : null,
  };
}

/**
 * Ask each server for its own sync state of the app. Each row is `{fqdn, name, state, view}`: state "synced" (with
 * the server's view), "off" (the server holds no order for the app), "needs-update" (no sync route) or "unknown"
 * (no session here, offline, an error).
 */
export async function fetchSyncStatus({ serviceId, servers, clientFor = boxClient, hasSession = (f) => !!sessionTokenForPod(f) }) {
  return Promise.all(
    servers.map(async (fqdn) => {
      const row = { fqdn, name: podShortName(fqdn), state: "unknown", view: null };
      if (!hasSession(fqdn)) return row;
      try {
        const view = readView(await clientFor(fqdn).fetch(`/api/screens/app-sync/status/${encodeURIComponent(serviceId)}`));
        return view ? { ...row, state: "synced", view } : row;
      } catch (e) {
        if (e?.status === 404) return { ...row, state: boxSays(e) === "not synced" ? "off" : "needs-update" };
        return row;
      }
    }),
  );
}

/** The order in force: the newest any server holds. `{enabled, servers, issuedAt}`; off with no servers when none. */
export function currentSyncOrder(statusRows) {
  let best = null;
  for (const r of statusRows) {
    const v = r.view;
    if (v && (!best || v.orderIssuedAt > best.orderIssuedAt)) best = v;
  }
  return best ? { enabled: best.enabled, servers: best.servers, issuedAt: best.orderIssuedAt } : { enabled: false, servers: [], issuedAt: 0 };
}

/** What one server is doing for the app, for its pill: `{label, tone}`. */
export function syncRoleLabel(row) {
  if (row.state === "unknown") return { label: tr("Can't reach"), tone: "" };
  if (row.state === "needs-update") return { label: tr("Needs an update"), tone: "warn" };
  const v = row.view;
  if (!v || !v.enabled || v.role === "off") return { label: tr("Off"), tone: "" };
  if (v.role === "primary") return { label: tr("Serving"), tone: "ok" };
  if (v.role === "standby") return v.cloned ? { label: tr("Live copy"), tone: "ok" } : { label: tr("Copying…"), tone: "accent" };
  if (v.role === "cloning") return { label: tr("Copying…"), tone: "accent" };
  return { label: tr("Handing over…"), tone: "accent" };
}

// ---------------------------------------------------------------------------
// The section
// ---------------------------------------------------------------------------

/** The server the app is served from now: the host of its canonical address (`<label>.<server>`), when it is one of
 *  `candidates`, else the current server, else the first candidate. */
export function servedFrom(canonicalUrl, candidates, current = currentPodFqdn()) {
  let host = "";
  try {
    host = new URL(String(canonicalUrl ?? "")).hostname.toLowerCase();
  } catch {
    host = "";
  }
  const server = host.includes(".") ? host.slice(host.indexOf(".") + 1) : "";
  if (candidates.includes(server)) return server;
  const cur = String(current ?? "").toLowerCase();
  if (candidates.includes(cur)) return cur;
  return candidates[0] ?? "";
}

/** `servers` with `primary` moved to the front. */
export function primaryFirst(servers, primary) {
  if (!primary || !servers.includes(primary)) return [...servers];
  return [primary, ...servers.filter((s) => s !== primary)];
}

/**
 * The draft the owner edits, from what's in force: the order's servers (main first) when sync is on, else every
 * server the app is on, the one serving it first.
 */
export function initialDraft({ order, candidates, served }) {
  if (order.enabled && order.servers.length >= 2) return { on: true, servers: [...order.servers], primary: order.servers[0] };
  const picked = candidates.slice(0, APP_SYNC_MAX_SERVERS);
  return { on: false, servers: primaryFirst(picked, served), primary: served || picked[0] || "" };
}

/** What Apply would send, or null when the draft says nothing new or can't be sent. */
export function draftOrder(draft, order) {
  if (!draft.on) {
    return order.enabled && order.servers.length >= 2 ? { enabled: false, servers: [...order.servers] } : null;
  }
  const servers = primaryFirst(draft.servers, draft.primary);
  if (servers.length < 2 || servers.length > APP_SYNC_MAX_SERVERS) return null;
  if (order.enabled && servers.join(",") === order.servers.join(",")) return null;
  return { enabled: true, servers };
}

function pill({ label, tone }) {
  return `<span class="pill${tone ? ` ${tone}` : ""}">${escapeHtml(label)}</span>`;
}

/**
 * The section's HTML. `candidates` are `{fqdn, name}` of the servers the app is installed on; `status` the rows of
 * `fetchSyncStatus`; `draft` `{on, servers, primary}`.
 */
export function appSyncHtml({ requested = false, candidates = [], status = [], order = { enabled: false, servers: [] }, draft, loading = false, companion = false, adminOnly = false, busy = false, message = "", errors = [] }) {
  const readOnly = companion || adminOnly;
  const statusOf = new Map(status.map((r) => [r.fqdn, r]));
  const enoughServers = candidates.length >= 2;
  const request = requested && !order.enabled && !draft?.on
    ? `<div class="callout-promo" id="sd-sync-request">
        <strong>${escapeHtml(SYNC_REQUEST_TITLE)}</strong>
        <p class="note mt-1">${escapeHtml(SYNC_REQUEST_NOTE)}</p>
        ${readOnly || !enoughServers ? "" : `<button type="button" class="mt-2" data-sync-request-go>${escapeHtml(SYNC_REQUEST_GO)}</button>`}
      </div>`
    : "";
  let body;
  if (loading) {
    body = `<p class="faint-sm">${tr("Checking your servers…")}</p>`;
  } else {
    const switchDisabled = readOnly || busy || (!enoughServers && !order.enabled);
    const rows = draft?.on
      ? candidates
          .map((c) => {
            const st = statusOf.get(c.fqdn);
            const inOrder = order.enabled && order.servers.includes(c.fqdn);
            const ticked = draft.servers.includes(c.fqdn);
            const disabled = readOnly || busy || (ticked && draft.servers.length <= 2);
            const err = inOrder && st?.view?.lastError ? `<span class="faint-sm err-text">${escapeHtml(tr("Last problem: {0}", st.view.lastError))}</span>` : "";
            return `<label class="inline-check sync-row" data-sync-row="${escapeHtml(c.fqdn)}">
              <input type="checkbox" data-sync-server="${escapeHtml(c.fqdn)}"${ticked ? " checked" : ""}${disabled ? " disabled" : ""} />
              <span><strong>${escapeHtml(c.name)}</strong> ${inOrder && st ? pill(syncRoleLabel(st)) : ""}${err}</span>
            </label>`;
          })
          .join("")
      : "";
    const primaryOptions = draft?.on
      ? draft.servers
          .map((f) => `<option value="${escapeHtml(f)}"${f === draft.primary ? " selected" : ""}>${escapeHtml(podShortName(f))}</option>`)
          .join("")
      : "";
    const next = draft ? draftOrder(draft, order) : null;
    const applyLabel = !next ? "" : !next.enabled ? tr("Turn off") : order.enabled ? tr("Save") : tr("Turn on");
    body = `
      <label class="inline-check">
        <input type="checkbox" data-sync-switch${draft?.on ? " checked" : ""}${switchDisabled ? " disabled" : ""} />
        <span><strong>${escapeHtml(SYNC_SWITCH)}</strong></span>
      </label>
      ${!enoughServers && !order.enabled ? `<p class="faint-sm mt-1">${escapeHtml(SYNC_NEEDS_TWO)}</p>` : ""}
      ${rows ? `<div class="mt-2" data-sync-servers>${rows}</div>` : ""}
      ${draft?.on && draft.servers.length >= 2
        ? `<label class="field mt-2"><span class="field-label">${escapeHtml(SYNC_PRIMARY)}</span>
            <select data-sync-primary aria-label="${escapeHtml(SYNC_PRIMARY)}"${readOnly || busy ? " disabled" : ""}>${primaryOptions}</select></label>`
        : ""}
      ${draft?.on ? `<p class="faint-sm mt-2">${escapeHtml(SYNC_MIRROR_NOTE)}</p>` : ""}
      ${applyLabel && !readOnly ? `<button type="button" class="full-width mt-2${next.enabled ? "" : " danger"}" data-sync-apply${busy ? " disabled" : ""}>${escapeHtml(busy ? tr("Sending…") : applyLabel)}</button>` : ""}`;
  }
  return `
      <h2 class="mt-4" id="sd-sync-title">${escapeHtml(SYNC_TITLE)}</h2>
      ${request}
      <div class="card" id="sd-sync-card">
        <p class="note">${escapeHtml(SYNC_NOTE)}</p>
        <p class="faint-sm">${escapeHtml(SYNC_PLAN_LINE)}</p>
        ${readOnly ? `<p class="faint-sm">${escapeHtml(companion ? SYNC_COMPANION : SYNC_ADMIN_ONLY)}</p>` : ""}
        ${body}
        ${message ? `<p class="ok-text mt-2" data-sync-message>${escapeHtml(message)}</p>` : ""}
        ${errors.map((e) => `<p class="err-text mt-2" data-sync-error>${escapeHtml(e)}</p>`).join("")}
      </div>`;
}
