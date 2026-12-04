// Live app sync (docs/app-sync-and-failover.md): one switch per app that keeps its data on every server it is on.
//
//   §2 the rule: the server holding the app's main name (its leader) runs it and copies its data to every other
//      server that has the app; when that server goes down another takes over with the data. On when the owner's
//      newest order says on, or, with no owner order, when the app's definition says `data.sync: true`; held back
//      (and the status says why) by the plan or a shared database.
//
//   §3 the owner's order names no server, signed with the sensitive-order key (admin root when held, else the IRK),
//      and sent to every server with the app (the servers also pass it to each other):
//
//        flagship/app-sync/v1|<serviceId>|<on|off>|<issuedAt ms>
//
//   §7 each server's own status: on, source (owner | app | none), blocked, its role (primary, standby, cloning,
//      demoting, off), the primary it follows, and its last error.
//
// Must pass packages/protocol/test-vectors/app-sync/vectors.json.

import { boxClient, sessionTokenForPod } from "./api.js";
import { podShortName } from "./podSwitcher.js";
import { escapeHtml } from "./util.js";
import { tr } from "./i18n.js";

export const TAG_APP_SYNC = "flagship/app-sync/v1";

export const SYNC_TITLE = tr("Live sync");
export const SYNC_SWITCH = tr("Keep this app's data on every server");
export const SYNC_RULE = tr("The server that runs this app copies its data to every other server that has it. If that server goes down, another one takes over with the data.");
export const SYNC_PLAN_LINE = tr("Part of Pro (one app) and Pro Max (every app).");
export const SYNC_FROM_APP = tr("Turned on by the app's definition");
export const SYNC_NEEDS_TWO = tr("It starts once the app is on a second server: tick one under Runs on.");
export const SYNC_COMPANION = tr("Only the owner's devices can change this.");
export const SYNC_ADMIN_ONLY = tr("Only an admin device can change this.");
export const SYNC_PLAN_REFUSED = tr("Live sync for another app isn't part of this account's plan.");
export const SYNC_PLAN_UNKNOWN = tr("This server can't check this account's plan right now. Live sync for this app starts once it can.");
export const SYNC_OWN_DATABASE = tr("This app keeps its data in the server's shared database. Give it its own database first.");
export const SYNC_NEEDS_UPDATE = tr("This server needs an update for live sync.");
export const SYNC_NOT_PAIRED = tr("This device isn't paired with that server.");
export const SYNC_DIRECT_ACCESS = tr("This app has a direct name, and direct access has no failover. Turn off its direct name to use live sync or copies on other servers.");
export const SYNC_WAITING_CROWN = tr("Waiting for flagshipserver.com to confirm this server as the one that writes this app's data.");
export const SYNC_MIRROR_NOTE = tr("A live copy mirrors every change, mistakes included. Backups are what protect you from a bad change.");

const ROLES = new Set(["off", "primary", "standby", "cloning", "demoting"]);
const SOURCES = new Set(["owner", "app", "none"]);

// The box's own sentences for `blocked`, shown in the owner's language.
const BOX_BLOCKED = new Map([
  ["Live sync for another app isn't part of this account's plan.", () => SYNC_PLAN_REFUSED], // i18n: keep
  ["This server can't check this account's plan right now. Live sync for this app starts once it can.", () => SYNC_PLAN_UNKNOWN], // i18n: keep
  ["This app keeps its data in the server's shared database: give it its own database first.", () => SYNC_OWN_DATABASE], // i18n: keep
  ["This app has a direct name, and direct access has no failover. Turn off its direct name to use live sync or copies on other servers.", () => SYNC_DIRECT_ACCESS], // i18n: keep
  ["Waiting for flagshipserver.com to confirm this server as the one that writes this app's data.", () => SYNC_WAITING_CROWN], // i18n: keep
]);

function toHex(bytes) {
  let s = "";
  for (const b of bytes) s += b.toString(16).padStart(2, "0");
  return s;
}

// ---------------------------------------------------------------------------
// §3 The order
// ---------------------------------------------------------------------------

export function canonicalAppSyncBytes({ serviceId, enabled, issuedAt }) {
  if (typeof serviceId !== "string" || serviceId.length === 0) throw new Error("app-sync: empty serviceId");
  for (let i = 0; i < serviceId.length; i++) {
    const c = serviceId.charCodeAt(i);
    if (c === 0x7c || c <= 0x1f || c === 0x7f) throw new Error("app-sync: bad character in serviceId");
  }
  if (typeof enabled !== "boolean") throw new Error("app-sync: enabled must be true or false");
  if (!Number.isSafeInteger(issuedAt) || issuedAt < 0) throw new Error("app-sync: bad issuedAt");
  return new TextEncoder().encode([TAG_APP_SYNC, serviceId, enabled ? "on" : "off", String(issuedAt)].join("|"));
}

/** Resolves to the POST body `{order, signature}`. */
export async function signAppSync({ serviceId, enabled, issuedAt, umk, signWithIrk, bytesToHex = toHex }) {
  const order = { serviceId, enabled, issuedAt };
  const sig = await signWithIrk(umk, canonicalAppSyncBytes(order));
  return { order, signature: bytesToHex(sig) };
}

function boxSays(e) {
  const reason = e?.body && typeof e.body === "object" ? e.body.error : null;
  return typeof reason === "string" && reason ? reason : null;
}

/** The owner-facing words for one server's refusal. */
export function syncRefusalMessage(e) {
  if (e?.status === 0) return SYNC_NOT_PAIRED;
  if (e?.status === 404) return SYNC_NEEDS_UPDATE;
  if (e?.body && typeof e.body === "object" && e.body.code === "sync-direct-access") return SYNC_DIRECT_ACCESS;
  const said = boxSays(e);
  return said ? blockedMessage(said) : e instanceof Error && e.message ? e.message : String(e);
}

/** `blocked` in the owner's words: the box's known sentences translated, anything else as the box wrote it. */
export function blockedMessage(blocked) {
  if (typeof blocked !== "string" || !blocked) return "";
  return BOX_BLOCKED.get(blocked)?.() ?? blocked;
}

/**
 * Sign one order and send it to every server in `servers` (those with the app installed). Resolves to
 * `{order, results}`, one result per server: `{fqdn, name, ok, view}` or `{fqdn, name, ok: false, error}`. A server
 * that holds the switch back for the plan or a shared database still accepts (its view says `blocked`).
 */
export async function sendAppSyncOrder({ serviceId, enabled, servers, umk, signWithIrk, clientFor = boxClient, now = Date.now }) {
  if (!umk) throw new Error("unlock the webapp first");
  const body = await signAppSync({ serviceId, enabled, issuedAt: now(), umk, signWithIrk });
  const payload = JSON.stringify(body);
  const results = await Promise.all(
    [...new Set(servers)].map(async (fqdn) => {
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

/** The refusals, one line each: `{errors}`. */
export function resultsSummary(results) {
  return { errors: results.filter((r) => !r.ok).map((r) => tr("{0}: {1}", r.name, r.error)) };
}

// ---------------------------------------------------------------------------
// §7 Status
// ---------------------------------------------------------------------------

export function readView(v) {
  if (!v || typeof v !== "object" || typeof v.serviceId !== "string") return null;
  return {
    serviceId: v.serviceId,
    on: v.on === true,
    source: SOURCES.has(v.source) ? v.source : "none",
    blocked: typeof v.blocked === "string" && v.blocked ? v.blocked : null,
    orderIssuedAt: typeof v.orderIssuedAt === "number" ? v.orderIssuedAt : null,
    members: Array.isArray(v.members) ? v.members.filter((s) => typeof s === "string") : [],
    role: ROLES.has(v.role) ? v.role : "off",
    term: typeof v.term === "number" ? v.term : 0,
    primary: typeof v.primary === "string" ? v.primary : null,
    cloned: v.cloned === true,
    lastError: typeof v.lastError === "string" && v.lastError ? blockedMessage(v.lastError) : null,
    changedAt: typeof v.changedAt === "number" ? v.changedAt : null,
  };
}

/**
 * Ask each server for its own sync state of the app. Each row is `{fqdn, name, state, view}`: state "synced" (with
 * the server's view), "off" (the server tracks nothing for the app: the switch is off there), "needs-update" (no sync
 * route) or "unknown" (no session here, offline, an error).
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

/**
 * The switch as the servers report it. The owner's newest order wins (`source: "owner"`); with none, the app's
 * definition (`"app"`). `on` is what was asked (the switch's position, also while held back); `blocked` why it is
 * held back, from the view that decides. `requested` (the app summary's `syncRequested`) stands in for the app's
 * definition when no server answered.
 */
export function syncSwitch(statusRows, { requested = false } = {}) {
  const views = statusRows.map((r) => r.view).filter(Boolean);
  let owner = null;
  for (const v of views) if (v.source === "owner" && v.orderIssuedAt !== null && (!owner || v.orderIssuedAt > owner.orderIssuedAt)) owner = v;
  const decider = owner ?? views.find((v) => v.source === "app") ?? null;
  if (decider) return { on: decider.on || decider.blocked !== null, source: decider.source, blocked: decider.blocked };
  const reached = statusRows.some((r) => r.state === "synced" || r.state === "off");
  return { on: requested && !reached, source: requested && !reached ? "app" : "none", blocked: null };
}

/** What one server is doing for the app, for its pill: `{label, tone}`. */
export function syncRoleLabel(row) {
  if (row.state === "unknown") return { label: tr("Can't reach"), tone: "" };
  if (row.state === "needs-update") return { label: tr("Needs an update"), tone: "warn" };
  const v = row.view;
  if (!v || !v.on || v.role === "off") return { label: tr("Off"), tone: "" };
  if (v.role === "primary") return { label: tr("Master"), tone: "ok" };
  if (v.role === "standby" && v.cloned) return { label: tr("Live copy"), tone: "ok" };
  return { label: tr("Copying…"), tone: "accent" };
}

// ---------------------------------------------------------------------------
// The section
// ---------------------------------------------------------------------------

function pill({ label, tone }) {
  return `<span class="pill${tone ? ` ${tone}` : ""}">${escapeHtml(label)}</span>`;
}

/**
 * The section's HTML. `status` are the rows of `fetchSyncStatus` for every server the app is installed on; `sw` the
 * `syncSwitch` of them.
 */
export function appSyncHtml({ status = [], sw = { on: false, source: "none", blocked: null }, loading = false, companion = false, adminOnly = false, busy = false, errors = [] }) {
  const readOnly = companion || adminOnly;
  let body;
  if (loading) {
    body = `<p class="faint-sm">${tr("Checking your servers…")}</p>`;
  } else {
    const blocked = blockedMessage(sw.blocked);
    const rows = sw.on
      ? status
          .map((r) => {
            const err = r.view?.lastError ? `<span class="faint-sm err-text">${escapeHtml(tr("Last problem: {0}", r.view.lastError))}</span>` : "";
            return `<div class="sync-row" data-sync-row="${escapeHtml(r.fqdn)}"><strong>${escapeHtml(r.name)}</strong> ${pill(syncRoleLabel(r))}${err}</div>`;
          })
          .join("")
      : "";
    body = `
      <label class="inline-check">
        <input type="checkbox" data-sync-switch${sw.on ? " checked" : ""}${readOnly || busy ? " disabled" : ""} />
        <span><strong>${escapeHtml(SYNC_SWITCH)}</strong></span>
      </label>
      <p class="note mt-1">${escapeHtml(SYNC_RULE)}</p>
      ${sw.source === "app" ? `<p class="faint-sm mt-1" data-sync-from-app>${escapeHtml(SYNC_FROM_APP)}</p>` : ""}
      ${blocked ? `<p class="err-text mt-1" data-sync-blocked>${escapeHtml(blocked)}</p>` : ""}
      ${sw.on && status.length < 2 ? `<p class="faint-sm mt-1">${escapeHtml(SYNC_NEEDS_TWO)}</p>` : ""}
      ${rows ? `<div class="mt-2" data-sync-servers>${rows}</div>` : ""}
      ${sw.on ? `<p class="faint-sm mt-2">${escapeHtml(SYNC_MIRROR_NOTE)}</p>` : ""}
      ${busy ? `<p class="faint-sm mt-2">${tr("Sending…")}</p>` : ""}`;
  }
  return `
      <h2 class="mt-4" id="sd-sync-title">${escapeHtml(SYNC_TITLE)}</h2>
      <div class="card" id="sd-sync-card">
        ${sw.on ? "" : `<p class="faint-sm">${escapeHtml(SYNC_PLAN_LINE)}</p>`}
        ${readOnly ? `<p class="faint-sm">${escapeHtml(companion ? SYNC_COMPANION : SYNC_ADMIN_ONLY)}</p>` : ""}
        ${body}
        ${errors.map((e) => `<p class="err-text mt-2" data-sync-error>${escapeHtml(e)}</p>`).join("")}
      </div>`;
}
