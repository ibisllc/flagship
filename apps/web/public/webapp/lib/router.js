// Single-screen-at-a-time router for the webapp.
//
// Views register themselves with `registerView(id)` so the dispatcher
// table stays append-only — adding a P2 screen is a one-line change.
// `show(id)` toggles the `hidden` class on each registered section.
//
// Task #23 / #29 — view ids may declare a parent tab so the bottom/top
// tab bar lights up the right entry while a sub-screen is on stage.
// The router also exposes `parseViewQuery()` so app.js can route a
// `?view=…` deep-link (Web Push notificationclick) at boot.

import { dismissOverlays, isLockView } from "./lockSweep.js";
import { SPLIT_QUERY, matches, onLayoutChange, splitParentOf } from "./layout.js";
import { MARKETPLACE_ENABLED } from "./buildInfo.js";

const MARKETPLACE_VIEWS = new Set(["marketplace", "developer", "view-marketplace", "view-developer"]);

const VIEWS = new Set();
const VIEW_TABS = new Map(); // view-id → tab id ("home" | "apps" | "activity" | "settings")
let currentView = null;
// Views shown since the last lock: only a list that has been drawn may stand
// beside a detail screen (a deep link straight to a detail shows it alone).
const SHOWN = new Set();
let layoutWired = false;

// The screens a browser with no signed-in account may see: the welcome page and its connect panel, the lock
// screens, the key-file sign-in, a pairing join, a friend's invite, the remote's start page and the signed-out
// voucher shop. Every other view is the app itself.
export const SIGNED_OUT_VIEWS = new Set([
  "view-bootstrap",
  "view-unlock",
  "view-pin-unlock",
  "view-keyfile-signin",
  "view-join",
  "view-invite-redeem",
  "view-dock-start",
  "view-voucher-shop",
]);
// Pre-sign-in and lock surfaces that never carry the tab bar, even with an account open.
const NO_TAB_VIEWS = new Set([
  "view-bootstrap", "view-unlock", "view-pin-unlock", "view-pin-set", "view-wizard", "view-dock-start",
  "view-keyfile-signin",
]);
// Installed by app.js: { signedIn(): boolean, fallback(): view id in SIGNED_OUT_VIEWS }.
let accountGate = null;

/** Only a signed-in account sees the app: with none, an app view is refused and the tab bar is never drawn. */
export function setAccountGate(gate) {
  accountGate = gate ?? null;
}

function signedIn() {
  if (!accountGate) return true;
  try {
    return !!accountGate.signedIn();
  } catch {
    return false;
  }
}

/** The view `show(id)` really shows: `id`, or, with no account, the onboarding screen already up or the welcome. */
export function gatedViewId(id) {
  if (SIGNED_OUT_VIEWS.has(id) || signedIn()) return id;
  if (currentView && SIGNED_OUT_VIEWS.has(currentView)) return currentView;
  let fallback = "view-bootstrap";
  try {
    const f = accountGate?.fallback?.();
    if (f && SIGNED_OUT_VIEWS.has(f)) fallback = f;
  } catch { /* the welcome */ }
  return fallback;
}

export function registerView(id, opts = {}) {
  VIEWS.add(id);
  if (opts.tab) VIEW_TABS.set(id, opts.tab);
}

/**
 * Attach a parent tab id to an already-registered view (lets app.js
 * declare the IA mapping centrally instead of forcing every view
 * module to import the tab id). Idempotent.
 */
export function setViewTab(viewId, tab) {
  VIEW_TABS.set(viewId, tab);
}

export function show(requested) {
  const id = gatedViewId(requested);
  // A refused app view leaves the onboarding screen already up exactly as it is.
  if (id !== requested && id === currentView) return;
  // The lock surfaces never sit under a menu, dialog or sheet.
  if (isLockView(id)) dismissOverlays();
  currentView = id;
  if (isLockView(id)) SHOWN.clear();
  SHOWN.add(id);
  applyPanes(id);
  syncTabBar(id);
  // Hide the tab bar for pre-paired surfaces — bootstrap, unlock,
  // first-run wizard (#25). The wizard shell sets its own class.
  // With no account open, no view carries it.
  const noTabs = NO_TAB_VIEWS.has(id) || !signedIn();
  document.body.classList.toggle("no-tabs", noTabs);
  // Side-channel so views can lazy-refresh on activation without
  // wiring per-route callbacks into the shell.
  document.dispatchEvent(new CustomEvent("flagship:view-shown", { detail: { id } }));
}

/** The list view that stands beside `id` on a wide window, or null when `id` is shown alone. */
export function splitListFor(id) {
  const list = splitParentOf(id);
  if (!list || !VIEWS.has(list) || !SHOWN.has(list)) return null;
  return matches(SPLIT_QUERY) ? list : null;
}

/** Show `id` (and, on a wide window, the list it came from beside it); hide every other view. */
function applyPanes(id) {
  if (!layoutWired) {
    layoutWired = true;
    onLayoutChange(() => { if (currentView) applyPanes(currentView); });
  }
  const list = splitListFor(id);
  for (const v of VIEWS) {
    const el = document.getElementById(v);
    if (!el) continue;
    el.classList.toggle("hidden", v !== id && v !== list);
    el.classList.toggle("pane-list", !!list && v === list);
    el.classList.toggle("pane-detail", !!list && v === id);
  }
  if (typeof document.querySelector !== "function" || typeof document.querySelectorAll !== "function") return;
  document.querySelector("main")?.classList.toggle("is-split", !!list);
  // The row of the open page stays marked in the list beside it.
  for (const row of document.querySelectorAll("[data-split-view]")) {
    const on = !!list && row.getAttribute("data-split-view") === id;
    row.classList.toggle("is-current", on);
    if (on) row.setAttribute("aria-current", "page");
    else row.removeAttribute("aria-current");
  }
}

export function currentViewId() {
  return currentView;
}

export function listViews() {
  return [...VIEWS];
}

export function $(id) {
  return document.getElementById(id);
}

export function setSubtitle(text) {
  const el = $("subtitle");
  if (el) el.textContent = text;
}

/**
 * Highlight the tab bar entry matching the active view (if any).
 * Sub-screens (server-detail, app-detail, vibe-code, browser-viewer,
 * pair, pod-pair, create-server) inherit their parent
 * tab via VIEW_TABS so users always know where they are.
 */
function syncTabBar(viewId) {
  const tab = VIEW_TABS.get(viewId) ?? null;
  for (const btn of document.querySelectorAll("[data-tab-target]")) {
    btn.classList.toggle("is-active", btn.getAttribute("data-tab-target") === tab);
    if (btn.getAttribute("data-tab-target") === tab) {
      btn.setAttribute("aria-current", "page");
    } else {
      btn.removeAttribute("aria-current");
    }
  }
}

/**
 * Parse `?view=<id>&serverId=<sid>` from the current URL. Used at boot
 * to honour Web Push notification deep-links (#29). The router resolves
 * view aliases to the canonical id; unknown ids fall through silently.
 */
export function parseViewQuery() {
  try {
    const params = new URLSearchParams(window.location.search);
    const raw = params.get("view");
    if (!raw) return null;
    return {
      view: resolveViewAlias(raw),
      serverId: params.get("serverId") ?? null,
      serviceId: params.get("serviceId") ?? null,
      // The W10 `vibecode-needs-you` push deep-links to
      // `?view=vibecode-chat&sessionId=<id>` (service-worker.js); carry the
      // session id (and the server holding it, when known) so the cold-start
      // dispatcher can open that session's chat.
      sessionId: params.get("sessionId") ?? null,
      server: params.get("sessionId") ? params.get("server") ?? null : null,
    };
  } catch {
    return null;
  }
}

/**
 * Service-worker / notification deep-links use short verb aliases
 * (unlock-approvals, recovery, activity, …). Map them onto the
 * canonical `view-<id>` ids registered above.
 */
function resolveViewAlias(alias) {
  const a = String(alias).toLowerCase();
  // Off in 0.4 (release/version.json "marketplace"): its links open Home.
  if (!MARKETPLACE_ENABLED && MARKETPLACE_VIEWS.has(a)) return "view-home";
  if (a.startsWith("view-")) return a;
  const aliases = {
    home: "view-home",
    apps: "view-apps-list",
    "apps-list": "view-apps-list",
    activity: "view-activity",
    settings: "view-settings",
    recovery: "view-recovery",
    "install-progress": "view-install-progress",
    marketplace: "view-marketplace",
    developer: "view-developer",
    "pod-pair": "view-pod-pair",
    "server-detail": "view-server-detail",
    "create-server": "view-create-server",
    // W10 vibecode-needs-you chat — the service worker emits `vibecode-chat`;
    // accept the hyphenated `vibe-code-chat` spelling too. Both land on the
    // registered `view-vibecode-chat`.
    "vibecode-chat": "view-vibecode-chat",
    "vibe-code-chat": "view-vibecode-chat",
  };
  return aliases[a] ?? `view-${a}`;
}

/**
 * Strip ?view= / ?serverId= / ?serviceId= from the URL bar once
 * we've consumed them, so a deep-link doesn't keep firing on every
 * subsequent reload. Kept side-effecting (no return) — callers don't
 * need the URL object.
 */
export function clearViewQuery() {
  try {
    const u = new URL(window.location.href);
    let touched = false;
    const keys = ["view", "serverId", "serviceId", "sessionId"];
    if (u.searchParams.has("sessionId")) keys.push("server");
    for (const k of keys) {
      if (u.searchParams.has(k)) {
        u.searchParams.delete(k);
        touched = true;
      }
    }
    if (touched) window.history.replaceState({}, "", u.toString());
  } catch { /* old browsers — ignore */ }
}
