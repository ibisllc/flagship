// Permission-aware screens for a credential session (docs/architecture-v2/pq-suites.md §28.4, §29.5; Q01 P14 part 2).
// An action is tagged where it is rendered:
//
//   data-command-op="<op>"   [data-command-server="<serverId>"] [data-command-payload='<json>']
//   data-command-perm="<permission>"   (an action that is not one op, e.g. adding a device needs `admin`)
//   data-command-hide        hide it instead of explaining (the plan's "hidden" actions)
//
// While a credential session is open the gate keeps every tagged control in step with lib/browserSession.js
// actionState: an action outside the credential's permissions is disabled with "Needs approval on an admin device"
// (or hidden); an F action without a fresh head receipt is disabled with "Waiting for the latest account state" and
// the gate refreshes the head in the background (one try per minute) and re-enables it once a receipt makes it fresh.
// Demo profiles (no credential) are left alone. The box and `.com` decide in the end; this only avoids a dead click.

import { actionState, holds, needsApprovalText, refreshAuthState, waitingForStateText } from "./browserSession.js";
import { getSession, updateCredentialSession } from "./state.js";

const SELECTOR = "[data-command-op],[data-command-perm]";
const NOTE = "data-command-note";
const RETRY_MS = 60_000;
let lastRefresh = 0;
let refreshing = null;

function stateOf(el, session) {
  const perm = el.getAttribute("data-command-perm");
  if (perm) return holds(session, perm) ? "ok" : "needs-approval";
  let payload = {};
  try {
    payload = JSON.parse(el.getAttribute("data-command-payload") ?? "{}") ?? {};
  } catch {
    payload = {};
  }
  return actionState(session, el.getAttribute("data-command-op"), el.getAttribute("data-command-server") ?? "*", payload);
}

function noteFor(el) {
  const id = el.getAttribute(NOTE);
  return id ? document.getElementById(id) : null;
}

/** Applies the session's state to one tagged control (exported for tests). */
export function applyGate(el, session = getSession()) {
  if (!session?.credential) return "ok";
  const st = stateOf(el, session);
  const hide = el.hasAttribute("data-command-hide");
  let note = noteFor(el);
  if (st === "ok") {
    if (el.dataset.commandGated === "1") {
      el.disabled = false;
      el.hidden = false;
      delete el.dataset.commandGated;
    }
    note?.remove();
    el.removeAttribute(NOTE);
    return st;
  }
  el.dataset.commandGated = "1";
  if (st === "needs-approval" && hide) {
    el.hidden = true;
    return st;
  }
  el.disabled = true;
  const text = st === "needs-approval" ? needsApprovalText() : waitingForStateText();
  if (!note) {
    note = document.createElement("p");
    note.className = "note small";
    note.id = `command-note-${Math.random().toString(36).slice(2, 10)}`;
    el.setAttribute(NOTE, note.id);
    el.setAttribute("aria-describedby", note.id);
    el.insertAdjacentElement("afterend", note);
  }
  note.textContent = text;
  if (st === "needs-fresh") void refreshSoon();
  return st;
}

/** Applies the gate to every tagged control under `root`. */
export function applyGates(root = document) {
  for (const el of root.querySelectorAll?.(SELECTOR) ?? []) applyGate(el);
}

async function refreshSoon() {
  const session = getSession();
  if (!session?.credential || refreshing || Date.now() - lastRefresh < RETRY_MS) return;
  lastRefresh = Date.now();
  refreshing = refreshAuthState(session)
    .then((patch) => {
      updateCredentialSession(patch);
      applyGates();
    })
    .catch(() => {
      /* offline or refused: the next tagged render or a minute later tries again */
    })
    .finally(() => {
      refreshing = null;
    });
}

/** Watches the document for tagged controls (rendered by any view) and gates each as it appears. */
export function initPermissionGate() {
  if (typeof MutationObserver === "undefined" || typeof document === "undefined") return;
  applyGates();
  new MutationObserver((records) => {
    for (const r of records) {
      for (const n of r.addedNodes) {
        if (n.nodeType !== 1) continue;
        if (n.matches?.(SELECTOR)) applyGate(n);
        applyGates(n);
      }
    }
  }).observe(document.body, { childList: true, subtree: true });
  document.addEventListener("flagship:view-shown", () => applyGates());
}
