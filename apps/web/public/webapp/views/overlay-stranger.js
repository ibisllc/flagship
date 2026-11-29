// The server page's "Direct paths for strangers" (docs/overlay-network.md §10): the owner's opt-in
// for offering people outside the account (an anonymous caller, a visitor nobody approved) a direct
// path to this server. A direct path shows them this server's network address, so turning it on is
// a sensitive order behind a fresh unlock with that warning. Other devices see the state only.
// Hidden on a box that doesn't serve the setting (no `overlay` in server-detail).
//
// MIRRORS: iOS OverlayStrangerCard.swift, Android OverlayStrangerCard.kt.

import { $ } from "../lib/router.js";
import { boxClient } from "../lib/api.js";
import { getSession } from "../lib/state.js";
import { isAdminDevice } from "../lib/memberRoles.js";
import { confirmFreshUnlock } from "../lib/freshUnlock.js";
import { toast } from "../lib/toast.js";
import { boxErrorText } from "../lib/humanError.js";
import { escapeHtml } from "../lib/util.js";
import { STRANGER_DIRECT_PATH, signOverlayStrangerOrder } from "../lib/overlayStranger.js";
import { tr } from "../lib/i18n.js";

export const STRANGER_WARNING = () =>
  tr("A direct path shows the other side this server's network address, and shows this server theirs. With this on, people outside your account, such as someone calling from your voi.ci page or a visitor you haven't approved, may be offered one. Leave it off to keep them on the relay, so neither side sees the other's address.");
export const STRANGER_ADMIN_ONLY = () => tr("Only an admin device can change this. This device can see it.");
const NOT_CHANGED = () => tr("Direct paths for strangers weren't changed.");

/** Sign and send one order. Resolves to `{ok: true, view}`, `{ok: false, error}` or `{ok: false, cancelled: true, error}`. No DOM. */
export async function submitStrangerDirect({ fqdn, enabled }, deps = {}) {
  const session = deps.session ?? getSession();
  if (!isAdminDevice(session)) return { ok: false, error: STRANGER_ADMIN_ONLY() };
  if (!session?.umk) return { ok: false, error: tr("Unlock the webapp first.") };
  const unlocked = await (deps.freshUnlock ?? confirmFreshUnlock)(
    enabled
      ? { title: tr("Offer strangers a direct path?"), message: STRANGER_WARNING(), okLabel: tr("Turn on") }
      : { title: tr("Keep strangers on the relay?"), message: tr("People outside your account reach this server only through the relay again."), okLabel: tr("Turn off") },
    { session },
  );
  if (!unlocked.ok) return unlocked.cancelled ? { ok: false, cancelled: true, error: NOT_CHANGED() } : { ok: false, error: unlocked.error };
  const order = { serverDomain: String(fqdn).toLowerCase(), enabled: !!enabled, issuedAt: (deps.now ?? Date.now)() };
  try {
    const signed = await signOverlayStrangerOrder(order, { umk: session.umk, sign: deps.sign });
    const fetchJson = deps.fetchJson ?? ((path, init) => boxClient(fqdn).fetch(path, init));
    const res = await fetchJson(STRANGER_DIRECT_PATH, { method: "POST", body: JSON.stringify(signed) });
    return { ok: true, view: res?.strangerDirect ?? { on: !!enabled, issuedAt: order.issuedAt } };
  } catch (e) {
    return { ok: false, error: boxErrorText(e) || tr("This setting couldn't be changed. Try again.") };
  }
}

export function strangerDirectSlotHtml(body) {
  if (!body?.overlay?.strangerDirect) return "";
  return `<div id="overlay-stranger-slot">${strangerDirectHtml(body.overlay.strangerDirect, { canManage: isAdminDevice(getSession()) })}</div>`;
}

export function strangerDirectHtml(view, { canManage, busy = false, error = "" } = {}) {
  const on = view?.on === true;
  const dis = busy ? " disabled" : "";
  const state = on
    ? `<p class="weight-600" id="sd-stranger-state">${escapeHtml(tr("On. People outside your account may be offered a direct path, which shows them this server's network address."))}</p>`
    : `<p class="note" id="sd-stranger-state">${escapeHtml(tr("Off. People outside your account reach this server only through the relay."))}</p>`;
  const controls = canManage
    ? `<div class="row-2 mt-2"><button id="sd-stranger-toggle"${on ? ' class="danger"' : ""}${dis}>${escapeHtml(on ? tr("Turn off") : tr("Turn on"))}</button></div>`
    : `<p class="note small mt-2" id="sd-stranger-admin-only">${escapeHtml(STRANGER_ADMIN_ONLY())}</p>`;
  const footer = error ? `<p class="err-text small mt-2" id="sd-stranger-error" role="alert">${escapeHtml(error)}</p>` : "";
  return `
    <h2 class="mt-4">${escapeHtml(tr("Direct paths for strangers"))}</h2>
    <div class="card" id="sd-stranger">
      ${state}
      <p class="note small">${escapeHtml(STRANGER_WARNING())}</p>
      ${controls}${footer}
    </div>`;
}

export function wireStrangerDirect(body) {
  const slot = $("overlay-stranger-slot");
  const fqdn = String(body?.serverFqdn ?? "").toLowerCase();
  if (!slot || !fqdn || !body?.overlay?.strangerDirect) return;
  let view = body.overlay.strangerDirect;
  const canManage = isAdminDevice(getSession());
  const paint = (busy = false, error = "") => {
    slot.innerHTML = strangerDirectHtml(view, { canManage, busy, error });
    $("sd-stranger-toggle")?.addEventListener("click", async () => {
      paint(true);
      const r = await submitStrangerDirect({ fqdn, enabled: view?.on !== true });
      if (r.ok) {
        view = r.view;
        toast(view.on ? tr("Strangers may be offered a direct path.") : tr("Strangers stay on the relay."), "ok");
      }
      paint(false, r.ok || r.cancelled ? "" : r.error);
    });
  };
  paint();
}
