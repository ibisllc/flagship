// A live app's internet access. An app reaches nothing by default; its
// manifest may declare hosts (`network.egress`) and the box opens exactly the
// hosts of the newest `app.egress` command the owner sent for it (pq-suites §29.5;
// Q01 P30b). An empty host list revokes. docs/ai-privacy-and-staging.md §3.

import { requireOwnerProfile } from "./companionGuard.js";
import { commandApp } from "./appCommands.js";

import { tr } from "./i18n.js";

export const EGRESS_TITLE = tr("This app wants to reach the internet");
export const EGRESS_NOTE =
  tr("Until you allow them, the app can't reach any of these. Only allow hosts you expect this app to need.");
export const EGRESS_ALLOW = tr("Allow");
export const EGRESS_APPROVED_TITLE = tr("Allowed to reach the internet");
export const EGRESS_STOP = tr("Stop access");
export const EGRESS_PENDING_BADGE = tr("Wants internet");
export const EGRESS_COMPANION_NOTE = tr("Approve this from your owner app.");

/** Distinct, lowercase, sorted by UTF-16 code unit (the box's order). */
export function normalizeEgressHosts(hosts) {
  const set = new Set();
  for (const h of hosts || []) {
    const v = String(h ?? "").trim().toLowerCase();
    if (v) set.add(v);
  }
  return [...set].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
}

/** `{declared, approved}` from an apps-list entry or app detail, or null
 *  when the box doesn't report it (an older box shows nothing). */
export function readEgress(app) {
  const e = app?.egress;
  if (!e || typeof e !== "object" || !Array.isArray(e.declared) || !Array.isArray(e.approved)) return null;
  return {
    declared: e.declared.filter((h) => typeof h === "string"),
    approved: e.approved.filter((h) => typeof h === "string"),
  };
}

/** Declared hosts the owner hasn't allowed yet. */
export function pendingEgressHosts(egress) {
  if (!egress) return [];
  const approved = new Set(egress.approved);
  return egress.declared.filter((h) => !approved.has(h));
}

/** Whether the app list row shows the "wants internet" badge. */
export function hasPendingEgress(app) {
  return pendingEgressHosts(readEgress(app)).length > 0;
}

/**
 * What the app page shows: nothing (null) without egress info or with
 * nothing declared or approved; otherwise the hosts waiting for approval,
 * the ones allowed, and whether this device can sign (a companion can't).
 */
export function egressCardState(app, { companion = false } = {}) {
  const egress = readEgress(app);
  if (!egress) return null;
  const pending = pendingEgressHosts(egress);
  if (pending.length === 0 && egress.approved.length === 0) return null;
  return { pending, approved: egress.approved.slice(), declared: egress.declared.slice(), canSign: !companion };
}

/** The error the box gave, said plainly. */
export function egressErrorMessage(e) {
  const status = e?.status;
  const raw = typeof e?.body?.error === "string" && e.body.error ? e.body.error : String(e?.message ?? "");
  if (status === 404) return tr("This app isn't installed on this server anymore.");
  if (status === 409) return tr("A newer approval is already in place. Refresh and try again.");
  if (status === 422) return tr("This app no longer asks for some of these hosts ({0}). Refresh and try again.", raw);
  if (status === 403) {
    if (/stale/i.test(raw)) return tr("This device's clock is more than 10 minutes off. Fix the clock and try again.");
    if (/different server/i.test(raw)) return tr("This approval was for a different server.");
    if (/signature/i.test(raw)) return tr("Your server didn't accept this approval's signature.");
    return raw || tr("Your server refused this approval.");
  }
  return raw || tr("Couldn't update this app's internet access.");
}

/**
 * Send an `app.egress` command: `hosts` are the ones to allow (all of the declared hosts to allow, [] to stop access).
 * Resolves to the box's new `{declared, approved}`; throws the screens error otherwise.
 *
 * @param {object} args
 * @param {string} args.serverDomain   the box's FQDN
 * @param {string} args.serviceId
 * @param {string[]} args.hosts
 * @param {(path: string, init: object) => Promise<any>} args.fetchJson  screensFetch
 * @param {{ requireOwnerProfile?: () => void, session?: object, sign?: Function, post?: Function }} [deps]
 */
export async function sendEgressGrant(args, deps = {}) {
  const { serverDomain, serviceId, hosts, fetchJson } = args;
  (deps.requireOwnerProfile ?? requireOwnerProfile)();
  const allow = normalizeEgressHosts(hosts);
  await commandApp("app.egress", { ref: serviceId, allow, deny: [] }, { baseUrl: `https://${serverDomain}`, deps });
  return readEgress({ egress: await fetchJson(`/api/screens/services/${encodeURIComponent(serviceId)}/egress`) }) ?? { declared: [], approved: allow };
}
