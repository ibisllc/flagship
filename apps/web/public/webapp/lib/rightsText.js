// The signed feature rights in words (docs/payments-privacy-and-rails.md "Client contract for the rights UI"): one
// label per capability and its value described as the plan cards describe it, the plan line ("Paid until", "Kept
// until"), the states ("Checking your plan…", "Can't check your plan right now", "update the app") and the notice of a
// reduction. The same sentences on iOS (RightsText.swift) and Android (RightsText.kt).

import { dateLocale, tr } from "./i18n.js";
import { escapeHtml } from "./util.js";
import { getSession } from "./state.js";
import { heldRights, rightsStatusOf } from "./featureRights.js";

const GIB = 1024 ** 3;

/** The order rights are listed in, per subject. Ids this build doesn't list are never shown. */
export const ACCOUNT_RIGHTS_ORDER = [
  "egress.monthly-bytes",
  "sync.apps",
  "cluster-backup.servers",
  "custom-domains.count",
  "co-manager.shares",
  "vault.included-blocks",
  "access-lists.per-server",
  "outbound-proxy",
  "voici.names",
  "ai.monthly-tokens",
];
export const ORG_RIGHTS_ORDER = ["org.seats", "egress.monthly-bytes-per-seat", "sync.apps", "cluster-backup.servers", "org.directory-connectors"];

export function rightLabel(id) {
  switch (id) {
    case "egress.monthly-bytes":
      return tr("Data each month");
    case "egress.monthly-bytes-per-seat":
      return tr("Data each month per seat");
    case "sync.apps":
      return tr("Apps with live sync");
    case "cluster-backup.servers":
      return tr("Servers in cluster backup");
    case "custom-domains.count":
      return tr("Custom domains");
    case "co-manager.shares":
      return tr("People to share servers with");
    case "vault.included-blocks":
      return tr("Vault space included");
    case "access-lists.per-server":
      return tr("Separate access lists per server");
    case "outbound-proxy":
      return tr("Outbound proxy");
    case "voici.names":
      return tr("Custom voi.ci names");
    case "voici.name-claims":
      return tr("voi.ci name changes every 30 days");
    case "ai.monthly-tokens":
      return tr("Free AI tokens each month");
    case "org.seats":
      return tr("Seats");
    case "org.directory-connectors":
      return tr("Directory connectors");
    default:
      return id;
  }
}

const num = (n) => new Intl.NumberFormat(dateLocale()).format(n);

/** A value as the plan cards say it. `vaultBlockGb`: the size of one vault block (payments config). */
export function rightValueText(id, v, { vaultBlockGb = 50 } = {}) {
  if (v === null || v === undefined || v === false) return tr("Not included");
  if (v === true) return tr("Included");
  if (v === "unlimited") return id === "sync.apps" ? tr("Every app") : id === "cluster-backup.servers" ? tr("Every server") : tr("Unlimited");
  if (typeof v !== "number") return String(v);
  if (id === "egress.monthly-bytes" || id === "egress.monthly-bytes-per-seat") return tr("{0} GB a month", num(Math.round(v / GIB)));
  if (id === "vault.included-blocks") return v === 0 ? tr("Not included") : tr("{0} GB", num(v * vaultBlockGb));
  return num(v);
}

/** "Label: value" for one right. */
export function rightLine(id, v, opts) {
  return tr("{0}: {1}", rightLabel(id), rightValueText(id, v, opts));
}

export const shortDate = (ms) => new Date(ms).toLocaleDateString(dateLocale(), { day: "numeric", month: "short", year: "numeric" });

/** The plan's dates: "Paid until …", "Kept until …" in the grace after it, nothing for Free. */
export function paidLineText(st, now = Date.now()) {
  if (st?.status !== "known" || !st.paidThrough) return "";
  if (now >= st.paidThrough && now < st.graceUntil) return tr("Plan kept until {0}", shortDate(st.graceUntil));
  return tr("Paid until {0}", shortDate(st.paidThrough));
}

/** The line for a state that isn't a known plan. */
export function rightsStateText(st) {
  if (st?.status === "checking") return tr("Checking your plan…");
  if (st?.status === "update") return tr("Update the app to see your plan.");
  if (st?.status === "unknown") return tr("Can't check your plan right now");
  return "";
}

/** The notice of a reduction: a heading with the date and one line per lowered right. */
export function reductionNotice(pending, opts) {
  if (!pending) return null;
  return {
    title: tr("On {0} your plan changes", shortDate(pending.activatesAt)),
    lines: pending.rights.map((r) => tr("{0}: {1} → {2}", rightLabel(r.id), rightValueText(r.id, r.from, opts), rightValueText(r.id, r.to, opts))),
  };
}

export function reductionNoticeHtml(pending, opts) {
  const n = reductionNotice(pending, opts);
  if (!n) return "";
  return `<div class="card mt-3 warn" data-testid="rights-reduction"><p class="note">${escapeHtml(n.title)}</p>${n.lines.map((l) => `<p class="caption">${escapeHtml(l)}</p>`).join("")}</div>`;
}

/**
 * One feature screen's line for its right, from what this browser holds for the signed-in account (no network): the
 * value on the account's plan, or "Can't check your plan right now". Empty with no account.
 */
export function planRightCaption(id, { kind = "account", subjectId = null, now = Date.now(), opts } = {}) {
  const sid = subjectId ?? String(getSession()?.username ?? "").toLowerCase();
  if (!sid) return "";
  const held = heldRights(kind, sid);
  if (!held) return "";
  const st = rightsStatusOf(held, now);
  const text = st.status === "known" ? tr("On your plan: {0}", rightLine(id, st.rights[id], opts)) : rightsStateText(st);
  return text ? `<p class="caption" data-testid="rights-line-${escapeHtml(id)}">${escapeHtml(text)}</p>` : "";
}
