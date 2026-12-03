// The Activity tab's one list: what a server did (its own log, served at
// /api/screens/activity) merged with the account events from flagshipserver.com,
// newest first. The label / icon table here is the only one for box events;
// the three apps keep theirs in step (parity/features.json: activity-feed).
import { tr } from "./i18n.js";

/** Box event kinds → what the list says. Unknown kinds are shown humanized. */
export const BOX_EVENT_LABELS = Object.freeze({
  "server.update.applied": { label: tr("Server updated"), icon: "⬆️" },
  "server.update.rolled-back": { label: tr("Update rolled back"), icon: "⚠️" },
  "server.update.refused": { label: tr("Update refused"), icon: "⚠️" },
  "server.migration.taken-over": { label: tr("Took over from the old server"), icon: "🚚" },
  "server.decommission.released": { label: tr("Stopped serving"), icon: "⏏️" },
  "server.decommission.awaiting-handoff": { label: tr("Waiting to be wiped"), icon: "⏳" },
  "server.decommission.wiped": { label: tr("Old server wiped"), icon: "🧹" },
  "server.decommission.wipe-failed": { label: tr("Wipe failed"), icon: "⚠️" },
  "server.decommission.stood-down": { label: tr("Hand-off cancelled"), icon: "↩️" },
  "server.decommission.closed": { label: tr("Server retired"), icon: "⏏️" },
  "server.backup.started": { label: tr("Backup started"), icon: "💾" },
  "server.backup.created": { label: tr("Backup ready"), icon: "💾" },
  "server.backup.scheduled": { label: tr("Scheduled backup finished"), icon: "💾" },
  "server.backup.downloaded": { label: tr("Backup downloaded"), icon: "⬇️" },
  "server.backup.failed": { label: tr("Backup failed"), icon: "⚠️" },
  "server.restore.started": { label: tr("Import started"), icon: "📥" },
  "server.restore.finished": { label: tr("Import finished"), icon: "📥" },
  "server.restore.failed": { label: tr("Import failed"), icon: "⚠️" },
  "app.installed": { label: tr("App installed"), icon: "➕" },
  "app.updated": { label: tr("App redeployed"), icon: "🔁" },
  "app.removed": { label: tr("App removed"), icon: "➖" },
  "app.member.joined": { label: tr("Someone joined an app through an invite"), icon: "🙋" },
  "share.granted": { label: tr("Shared this server"), icon: "🤝" },
  "share.changed": { label: tr("Changed a share"), icon: "🤝" },
  "share.revoked": { label: tr("Ended a share"), icon: "🤝" },
  "share.left": { label: tr("A person left a share"), icon: "🤝" },
  "share.signed-in": { label: tr("A shared person signed in"), icon: "🤝" },
  "server.update": { label: tr("Server updated by a co-manager"), icon: "⬆️" },
  "server.debug-access.granted": { label: tr("Debug access turned on"), icon: "🔑" },
  "server.debug-access.renewed": { label: tr("Debug access renewed"), icon: "🔑" },
  "server.debug-access.expired": { label: tr("Debug access ended"), icon: "🔒" },
  "server.debug-access.revoked": { label: tr("Debug access turned off"), icon: "🔒" },
  "server.state.corrupt": { label: tr("This server found a damaged settings file and locked it down"), icon: "⚠️" },
  // The owner's outbound proxy (docs/outbound-proxy.md "Failure handling").
  "server.proxy.failing": { label: tr("The outbound proxy isn't working"), icon: "⚠️" },
  "server.proxy.fallback": { label: tr("Connecting directly: the outbound proxy isn't working"), icon: "⚠️" },
  "server.proxy.ok": { label: tr("The outbound proxy works again"), icon: "✅" },
  // The boot unlock asked directly because its private relay failed (docs/outbound-proxy.md "Disk unlock at boot").
  "server.boot.private-relay-down": {
    label: tr("Started without the private relay"),
    icon: "⚠️",
    detail: () => tr("At its last start-up, this server could not use the private relay. It asked Flagship to unlock it directly, revealing its address to Flagship. It started normally. If this keeps happening, check the private relay or change the server’s proxy."),
  },
  "server.proxy.changed": { label: tr("The outbound proxy was changed from the app"), icon: "🔧" },
  "server.proxy.lane-refused": { label: tr("A proxy change from the app couldn't be used"), icon: "⚠️" },
  "server.bootchain.refreshed": { label: tr("Updated how this server unlocks at start-up"), icon: "🔐" },
  "server.bootchain.rolled-back": { label: tr("Kept the previous start-up unlock"), icon: "⚠️" },
  "server.sandbox.removed": { label: tr("Turned off this server's extra sandbox after it kept failing to start"), icon: "⚠️" },
  "server.retail.reset-window-opened": { label: tr("Someone pressed the reset button on this server"), icon: "⚠️" },
  "server.retail.reset-window-closed": { label: tr("The reset window closed. Nothing changed."), icon: "🔒" },
  "server.retail.wipe-started": { label: tr("This server is being wiped for a new owner"), icon: "⚠️" },
  "gpu.approval.pending": { label: tr("An app asked to use a GPU"), icon: "🎛️" },
  "gpu.approval.granted": { label: tr("Approved an app's GPU use"), icon: "🎛️" },
  "gpu.approval.withdrawn": { label: tr("Withdrew an app's GPU use"), icon: "🎛️" },
  "server.stack.switch-started": { label: tr("Started a stack move"), icon: "🔀" },
  "server.stack.switched": { label: tr("Finished a stack move"), icon: "🔀" },
  "server.stack.switch-reverted": { label: tr("The stack move was undone"), icon: "↩️" },
  // The relay mesh (relay-mesh.md §9.3, §9.4): the detail is the box's own sentence (which relays, and why).
  "server.relay.moved": { label: tr("Moved to another Flagship relay"), icon: "📡" },
  "server.relay.move-refused": { label: tr("Stayed on its current relay"), icon: "⚠️" },
  // feat/marketplace: Pro ended and apps with separate lists went back to one.
  "access.lists.merged": { label: tr("Back to one access list"), icon: "👥" },
});

function humanize(s) {
  const words = String(s ?? "").replace(/[._-]+/g, " ").trim();
  return words ? words.charAt(0).toUpperCase() + words.slice(1) : tr("Event");
}

/**
 * One box log entry → a row, or null when it isn't worth a row. The log also
 * records every owner write as a generic `post /api/screens/...` line; those
 * say nothing a person would read, so they are left out.
 */
export function boxEntryRow(e, serverName = "", fqdn = "") {
  if (!e || typeof e.ts !== "number") return null;
  const key = e.kind || e.action;
  if (!e.kind && /^(get|post|put|patch|delete) \//i.test(String(e.action))) return null;
  const known = BOX_EVENT_LABELS[key];
  const label = known?.label ?? humanize(key);
  const title = e.actor?.kind === "share" ? tr("{0} by {1}", label, e.actor.label) : label;
  return {
    at: e.ts,
    source: "server",
    server: serverName,
    /** The server the entry came from, when known: a tap opens it. */
    fqdn,
    icon: known?.icon ?? (e.ok === false ? "⚠️" : "•"),
    title,
    detail: known?.detail?.() ?? (e.detail || (e.target ? String(e.target) : "")),
    ok: e.ok !== false,
  };
}

/** Merge rows from every source, newest first. */
export function mergeFeed({ boxes = [], audit = [], auditLabel, auditIcon, auditDetail, limit = 200 }) {
  const rows = [];
  for (const b of boxes) {
    for (const e of b.entries ?? []) {
      const r = boxEntryRow(e, b.serverName, b.fqdn ?? "");
      if (r) rows.push(r);
    }
  }
  for (const a of audit) {
    rows.push({
      at: a.postedAt,
      source: "account",
      server: "",
      icon: auditIcon(a.eventKind),
      title: auditLabel(a.eventKind),
      detail: auditDetail(a) || "",
      ok: true,
    });
  }
  return rows.filter((r) => typeof r.at === "number").sort((x, y) => y.at - x.at).slice(0, limit);
}
