// Account-level audit feed (live, .com-backed).
//
// Mirror of apps/mobile/{ios,android} AuditLogViewModel. The mobile
// apps read the LIVE identity-plane endpoint
//   GET /api/users/:u/audit?since=<seq>&limit=<n>
// (packages/control-plane/src/auditEvents.ts), rather than the daemon
// BFF screens surface (still on the v1-launch checklist). This lib
// gives the webapp the same live feed so the four surfaces stay at
// parity.
//
// Pagination note (mirrors AuditLogViewModel): the .com endpoint returns
// rows DESC by `seq`, `since` is an EXCLUSIVE LOWER bound, and `limit`
// is server-capped at 50 (MAX_LIMIT in auditEvents.ts). We page by
// growing the request window (`limit += pageSize`) and re-reading from
// `since=0`, then sorting by `seq`. "Load more" stops once the server
// returns fewer rows than the requested window (no more history) or the
// 50-row cap is reached. Events are always presented newest-first.

import { controlApex } from "./apex.js";
import { accountReadFetch } from "./accountRead.js";

import { tr } from "./i18n.js";
/** Server-side per-request cap — mirror of MAX_LIMIT in
 *  packages/control-plane/src/auditEvents.ts. */
export const AUDIT_MAX_LIMIT = 50;

const COM_BASE = controlApex();

/**
 * Human label for every audit event kind the Worker writes (the
 * `AuditEventKind` union in packages/storage/src/types.ts). Wording
 * matches AuditLogViewModel.label (iOS); the kinds iOS has no case for
 * (demo lifecycle, quarantine, deletion/reclaim) are labelled here
 * rather than falling through. An unknown future kind is humanized
 * (dashes → spaces, first letter capitalized), never shown raw.
 * @param {string} kind
 * @returns {string}
 */
export function auditKindLabel(kind) {
  const label = AUDIT_KIND_LABELS[kind];
  if (label) return label;
  const words = String(kind ?? "").replace(/[._-]+/g, " ").trim();
  return words ? words.charAt(0).toUpperCase() + words.slice(1) : tr("Account event");
}

export const AUDIT_KIND_LABELS = Object.freeze({
  "device-disconnected": tr("Disconnected device"),
  "device-replaced": tr("Replaced device"),
  "device-added": tr("Added device"),
  "device-signed-in": tr("A new device was added with your key file or recovery"),
  "wipe-restart": tr("Wiped & restarted account"),
  "account-key-rotated": tr("Changed the account key"),
  "admin-key-recovery-started": tr("A device asked to recover the admin key"),
  "admin-key-recovery-vetoed": tr("An admin rejected a recovery of the admin key"),
  "admin-key-recovery-cancelled": tr("A recovery of the admin key was stopped"),
  "admin-key-recovery-released": tr("The admin key went to the device that recovered it"),
  "recovery-set-up": tr("Set up recovery"),
  "recovery-rotated": tr("Rotated recovery passkey"),
  "recovery-totp-on": tr("Turned on the code check for cloud recovery"),
  "recovery-totp-off": tr("Turned off the code check for cloud recovery"),
  "recovery-code-consumed": tr("Used a recovery code"),
  "app-renamed": tr("Renamed app URL"),
  "voici-name-set": tr("Changed an app's link"),
  "voici-name-cleared": tr("Went back to an app's default link"),
  "voici-name-released": tr("Released an app's link"),
  "voici-name-warning": tr("An app's link will be released soon"),
  "server-created": tr("Created server"),
  "server-online": tr("Server came online"),
  "server-migration-started": tr("Started moving a server"),
  "server-migration-taken-over": tr("Moved a server to a new machine / VM"),
  "server-migration-aborted": tr("Cancelled a server move"),
  "server-revoked": tr("Revoked server"),
  "server-unrevoked": tr("Restored server"),
  "server-transfer-offered": tr("Offered a server transfer"),
  "server-transfer-claimed": tr("Server transfer claimed"),
  "servers-self-delete-issued": tr("Requested server deletion"),
  "demo-vps-provisioned": tr("Demo server provisioned"),
  "demo-vps-destroyed": tr("Demo server removed"),
  "demo-vps-idle-reaped": tr("Demo server stopped after inactivity"),
  "demo-vps-stuck": tr("Demo server failed to start"),
  "demo-user-created": tr("Demo account created"),
  "demo-user-deleted": tr("Demo account deleted"),
  "demo-user-cancelled": tr("Demo setup cancelled"),
  "demo-connect-attempt-rate-limited": tr("Demo connection rate-limited"),
  "totp-enrolled": tr("Turned on authenticator codes"),
  "totp-disabled": tr("Turned off authenticator codes"),
  "totp-failed-rate": tr("Repeated authenticator code failures"),
  "re-pair": tr("Re-paired a device"),
  "re-pair-initiated": tr("Started device replacement"),
  "re-pair-expired": tr("Device replacement expired"),
  "re-pair-vetoed": tr("Recovery rejected by an admin"),
  "re-pair-refused-no-credential": tr("Refused a device replacement"),
  "re-pair-initiated-no-credential": tr("Started device replacement without a credential"),
  "quarantine-blocked-revoke": tr("Blocked a quarantined device's action"),
  "account-type-changed-single-to-multi": tr("Switched to multi-device"),
  "account-type-changed-multi-to-single": tr("Switched to single-device"),
  "account-deleted": tr("Deleted account"),
  "username-reclaimed": tr("Username reclaimed"),
  "ct-unexpected-cert": tr("Unexpected certificate observed"),
  "invite-created": tr("Someone was invited to an app"),
  "account-renamed": tr("Changed account name"),
});

/**
 * The detail line to show under an event, or null. Mirrors
 * AuditLogViewModel.displayDetail (iOS): some kinds record machine-
 * oriented `key=value` detail that means nothing to a person.
 * @param {{ eventKind?: string, detail?: string }} event
 * @returns {string|null}
 */
export function auditDisplayDetail(event) {
  const detail = typeof event?.detail === "string" ? event.detail.trim() : "";
  if (!detail) return null;
  if (event.eventKind === "demo-vps-provisioned") return null;
  return detail;
}

/**
 * Emoji icon for an audit event kind. Mirrors the Activity feed's
 * eventKindIcon (iOS uses SF Symbols; the webapp + Android use emoji).
 * @param {string} kind
 * @returns {string}
 */
export function auditKindIcon(kind) {
  return (
    {
      "device-disconnected": "🔌",
      "device-replaced": "🔄",
      "device-added": "➕",
      "device-signed-in": "🔑",
      "wipe-restart": "🗑️",
      "account-key-rotated": "🔑",
      "admin-key-recovery-started": "🔑",
      "admin-key-recovery-vetoed": "🔑",
      "admin-key-recovery-cancelled": "🔑",
      "admin-key-recovery-released": "🔑",
      "recovery-set-up": "🔐",
      "recovery-rotated": "🔁",
      "recovery-totp-on": "🔐",
      "recovery-totp-off": "🔐",
      "recovery-code-consumed": "🔐",
      "app-renamed": "🔗",
      "server-created": "🖥️",
      "demo-vps-provisioned": "🖥️",
      "server-online": "✅",
      "server-migration-started": "🚚",
      "server-migration-taken-over": "🚚",
      "server-migration-aborted": "↩️",
      "server-revoked": "✖️",
      "server-unrevoked": "↩️",
      "account-type-changed-single-to-multi": "🛡️",
      "account-type-changed-multi-to-single": "🛡",
      "totp-enrolled": "🔑",
      "totp-disabled": "🔓",
      "totp-failed-rate": "⚠️",
      "re-pair": "🔗",
      "re-pair-initiated": "🔄",
      "re-pair-refused-no-credential": "⛔",
      "quarantine-blocked-revoke": "⛔",
      "ct-unexpected-cert": "⚠️",
      "invite-created": "✉️",
    }[kind] ?? "•"
  );
}

/**
 * Fetch one window of audit events from .com. Returns the parsed
 * `events` array (DESC by seq) or throws on a hard transport error.
 * A 404 (unknown user / no rows) resolves to an empty list — the same
 * graceful-degrade AuditLogViewModel applies.
 *
 * @param {string} username
 * @param {{ sinceSeq?: number, limit?: number, fetch?: typeof fetch, baseUrl?: string }} [opts]
 * @returns {Promise<Array<{ seq: number, eventKind: string, detail: string, devicePrefix: string, postedAt: number, accountTypeAtEvent?: string }>>}
 */
export async function fetchAuditEvents(username, opts = {}) {
  if (!username) return [];
  const f = opts.fetch || fetch;
  const baseUrl = opts.baseUrl || COM_BASE;
  const since = Math.max(0, opts.sinceSeq ?? 0);
  const limit = Math.max(1, Math.min(opts.limit ?? 30, AUDIT_MAX_LIMIT));
  const url =
    `${baseUrl}/api/users/${encodeURIComponent(username)}/audit` +
    `?since=${since}&limit=${limit}`;
  const r = await accountReadFetch(url, { cache: "no-store" }, { fetch: f, baseUrl });
  if (r.status === 404) return [];
  if (!r.ok) throw new Error(`audit fetch failed: HTTP ${r.status}`);
  const body = await r.json();
  const events = Array.isArray(body.events) ? body.events : [];
  // Defensive: the Worker returns DESC, but sort here so the screen
  // never depends on transport ordering (mirror AuditLogViewModel).
  return events.slice().sort((a, b) => b.seq - a.seq);
}

/**
 * Paginating audit-log model — mirrors AuditLogViewModel's
 * grow-the-window strategy. Construct once per view; call `load()` for
 * a fresh read (also the pull-to-refresh path) and `loadMore()` to grow
 * the window by one page. `canLoadMore` is true iff the server filled
 * the window AND the 50-row cap hasn't been hit.
 */
export function createAuditLogModel({ username, pageSize = 30, fetch: f, baseUrl } = {}) {
  let requestedLimit = Math.max(1, pageSize);
  let events = [];
  let canLoadMore = false;

  async function read(limit) {
    const rows = await fetchAuditEvents(username, {
      sinceSeq: 0,
      limit,
      fetch: f,
      baseUrl,
    });
    events = rows;
    // More history is available iff the server filled the window AND we
    // haven't hit its hard cap.
    canLoadMore = rows.length >= limit && limit < AUDIT_MAX_LIMIT;
    return rows;
  }

  return {
    get events() {
      return events;
    },
    get canLoadMore() {
      return canLoadMore;
    },
    async load() {
      requestedLimit = Math.max(1, pageSize);
      return read(requestedLimit);
    },
    async loadMore() {
      if (!canLoadMore) return events;
      requestedLimit = Math.min(AUDIT_MAX_LIMIT, requestedLimit + pageSize);
      return read(requestedLimit);
    },
  };
}
