// "Update this server" — webapp client of the in-place server update (docs/server-update-mechanism.md) as a
// `server.update` command v1 (pq-suites.md §29.5; Q01 P29): `order:lifecycle`, F, window D. The command names the
// release, the release the box runs now and the signed manifest the owner chose (`endorsementDigest`, from the
// box's own release list); it goes straight to the box, or into `.com`'s box command lane when the box can't be
// reached. The box command gate verifies the signer; the box's installer verifies the release signatures and the
// manifest (neither half alone can push code).

import { sendBoxCommand, serverIdOf } from "./boxCommand.js";
import { getSession } from "./state.js";

import { tr } from "./i18n.js";

/** A full lowercase git commit SHA — the only targetCommit form this phase
 *  accepts from the UI (the maintainer-endorsement check is box-side). */
export const COMMIT_SHA_RE = /^[0-9a-f]{40}$/;
const H32 = /^[0-9a-f]{64}$/;

function err(message, status) {
  const e = new Error(message);
  if (status != null) e.status = status;
  return e;
}

/**
 * Sign and send the `server.update` command. Resolves `{ ok, order, via }` (`order` keeps the old fields the pending
 * card reads: targetCommit, fromCommit, issuedAt).
 *
 * @param {{ serverDomain: string, targetCommit: string, fromCommit: string, endorsementDigest: string }} args
 * @param {{ session?: object, send?: Function, now?: () => number }} [deps]
 */
export async function depositUpdateOrder(args, deps = {}) {
  const { serverDomain, targetCommit, fromCommit, endorsementDigest } = args;
  if (!serverDomain) throw err("serverDomain required", 400);
  if (!COMMIT_SHA_RE.test(String(targetCommit))) throw err("targetCommit must be a full lowercase 40-hex commit", 400);
  if (!COMMIT_SHA_RE.test(String(fromCommit))) throw err("this server hasn't reported its current version yet", 400);
  if (!H32.test(String(endorsementDigest ?? ""))) throw err(tr("This server didn't list that release. Update the release list and try again."), 400);
  const session = deps.session ?? getSession();
  const serverId = serverIdOf(session, serverDomain);
  if (!serverId) throw err(tr("This server isn't in the account yet. Try again in a minute."), 400);
  const payload = { release: targetCommit, from: fromCommit, endorsementDigest };
  const sent = await (deps.send ?? ((p) => sendBoxCommand(session, { op: "server.update", serverId, payload: p, fqdn: serverDomain })))(payload);
  const issuedAt = sent?.command?.issuedAt ?? (deps.now ?? Date.now)();
  return { ok: true, via: sent?.via ?? "lane", order: { serverDomain, targetCommit, fromCommit, issuedAt } };
}

/** Each refusal is one whole sentence (docs/i18n.md: never build a sentence from pieces). */
const REFUSAL_SENTENCE = {
  unendorsed: () => tr("The server refused the last update: Flagship's maintainers haven't endorsed that release."),
  "from-commit-mismatch": () =>
    tr("The server refused the last update: the server was no longer on the version the update was made for. Send it again."),
  "apply-failed": () => tr("The server refused the last update: it couldn't download or build the new version. Nothing changed."),
};

/**
 * One sentence for the box-reported `lastUpdate` verdict (server-detail), or
 * null when there is nothing to say (no update yet, or an older daemon).
 * `rollbackRefused` (docs/support/update-rollback.md): the release failed but the
 * one before it is below the signed security floor, so the server did NOT go
 * back; it stays on the new release in recovery mode until a fixed one arrives.
 */
export function describeLastUpdate(lastUpdate) {
  if (!lastUpdate || typeof lastUpdate !== "object") return null;
  const short = (sha) => (COMMIT_SHA_RE.test(String(sha)) ? String(sha).slice(0, 8) : null);
  const target = short(lastUpdate.targetCommit);
  const previous = short(lastUpdate.previousCommit);
  if (lastUpdate.outcome === "applied") {
    return target ? tr("Last update: {0} installed and running.", target) : tr("Last update installed and running.");
  }
  if (lastUpdate.outcome === "rolled-back" && lastUpdate.rollbackRefused === true) {
    return target
      ? tr("The update to {0} didn't start cleanly, and the version before it is too old to go back to safely. The server stays on {0} in recovery mode until a fixed update arrives: install it from this card when it's offered. Your apps and data are kept.", target)
      : tr("The last update didn't start cleanly, and the version before it is too old to go back to safely. The server stays on the new version in recovery mode until a fixed update arrives: install it from this card when it's offered. Your apps and data are kept.");
  }
  if (lastUpdate.outcome === "rolled-back") {
    if (target && previous) return tr("The last update to {0} didn't start cleanly, so the server went back to {1} on its own.", target, previous);
    if (target) return tr("The last update to {0} didn't start cleanly, so the server went back on its own.", target);
    if (previous) return tr("The last update didn't start cleanly, so the server went back to {0} on its own.", previous);
    return tr("The last update didn't start cleanly, so the server went back on its own.");
  }
  if (lastUpdate.outcome === "refused") {
    const sentence = REFUSAL_SENTENCE[lastUpdate.reason];
    return sentence ? sentence() : tr("The server refused the last update.");
  }
  return null;
}

/** Whether the last verdict needs the owner's attention (anything but a clean install). */
export function lastUpdateNeedsAttention(lastUpdate) {
  return !!lastUpdate && typeof lastUpdate === "object" && (lastUpdate.outcome === "refused" || lastUpdate.rollbackRefused === true);
}

export const DOWNGRADE_WARNING =
  tr("Older releases don't have the fixes made since, and may not understand changes made to this server after them, such as a rotated admin key. In the worst case the server stops accepting updates and has to be reinstalled. Only go back if a newer release broke something.");

/** GET /api/screens/updates path (the box's own verified release list). */
export function releaseCatalogPath(refresh = false) {
  return refresh ? "/api/screens/updates?refresh=1" : "/api/screens/updates";
}

/**
 * The releases a box can move to. A box lists and verifies them itself; one
 * from before that answers 404, and then flagshipserver.com lists the endorsed
 * releases for its commit instead. That only decides what is offered: the box
 * still checks the endorsement before it applies an order.
 *
 * @param {{ fetchBox: (path: string) => Promise<object>, currentCommit: string,
 *           refresh?: boolean, fetch?: typeof fetch, comBase?: string }} args
 */
export async function loadReleaseCatalog({ fetchBox, currentCommit, refresh = false, fetch: f = fetch, comBase }) {
  try {
    return await fetchBox(releaseCatalogPath(refresh));
  } catch (e) {
    if (e?.status !== 404 || !COMMIT_SHA_RE.test(String(currentCommit))) throw e;
  }
  const q = `current=${encodeURIComponent(currentCommit)}${refresh ? "&refresh=1" : ""}`;
  const resp = await f(`${comBase || controlApex()}/api/releases?${q}`);
  const out = await resp.json().catch(() => ({}));
  if (!resp.ok) throw err((out && out.error) || `HTTP ${resp.status}`, resp.status);
  return out;
}

/**
 * The update dialog's view of the box's release list: the latest newer
 * release, the other newer ones, the older ones (Advanced only) and the tag of
 * the running release. Entries without a full commit are dropped, since an
 * order must name one exact commit.
 */
export function groupReleases(catalog) {
  const valid = (r) => r && typeof r === "object" && COMMIT_SHA_RE.test(String(r.commit));
  const releases = Array.isArray(catalog?.releases) ? catalog.releases.filter(valid) : [];
  const latest = valid(catalog?.latest) ? catalog.latest : null;
  return {
    latest,
    currentTag: releases.find((r) => r.relation === "current")?.tag ?? null,
    otherNewer: releases.filter((r) => r.relation === "newer" && r.commit !== latest?.commit),
    older: releases.filter((r) => r.relation === "older"),
    stale: catalog?.stale === true,
  };
}

// ---- The order this device sent and is waiting on ----------------------
//
// The box takes up to about five minutes to pick an order up, so a sent order
// is remembered per server (this device only) until server-detail shows its
// outcome. Without it, closing the sheet forgot the order and the page offered
// the button again, inviting a duplicate that does nothing.

export const PENDING_UPDATE_STALE_MS = 30 * 60_000;
export const PENDING_UPDATE_POLL_MS = 15_000;
const PENDING_UPDATE_KEY_PREFIX = "flagship.pendingUpdate.v1:";

export function pendingUpdateKey(serverFqdn) {
  return PENDING_UPDATE_KEY_PREFIX + String(serverFqdn).toLowerCase();
}

function defaultStorage() {
  try {
    return globalThis.localStorage ?? null;
  } catch {
    return null;
  }
}

function parsePendingUpdate(raw) {
  if (!raw || typeof raw !== "object") return null;
  if (!COMMIT_SHA_RE.test(String(raw.targetCommit)) || !COMMIT_SHA_RE.test(String(raw.fromCommit))) return null;
  if (typeof raw.orderedAt !== "number" || !Number.isFinite(raw.orderedAt)) return null;
  const out = { targetCommit: raw.targetCommit, fromCommit: raw.fromCommit, orderedAt: raw.orderedAt };
  if (typeof raw.targetTag === "string" && raw.targetTag) out.targetTag = raw.targetTag;
  return out;
}

/** Remember a sent order. Returns false when storage is unavailable. */
export function savePendingUpdate(serverFqdn, pending, storage = defaultStorage()) {
  const entry = parsePendingUpdate(pending);
  if (!entry || !storage) return false;
  try {
    storage.setItem(pendingUpdateKey(serverFqdn), JSON.stringify(entry));
    return true;
  } catch {
    return false;
  }
}

/**
 * Deposit the order and, once `.com` accepted it, remember it as this server's
 * pending update. A failed deposit leaves nothing behind.
 *
 * @param {Parameters<typeof depositUpdateOrder>[0]} args
 * @param {{ targetTag?: string, storage?: Storage | null, deps?: object }} [opts]
 */
export async function orderServerUpdate(args, { targetTag, storage = defaultStorage(), deps } = {}) {
  const sent = await depositUpdateOrder(args, deps);
  const pending = {
    targetCommit: sent.order.targetCommit,
    fromCommit: sent.order.fromCommit,
    orderedAt: sent.order.issuedAt,
    ...(targetTag ? { targetTag } : {}),
  };
  savePendingUpdate(args.serverDomain, pending, storage);
  return { ...sent, pending };
}

export function readPendingUpdate(serverFqdn, storage = defaultStorage()) {
  if (!storage) return null;
  try {
    const raw = storage.getItem(pendingUpdateKey(serverFqdn));
    return raw ? parsePendingUpdate(JSON.parse(raw)) : null;
  } catch {
    return null;
  }
}

export function clearPendingUpdate(serverFqdn, storage = defaultStorage()) {
  try {
    storage?.removeItem(pendingUpdateKey(serverFqdn));
  } catch {}
}

/**
 * Whether server-detail shows the outcome of the pending order: the box runs
 * the target, or it recorded a verdict for that target (applied / rolled back)
 * since the order was sent. A refusal is recorded without a target (the box
 * may refuse before decoding the order), so any refusal since then counts.
 * A box too old to report `lastUpdate` settles on its current commit only.
 */
export function pendingUpdateSettled(pending, detail) {
  if (!pending) return true;
  if (detail?.currentCommit === pending.targetCommit) return true;
  const last = detail?.lastUpdate;
  if (!last || typeof last !== "object" || typeof last.at !== "number" || last.at < pending.orderedAt) {
    return false;
  }
  if (last.targetCommit === pending.targetCommit) return true;
  return last.outcome === "refused" && !last.targetCommit;
}

/** The stored order for this server if it is still unsettled; a settled one
 *  is cleared. */
export function reconcilePendingUpdate(serverFqdn, detail, storage = defaultStorage()) {
  const pending = readPendingUpdate(serverFqdn, storage);
  if (!pending) return null;
  if (pendingUpdateSettled(pending, detail)) {
    clearPendingUpdate(serverFqdn, storage);
    return null;
  }
  return pending;
}

export function isPendingUpdateStale(pending, now = Date.now()) {
  return !!pending && now - pending.orderedAt >= PENDING_UPDATE_STALE_MS;
}

/**
 * The pending order's block for the update card and the update sheet.
 *
 * @param {{ targetCommit: string, targetTag?: string, orderedAt: number }} pending
 * @param {{ now?: number, formatWhen: (ms: number, now: number) => string,
 *           escapeHtml: (s: string) => string }} deps
 */
export function renderPendingUpdate(pending, { now = Date.now(), formatWhen, escapeHtml }) {
  const name = pending.targetTag || String(pending.targetCommit).slice(0, 8);
  const sent = tr("Update to {0} sent {1}.", name, formatWhen(pending.orderedAt, now));
  if (isPendingUpdateStale(pending, now)) {
    return `
      <div data-update-pending="stale">
        <p class="note">${tr("{0} The server hasn't applied this update yet. It may be offline.", escapeHtml(sent))}</p>
        <div class="row-2 mt-2">
          <button class="secondary" data-update-send-again>${tr("Send again")}</button>
          <button class="secondary" data-update-forget>${tr("Forget it")}</button>
        </div>
      </div>`;
  }
  return `
      <div class="update-pending" data-update-pending="sent" role="status">
        <span class="update-pending-spinner" aria-hidden="true"></span>
        <p class="note">${tr("{0} The server picks it up within about five minutes, restarts, and goes back on its own if the new version doesn't start.", escapeHtml(sent))}</p>
      </div>`;
}
