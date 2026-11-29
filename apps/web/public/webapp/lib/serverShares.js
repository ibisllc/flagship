// Share this server: the webapp's client flows (docs/share-a-server.md §9).
// The owner (A) offers, confirms, changes and ends shares from the server's
// page; the other account (B) accepts a link, signs in to the box with its
// per-share key, approves start-ups and leaves. The envelopes and sealing
// live in serverShare.js; this file is the order of operations.
//
// Every flow takes an optional `deps` for tests: fetch, now, umk, username,
// apex, boot, sensitiveSign(bytes), accountSign(bytes), boxFetch(fqdn, path,
// init) (A's own session on the box) and openDiskKey(serverDomain).

import { isAdminRootKey } from "./keyCustody.js";
import { verifyEd25519 } from "./edKey.js";
import { noteKeyChanged, pinnedStk } from "./serverPins.js";
import * as ss from "./serverShare.js";
import * as si from "./serviceInvite.js";
import { canonicalShareMemberRollover, verifyRolloverSignatures } from "./identityRollover.js";
import { controlApex, bootOrigin } from "./apex.js";
import { getSession } from "./state.js";
import { boxClient, ScreensError } from "./api.js";
import { sensitiveSigner } from "./adminRoot.js";
import { _internal as bootSeal, fetchSealedDiskKey } from "./bootApproval.js";
import { BoxKeyChangedError, requirePinnedBoxKey } from "./boxKeyPins.js";
import { sharedBootKeyFor } from "./bootKey.js";
import { humanError } from "./humanError.js";
import { deriveHouseholdKeyFromSeed, signWithIrk, signWithAdminRoot, bytesToHex, hexToBytes } from "../keystore.js";
import { confirmFreshUnlock } from "./freshUnlock.js";
import { getActiveProfile } from "./profiles.js";

import { tr, trn } from "./i18n.js";
export const LEVEL_TEXT = Object.freeze({ view: tr("Can view"), manage: tr("Can manage") });
export const LEVEL_LINE = Object.freeze({
  view: tr("See the server's status, monitoring and apps."),
  manage: tr("Also build apps with AI, accept app updates, update the server and change what apps can reach on the internet."),
});
export const UNLOCK_TITLE = tr("Can approve this server's start-up");
export const UNLOCK_LINE = tr("Their phone gets a copy of the disk key.");
export const UNLOCK_WARNING =
  tr("Only give this to someone you'd give a house key. Ending the share deletes their copy, but they could have kept one.");
export const NOTIFY_TITLE = tr("Notify this device when it needs to start");
export const NOTIFY_LINE =
  tr("Turning this on lets Flagship's service know this device helps with this server, so it can wake you. The notice itself names no server.");
export const NOTIFY_NOT_ALLOWED = tr("The owner hasn't let you approve this server's start-up.");
// A share makes its holder a co-manager, Manager in every app of the server
// (accessPrincipals.ts), so a members-only app still opens for them.
export const MEMBERS_ONLY_HINT = tr("Members only. As a co-manager you can open it.");
export const DATA_TITLE = tr("Can see app data");
export const DATA_LINE = tr("They can open each app's Database section.");
export const SHARED_DB_OPEN = tr("Database");
// The words iOS uses (ShareServerScreens "Leave this server").
export const LEAVE_LABEL = tr("Leave this server");
export const LEAVE_TITLE = tr("Leave this server?");
export const LEAVE_MESSAGE = tr("You lose access at once. The owner would have to share it with you again.");
export const SHARED_DB_WRITE_REFUSED = tr("Only someone who can manage this server can change its apps' data. You can read it.");
// Only an admin device of the joining account accepts (owner rule 2026-10-16,
// docs/share-a-server.md §5.1): the shared server checks it.
export const SHARE_ACCEPT_ADMIN_ONLY = tr("Only an admin device of your account can accept a co-manage invitation.");
export const SHARE_ACCEPT_UNLOCK_TITLE = tr("Accept this share?");
export const SHARE_ACCEPT_UNLOCK_MESSAGE = tr("Your account's admin key signs that you accept.");
// The box's refusals of a first grant (acceptAdmin.ts) carry a sentence for the owner.
const ACCEPT_REFUSAL_CODES = new Set(["accept-not-admin", "accept-signature", "accept-stale", "accept-unverifiable"]);
// The account's co-manager cap (packages/protocol/src/coManagerCap.ts): the box and `.com` send the plan and its cap.
export const CO_MANAGER_CAP_CODE = "co-manager-cap";

/** The refusal in the plan's words: its cap, and the plan to move to. */
export function coManagerCapText(plan, cap) {
  if (plan === "hobby") return tr("On the Pro plan your servers can have up to {0} co-managers in all. Remove one first, or move to Pro Max for more.", cap);
  if (plan === "maker") return tr("On the Pro Max plan your servers can have up to {0} co-managers in all. Remove one first, or move to Enterprise for more.", cap);
  return tr("On the Free plan your servers can have up to {0} co-managers in all. Remove one first, or move to Pro for more.", cap);
}

/** "n of N co-managers"; empty when the plan has no cap or the server didn't say. */
export function coManagerCountText(c) {
  if (!c || typeof c.count !== "number" || typeof c.cap !== "number") return "";
  return tr("{0} of {1} co-managers across your servers", c.count, c.cap);
}

function coManagerCapError(status, body) {
  if (status !== 403 || body?.code !== CO_MANAGER_CAP_CODE) return null;
  return new ShareError(coManagerCapText(body.plan, body.cap), CO_MANAGER_CAP_CODE, 403);
}

export class ShareError extends Error {
  constructor(message, code, status) {
    super(message);
    this.name = "ShareError";
    this.code = code;
    if (status != null) this.status = status;
  }
}

/** What to tell the person: our own messages as written, anything else plainly. */
export function shareErrorText(e) {
  return e instanceof ShareError ? e.message : humanError(e);
}

function ctx(deps = {}) {
  const session = getSession();
  const umk = deps.umk ?? session?.umk ?? null;
  return {
    fetch: deps.fetch ?? ((...a) => fetch(...a)),
    now: deps.now ?? (() => Date.now()),
    umk,
    username: deps.username ?? session?.username ?? "",
    apex: (deps.apex ?? controlApex()).replace(/\/+$/, ""),
    boot: (deps.boot ?? bootOrigin()).replace(/\/+$/, ""),
    sensitiveSign: deps.sensitiveSign ?? ((bytes) => sensitiveSigner()(umk, bytes)),
    accountSign: deps.accountSign ?? ((bytes) => signWithIrk(umk, bytes)),
    boxFetch: deps.boxFetch ?? ((fqdn, path, init) => boxClient(fqdn).fetch(path, init)),
    openDiskKey: deps.openDiskKey ?? null,
    adminRootSeed: deps.adminRootSeed !== undefined ? deps.adminRootSeed : session?.adminRootSeed ?? null,
    isDemo: deps.isDemo ?? null,
    freshUnlock: deps.freshUnlock ?? ((prompt) => confirmFreshUnlock(prompt)),
  };
}

function needUmk(d) {
  if (!(d.umk instanceof Uint8Array)) throw new ShareError(tr("Unlock the webapp first"), "locked");
}

async function call(d, url, init = {}) {
  const r = await d.fetch(url, init);
  const text = await r.text();
  let body = null;
  try {
    body = text ? JSON.parse(text) : null;
  } catch {
    body = text;
  }
  return { status: r.status, ok: r.ok, body };
}

/** Plain copy for a refusal; the server's own wording goes to the console. */
function errText(res, fallback) {
  const reason = res.body && typeof res.body === "object" && typeof res.body.error === "string" ? res.body.error : "";
  if (reason) console.warn(`[shares] ${res.status} ${reason}`);
  if (res.status === 403 && /stale/.test(reason)) return tr("This device's clock is off. Fix the clock and try again.");
  return fallback;
}

function postJson(d, url, body, headers = {}) {
  return call(d, url, { method: "POST", headers: { "content-type": "application/json", ...headers }, body: JSON.stringify(body) });
}

const sigHex = async (p) => bytesToHex(await p);
const lower = (s) => String(s ?? "").trim().toLowerCase();

// ──────────────────────────────────────────────────────────────────────
// Owner (A)
// ──────────────────────────────────────────────────────────────────────

/** Mint a share, seal the offer and the owner record, sign #6 and post it. */
export async function createShareOffer(args, deps = {}) {
  const d = ctx(deps);
  needUmk(d);
  if (!d.username) throw new ShareError(tr("Sign in first"), "no-account");
  const label = ss.normalizeShareLabel(args.label);
  if (!label) throw new ShareError(tr("Give them a name of up to 64 characters, without |."), "bad-label");
  if (args.level !== "view" && args.level !== "manage") throw new ShareError(tr("Pick what they can do."), "bad-level");
  const listedStk = lower(args.stkPubHex);
  if (!/^[0-9a-f]{64}$/.test(listedStk)) throw new ShareError(tr("This server hasn't published its key yet. Try again once it's online."), "no-stk");
  const serverDomain = lower(args.serverDomain);
  // The offer pins this key for the person it's shared with, so it must be the one this device
  // pinned (docs/first-contact.md); `.com`'s word alone never goes into an offer.
  let stkPubHex;
  try {
    stkPubHex = requirePinnedBoxKey(d.username, serverDomain, listedStk);
  } catch (e) {
    if (e instanceof BoxKeyChangedError) throw new ShareError(e.message, "key-changed");
    if (e?.code === "server-not-pinned") throw new ShareError(e.message, "not-pinned");
    throw e;
  }
  const unlockAtBoot = !!args.unlockAtBoot;
  const seeAppData = !!args.seeAppData;
  const now = d.now();
  const shareId = args.shareId ?? ss.randomShareId();
  const secret = args.secret ?? ss.randomShareSecret();
  const secretHex = bytesToHex(secret);
  const expiresAt = now + ss.SHARE_OFFER_TTL_MS;

  const offerHex = await ss.sealShareJson(await ss.shareLinkKey(secret), ss.shareAad(ss.AAD_SHARE_OFFER, shareId), {
    v: 1,
    serverDomain,
    serverName: String(args.serverName ?? serverDomain.split(".")[0] ?? ""),
    stkPubHex,
    level: args.level,
    unlockAtBoot,
    seeAppData,
    expiresAt,
  });
  const ownerHex = await ss.sealShareJson(await deriveHouseholdKeyFromSeed(d.umk), ss.shareAad(ss.AAD_SHARE_OWNER, shareId), {
    v: 1,
    secretHex,
    label,
    level: args.level,
    unlockAtBoot,
    seeAppData,
  });
  const offer = {
    username: d.username,
    serverDomain,
    shareId,
    tokenHash: await ss.shareTokenHash(await ss.shareTokenFromSecret(secret)),
    offerSha256: await ss.shareSha256Hex(offerHex),
    ownerSha256: await ss.shareSha256Hex(ownerHex),
    expiresAt,
    issuedAt: now,
  };
  const signature = await sigHex(ss.signServerShareOffer(offer, d.sensitiveSign));
  const res = await postJson(d, `${d.apex}/api/users/${encodeURIComponent(d.username)}/server-shares`, {
    offer,
    signature,
    offerHex,
    ownerHex,
  });
  if (!res.ok) throw coManagerCapError(res.status, res.body) ?? new ShareError(errText(res, tr("Couldn't create the link. Try again.")), "create-failed", res.status);
  return { shareId, secretHex, expiresAt, label, link: ss.buildShareLink(d.apex, shareId, secret) };
}

/** The share link for an offer row the owner can still hand out. */
export function ownerShareLink(row, deps = {}) {
  const d = ctx(deps);
  return ss.buildShareLink(d.apex, row.shareId, hexToBytes(row.secretHex));
}

async function listComShares(d) {
  const list = { username: d.username, issuedAt: d.now() };
  const signature = await sigHex(ss.signServerShareList(list, d.accountSign));
  const res = await postJson(d, `${d.apex}/api/users/${encodeURIComponent(d.username)}/server-shares/list`, { list, signature });
  if (!res.ok) throw new ShareError(errText(res, tr("Couldn't load your share links.")), "list-failed", res.status);
  return Array.isArray(res.body?.shares) ? res.body.shares : [];
}

async function openAcceptance(row, record, serverDomain) {
  try {
    const payload = ss.parseShareAcceptancePayload(
      await ss.openShareJson(
        await ss.shareLinkKey(hexToBytes(record.secretHex)),
        ss.shareAad(ss.AAD_SHARE_ACCEPTANCE, row.shareId),
        row.acceptance,
      ),
    );
    if (!payload) return null;
    const a = payload.accept;
    if (a.serverDomain !== serverDomain || a.shareId !== row.shareId) return null;
    if (!(await ss.verifyServerShareAccept(a, payload.signature, a.memberPubHex))) return null;
    // The admin proof is the box's to check; it must at least name this acceptance.
    const ad = payload.admin?.admit;
    if (ad && (ad.serverDomain !== a.serverDomain || ad.shareId !== a.shareId || ad.memberPubHex !== a.memberPubHex)) return null;
    return payload;
  } catch {
    return null;
  }
}

/**
 * Everything the "Shared with" card shows for one server:
 *   active   — shares the box holds (the truth for who has access)
 *   awaiting — accepted links to confirm, each with the code B's phone shows
 *   offered  — links nobody has opened yet (or that expired)
 *   ended    — the box's recent ends
 *   unfinished — share ids the box ended whose `.com` row is still open
 *                (a revoke or leave that reached only the box)
 * `boxError` / `comError` say which side couldn't be read.
 */
export async function loadOwnerShares(serverDomain, deps = {}) {
  const d = ctx(deps);
  const domain = lower(serverDomain);
  const [boxSide, comSide] = await Promise.allSettled([
    d.boxFetch(domain, "/api/screens/shares"),
    d.umk && d.username ? listComShares(d) : Promise.reject(new ShareError(tr("Unlock the webapp first"), "locked")),
  ]);
  const boxShares = boxSide.status === "fulfilled" && Array.isArray(boxSide.value?.shares) ? boxSide.value.shares : [];
  const boxEnded = boxSide.status === "fulfilled" && Array.isArray(boxSide.value?.ended) ? boxSide.value.ended : [];
  const cm = boxSide.status === "fulfilled" ? boxSide.value?.coManagers : null;
  const coManagers = cm && typeof cm.count === "number" ? { count: cm.count, cap: typeof cm.cap === "number" ? cm.cap : null, plan: String(cm.plan ?? "free") } : null;
  const comRows = comSide.status === "fulfilled" ? comSide.value.filter((r) => lower(r.serverDomain) === domain) : [];

  const household = d.umk instanceof Uint8Array ? await deriveHouseholdKeyFromSeed(d.umk) : null;
  const records = new Map();
  for (const r of comRows) {
    if (!household || typeof r.owner !== "string") continue;
    try {
      const rec = ss.parseShareOwnerRecord(
        await ss.openShareJson(household, ss.shareAad(ss.AAD_SHARE_OWNER, r.shareId), r.owner),
      );
      if (rec) records.set(r.shareId, { row: r, rec });
    } catch {
      /* a row another account's key sealed, or a damaged one */
    }
  }

  const activeIds = new Set(boxShares.map((s) => s.shareId));
  const endedIds = new Set(boxEnded.map((e) => e.shareId));
  const active = boxShares
    .map((s) => {
      const c = records.get(s.shareId);
      return {
        shareId: s.shareId,
        label: s.label,
        level: s.level,
        unlockAtBoot: !!s.unlockAtBoot,
        seeAppData: !!s.seeAppData,
        memberPubHex: s.memberPubHex,
        issuedAt: s.issuedAt,
        lastSeenAt: s.lastSeenAt ?? null,
        unlockDeposited: c ? !!c.row.unlock : null,
        unlockMemberPubHex: c && typeof c.row.unlockMemberPubHex === "string" ? c.row.unlockMemberPubHex : null,
        rollovers: Array.isArray(s.rollovers) ? s.rollovers : [],
      };
    })
    .sort((a, b) => a.label.localeCompare(b.label));

  const awaiting = [];
  const offered = [];
  const now = d.now();
  for (const { row, rec } of records.values()) {
    if (activeIds.has(row.shareId) || endedIds.has(row.shareId) || row.state === "ended") continue;
    const base = {
      shareId: row.shareId,
      label: rec.label,
      level: rec.level,
      unlockAtBoot: rec.unlockAtBoot,
      seeAppData: rec.seeAppData,
      secretHex: rec.secretHex,
      expiresAt: row.expiresAt,
    };
    if (row.state === "accepted" && typeof row.acceptance === "string") {
      const payload = await openAcceptance(row, rec, domain);
      if (!payload) {
        awaiting.push({ ...base, broken: true });
        continue;
      }
      awaiting.push({
        ...base,
        accept: payload.accept,
        acceptSignature: payload.signature,
        acceptAdmin: payload.admin ?? null,
        memberPubHex: payload.accept.memberPubHex,
        sas: await ss.shareSas(row.shareId, payload.accept.memberPubHex, hexToBytes(rec.secretHex)),
      });
    } else if (row.state === "offered") {
      offered.push({ ...base, expired: typeof row.expiresAt === "number" && row.expiresAt <= now });
    }
  }

  return {
    active,
    awaiting,
    offered,
    ended: boxEnded.slice(0, 3),
    unfinished: comRows.filter((r) => r.state !== "ended" && endedIds.has(r.shareId)).map((r) => r.shareId),
    coManagers,
    boxError: boxSide.status === "rejected" ? boxSide.reason : null,
    comError: comSide.status === "rejected" ? comSide.reason : null,
  };
}

function grantOf(serverDomain, s, now) {
  return {
    serverDomain: lower(serverDomain),
    shareId: s.shareId,
    memberPubHex: s.memberPubHex,
    level: s.level,
    unlockAtBoot: !!s.unlockAtBoot,
    seeAppData: !!s.seeAppData,
    label: s.label,
    issuedAt: now,
  };
}

/** A's Confirm on a matching code: sign #1 with B's acceptance; then the boot copy. */
export async function confirmShare(serverDomain, awaiting, deps = {}) {
  const d = ctx(deps);
  needUmk(d);
  if (!awaiting?.accept) throw new ShareError(tr("This acceptance didn't check out."), "bad-acceptance");
  const grant = grantOf(serverDomain, awaiting, d.now());
  const signature = await sigHex(ss.signServerShareGrant(grant, d.sensitiveSign));
  try {
    await d.boxFetch(lower(serverDomain), "/api/screens/shares", {
      method: "POST",
      body: JSON.stringify({
        grant,
        signature,
        accept: awaiting.accept,
        acceptSignature: awaiting.acceptSignature,
        ...(awaiting.acceptAdmin ? { acceptAdmin: awaiting.acceptAdmin } : {}),
      }),
    });
  } catch (e) {
    // The box says why it can't take this acceptance, in words for the owner.
    if (e instanceof ScreensError && ACCEPT_REFUSAL_CODES.has(e.body?.code) && typeof e.body?.error === "string") {
      throw new ShareError(e.body.error, e.body.code, e.status);
    }
    const capped = e instanceof ScreensError ? coManagerCapError(e.status, e.body) : null;
    if (capped) throw capped;
    throw e;
  }
  let unlockError = null;
  if (grant.unlockAtBoot) {
    try {
      await setUnlockDeposit(serverDomain, { shareId: grant.shareId, memberPubHex: grant.memberPubHex, on: true }, deps);
    } catch (e) {
      unlockError = e;
    }
  }
  return { grant, unlockError };
}

/** Re-sign an active share's grant with a new level or opt-ins. */
export async function changeShare(serverDomain, active, changes, deps = {}) {
  const d = ctx(deps);
  needUmk(d);
  const next = { ...active, ...changes };
  if (next.level !== "view" && next.level !== "manage") throw new ShareError(tr("Pick what they can do."), "bad-level");
  const grant = grantOf(serverDomain, next, Math.max(d.now(), (active.issuedAt ?? 0) + 1));
  const signature = await sigHex(ss.signServerShareGrant(grant, d.sensitiveSign));
  await d.boxFetch(lower(serverDomain), "/api/screens/shares", { method: "POST", body: JSON.stringify({ grant, signature }) });
  if (!!active.unlockAtBoot !== grant.unlockAtBoot) {
    await setUnlockDeposit(serverDomain, { shareId: grant.shareId, memberPubHex: grant.memberPubHex, on: grant.unlockAtBoot }, deps);
  }
  return grant;
}

async function signedRevoke(d, serverDomain, shareId) {
  const revoke = { serverDomain: lower(serverDomain), shareId, issuedAt: d.now() };
  const signature = await sigHex(ss.signServerShareRevoke(revoke, d.sensitiveSign));
  return { revoke, signature };
}

async function comRevoke(d, body) {
  const res = await postJson(
    d,
    `${d.apex}/api/users/${encodeURIComponent(d.username)}/server-shares/${body.revoke.shareId}/revoke`,
    body,
  );
  if (res.ok || res.status === 404) return true;
  throw new ShareError(errText(res, tr("Couldn't end the share link.")), "revoke-failed", res.status);
}

/** Remove: the box ends it now; `.com` ends the row so the box's poll agrees. */
export async function revokeShare(serverDomain, shareId, deps = {}) {
  const d = ctx(deps);
  needUmk(d);
  const body = await signedRevoke(d, serverDomain, shareId);
  const [boxSide, comSide] = await Promise.allSettled([
    d.boxFetch(lower(serverDomain), "/api/screens/shares/revoke", { method: "POST", body: JSON.stringify(body) }),
    comRevoke(d, body),
  ]);
  if (boxSide.status === "rejected" && comSide.status === "rejected") throw boxSide.reason;
  return { box: boxSide.status === "fulfilled", com: comSide.status === "fulfilled" };
}

/** Cancel a link nobody has confirmed: `.com` only (the box never knew it). */
export async function cancelShareOffer(serverDomain, shareId, deps = {}) {
  const d = ctx(deps);
  needUmk(d);
  return comRevoke(d, await signedRevoke(d, serverDomain, shareId));
}

async function defaultOpenDiskKey(d, serverDomain) {
  const r = await fetchSealedDiskKey(serverDomain, d.username, { fetch: d.fetch, comBase: d.apex });
  const text = await r.text();
  let parsed = null;
  try { parsed = text ? JSON.parse(text) : null; } catch { parsed = null; }
  const res = { status: r.status, ok: r.ok, body: parsed };
  if (res.status === 404) throw new ShareError(tr("This server has no disk key on file, so there's no start-up to approve."), "no-disk-key", 404);
  if (!res.ok || typeof res.body?.sealedKey !== "string") throw new ShareError(tr("Couldn't read this server's disk key."), "disk-key", res.status);
  try {
    return await bootSeal.openSealedWithEd25519Seed(hexToBytes(res.body.sealedKey), await bootSeal.deriveIrkSeed(d.umk));
  } catch {
    throw new ShareError(tr("This browser's account key can't open this server's disk key."), "disk-key");
  }
}

/**
 * The moves of a co-manager's member key (an account-key change on their side, docs/account-key-rotation.md "Other
 * owners' servers") that lead from `fromKey` to `toKey`, each signed by its old, new and rollover key; null when they
 * don't link the two. The server took each one only with `.com`'s word on its rollover key.
 */
export async function shareMovesLinking(serverDomain, shareId, rollovers, fromKey, toKey) {
  if (!Array.isArray(rollovers) || rollovers.length === 0 || rollovers.length > 16) return null;
  const chain = [];
  let at = fromKey;
  for (const m of rollovers) {
    const r = m?.rollover;
    if (!r || r.shareId !== shareId || lower(r.serverDomain) !== lower(serverDomain) || r.oldMemberPubHex !== at) continue;
    let ok = false;
    try {
      ok = await verifyRolloverSignatures(canonicalShareMemberRollover(r), { oldHex: r.oldMemberPubHex, newHex: r.newMemberPubHex, rolloverHex: r.rolloverKeyPubHex }, m);
    } catch {
      ok = false;
    }
    if (!ok) return null;
    chain.push(m);
    at = r.newMemberPubHex;
    if (at === toKey) return chain;
  }
  return null;
}

/**
 * Start-up copies on `.com` still sealed to a key the co-manager moved away from: seal each again to the key the share
 * holds now and hand `.com` the moves, so their devices' start-up notices follow. Runs when the owner opens the
 * server's sharing section; a failure waits for the next time. Returns the share ids sealed again.
 */
export async function resealMovedShares(serverDomain, state, deps = {}) {
  const done = [];
  for (const s of state?.active ?? []) {
    if (!s.unlockAtBoot || !s.unlockMemberPubHex || s.unlockMemberPubHex === s.memberPubHex) continue;
    const moves = await shareMovesLinking(serverDomain, s.shareId, s.rollovers, s.unlockMemberPubHex, s.memberPubHex);
    if (!moves) continue;
    try {
      await setUnlockDeposit(serverDomain, { shareId: s.shareId, memberPubHex: s.memberPubHex, on: true, rollovers: moves }, deps);
      done.push(s.shareId);
    } catch (e) {
      console.warn(`[shares] start-up copy not sealed again yet: ${e?.message ?? e}`);
    }
  }
  return done;
}

/** Put (or withdraw) B's sealed copy of the disk key: #8. `rollovers` link the key a stored copy names to this one. */
export async function setUnlockDeposit(serverDomain, { shareId, memberPubHex, on, rollovers = null }, deps = {}) {
  const d = ctx(deps);
  needUmk(d);
  const domain = lower(serverDomain);
  let sealedKey = null;
  if (on) {
    const diskKey = d.openDiskKey ? await d.openDiskKey(domain) : await defaultOpenDiskKey(d, domain);
    sealedKey = bytesToHex(await bootSeal.sealForBoxStk(diskKey, hexToBytes(memberPubHex)));
  }
  const unlock = {
    serverDomain: domain,
    shareId,
    memberPubHex,
    sealedSha256: sealedKey ? await ss.shareSha256Hex(sealedKey) : ss.SHARE_UNLOCK_OFF,
    issuedAt: d.now(),
  };
  const signature = await sigHex(ss.signServerShareUnlock(unlock, d.sensitiveSign));
  const res = await postJson(
    d,
    `${d.apex}/api/users/${encodeURIComponent(d.username)}/server-shares/${shareId}/unlock`,
    { unlock, signature, ...(sealedKey ? { sealedKey } : {}), ...(rollovers?.length ? { rollovers } : {}) },
  );
  if (!res.ok) throw new ShareError(errText(res, tr("Couldn't update start-up approval.")), "unlock-failed", res.status);
  return { on: !!on };
}

const ACTION_TEXT = {
  "share.signed-in": () => "signed in",
  "share.granted": (t) => tr("shared this server with {0}", t || "someone"),
  "share.changed": (t) => tr("changed what {0} can do", t || "someone"),
  "share.revoked": (t) => tr("removed {0}", t || "someone"),
  "share.left": () => "left",
  "ai.start": () => tr("started building an app with AI"),
  "ai.reply": () => tr("answered the AI"),
  "app.access.edit": (t) => tr("changed {0}'s internet access", t || "an app"),
  "app.access.dismiss": (t) => tr("dismissed an internet request from {0}", t || "an app"),
  "app.update.accept": (t) => tr("accepted an update to {0}", t || "an app"),
  "db.write": (t) => tr("changed data in {0}", t || "an app"),
  "db.read": (t) => tr("read data in {0}", t || "an app"),
};

/** One activity entry as a line: "<label> · <what>" (A's own lines say "You"). */
export function activityLine(e) {
  const who = e?.actor?.kind === "share" ? String(e.actor.label || tr("Someone")) : "You";
  const action = String(e?.action ?? "");
  const what = ACTION_TEXT[action]?.(e?.target) ?? (e?.target ? `${action} · ${e.target}` : action);
  return `${who} · ${what}${e?.ok === false ? " (refused)" : ""}`;
}

export async function fetchActivity(serverDomain, deps = {}, limit = 50) {
  const d = ctx(deps);
  const body = await d.boxFetch(lower(serverDomain), `/api/screens/activity?limit=${limit}`);
  const entries = Array.isArray(body?.entries) ? body.entries : [];
  return entries.slice().sort((a, b) => (b.ts ?? 0) - (a.ts ?? 0)).slice(0, limit);
}

// ──────────────────────────────────────────────────────────────────────
// The link (B)
// ──────────────────────────────────────────────────────────────────────

let pendingLink = null;

/** A `/share#s=…&k=…` landing, or null. */
export function shareLinkFromLocation(loc = globalThis.location) {
  if (!loc) return null;
  const path = String(loc.pathname ?? "");
  if (!/^\/share\/?$/.test(path)) return null;
  return ss.parseShareLink(String(loc.hash ?? "").replace(/^#/, ""));
}

/** Keep a landed link in memory until the account is unlocked, and drop the
 *  secret from the address bar and history. */
export function stashShareLinkFromLocation(loc = globalThis.location, hist = globalThis.history) {
  const link = shareLinkFromLocation(loc);
  if (!link) return null;
  pendingLink = link;
  try {
    hist?.replaceState?.({}, "", "/");
  } catch {
    /* an old browser keeps the fragment; the link still works once */
  }
  return link;
}

export function takePendingShareLink() {
  const l = pendingLink;
  pendingLink = null;
  return l;
}

// ──────────────────────────────────────────────────────────────────────
// The other account (B)
// ──────────────────────────────────────────────────────────────────────

async function memberKey(d, shareId) {
  needUmk(d);
  const k = await ss.deriveShareMemberKey(d.umk, shareId);
  return { seed: k.seed, pubHex: bytesToHex(k.publicKey) };
}

async function readShareRow(d, shareId, secretHex) {
  const token = await ss.shareTokenFromSecret(hexToBytes(secretHex));
  const res = await call(d, `${d.apex}/api/server-shares/${shareId}`, { headers: { "x-flagship-share-token": token } });
  return { res, token };
}

async function openOffer(shareId, secretHex, offerHex) {
  try {
    return ss.parseShareOfferPayload(
      await ss.openShareJson(await ss.shareLinkKey(hexToBytes(secretHex)), ss.shareAad(ss.AAD_SHARE_OFFER, shareId), offerHex),
    );
  } catch {
    return null;
  }
}

/** Read and open the offer a link points at. */
export async function openShareLink({ shareId, secretHex }, deps = {}) {
  const d = ctx(deps);
  const { res, token } = await readShareRow(d, shareId, secretHex);
  if (res.status === 404) throw new ShareError(tr("This link doesn't work. Ask the owner to send it again."), "bad-link", 404);
  if (res.status === 410) throw new ShareError(tr("This link has expired. Ask the owner for a new one."), "expired", 410);
  if (!res.ok) throw new ShareError(errText(res, tr("Couldn't open this link. Try again.")), "open-failed", res.status);
  const offer = typeof res.body?.offer === "string" ? await openOffer(shareId, secretHex, res.body.offer) : null;
  if (!offer) throw new ShareError(tr("This link doesn't work. Ask the owner to send it again."), "bad-link");
  if (res.body.state === "ended") throw new ShareError(tr("The owner has ended this share."), "ended");
  let acceptedByMe = false;
  if (res.body.state === "accepted" && typeof res.body.acceptance === "string" && d.umk instanceof Uint8Array) {
    const mine = await memberKey(d, shareId);
    try {
      const p = ss.parseShareAcceptancePayload(
        await ss.openShareJson(
          await ss.shareLinkKey(hexToBytes(secretHex)),
          ss.shareAad(ss.AAD_SHARE_ACCEPTANCE, shareId),
          res.body.acceptance,
        ),
      );
      acceptedByMe = p?.accept.memberPubHex === mine.pubHex;
    } catch {
      acceptedByMe = false;
    }
  }
  return { shareId, secretHex, token, state: res.body.state, offer, acceptedByMe, unlock: !!res.body.unlock };
}

/**
 * The joining account's admin proof (#12, docs/share-a-server.md §5.1): the
 * per-share admin key (derived from the UMK and the share id, so the shared
 * server never sees a key `.com` serves by name, AT-LNK-10), `.com`'s
 * attestation of it, asked for with a request the admin root signs after one
 * fresh unlock, and #12 signed with it. A demo account's device holds no admin
 * root; `.com` signs the request for the demo account instead.
 */
async function adminProof(d, accept) {
  const isAdmin = isAdminRootKey(d.adminRootSeed);
  const isDemo = d.isDemo ?? !!getActiveProfile()?.demoServer;
  if (!isAdmin && !isDemo) throw new ShareError(SHARE_ACCEPT_ADMIN_ONLY, "not-admin");
  if (!isDemo) {
    const unlocked = await d.freshUnlock({
      title: SHARE_ACCEPT_UNLOCK_TITLE,
      message: SHARE_ACCEPT_UNLOCK_MESSAGE,
      okLabel: tr("Accept"),
    });
    if (!unlocked.ok) throw new ShareError(unlocked.error ?? tr("Not accepted."), unlocked.cancelled ? "cancelled" : "unlock");
  }
  const key = await ss.deriveShareAdminKey(d.umk, accept.shareId);
  const keyPubHex = bytesToHex(key.publicKey);
  const user = encodeURIComponent(d.username);
  let res;
  if (isDemo) {
    res = await postJson(d, `${d.apex}/api/dev/sample-user/${user}/share-key-attestation`, { keyPubHex });
  } else {
    const request = { username: d.username, keyPubHex, issuedAt: d.now() };
    const signature = await sigHex(ss.signShareKeyAttestationRequest(request, d.adminRootSeed instanceof Uint8Array ? d.adminRootSeed : (msg) => signWithAdminRoot(d.adminRootSeed, msg)));
    res = await postJson(d, `${d.apex}/api/users/${user}/share-key-attestation`, { request, signature });
  }
  if (res.status === 403 && res.body?.code === "accept-not-admin") throw new ShareError(SHARE_ACCEPT_ADMIN_ONLY, "not-admin");
  const attestation = res.ok ? ss.parseAccountKeyAttestation(res.body?.attestation) : null;
  if (!attestation || attestation.keyPubHex !== keyPubHex) {
    throw new ShareError(errText(res, tr("Couldn't accept. Try again.")), "attestation", res.status);
  }
  const admit = { ...accept, keyKind: "share", keyPubHex };
  const signature = await sigHex(ss.signServerShareAcceptAdmin(admit, key.seed));
  return { admit, signature, attestation };
}

/** Accept: sign #3 with the member key and #12 with the account's admin key,
 *  post them sealed, and save the share to B's inbox. Resolves to the six
 *  digits to read to the owner. */
export async function acceptShare(opened, deps = {}) {
  const d = ctx(deps);
  const { shareId, secretHex, offer } = opened;
  const member = await memberKey(d, shareId);
  const secret = hexToBytes(secretHex);
  const acceptedAt = d.now();
  if (!opened.acceptedByMe) {
    if (opened.state === "accepted") throw new ShareError(tr("Someone else already used this link. Ask the owner for a new one."), "taken", 409);
    const accept = { serverDomain: offer.serverDomain, shareId, memberPubHex: member.pubHex, acceptedAt };
    const admin = await adminProof(d, accept);
    const signature = await sigHex(ss.signServerShareAccept(accept, member.seed));
    const acceptance = await ss.sealShareJson(await ss.shareLinkKey(secret), ss.shareAad(ss.AAD_SHARE_ACCEPTANCE, shareId), {
      v: 1,
      accept,
      signature,
      admin,
    });
    const res = await postJson(d, `${d.apex}/api/server-shares/${shareId}/accept`, { acceptance }, {
      "x-flagship-share-token": opened.token,
    });
    if (res.status === 409) throw new ShareError(tr("Someone else already used this link. Ask the owner for a new one."), "taken", 409);
    if (res.status === 410) throw new ShareError(tr("This link has expired. Ask the owner for a new one."), "expired", 410);
    if (!res.ok) throw new ShareError(errText(res, tr("Couldn't accept. Try again.")), "accept-failed", res.status);
  }
  const entry = { shareId, secretHex, serverDomain: offer.serverDomain, serverName: offer.serverName, acceptedAt };
  let saved = null;
  try {
    const existing = (await listSharedWithMe(deps)).find((e) => e.shareId === shareId);
    saved = existing ?? (await putInboxEntry(entry, deps));
  } catch {
    saved = null;
  }
  return {
    entry: saved ?? entry,
    savedToInbox: !!saved,
    memberPubHex: member.pubHex,
    sas: ss.formatShareSas(await ss.shareSas(shareId, member.pubHex, secret)),
  };
}

async function inboxCall(d, op, entryId, ct) {
  needUmk(d);
  const key = await ss.deriveShareInboxKey(d.umk);
  const request = {
    inboxPubHex: bytesToHex(key.publicKey),
    op,
    entryId,
    ctSha256: ct ? await ss.shareSha256Hex(ct) : "",
    issuedAt: d.now(),
  };
  const signature = await sigHex(ss.signShareInboxRequest(request, key.seed));
  const res = await postJson(d, `${d.apex}/api/share-inbox`, { request, signature, ...(ct ? { ct } : {}) });
  if (!res.ok) throw new ShareError(errText(res, tr("Couldn't reach your shared servers list.")), "inbox", res.status);
  return res.body;
}

export async function putInboxEntry(entry, deps = {}) {
  const d = ctx(deps);
  const entryId = ss.randomShareId();
  const ct = await ss.sealShareJson(await ss.deriveShareInboxSealKey(d.umk), ss.shareAad(ss.AAD_SHARE_INBOX_ENTRY, entryId), {
    v: 1,
    shareId: entry.shareId,
    secretHex: entry.secretHex,
    serverDomain: entry.serverDomain,
    serverName: entry.serverName,
    acceptedAt: entry.acceptedAt,
  });
  await inboxCall(d, "put", entryId, ct);
  return { entryId, ...entry };
}

export async function deleteInboxEntry(entryId, deps = {}) {
  return inboxCall(ctx(deps), "delete", entryId, "");
}

/** B's "Shared with me" entries, opened; one per share. */
export async function listSharedWithMe(deps = {}) {
  const d = ctx(deps);
  const body = await inboxCall(d, "list", "", "");
  const sealKey = await ss.deriveShareInboxSealKey(d.umk);
  const byShare = new Map();
  for (const e of Array.isArray(body?.entries) ? body.entries : []) {
    try {
      const entry = ss.parseShareInboxEntry(
        await ss.openShareJson(sealKey, ss.shareAad(ss.AAD_SHARE_INBOX_ENTRY, e.entryId), e.ct),
      );
      if (!entry) continue;
      const prev = byShare.get(entry.shareId);
      if (!prev || prev.acceptedAt < entry.acceptedAt) byShare.set(entry.shareId, { entryId: e.entryId, ...entry });
    } catch {
      /* not sealed with this account's key */
    }
  }
  return [...byShare.values()].sort((a, b) => a.serverName.localeCompare(b.serverName));
}

const sessions = new Map();
const SESSION_KEY = (shareId) => `flagship.shareSession.${shareId}`;

function cachedSession(shareId, now) {
  let s = sessions.get(shareId);
  if (!s) {
    try {
      const raw = globalThis.sessionStorage?.getItem(SESSION_KEY(shareId));
      s = raw ? JSON.parse(raw) : null;
    } catch {
      s = null;
    }
  }
  if (!s || typeof s.token !== "string" || !(s.expiresAt > now + 60_000)) return null;
  sessions.set(shareId, s);
  return s;
}

function rememberSession(shareId, s) {
  sessions.set(shareId, s);
  try {
    globalThis.sessionStorage?.setItem(SESSION_KEY(shareId), JSON.stringify(s));
  } catch {
    /* private mode: memory only */
  }
}

export function forgetShareSession(shareId) {
  sessions.delete(shareId);
  try {
    globalThis.sessionStorage?.removeItem(SESSION_KEY(shareId));
  } catch {
    /* nothing stored */
  }
}

const boxUrl = (serverDomain, path) => `https://${lower(serverDomain)}${path}`;

/**
 * Sign in to the shared box: nonce → #5 → a share session token. Throws
 * ShareError `not-shared` until the owner confirms, `share-ended` after.
 */
export async function signInToShare(entry, deps = {}, { force = false } = {}) {
  const d = ctx(deps);
  if (!force) {
    const cached = cachedSession(entry.shareId, d.now());
    if (cached) return cached;
  }
  const member = await memberKey(d, entry.shareId);
  const n = await call(d, boxUrl(entry.serverDomain, "/api/shares/nonce"));
  if (!n.ok || typeof n.body?.nonce !== "string") {
    throw new ShareError(errText(n, tr("Couldn't reach this server.")), "unreachable", n.status);
  }
  const session = {
    serverDomain: lower(entry.serverDomain),
    shareId: entry.shareId,
    memberPubHex: member.pubHex,
    nonceHex: n.body.nonce,
    issuedAt: d.now(),
  };
  const signature = await sigHex(ss.signServerShareSession(session, member.seed));
  const res = await postJson(d, boxUrl(entry.serverDomain, "/api/shares/session"), { session, signature });
  if (res.status === 403 && (res.body?.code === "not-shared" || res.body?.error === "not-shared")) {
    throw new ShareError(tr("The owner hasn't confirmed yet."), "not-shared", 403);
  }
  if (res.status === 403 && (res.body?.code === "share-ended" || res.body?.error === "share-ended")) {
    forgetShareSession(entry.shareId);
    throw new ShareError(tr("This server isn't shared with you anymore."), "share-ended", 403);
  }
  if (!res.ok || typeof res.body?.token !== "string") {
    throw new ShareError(errText(res, tr("Couldn't sign in to this server.")), "sign-in", res.status);
  }
  const s = {
    token: res.body.token,
    expiresAt: res.body.expiresAt,
    level: res.body.level === "manage" ? "manage" : "view",
    unlockAtBoot: !!res.body.unlockAtBoot,
    seeAppData: !!res.body.seeAppData,
  };
  rememberSession(entry.shareId, s);
  return s;
}

/**
 * Where views/app-db.js reads an app's data on a server shared with "Can see
 * app data" (docs/share-a-server.md §5.5): the share session, and writes
 * signed with the per-share key, which the box takes only at "Can manage".
 */
export async function shareDbSource(entry, me, { back, deps = {} } = {}) {
  const client = shareBoxClient(entry, deps);
  const canWrite = me?.level === "manage" && !!me?.seeAppData;
  const signWith = canWrite ? await shareMemberSigner(entry, deps) : null;
  return {
    fetchJson: (path, init) => client.fetch(path, init),
    signer: () => ({ serverDomain: lower(entry.serverDomain), umk: getSession()?.umk ?? null, signWithIrk: signWith }),
    writeRefusal: () => (canWrite ? "" : SHARED_DB_WRITE_REFUSED),
    csvAuth: async () => ({ base: boxUrl(entry.serverDomain, ""), token: (await signInToShare(entry, deps)).token }),
    back: back ?? (async () => {}),
  };
}

/** A box client on B's share session: `fetch(path, init)` like screensFetch,
 *  signing in again once on a 401. */
export function shareBoxClient(entry, deps = {}) {
  const d = ctx(deps);
  const run = async (path, init, token) => {
    const headers = { "x-flagship-session": token, ...(init.headers || {}) };
    if (init.body && !headers["content-type"]) headers["content-type"] = "application/json";
    return call(d, boxUrl(entry.serverDomain, path), { ...init, headers });
  };
  return {
    fqdn: lower(entry.serverDomain),
    async fetch(path, init = {}) {
      let s = await signInToShare(entry, deps);
      let res = await run(path, init, s.token);
      if (res.status === 401) {
        s = await signInToShare(entry, deps, { force: true });
        res = await run(path, init, s.token);
      }
      if (!res.ok) {
        if (res.status === 403 && res.body?.code === "share-ended") forgetShareSession(entry.shareId);
        const reason = res.body && typeof res.body === "object" && typeof res.body.error === "string" ? res.body.error : "";
        throw new ScreensError(reason || `HTTP ${res.status}`, res.status, res.body);
      }
      return res.body;
    },
  };
}

const pinnedOffers = new Map();

/** The offer (with the STK the owner pinned) and `.com`'s view of the share. */
export async function readSharedOffer(entry, deps = {}) {
  const d = ctx(deps);
  const { res } = await readShareRow(d, entry.shareId, entry.secretHex);
  if (res.status === 404 || res.status === 410) return { state: "ended", offer: pinnedOffers.get(entry.shareId) ?? null, unlock: false };
  if (!res.ok) throw new ShareError(errText(res, tr("Couldn't reach flagshipserver.com.")), "com", res.status);
  const offer = typeof res.body?.offer === "string" ? await openOffer(entry.shareId, entry.secretHex, res.body.offer) : null;
  if (offer) pinnedOffers.set(entry.shareId, offer);
  return { state: res.body.state, offer, unlock: !!res.body.unlock };
}

/**
 * One "Shared with me" row with what's known right now: `status` is
 * "ready" (signed in; level and opt-ins from the box), "waiting" (the owner
 * hasn't confirmed), "offline", or "ended" (already removed from the inbox).
 */
export async function resolveSharedServer(entry, deps = {}) {
  try {
    const s = await signInToShare(entry, deps);
    return { entry, status: "ready", level: s.level, unlockAtBoot: s.unlockAtBoot, seeAppData: s.seeAppData };
  } catch (e) {
    let com = null;
    try {
      com = await readSharedOffer(entry, deps);
    } catch {
      com = null;
    }
    if (e?.code === "share-ended" || com?.state === "ended") {
      forgetShareSession(entry.shareId);
      await deleteInboxEntry(entry.entryId, deps).catch(() => {});
      return { entry, status: "ended" };
    }
    const offer = com?.offer ?? null;
    return {
      entry,
      status: e?.code === "not-shared" ? "waiting" : "offline",
      level: offer?.level ?? null,
      unlockAtBoot: !!com?.unlock,
      seeAppData: !!offer?.seeAppData,
    };
  }
}

export async function loadSharedWithMe(deps = {}) {
  const entries = await listSharedWithMe(deps);
  const rows = await Promise.all(entries.map((e) => resolveSharedServer(e, deps)));
  return rows.filter((r) => r.status !== "ended");
}

/** Leave: #4 to the box and to `.com`, then drop the inbox entry. */
export async function leaveShare(entry, deps = {}) {
  const d = ctx(deps);
  const member = await memberKey(d, entry.shareId);
  const leave = {
    serverDomain: lower(entry.serverDomain),
    shareId: entry.shareId,
    memberPubHex: member.pubHex,
    issuedAt: d.now(),
  };
  const signature = await sigHex(ss.signServerShareLeave(leave, member.seed));
  const token = await ss.shareTokenFromSecret(hexToBytes(entry.secretHex));
  const [boxSide, comSide] = await Promise.allSettled([
    postJson(d, boxUrl(entry.serverDomain, "/api/shares/leave"), { leave, signature }),
    postJson(d, `${d.apex}/api/server-shares/${entry.shareId}/leave`, { leave, signature }, { "x-flagship-share-token": token }),
  ]);
  const boxOk = boxSide.status === "fulfilled" && boxSide.value.ok;
  const comOk = comSide.status === "fulfilled" && (comSide.value.ok || comSide.value.status === 404);
  if (!boxOk && !comOk) throw new ShareError(tr("Couldn't leave right now. Check your connection and try again."), "leave-failed");
  forgetShareSession(entry.shareId);
  forgetSharePush(entry.shareId, deps.storage === undefined ? defaultStorage() : deps.storage);
  if (entry.entryId) await deleteInboxEntry(entry.entryId, deps).catch(() => {});
  return { box: boxOk, com: comOk };
}

async function shareBootHeader(d, member, serverDomain, method, path) {
  const envelope = {
    role: "share",
    serverDomain: lower(serverDomain),
    method: method.toUpperCase(),
    path,
    pubKeyHex: member.pubHex,
    nonceHex: bytesToHex(crypto.getRandomValues(new Uint8Array(32))),
    issuedAt: d.now(),
  };
  const signature = await signRaw(member.seed, bootSeal.canonicalBootAuth(envelope));
  const json = new TextEncoder().encode(JSON.stringify({ ...envelope, signatureHex: bytesToHex(signature) }));
  let bin = "";
  for (const b of json) bin += String.fromCharCode(b);
  return `Flagship-Boot-v1 ${btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "")}`;
}

const PKCS8_ED25519 = [0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20];

async function signRaw(seed, bytes) {
  const pkcs8 = new Uint8Array([...PKCS8_ED25519, ...seed]);
  const key = await crypto.subtle.importKey("pkcs8", pkcs8, { name: "Ed25519" }, false, ["sign"]);
  return new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, key, bytes));
}

/** A `signWithIrk`-shaped signer over B's member key, for the envelopes B
 *  signs at manage level (`flagship/app-access/v1`). */
export async function shareMemberSigner(entry, deps = {}) {
  const member = await memberKey(ctx(deps), entry.shareId);
  return async (_umk, bytes) => signRaw(member.seed, bytes);
}

async function verifyRequest(r, stkPubHex) {
  try {
    const bytes = bootSeal.canonicalSecretRequest({
      serverDomain: r.request.serverDomain,
      stkPubHex,
      purpose: r.request.purpose,
      nonceHex: r.request.nonce,
      issuedAt: r.request.issuedAt,
    });
    return await verifyEd25519(hexToBytes(stkPubHex), hexToBytes(r.signature), bytes);
  } catch {
    return false;
  }
}

/**
 * Start-ups this server is waiting on that B may approve: only requests made
 * by the STK the owner pinned in the offer, signed by it.
 */
export async function fetchShareStartups(entry, deps = {}) {
  const d = ctx(deps);
  const offer = pinnedOffers.get(entry.shareId) ?? (await readSharedOffer(entry, deps)).offer;
  if (!offer) return [];
  const member = await memberKey(d, entry.shareId);
  const path = `/api/boot/share/pending/${lower(entry.serverDomain)}`;
  const res = await call(d, `${d.boot}${path}`, { headers: { authorization: await shareBootHeader(d, member, entry.serverDomain, "GET", path) } });
  if (res.status === 403 || res.status === 404) return [];
  if (!res.ok) throw new ShareError(errText(res, tr("Couldn't check whether this server is starting.")), "boot", res.status);
  const out = [];
  for (const r of Array.isArray(res.body?.requests) ? res.body.requests : []) {
    if (!r?.request || r.request.purpose !== "unlock-key") continue;
    if (lower(r.request.serverDomain) !== lower(entry.serverDomain)) continue;
    // Signed by the pinned STK, or by the boot key that STK vouches for.
    let signer = offer.stkPubHex;
    if (lower(r.request.stkPub) !== offer.stkPubHex) {
      const boot = await sharedBootKeyFor(entry.serverDomain, offer.stkPubHex, { fetch: d.fetch, comBase: d.apex });
      if (!boot || lower(r.request.stkPub) !== boot) continue;
      signer = boot;
    }
    if (!(await verifyRequest(r, signer))) continue;
    out.push({ serverDomain: r.request.serverDomain, nonce: r.request.nonce, stkPub: signer, purpose: "unlock-key", issuedAt: r.request.issuedAt });
  }
  return out;
}

/** Approve one start-up: open B's copy of the disk key, seal it for the
 *  pinned STK bound to the request, and answer the boot gate as `share`. */
export async function approveShareStartup(entry, req, deps = {}) {
  const d = ctx(deps);
  const offer = pinnedOffers.get(entry.shareId) ?? (await readSharedOffer(entry, deps)).offer;
  if (!offer) throw new ShareError(tr("Couldn't confirm which server this is."), "no-offer");
  let recipient = offer.stkPubHex;
  if (lower(req?.stkPub) !== offer.stkPubHex) {
    const boot = await sharedBootKeyFor(entry.serverDomain, offer.stkPubHex, { fetch: d.fetch, comBase: d.apex });
    if (!boot || lower(req?.stkPub) !== boot) {
      throw new ShareError(tr("This start-up request doesn't come from the server that was shared with you."), "wrong-stk");
    }
    recipient = boot;
  }
  const pin = pinnedStk(entry.serverDomain);
  if (pin && pin !== offer.stkPubHex) {
    noteKeyChanged(entry.serverDomain, offer.stkPubHex);
    throw new ShareError(tr("This server's key changed. If you did not rebuild it, do not approve anything for it."), "key-changed");
  }
  const member = await memberKey(d, entry.shareId);
  const keyPath = `/api/boot/share/key/${lower(entry.serverDomain)}`;
  const k = await call(d, `${d.boot}${keyPath}`, {
    headers: { authorization: await shareBootHeader(d, member, entry.serverDomain, "GET", keyPath) },
  });
  if (!k.ok || typeof k.body?.sealedKey !== "string") {
    throw new ShareError(errText(k, tr("The owner hasn't let you approve start-ups.")), "no-copy", k.status);
  }
  let diskKey;
  try {
    diskKey = await bootSeal.openSealedWithEd25519Seed(hexToBytes(k.body.sealedKey), member.seed);
  } catch {
    throw new ShareError(tr("Couldn't open your copy of the disk key."), "copy");
  }
  const sealed = await bootSeal.buildSealedResponse(diskKey, {
    stkEdPub: hexToBytes(recipient),
    nonceHex: req.nonce,
    purpose: "unlock-key",
  });
  const path = "/api/boot/response";
  const res = await postJson(
    d,
    `${d.boot}${path}`,
    {
      response: {
        serverDomain: lower(entry.serverDomain),
        requestNonceHex: req.nonce,
        purpose: "unlock-key",
        sealed: bytesToHex(sealed),
        issuedAt: d.now(),
      },
    },
    { authorization: await shareBootHeader(d, member, entry.serverDomain, "POST", path) },
  );
  if (!res.ok) throw new ShareError(errText(res, tr("Couldn't approve the start-up.")), "approve-failed", res.status);
  return { ok: true };
}

// ── Start-up notices (B, part of unlock at boot) ──────────────────────

const PUSH_KEY = (shareId) => `flagship.sharePush.v1.${shareId}`;

function defaultStorage() {
  try {
    return globalThis.localStorage ?? null;
  } catch {
    return null;
  }
}

/** This device's registration for a share's start-up notices, or null. */
export function sharePushState(shareId, storage = defaultStorage()) {
  try {
    const v = JSON.parse(storage?.getItem(PUSH_KEY(shareId)) ?? "null");
    return v && typeof v.platform === "string" && /^[0-9a-f]{64}$/.test(v.tokenSha256 ?? "") ? v : null;
  } catch {
    return null;
  }
}

function forgetSharePush(shareId, storage = defaultStorage()) {
  try {
    storage?.removeItem(PUSH_KEY(shareId));
  } catch {
    /* nothing stored */
  }
}

/**
 * Turn this device's start-up notices for a share on or off: #10 signed by
 * the member key, posted to `.com` with the link token. On sends this
 * browser's Web Push subscription; off withdraws the one sent before.
 * `deps.providerToken()` and `deps.storage` are for tests.
 */
export async function setSharePush(entry, on, deps = {}) {
  const d = ctx(deps);
  const storage = deps.storage === undefined ? defaultStorage() : deps.storage;
  const member = await memberKey(d, entry.shareId);
  const prev = sharePushState(entry.shareId, storage);
  let platform = "webpush";
  let providerToken = null;
  let tokenSha256;
  if (on) {
    const get = deps.providerToken ?? (async () => (await import("./push.js")).webPushProviderToken());
    try {
      providerToken = await get();
    } catch (e) {
      throw new ShareError(tr("This browser can't show notifications: {0}", humanError(e)), "no-push");
    }
    tokenSha256 = await ss.shareSha256Hex(providerToken);
  } else {
    if (!prev) return { ok: true, on: false };
    platform = prev.platform;
    tokenSha256 = prev.tokenSha256;
  }
  const push = {
    serverDomain: lower(entry.serverDomain),
    shareId: entry.shareId,
    memberPubHex: member.pubHex,
    op: on ? "put" : "delete",
    platform,
    tokenSha256,
    issuedAt: d.now(),
  };
  const signature = await sigHex(ss.signServerSharePush(push, member.seed));
  const token = await ss.shareTokenFromSecret(hexToBytes(entry.secretHex));
  const res = await postJson(
    d,
    `${d.apex}/api/server-shares/${entry.shareId}/push`,
    { push, signature, ...(on ? { providerToken } : {}) },
    { "x-flagship-share-token": token },
  );
  if (!on) {
    forgetSharePush(entry.shareId, storage);
    if (!res.ok && res.status !== 404 && res.status !== 410) {
      throw new ShareError(errText(res, tr("Couldn't turn notices off. Try again.")), "push-failed", res.status);
    }
    return { ok: true, on: false };
  }
  if (res.status === 403 && res.body?.code === "unlock-not-shared") {
    throw new ShareError(NOTIFY_NOT_ALLOWED, "unlock-not-shared", 403);
  }
  if (!res.ok) throw new ShareError(errText(res, tr("Couldn't turn notices on. Try again.")), "push-failed", res.status);
  try {
    storage?.setItem(PUSH_KEY(entry.shareId), JSON.stringify({ platform, tokenSha256 }));
  } catch {
    /* private mode: the switch shows off next time */
  }
  return { ok: true, on: true };
}

// ── Server updates (B at manage level) ────────────────────────────────

const UPDATE_ERRORS = {
  busy: tr("An update is already underway."),
  "pending-verify": tr("An update is already underway."),
  "from-commit-mismatch": tr("The server changed version. Refresh and try again."),
  "manage-only": tr("Only someone who can manage this server can update it."),
  stale: tr("Your device's clock looks off. Check it and try again."),
};

/**
 * Move a shared server to an endorsed release: #11 signed by the member key,
 * straight to the box over the share session. The box checks the release's
 * endorsement as it does for the owner; its verdict shows in server-detail's
 * `lastUpdate`.
 */
export async function orderShareUpdate(entry, { targetCommit, fromCommit }, deps = {}) {
  const d = ctx(deps);
  const member = await memberKey(d, entry.shareId);
  const random = deps.random ?? ((n) => crypto.getRandomValues(new Uint8Array(n)));
  const update = {
    serverDomain: lower(entry.serverDomain),
    shareId: entry.shareId,
    memberPubHex: member.pubHex,
    targetCommit: lower(targetCommit),
    fromCommit: lower(fromCommit),
    nonce: bytesToHex(random(32)),
    issuedAt: d.now(),
  };
  let signature;
  try {
    signature = await sigHex(ss.signServerShareUpdate(update, member.seed));
  } catch {
    throw new ShareError(tr("This server hasn't reported its version yet. Refresh and try again."), "bad-order");
  }
  const client = deps.client ?? shareBoxClient(entry, deps);
  try {
    return await client.fetch("/api/shares/update", { method: "POST", body: JSON.stringify({ update, signature }) });
  } catch (e) {
    const code = e?.body?.code;
    const text = UPDATE_ERRORS[code] ?? (typeof e?.body?.error === "string" ? e.body.error : humanError(e));
    throw new ShareError(text, code ?? "update-failed", e?.status);
  }
}

// ──────────────────────────────────────────────────────────────────────
// Co-manager invites (docs/service-access-gating.md "Co-manager invites"):
// at "Can manage", B invites people to the shared server's apps at Member
// while B stays manager-class there, and withdraws only B's own invites. The
// create and the withdraw are signed with B's member key and go to the box
// over the share session; the box relays them to `.com`. Names are sealed
// under B's share-invite bundle key, so only B's devices read them.
// ──────────────────────────────────────────────────────────────────────

export const CO_INVITE_OPEN = tr("Invite people");
export const CO_INVITE_LINE = tr("People you invite join as Member. You can withdraw your own invites.");
export const CO_INVITE_NAME_HINT = tr("Only your devices see it.");
export const CO_INVITE_LINK_LINE = tr("Send the link over a private channel. Whoever opens it joins as Member.");
export const CO_INVITE_YOURS = tr("Your invites");
export const CO_INVITE_NONE = tr("You haven't invited anyone to this app yet.");
export const CO_INVITE_WITHDRAW = tr("Withdraw");
export const CO_INVITE_WITHDRAW_TITLE = tr("Withdraw this invite?");
export const CO_INVITE_UNNAMED = tr("Someone");
/** Why B can't invite (the box sends the same sentence as `whyText`; this is the fallback). */
export const CO_INVITE_WHY = Object.freeze({
  "not-shared": tr("This server isn't shared with you anymore."),
  "view-only": tr("You can view this server but not manage it, so you can't invite people to its apps."),
  demoted: tr("An admin made you a Member of this app, so you can't invite people to it."),
  refused: tr("An admin turned off your access to this app."),
  "catching-up": tr("This server is catching up with the app's other servers. Try again in a moment."),
});

export function coInviteWithdrawMessage(appName) {
  return tr("The link stops working, and anyone who joined through it loses access to {0}.", appName);
}

/** "Not opened yet", "1 person joined", "3 of 10 joined", "3 joined" (a group with no limit). */
export function coInviteStatusText(inv, nowMs = Date.now()) {
  const n = Number.isInteger(inv?.joined) ? inv.joined : 0;
  let text;
  if (inv?.maxRedemptions === null || inv?.maxRedemptions === undefined) {
    text = n === 0 ? tr("Not opened yet") : trn(n, "{0} person joined", "{0} people joined");
  } else {
    text = inv.maxRedemptions === 0 ? `${n} joined` : `${n} of ${inv.maxRedemptions} joined`;
  }
  if (typeof inv?.expiresAt === "number" && inv.expiresAt <= nowMs) text += " · expired";
  return text;
}

/** The box's own sentence for a refusal it explained (a coded error), else `fallback`. */
function boxErrorText(e, fallback) {
  const b = e?.body;
  if (b && typeof b === "object" && typeof b.error === "string" && typeof b.code === "string") {
    if (b.code === "malformed" || b.code === "invalid-signature") return fallback;
    return b.error;
  }
  return fallback;
}

/**
 * Whether B may invite to `serviceRef` and B's own invites there, names
 * opened with B's bundle key: `{canInvite, why, whyText, rank, ownerAid,
 * invites:[{inviteId, name, createdAt, joined, maxRedemptions, expiresAt}]}`.
 */
export async function fetchShareInvites(entry, serviceRef, deps = {}) {
  const d = ctx(deps);
  needUmk(d);
  const client = deps.client ?? shareBoxClient(entry, deps);
  let body;
  try {
    body = await client.fetch(`/api/shares/invites?service=${encodeURIComponent(serviceRef)}`);
  } catch (e) {
    throw new ShareError(boxErrorText(e, tr("Couldn't read your invites from this server.")), e?.body?.code ?? "invites", e?.status);
  }
  const key = await ss.deriveShareInviteBundleKey(d.umk, entry.shareId);
  const invites = [];
  for (const i of Array.isArray(body?.invites) ? body.invites : []) {
    if (typeof i?.inviteId !== "string") continue;
    let name = null;
    try {
      name = (await si.openInviteBundle(i.encryptedBundle, key, i.inviteId)).name;
    } catch {
      name = null;
    }
    invites.push({
      inviteId: i.inviteId,
      name,
      createdAt: typeof i.createdAt === "number" ? i.createdAt : null,
      joined: Number.isInteger(i.joined) ? i.joined : 0,
      maxRedemptions: typeof i.maxRedemptions === "number" ? i.maxRedemptions : null,
      expiresAt: typeof i.expiresAt === "number" ? i.expiresAt : null,
    });
  }
  const why = typeof body?.why === "string" ? body.why : null;
  const canInvite = body?.canInvite === true;
  return {
    canInvite,
    why,
    whyText: canInvite ? "" : (typeof body?.whyText === "string" && body.whyText) || CO_INVITE_WHY[why] || "",
    rank: typeof body?.rank === "string" ? body.rank : null,
    ownerAid: typeof body?.ownerAid === "string" && /^[0-9a-f]{64}$/.test(body.ownerAid) ? body.ownerAid : null,
    invites,
  };
}

/**
 * Invite someone (or a group: `group = {maxRedemptions, expiresAt?}`) to an
 * app on the shared server at Member. Signs `flagship/service-invite/create/v1`
 * with B's member key and posts it to the box. Resolves to `{inviteId, link}`.
 */
export async function createShareInvite(entry, { serviceRef, ownerAid, name, group = null }, deps = {}) {
  const d = ctx(deps);
  const member = await memberKey(d, entry.shareId);
  const label = String(name ?? "").trim();
  if (!label) throw new ShareError(group ? tr("Give the group a name.") : tr("Give them a name."), "no-name");
  if (!/^[0-9a-f]{64}$/.test(String(ownerAid ?? ""))) throw new ShareError(tr("This server can't take invites yet."), "no-owner");
  const random = deps.random ?? ((n) => crypto.getRandomValues(new Uint8Array(n)));
  const secret = random(32);
  const inviteId = bytesToHex(random(32));
  const key = await ss.deriveShareInviteBundleKey(d.umk, entry.shareId);
  const create = {
    inviteId,
    authorAID: hexToBytes(ownerAid),
    serviceRef,
    secretHash: await si.serviceInviteSecretHash(secret),
    encryptedBundle: await si.sealInviteBundle({ name: label }, key, inviteId),
    issuedAt: d.now(),
    ...(group ? { maxRedemptions: group.maxRedemptions } : {}),
    ...(group && typeof group.expiresAt === "number" ? { expiresAt: group.expiresAt } : {}),
  };
  const signature = await sigHex(signRaw(member.seed, si.canonicalCreateBytes(create)));
  const client = deps.client ?? shareBoxClient(entry, deps);
  try {
    await client.fetch("/api/shares/invites", {
      method: "POST",
      body: JSON.stringify({ request: { ...create, authorAID: ownerAid }, signature }),
    });
  } catch (e) {
    throw new ShareError(boxErrorText(e, tr("Couldn't create the invite. Try again.")), e?.body?.code ?? "invite-failed", e?.status);
  }
  return {
    inviteId,
    link: si.buildInviteLink(`https://${lower(entry.serverDomain)}`, bytesToHex(secret), { authorAID: ownerAid, inviteId, serviceRef }),
  };
}

/** Withdraw one of B's own invites: `flagship/service-invite/revoke/v1` signed with B's member key. */
export async function withdrawShareInvite(entry, inviteId, deps = {}) {
  const d = ctx(deps);
  const member = await memberKey(d, entry.shareId);
  const revoke = { inviteId, issuedAt: d.now() };
  const signature = await sigHex(signRaw(member.seed, si.canonicalRevokeBytes(revoke)));
  const client = deps.client ?? shareBoxClient(entry, deps);
  try {
    return await client.fetch("/api/shares/invites/withdraw", { method: "POST", body: JSON.stringify({ revoke, signature }) });
  } catch (e) {
    throw new ShareError(boxErrorText(e, tr("Couldn't withdraw the invite. Try again.")), e?.body?.code ?? "withdraw-failed", e?.status);
  }
}
