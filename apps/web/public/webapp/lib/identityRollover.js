// Identity rollovers after an account-key change (docs/account-key-rotation.md "Other owners' servers"). Mirrors
// packages/protocol/src/identityRollover.ts byte for byte (test-vectors/identity-rollover), Android
// IdentityRollover.kt and iOS IdentityRollover.swift.
//
// This account's identity on servers other people run comes from the account key: a member key on each server
// shared with it, and an id for each app it joined. A removed device still computes the old ones. After a change,
// each device moves every relationship it knows of to the key the new account key gives:
//
//   * each share in "Shared with me" (the shared box: POST /api/shares/rollover);
//   * each app this browser joined (the app's box: POST /api/service-access/aid-rollover).
//
// Each move is signed by the old key, the new key and a rollover key derived for that relationship alone, which
// `.com` attests for a device that is current after the change. Nothing ties two moves together. The "Shared with
// me" list itself is sealed under the account key, so it moves to the new key's list first.

import { appAccountZone, deriveAccountDeviceKeyFromSeed } from "../keystore.js";
import * as ss from "./serverShare.js";
import { dataApex } from "./apex.js";
import { verifyEd25519 } from "./edKey.js";

export const TAG_SHARE_MEMBER_ROLLOVER = "flagship/server-share-member-rollover/v1";
export const TAG_APP_AID_ROLLOVER = "flagship/app-aid-rollover/v1";
export const TAG_ROLLOVER_KEY_ATTESTATION_REQUEST = "flagship/rollover-key-attestation-request/v1";
const INFO_ROLLOVER_KEY = "flagship/identity-rollover-key/v1";

const HEX32 = /^[0-9a-f]{32}$/;
const HEX64 = /^[0-9a-f]{64}$/;
const DNS_LABEL = "[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?";
const DOMAIN_RE = new RegExp(`^(?=.{3,253}$)${DNS_LABEL}(?:\\.${DNS_LABEL})+$`);
const APP_REF_RE = /^[a-z0-9](?:[a-z0-9-]{0,126}[a-z0-9])?$/;
const enc = new TextEncoder();
const lower = (s) => String(s ?? "").toLowerCase();

const toHex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
function fromHex(h) {
  const out = new Uint8Array(h.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(h.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function need(ok, tag, what) {
  if (!ok) throw new Error(`${tag}: ${what}`);
}
const isTime = (v) => typeof v === "number" && Number.isSafeInteger(v) && v >= 0;

function keysOk(tag, oldHex, newHex, rkHex) {
  for (const [n, v] of [["old key", oldHex], ["new key", newHex], ["rollover key", rkHex]]) need(typeof v === "string" && HEX64.test(v), tag, `${n} must be 64 lowercase hex`);
  need(oldHex !== newHex, tag, "the new key is the old key");
  need(rkHex !== oldHex && rkHex !== newHex, tag, "the rollover key is one of the keys it moves");
}

export function canonicalShareMemberRollover(r) {
  const t = TAG_SHARE_MEMBER_ROLLOVER;
  need(typeof r.serverDomain === "string" && DOMAIN_RE.test(r.serverDomain), t, "bad serverDomain");
  need(typeof r.shareId === "string" && HEX32.test(r.shareId), t, "shareId must be 32 lowercase hex");
  keysOk(t, r.oldMemberPubHex, r.newMemberPubHex, r.rolloverKeyPubHex);
  need(isTime(r.issuedAt), t, "bad issuedAt");
  return enc.encode([t, r.serverDomain, r.shareId, r.oldMemberPubHex, r.newMemberPubHex, r.rolloverKeyPubHex, String(r.issuedAt)].join("|"));
}

export function canonicalAppAidRollover(r) {
  const t = TAG_APP_AID_ROLLOVER;
  need(typeof r.accountZone === "string" && DOMAIN_RE.test(r.accountZone), t, "bad accountZone");
  need(typeof r.appRef === "string" && APP_REF_RE.test(r.appRef), t, "bad appRef");
  keysOk(t, r.oldAidPubHex, r.newAidPubHex, r.rolloverKeyPubHex);
  need(isTime(r.issuedAt), t, "bad issuedAt");
  return enc.encode([t, r.accountZone, r.appRef, r.oldAidPubHex, r.newAidPubHex, r.rolloverKeyPubHex, String(r.issuedAt)].join("|"));
}

export function canonicalRolloverKeyAttestationRequest(r) {
  const t = TAG_ROLLOVER_KEY_ATTESTATION_REQUEST;
  need(typeof r.username === "string" && r.username.length > 0 && !/[|\u0000-\u001f\u007f]/.test(r.username), t, "bad username");
  need(typeof r.deviceId === "string" && HEX32.test(r.deviceId), t, "deviceId must be 32 lowercase hex");
  need(typeof r.keyPubHex === "string" && HEX64.test(r.keyPubHex), t, "keyPubHex must be 64 lowercase hex");
  need(isTime(r.issuedAt), t, "bad issuedAt");
  return enc.encode([t, r.username, r.deviceId, r.keyPubHex, String(r.issuedAt)].join("|"));
}

// ── Keys ───────────────────────────────────────────────────────────────────

async function hk(ikm, info) {
  const base = await crypto.subtle.importKey("raw", ikm, "HKDF", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt: new Uint8Array(0), info: enc.encode(info) }, base, 256);
  return new Uint8Array(bits);
}

async function pair(seed) {
  return { seed, publicKey: await ss.ed25519PublicKey(seed) };
}

/** The rollover key for one share, under the new account key (any device derives the same one). */
export async function deriveShareRolloverKey(newUmk, serverDomain, shareId) {
  need(DOMAIN_RE.test(serverDomain), TAG_SHARE_MEMBER_ROLLOVER, "bad serverDomain");
  need(HEX32.test(shareId), TAG_SHARE_MEMBER_ROLLOVER, "shareId must be 32 lowercase hex");
  return pair(await hk(newUmk, `${INFO_ROLLOVER_KEY}|share|${serverDomain}|${shareId}`));
}

/** The rollover key for one app on one hosting account. */
export async function deriveAppRolloverKey(newUmk, accountZone, appRef) {
  need(DOMAIN_RE.test(accountZone), TAG_APP_AID_ROLLOVER, "bad accountZone");
  need(APP_REF_RE.test(appRef), TAG_APP_AID_ROLLOVER, "bad appRef");
  return pair(await hk(newUmk, `${INFO_ROLLOVER_KEY}|app|${accountZone}|${appRef}`));
}

/** This account's id for one app (the seed, so it signs): `flagship/app-aid/v2|<accountZone>|<appRef>`. */
export async function deriveAppAidPair(umk, accountZone, appRef) {
  return pair(await hk(umk, `flagship/app-aid/v2|${accountZone}|${appRef}`));
}

async function edSign(seed, msg) {
  const pkcs8 = new Uint8Array([0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20, ...seed]);
  const key = await crypto.subtle.importKey("pkcs8", pkcs8, { name: "Ed25519" }, false, ["sign"]);
  return new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, key, msg));
}

async function signAll(bytes, rollover, keys, attestation) {
  return {
    rollover,
    oldSignature: toHex(await edSign(keys.old.seed, bytes)),
    newSignature: toHex(await edSign(keys.new.seed, bytes)),
    rolloverSignature: toHex(await edSign(keys.rollover.seed, bytes)),
    attestation,
  };
}

/** The share's move, signed by the old and new member keys and the share's rollover key. */
export async function signShareMemberRollover(r, keys, attestation) {
  return signAll(canonicalShareMemberRollover(r), { ...r }, keys, attestation);
}

/** The app id's move, signed by the old and new ids and the app's rollover key. */
export async function signAppAidRollover(r, keys, attestation) {
  return signAll(canonicalAppAidRollover(r), { ...r }, keys, attestation);
}

/** Whether all three signatures of a move hold (what a server checks before anything else). */
export async function verifyRolloverSignatures(bytes, keys, s) {
  for (const [sig, pub] of [[s.oldSignature, keys.oldHex], [s.newSignature, keys.newHex], [s.rolloverSignature, keys.rolloverHex]]) {
    if (!(await verifyEd25519(fromHex(pub), fromHex(sig), bytes))) return false;
  }
  return true;
}

// ── The run ────────────────────────────────────────────────────────────────

const DONE_PREFIX = "flagship.identityRollovers.";

function readDone(username, toEpoch) {
  try {
    const v = JSON.parse(globalThis.localStorage?.getItem(DONE_PREFIX + lower(username)) ?? "null");
    return v && v.toEpoch === toEpoch && Array.isArray(v.done) ? v : { toEpoch, done: [], total: 0 };
  } catch {
    return { toEpoch, done: [], total: 0 };
  }
}

function writeDone(username, v) {
  try {
    globalThis.localStorage?.setItem(DONE_PREFIX + lower(username), JSON.stringify(v));
  } catch { /* best-effort: a resend is harmless */ }
}

/** How many of this browser's relationships on other people's servers moved for the change to `toEpoch`. */
export function rolloverProgress(username, toEpoch) {
  const v = readDone(username, toEpoch);
  return { moved: v.done.length, total: Math.max(v.total, v.done.length) };
}

/** The apps this browser joined, from the invite-owner book (`lib/knockIdentity.js`): host + app id + zone. */
export function joinedApps(book, apex = dataApex()) {
  const out = [];
  for (const [host, rec] of Object.entries(book ?? {})) {
    const zone = appAccountZone(host, apex);
    if (!zone) continue;
    for (const ref of Array.isArray(rec?.serviceRefs) ? rec.serviceRefs : []) {
      if (APP_REF_RE.test(ref)) out.push({ host: lower(host), zone, appRef: ref });
    }
  }
  return out;
}

function readBook() {
  try {
    const v = JSON.parse(globalThis.localStorage?.getItem("flagship.inviteOwners.v1") ?? "{}");
    return v && typeof v === "object" && !Array.isArray(v) ? v : {};
  } catch {
    return {};
  }
}

/** `.com`'s word on a rollover key, for this device (signed twice with its device key: the headers and the request). */
export async function attestRolloverKey({ username, deviceId, umk, keyPubHex }, deps) {
  const u = lower(username);
  const path = `/api/accounts/${encodeURIComponent(u)}/devices/${deviceId}/rollover-key-attestation`;
  const request = { username: u, deviceId, keyPubHex, issuedAt: deps.now() };
  const device = await (deps.deriveDeviceKey ?? deriveAccountDeviceKeyFromSeed)(umk, u, deviceId);
  const signature = toHex(new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, device.privateKey, canonicalRolloverKeyAttestationRequest(request))));
  const r = await deps.signedDirectoryFetch(path, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ request, signature }),
  });
  if (!r.ok) return null;
  const body = await r.json().catch(() => null);
  return body?.attestation ?? null;
}

async function postBox(deps, host, path, payload) {
  try {
    const r = await deps.fetch(`https://${host}${path}`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(payload),
    });
    const body = await r.json().catch(() => null);
    return { status: r.status, code: body?.code ?? null };
  } catch {
    return { status: 0, code: null };
  }
}

/** A move the box took (now or before). */
const tookIt = (res) => res.status === 200 || (res.status === 409 && res.code === "already-moved");
/** The box doesn't know this old key: the relationship holds a key from an earlier change, or is gone. */
const notThisKey = (res) => (res.status === 403 && res.code === "not-this-share") || (res.status === 404 && (res.code === "not-a-member" || res.code === "not-shared"));

/**
 * "Shared with me" is sealed under the account key: copy every entry the retired keys can open into the new key's
 * list, then delete the old one. Resolves the entries (opened) this account co-manages.
 */
async function moveSharedWithMe({ umk, retiredUmks }, deps) {
  const current = await deps.listSharedWithMe({ umk }).catch(() => []);
  const have = new Set(current.map((e) => e.shareId));
  const all = [...current];
  for (const old of retiredUmks) {
    const entries = await deps.listSharedWithMe({ umk: old }).catch(() => []);
    for (const e of entries) {
      if (!have.has(e.shareId)) {
        const ok = await deps.putInboxEntry(e, { umk }).then(() => true, () => false);
        if (!ok) continue;
        have.add(e.shareId);
        all.push(e);
      }
      await deps.deleteInboxEntry(e.entryId, { umk: old }).catch(() => null);
    }
  }
  return all;
}

/**
 * Move every relationship this browser knows of on other people's servers to the new account key's keys. Safe to
 * run again (the keys are derived, so a resend is the same move, and a server answers it with `applied: false`).
 * Resolves `{ moved, total }`.
 */
export async function runIdentityRollovers({ username, deviceId, umk, retiredUmks, toEpoch }, overrides = {}) {
  if (!(umk instanceof Uint8Array) || !Array.isArray(retiredUmks) || retiredUmks.length === 0 || !HEX32.test(deviceId ?? "")) return { moved: 0, total: 0 };
  const deps = {
    fetch: (...a) => fetch(...a),
    now: () => Date.now(),
    apex: dataApex(),
    book: readBook,
    ...overrides,
  };
  if (!deps.listSharedWithMe || !deps.putInboxEntry || !deps.deleteInboxEntry) {
    const shares = await import("./serverShares.js");
    deps.listSharedWithMe ??= (o) => shares.listSharedWithMe(o);
    deps.putInboxEntry ??= (e, o) => shares.putInboxEntry(e, o);
    deps.deleteInboxEntry ??= (id, o) => shares.deleteInboxEntry(id, o);
  }
  if (!deps.signedDirectoryFetch) deps.signedDirectoryFetch = (await import("./accountDirectory.js")).signedDirectoryFetch;
  const state = readDone(username, toEpoch);
  const done = new Set(state.done);
  const work = [];
  for (const e of await moveSharedWithMe({ umk, retiredUmks }, deps)) {
    if (HEX32.test(e.shareId) && DOMAIN_RE.test(lower(e.serverDomain))) work.push({ kind: "share", id: `share:${e.shareId}`, host: lower(e.serverDomain), shareId: e.shareId });
  }
  for (const a of joinedApps(deps.book(), deps.apex)) work.push({ kind: "app", id: `app:${a.zone}|${a.appRef}`, ...a });
  for (const w of work) {
    if (done.has(w.id)) continue;
    const newKeys = w.kind === "share"
      ? { new: await ss.deriveShareMemberKey(umk, w.shareId), rollover: await deriveShareRolloverKey(umk, w.host, w.shareId) }
      : { new: await deriveAppAidPair(umk, w.zone, w.appRef), rollover: await deriveAppRolloverKey(umk, w.zone, w.appRef) };
    const attestation = await attestRolloverKey({ username, deviceId, umk, keyPubHex: toHex(newKeys.rollover.publicKey) }, deps).catch(() => null);
    if (!attestation) continue;
    // The share or app knows the key of the change before this one; an older one if a change was missed here.
    for (const old of retiredUmks) {
      const oldKey = w.kind === "share" ? await ss.deriveShareMemberKey(old, w.shareId) : await deriveAppAidPair(old, w.zone, w.appRef);
      const keys = { old: oldKey, ...newKeys };
      const res = w.kind === "share"
        ? await postBox(deps, w.host, "/api/shares/rollover", {
            rollover: await signShareMemberRollover({ serverDomain: w.host, shareId: w.shareId, oldMemberPubHex: toHex(oldKey.publicKey), newMemberPubHex: toHex(newKeys.new.publicKey), rolloverKeyPubHex: toHex(newKeys.rollover.publicKey), issuedAt: deps.now() }, keys, attestation),
          })
        : await postBox(deps, w.host, "/api/service-access/aid-rollover", {
            rollover: await signAppAidRollover({ accountZone: w.zone, appRef: w.appRef, oldAidPubHex: toHex(oldKey.publicKey), newAidPubHex: toHex(newKeys.new.publicKey), rolloverKeyPubHex: toHex(newKeys.rollover.publicKey), issuedAt: deps.now() }, keys, attestation),
          });
      if (tookIt(res) || res.status === 410) {
        done.add(w.id);
        break;
      }
      // Not the key this server knows: try the change before. Anything else waits for the next pass.
      if (!notThisKey(res)) break;
      // No retired key is the one it knows: nothing of this account's is there to move.
      if (old === retiredUmks[retiredUmks.length - 1]) done.add(w.id);
    }
  }
  const next = { toEpoch, done: [...done], total: work.length };
  writeDone(username, next);
  return { moved: next.done.length, total: next.total };
}
