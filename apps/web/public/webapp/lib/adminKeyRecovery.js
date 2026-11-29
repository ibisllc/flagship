// Recovering the admin key after the device that held it is lost (docs/account-key-rotation.md "Lost the device
// that held the admin key"). The cloud-recovery passkey step yields the wrap key of the escrowed admin root; this
// browser asks `.com` with a fresh request key, keeps both sealed under the account key until the wait is over, then
// takes the escrowed copy, unwraps it and hands it to the account-key change that removes the lost device. Any admin
// device sees the request and may reject it while it waits.

import { ed25519 } from "../vendor/noble-post-quantum/pq-seal.js";
import { bytesToHex, hexToBytes, persistAdminRootSeed, profileIdFromCloudName, signWithAdminRoot, adminRootPubHex } from "../keystore.js";
import { isAdminRootKey, loadAdminRootKey } from "./keyCustody.js";
import { adminKeyLabel } from "./state.js";
import { controlApex } from "./apex.js";
import { tr } from "./i18n.js";

export const TAG_REQUEST = "flagship/admin-root-recovery/v1";
export const TAG_VETO = "flagship/admin-root-recovery-veto/v1";
export const TAG_CANCEL = "flagship/admin-root-recovery-cancel/v1";
export const TAG_RELEASE = "flagship/admin-root-recovery-release/v1";
const LOCAL_INFO = "flagship/admin-key-recovery-local/v1";
const STORE = (u) => `flagship.adminKeyRecovery.v1.${String(u).toLowerCase()}`;
const enc = new TextEncoder();

export const ADMIN_KEY_RECOVERY_COPY = Object.freeze({
  entry: tr("Lost the device with the admin key?"),
  entryLine: tr("Get the admin key back from your cloud recovery. It comes back after a wait of 3 days, which any admin device can stop, and then the lost device is removed and the keys are changed."),
  start: tr("Recover the admin key"),
  waitingTitle: tr("Recovering the admin key"),
  waitingLine: (when) => tr("The admin key comes back on {0}, unless an admin device rejects it.", when),
  readyLine: tr("The wait is over. Finish to remove the lost device and change the account key and the admin key."),
  finish: tr("Finish"),
  cancel: tr("Stop the recovery"),
  vetoedLine: tr("An admin device rejected the recovery of the admin key."),
  reviewTitle: tr("A device asked to recover the admin key"),
  reviewLine: (when) => tr("If nobody rejects it, that device gets the admin key on {0} and can then remove your other devices.", when),
  reject: tr("Reject"),
  rejected: tr("The recovery of the admin key was rejected."),
  chooseLost: tr("Which device did you lose?"),
  noEscrowTitle: tr("Your cloud recovery has no copy of the admin key"),
  noEscrowLine: tr("No device can make a new admin key: an admin device can't, by design, so a stolen phone can never take over your account. Your servers and apps keep working, and admin devices can still do everything except change the account key or the admin key and add or remove admins. You can remove the lost device from the account, but the admin key it holds still works on your servers. To cut it out for good, find the device, or move your servers to a new account: back up each server and restore it into the new account."),
  failed: tr("The admin key could not be recovered. Try again."),
});

const lower = (s) => String(s ?? "").toLowerCase();

function need(ok, what) {
  if (!ok) throw new Error(`admin-root-recovery: ${what}`);
}

function time(v, name) {
  need(Number.isSafeInteger(v) && v >= 0, `bad ${name}`);
  return String(v);
}

function key(v, name) {
  need(typeof v === "string" && /^[0-9a-f]{64}$/.test(v), `${name} must be 64 lowercase hex`);
  return v;
}

function user(u) {
  need(typeof u === "string" && u.length > 0 && u.length <= 64 && u === u.toLowerCase() && !/[|\u0000-\u001f\u007f]/.test(u), "bad username");
  return u;
}

export const canonicalRequest = (r) =>
  enc.encode([TAG_REQUEST, user(r.username), key(r.requestPubHex, "requestPubHex"), key(r.adminRootPubHex, "adminRootPubHex"), time(r.issuedAt, "issuedAt")].join("|"));
export const canonicalVeto = (r) =>
  enc.encode([TAG_VETO, user(r.username), key(r.requestPubHex, "requestPubHex"), time(r.initiatedAt, "initiatedAt"), time(r.completesAt, "completesAt"),
    key(r.vetoerPubHex, "vetoerPubHex"), time(r.issuedAt, "issuedAt")].join("|"));
export const canonicalCancel = (r) => enc.encode([TAG_CANCEL, user(r.username), key(r.requestPubHex, "requestPubHex"), time(r.issuedAt, "issuedAt")].join("|"));
export const canonicalRelease = (r) =>
  enc.encode([TAG_RELEASE, user(r.username), key(r.requestPubHex, "requestPubHex"), time(r.initiatedAt, "initiatedAt"), time(r.issuedAt, "issuedAt")].join("|"));

const sign = (seed, bytes) => bytesToHex(ed25519.sign(bytes, seed));

// ── This browser's half: the request key and the wrap key, sealed under the account key ──

async function localKey(umk) {
  const ikm = await crypto.subtle.importKey("raw", umk, "HKDF", false, ["deriveKey"]);
  return crypto.subtle.deriveKey({ name: "HKDF", hash: "SHA-256", salt: new Uint8Array(0), info: enc.encode(LOCAL_INFO) }, ikm,
    { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
}

function storage(deps) {
  try {
    return deps.storage ?? globalThis.localStorage ?? null;
  } catch {
    return null;
  }
}

async function saveLocal(username, umk, rec, deps = {}) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, await localKey(umk), enc.encode(JSON.stringify(rec))));
  storage(deps)?.setItem(STORE(username), JSON.stringify({ iv: bytesToHex(iv), ct: bytesToHex(ct) }));
}

/** This browser's request for `username`, opened with the account key; null when there is none. */
export async function loadLocal(username, umk, deps = {}) {
  try {
    const raw = JSON.parse(storage(deps)?.getItem(STORE(username)) ?? "null");
    if (!raw) return null;
    const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv: hexToBytes(raw.iv) }, await localKey(umk), hexToBytes(raw.ct));
    return JSON.parse(new TextDecoder().decode(pt));
  } catch {
    return null;
  }
}

export function forgetLocal(username, deps = {}) {
  try {
    storage(deps)?.removeItem(STORE(username));
  } catch {
    /* nothing stored */
  }
}

async function call(deps, method, path, body) {
  const f = deps.fetch ?? fetch;
  const r = await f(`${deps.baseUrl ?? controlApex()}${path}`, {
    method,
    headers: { "content-type": "application/json" },
    ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
  });
  let b = null;
  try {
    b = await r.json();
  } catch {
    b = null;
  }
  return { status: r.status, ok: r.ok, body: b };
}

/** Where the account's request stands (`{ requestPubHex, initiatedAt, completesAt, state }`), or null. */
export async function fetchAdminKeyRecovery(username, deps = {}) {
  const r = await call(deps, "GET", `/api/users/${encodeURIComponent(lower(username))}/admin-root-recovery`);
  return r.ok ? r.body?.recovery ?? null : null;
}

/**
 * Ask for the escrowed admin root. `wrapKey` is the passkey's wrap key for the admin root (the recovery window derives
 * it), `proofToken` the proof the passkey-checked fetch minted (5 minutes), `digestHex` the escrow digest the signed
 * recovery record names. Returns where the request stands.
 */
export async function beginAdminKeyRecovery({ username, umk, wrapKey, proofToken, digestHex = null }, deps = {}) {
  const u = lower(username);
  const acct = await call(deps, "GET", `/api/username/${encodeURIComponent(u)}`);
  const adminRootPubHex = lower(acct.body?.adminRootPub ?? "");
  need(/^[0-9a-f]{64}$/.test(adminRootPubHex), "no admin root");
  const requestSeed = deps.requestSeed ?? crypto.getRandomValues(new Uint8Array(32));
  const request = { username: u, requestPubHex: bytesToHex(ed25519.getPublicKey(requestSeed)), adminRootPubHex, issuedAt: (deps.now ?? Date.now)() };
  const r = await call(deps, "POST", `/api/users/${encodeURIComponent(u)}/admin-root-recovery`, {
    request,
    signature: sign(requestSeed, canonicalRequest(request)),
    recoveryProof: { token: proofToken },
  });
  if (!r.ok) throw Object.assign(new Error(r.body?.error ?? ADMIN_KEY_RECOVERY_COPY.failed), { code: r.body?.code, status: r.status });
  const rec = r.body.recovery;
  await saveLocal(u, umk, {
    requestSeedHex: bytesToHex(requestSeed),
    wrapKeyHex: bytesToHex(wrapKey),
    digestHex,
    adminRootPubHex,
    initiatedAt: rec.initiatedAt,
    completesAt: rec.completesAt,
  }, deps);
  return rec;
}

/** The asker stops its own request. */
export async function cancelAdminKeyRecovery({ username, umk }, deps = {}) {
  const u = lower(username);
  const mine = await loadLocal(u, umk, deps);
  if (!mine) return false;
  const seed = hexToBytes(mine.requestSeedHex);
  const cancel = { username: u, requestPubHex: bytesToHex(ed25519.getPublicKey(seed)), issuedAt: (deps.now ?? Date.now)() };
  await call(deps, "POST", `/api/users/${encodeURIComponent(u)}/admin-root-recovery/cancel`, { cancel, signature: sign(seed, canonicalCancel(cancel)) });
  forgetLocal(u, deps);
  return true;
}

async function sha256Hex(bytes) {
  return bytesToHex(new Uint8Array(await crypto.subtle.digest("SHA-256", bytes)));
}

function b64(s) {
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

/** AES-256-GCM open of the escrow blob (nonce‖ct‖tag) under the wrap key (recovery/recoveryWrap.js). */
export async function unwrapEscrow(wrappedB64, wrapKey) {
  const blob = b64(wrappedB64);
  need(blob.length >= 28, "wrapped blob too short");
  const k = await crypto.subtle.importKey("raw", wrapKey, { name: "AES-GCM" }, false, ["decrypt"]);
  return new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: blob.slice(0, 12) }, k, blob.slice(12)));
}

/**
 * After the wait: the escrowed copy, opened and checked to be the root the account pins, stored on this browser as
 * its admin root (the session gets it too). Returns the root's seed for the account-key change that follows.
 */
export async function finishAdminKeyRecovery({ username, umk, session = null }, deps = {}) {
  const u = lower(username);
  const mine = await loadLocal(u, umk, deps);
  need(!!mine, "no request on this browser");
  const seed = hexToBytes(mine.requestSeedHex);
  const release = { username: u, requestPubHex: bytesToHex(ed25519.getPublicKey(seed)), initiatedAt: mine.initiatedAt, issuedAt: (deps.now ?? Date.now)() };
  const r = await call(deps, "POST", `/api/users/${encodeURIComponent(u)}/admin-root-recovery/release`, { release, signature: sign(seed, canonicalRelease(release)) });
  if (!r.ok) throw Object.assign(new Error(r.body?.error ?? ADMIN_KEY_RECOVERY_COPY.failed), { code: r.body?.code, status: r.status });
  const wrapped = String(r.body.wrappedAdminRoot ?? "");
  if (mine.digestHex) need((await sha256Hex(b64(wrapped))) === lower(mine.digestHex), "the escrow is not the one the recovery record names");
  const rootSeed = await unwrapEscrow(wrapped, hexToBytes(mine.wrapKeyHex));
  need(bytesToHex(ed25519.getPublicKey(rootSeed)) === mine.adminRootPubHex && lower(r.body.adminRootPubHex) === mine.adminRootPubHex, "not the account's admin key");
  await (deps.persistAdminRootSeed ?? persistAdminRootSeed)(umk, rootSeed, deps.profileId ?? profileIdFromCloudName(u));
  if (session) {
    session.adminRootSeed = deps.persistAdminRootSeed ? rootSeed : await loadAdminRootKey(() => session.umk ?? umk, { userName: adminKeyLabel(u) });
  }
  forgetLocal(u, deps);
  return rootSeed;
}

/** An admin (the admin root, or a device with an admin grant) rejects the account's request. */
export async function vetoAdminKeyRecovery({ username, recovery, adminRootSeed = null, adminGrantKey = null }, deps = {}) {
  need(isAdminRootKey(adminRootSeed) || !!adminGrantKey, "administrator authorization required");
  const u = lower(username);
  const veto = {
    username: u,
    requestPubHex: recovery.requestPubHex,
    initiatedAt: recovery.initiatedAt,
    completesAt: recovery.completesAt,
    vetoerPubHex: isAdminRootKey(adminRootSeed) ? await (deps.adminRootPubHex ?? adminRootPubHex)(adminRootSeed) : adminGrantKey.pubHex,
    issuedAt: (deps.now ?? Date.now)(),
  };
  const sig = isAdminRootKey(adminRootSeed)
    ? await (deps.signWithAdminRoot ?? signWithAdminRoot)(adminRootSeed, canonicalVeto(veto))
    : await adminGrantKey.sign(canonicalVeto(veto));
  const r = await call(deps, "POST", `/api/users/${encodeURIComponent(u)}/admin-root-recovery/veto`, { veto, signature: typeof sig === "string" ? sig : bytesToHex(sig) });
  if (!r.ok) throw Object.assign(new Error(r.body?.error ?? tr("Couldn't reject the recovery ({0})", r.status)), { code: r.body?.code });
  return true;
}
