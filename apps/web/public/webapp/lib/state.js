// Session-scoped derived state for the webapp.
//
// Sensitive material (UMK seed, IRK private key) lives only in this
// module's closure. Never on `window`, never logged. Views import
// `getSession()` to read; the bootstrap/unlock flow calls `unlock()`
// to populate; `lock()` clears.

import { deriveIrkFromSeed, resolveUmkChain } from "../keystore.js";
import { loadAdminRootKey } from "./keyCustody.js";
import {
  get as storeGet,
  set as storeSet,
  ensureProfile,
  setActiveCloudName,
} from "./profilesStore.js";
import { controlApex } from "./apex.js";
import { isValidName, nameProblemText, voiciNameProblem } from "./nameRules.js";

import { tr } from "./i18n.js";
import { forgetRecoveryRecordState } from "./recoveryRecordCache.js";
const _session = {
  umk: null,
  irk: null,
  username: null,
  // Slice D: the device-local ADMIN MASTER ROOT when this device holds one,
  // else null (legacy / non-admin device). Sensitive orders sign with this
  // instead of the membership IRK (see lib/adminRoot.js). It is a handle
  // (lib/keyCustody.js): public keys and an `open` that asks for the passkey
  // for one signature; the seed never stays in memory.
  adminRootSeed: null,
};

export function getSession() {
  return _session;
}

export async function unlockSession(seed, username) {
  // A PIN or an imported key may open an account key this browser has since replaced: follow its links to the
  // current one (keystore.js resolveUmkChain), so nothing signs with a retired key.
  try {
    seed = (await resolveUmkChain(seed)).umk;
  } catch { /* no keystore: the key as given */ }
  _session.umk = seed;
  _session.irk = await deriveIrkFromSeed(seed);
  // Per-profile resolution: prefer the explicit arg, then the active
  // profile's `username` slot. `username` is marked
  // deviceWideOrPreProfile in profilesStore.js, so this read also picks
  // up the legacy flat key for pre-profile first-runs.
  _session.username = username ?? storeGet("username") ?? "";
  // Slice D: load this device's admin master root (if it holds one) so
  // sensitive orders sign with it. Best-effort: a legacy/non-admin device
  // has no record → null → sensitive signers fall back to the owner IRK.
  try {
    _session.adminRootSeed = await loadAdminRootKey(() => _session.umk, { userName: adminKeyLabel(_session.username) });
  } catch {
    _session.adminRootSeed = null;
  }
}

/** The name the browser's passkey prompt shows for this account's admin key. */
export function adminKeyLabel(username) {
  return username ? tr("{0} admin key (this browser)", username) : tr("Flagship admin key (this browser)");
}

const lockListeners = new Set();

/** Run `fn` whenever the session locks (account keys leave memory). */
export function onSessionLock(fn) {
  lockListeners.add(fn);
  return () => lockListeners.delete(fn);
}

export function lockSession() {
  for (const fn of lockListeners) {
    try { fn(); } catch { /* a listener must never block locking */ }
  }
  _session.umk = null;
  _session.irk = null;
  _session.username = null;
  _session.adminRootSeed = null;
  forgetRecoveryRecordState();
}


/**
 * Lazy-init the user's chosen username. Used by pairing + promo flows
 * that need a stable DNS-safe handle. Throws on invalid input or user
 * cancel so the calling view can surface it via toast.
 *
 * #30 — uses the inline modal (no window.prompt). The modal hits the
 * .com username-lookup endpoint as a soft availability hint; a real
 * claim only happens at the pairing/promo callsite that uses the
 * resolved handle.
 */
export async function ensureUsername() {
  if (_session.username) return _session.username;
  const { inlinePrompt } = await import("./modal.js");
  const handle = await inlinePrompt({
    title: tr("Pick a username"),
    message: tr("DNS-safe label — will appear at <name>.flagship.services."),
    placeholder: "alice",
    validate: (v) => {
      if (!v) return "username required";
      const problem = voiciNameProblem(v);
      if (problem) return nameProblemText(problem);
      return null;
    },
  });
  if (!handle) throw new Error("username required");
  // Persist under the active profile (auto-creating it when this is a
  // first-run with no profile yet). `username` is device-wide-or-pre-profile,
  // so the store also writes the legacy flat key — keystore.js and any
  // remaining boot-only reads stay aligned.
  try {
    ensureProfile(handle);
    setActiveCloudName(handle);
    storeSet("username", handle);
  } catch { /* swallow — storage disabled */ }
  _session.username = handle;
  return handle;
}

/**
 * Soft check: 404 if a username is free on .com, 200 if claimed by
 * someone else. Used by the first-run wizard (#25) to colour the
 * "available / taken" hint as the user types. Rate-limit-aware:
 * surfaces the Retry-After header when present so the wizard can
 * back off without spamming.
 */
export async function checkUsernameAvailability(handle) {
  if (!handle) return { ok: false, reason: "empty" };
  if (!isValidName(handle)) return { ok: false, reason: "invalid" };
  try {
    const r = await fetch(`${controlApex()}/api/username/${encodeURIComponent(handle)}`);
    if (r.status === 404) return { ok: true, available: true };
    if (r.status === 200) return { ok: true, available: false };
    if (r.status === 429) {
      const retry = Number(r.headers.get("retry-after") ?? "0");
      return { ok: false, reason: "rate-limited", retryAfter: retry };
    }
    return { ok: false, reason: `status ${r.status}` };
  } catch (e) {
    return { ok: false, reason: e?.message ?? tr("network error") };
  }
}
