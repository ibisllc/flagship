// Session state for the webapp (Q01 P14; pq-suites.md §27, §28; owner decision D1).
//
// A real account's session is this browser profile's own credential (lib/credential.js): its stored form (seeds
// under a non-extractable AES-GCM key, opened for one signature at a time), the verified authorization state that
// names it, and the permissions an admin granted it. The webapp never holds the account key (UMK), a recovery PRF
// output or a disk key: `unlockSession(seed)` refuses (`umk-not-held`), so a flow that still asks for a UMK fails
// with a sentence instead of running. Demo accounts (operator-held, keyless) keep their derived key through
// `unlockDemoSession` until P42 reprovisions them on the new protocol.

import { deriveIrkFromSeed } from "../keystore.js";
import {
  get as storeGet,
  set as storeSet,
  ensureProfile,
  setActiveCloudName,
} from "./profilesStore.js";
import { controlApex } from "./apex.js";
import { isValidName, nameProblemText, voiciNameProblem } from "./nameRules.js";
import { userError } from "./humanError.js";

import { tr } from "./i18n.js";
import { forgetRecoveryRecordState } from "./recoveryRecordCache.js";

const EMPTY = {
  username: null,
  // The credential session (lib/browserSession.js): accountId, own credId, the unlocked stored credential, the
  // verified head `{ body, stateHash, records }`, this credential's permissions.
  accountId: null,
  credId: null,
  credential: null,
  authState: null,
  permissions: [],
  // The newest verified head receipt record (lib/receiptStore.js), or null.
  receipt: null,
  // The sub-roots and wallet key this credential was delivered, opened on first use (lib/browserSession.js
  // sessionSubRoots, P15); cleared with the session.
  subRoots: null,
  // Demo profiles only (operator-held; P42 moves them to credentials).
  umk: null,
  irk: null,
  adminRootSeed: null,
};
const _session = { ...EMPTY };

export function getSession() {
  return _session;
}

/** A credential session (or a demo key) is open. */
export function isSignedIn() {
  return !!_session.credential || _session.umk instanceof Uint8Array;
}

/** The account key never comes to the app origin (D1): any flow that still hands one over is refused. */
export async function unlockSession() {
  throw userError(tr("This browser never holds your account key. Use your recovery window or an admin phone for this."), { code: "umk-not-held" });
}

/** Demo accounts only: their operator-derived key (keyless by design; P42 replaces it with a credential). */
export async function unlockDemoSession(seed, username) {
  Object.assign(_session, EMPTY);
  _session.umk = seed;
  _session.irk = await deriveIrkFromSeed(seed);
  _session.username = username ?? storeGet("username") ?? "";
}

/** Installs an opened credential session (lib/browserSession.js openCredentialSession). */
export function setCredentialSession(s) {
  Object.assign(_session, EMPTY, {
    username: s.username ?? storeGet("username") ?? "",
    accountId: s.accountId,
    credId: s.credId,
    credential: s.credential,
    authState: s.authState,
    permissions: [...s.permissions],
    receipt: s.receipt ?? null,
    subRoots: s.subRoots ?? null,
  });
}

/** A newer verified head for the open session (refresh, or an approval that changed this credential). */
export function updateCredentialSession(patch) {
  if (!_session.credential) return;
  Object.assign(_session, patch);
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
  Object.assign(_session, EMPTY);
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
