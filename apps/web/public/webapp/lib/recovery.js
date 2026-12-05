// Account recovery status, as the webapp reads it (Q01 P12, P14; owner decision D1).
//
// The account key (UMK) and its escrow live only on the recovery surface (`recovery.<apex>`): signup makes record v4
// there, behind the recovery passkey (RP ID `recovery.<apex>`) and the passphrase, and only the surface ever opens it.
// This page never sends or receives the key: the old enrol, recover, re-enrol and admin-key import flows that wrapped
// a browser-held UMK (record v3) are deleted. What is left reads public metadata for the screens that show whether
// recovery is set up.

import { getSession } from "./state.js";
import { forgetRecoveryRecordState, recordStates } from "./recoveryRecordCache.js";
import { controlApex, recoveryOrigin } from "./apex.js";
import { throwIfRateLimited } from "./rateLimited.js";

import { currentLanguage } from "./i18n.js";
const APEX = controlApex();
const RECOVERY_ORIGIN = recoveryOrigin();

/**
 * Where the account's recovery stands for the set-up-again prompt: `exists` when `.com` holds a
 * record, `legacy` when that record predates the passkey check (`passkeyMissing`: it can no longer
 * be used), `totpRequired` while the admin's code check is on. Null when `.com` cannot be asked.
 */
export async function recoveryPasskeyStatus(username, { fetchImpl } = {}) {
  if (!username) return null;
  try {
    const b = await recoveryRecordState(username, { fetchImpl });
    return b ? { exists: true, legacy: b?.passkeyMissing === true, totpRequired: b?.totpRequired === true } : { exists: false, legacy: false, totpRequired: false };
  } catch {
    return null;
  }
}

/** Best-effort presence check used by views to decide UI state. */
export async function hasCloudRecovery(username) {
  if (!username) return false;
  // Every 0.5 account is made with its escrow on the recovery surface (record v4), so its credential session has it.
  const session = getSession();
  if (session?.credential && String(session.username ?? "").toLowerCase() === String(username).toLowerCase()) return true;
  try {
    return (await recoveryRecordState(username)) !== null;
  } catch {
    return false;
  }
}

// One read of the record's public metadata per session (2026-12-01): Home, Settings, the unlock screen
// and the update prompt each asked `.com` again, and `.com` meters that read. A record this browser
// writes or deletes, and the session locking (lib/state.js), forget it; a failed read is not kept. A
// caller that passes its own fetch always reads.
export { forgetRecoveryRecordState };

/** The record's metadata (`GET /api/recovery/by-username/<u>`), null when there is none. Throws when `.com` can't say. */
export function recoveryRecordState(username, { fetchImpl } = {}) {
  const read = async (f) => {
    const r = await f(`${APEX}/api/recovery/by-username/${encodeURIComponent(username)}`);
    if (r.status === 404) return null;
    if (!r.ok) {
      await throwIfRateLimited(r);
      throw new Error(`recovery lookup failed: ${r.status}`);
    }
    return r.json();
  };
  if (fetchImpl) return read(fetchImpl);
  const key = String(username).toLowerCase();
  let p = recordStates.get(key);
  if (!p) {
    p = read(fetch);
    recordStates.set(key, p);
    p.catch(() => { if (recordStates.get(key) === p) recordStates.delete(key); });
  }
  return p;
}



/** `https://recovery.<apex>/#recover&lang=es`: the mode, then the language the webapp shows (recovery/recoveryI18n.js). */
export function recoveryWindowUrl(mode, lang = currentLanguage()) {
  return `${RECOVERY_ORIGIN}/#${mode}&lang=${encodeURIComponent(lang)}`;
}
