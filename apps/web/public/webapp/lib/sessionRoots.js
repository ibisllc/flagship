// The seed each P15 derivation starts from in the open session (pq-suites.md §26.3.1, §34.5; Q01 P15).
//
// A credential session uses the sub-roots its credential was delivered (lib/browserSession.js sessionSubRoot) and
// refuses with the needs-approval sentence when it was not granted the `use:*` permission. The keystore's
// `...FromSeed(seed, …)` functions keep their formulas: they take the sub-root where they took the UMK (O-14).
// Demo profiles (operator-held, P42 reprovisions them) still derive from their UMK.

import { getSession } from "./state.js";
import { needsApprovalError, sessionSubRoot } from "./browserSession.js";
import { SUB_ROOT_PERMISSION } from "./subRoots.js";
import { hkdfSha256 } from "./voiciCore.js";
import { deriveHouseholdKeyFromSeed } from "../keystore.js";
import { userError } from "./humanError.js";
import { tr } from "./i18n.js";

function demoUmk(session) {
  if (session?.umk instanceof Uint8Array) return session.umk;
  throw userError(tr("Unlock the webapp first"), { code: "locked" });
}

/** A demo profile's pre-0.5 account key (its device and share keys derive from it), else null (P42 removes it). */
export function demoAccountKey(session = getSession()) {
  return !session?.credential && session?.umk instanceof Uint8Array ? session.umk : null;
}

/** True when the session can derive anything at all (a credential, or a demo key). */
export function hasSessionRoots(session = getSession()) {
  return !!session?.credential || session?.umk instanceof Uint8Array;
}

/** The seed of the AID and of every per-app visitor id (`use:apps`). */
export async function visitorSeed(session = getSession()) {
  return session?.credential ? sessionSubRoot(session, "visitor-root") : demoUmk(session);
}

/** The household key itself (`use:household`): seals invite bundles and share owner notes. */
export async function householdKey(session = getSession()) {
  return session?.credential ? sessionSubRoot(session, "household-key") : deriveHouseholdKeyFromSeed(demoUmk(session));
}

/** The seed of voi.ci's keys (`use:calls`). */
export async function threadSeed(session = getSession()) {
  return session?.credential ? sessionSubRoot(session, "thread-seed-root") : demoUmk(session);
}

/** The seed of the Vault id, owner key and slots (`use:vault`). */
export async function vaultSeed(session = getSession()) {
  return session?.credential ? sessionSubRoot(session, "vault-root") : demoUmk(session);
}

/** The directory key (`use:directory`): the profile key and device labels. */
export async function directoryKey(session = getSession()) {
  if (session?.credential) return sessionSubRoot(session, "directory-key");
  throw userError(tr("Unlock the webapp first"), { code: "locked" });
}

function syncRoot(session, name) {
  if (session?.credential) {
    const v = session.subRoots?.[name];
    if (!v) throw needsApprovalError(`use:${name}`, [SUB_ROOT_PERMISSION[name]]);
    return v;
  }
  return demoUmk(session);
}

/** The thread-seed root already opened for this session (synchronous; opened at session start). */
export function threadSeedSync(session = getSession()) {
  return syncRoot(session, "thread-seed-root");
}

/** The voucher wallet key already opened for this session (`wallet`; a demo profile derives it from its UMK). */
export function walletKeySync(session = getSession()) {
  if (session?.credential) return syncRoot(session, "wallet");
  return hkdfSha256(demoUmk(session), "flagship/voucher-wallet/v1", 32);
}

/** The visitor root already opened for this session (synchronous). */
export function visitorSeedSync(session = getSession()) {
  return syncRoot(session, "visitor-root");
}
