// "My account was renamed" (docs/naming-recovery-and-name-change.md §5, "Re-home as built").
//
// After a rename on another device, `.com` answers this browser's own-account calls with `404 account-not-found`, the
// same answer a deleted account gets (lib/accountGone.js). Before the "This account was removed" screen shows, this
// browser asks `GET /api/accounts/<old>/renamed` with its device key for the old name (the directory request it
// already signs). Only a device of the renamed account gets the new name; to anyone else it still looks deleted. The
// browser then carries its copy of the account to the new name:
//   1. the device key `.com` knows was derived from the old name, so it is kept as a stored key under the new name;
//   2. this browser's key records and profile move to the new name;
//   3. a read token for the new name.
// The admin device that made the rename re-signed what is signed over the name (lib/chooseName.js
// settleRenamedAccount); the boxes follow on their own (packages/server-daemon/src/accountRenameRehome.ts).

import { dataApex } from "./apex.js";

const NAME_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

/** The path the device signs, for the account's old name. */
export function renamedPath(oldName) {
  return `/api/accounts/${encodeURIComponent(String(oldName).toLowerCase())}/renamed`;
}

/**
 * Asks `.com` whether `oldName` was renamed. `{ username, names }` for this browser's own renamed account, else null
 * (deleted, not ours, offline).
 * @param {string} oldName
 * @param {{ apex: string, fetch: typeof fetch, deviceHeaders: (accountId: string, method: string, path: string) => Promise<Record<string,string>> }} io
 */
export async function askRenamed(oldName, io) {
  const old = String(oldName).toLowerCase();
  const path = renamedPath(old);
  let r;
  try {
    r = await io.fetch(`${io.apex}${path}`, { cache: "no-store", headers: await io.deviceHeaders(old, "GET", path) });
  } catch {
    return null;
  }
  if (!r?.ok) return null;
  const body = await r.json().catch(() => null);
  const username = typeof body?.username === "string" ? body.username.toLowerCase() : "";
  if (body?.renamed !== true || !NAME_RE.test(username) || username === old) return null;
  const names = Array.isArray(body.names) ? body.names.filter((n) => typeof n === "string" && NAME_RE.test(n)) : [old, username];
  return { username, names };
}

/**
 * Carries this browser's copy of the account from `oldName` to `newName` (steps 1 to 3 above). Safe to run twice.
 * @param {{ oldName: string, newName: string, deviceId: string }} args
 * @param {{ umk: Uint8Array,
 *   deriveAccountDeviceSeed: (umk: Uint8Array, accountId: string, deviceId: string) => Promise<Uint8Array>,
 *   persistAccountDeviceSeed: (umk: Uint8Array, accountId: string, deviceId: string, seed: Uint8Array) => Promise<void>,
 *   moveLocalAccount: (oldName: string, newName: string) => Promise<void>,
 *   mintReadToken: (newName: string) => Promise<void> }} io
 */
export async function adoptRenamedAccount({ oldName, newName, deviceId }, io) {
  const seed = await io.deriveAccountDeviceSeed(io.umk, oldName, deviceId);
  await io.persistAccountDeviceSeed(io.umk, newName, deviceId, seed);
  await io.moveLocalAccount(oldName, newName);
  // The same boxes under their new names keep this browser's pins (no first-contact question for a re-homed box).
  if (io.carryServerPins) io.carryServerPins((d) => renamedServerName(d, oldName, newName));
  await io.mintReadToken(newName);
}

/**
 * The whole step for a gone account: ask, and when it was renamed, adopt the new name. True when the browser now
 * holds the account under its new name (the caller reloads), false when it really is gone (the screen shows).
 */
export async function followRenamedAccount({ oldName, deviceId }, io) {
  if (!(io.umk instanceof Uint8Array) || !deviceId) return false;
  const found = await askRenamed(oldName, io);
  if (!found) return false;
  await adoptRenamedAccount({ oldName: String(oldName).toLowerCase(), newName: found.username, deviceId }, io);
  return true;
}

/** `<server>.<old>.<apex>` → `<server>.<new>.<apex>`, or null when it isn't one of the old name's servers. Mirrors
 *  `renamedServerDomain` (packages/protocol/src/accountRename.ts; vectors `test-vectors/name-change/` renamedDomains). */
export function renamedServerName(serverDomain, oldName, newName, apex = dataApex()) {
  const d = String(serverDomain ?? "").toLowerCase();
  const o = String(oldName ?? "").toLowerCase();
  const n = String(newName ?? "").toLowerCase();
  const tail = `.${o}.${String(apex).toLowerCase()}`;
  if (!d.endsWith(tail) || !n || n === o || !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(n)) return null;
  const server = d.slice(0, -tail.length);
  if (!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(server)) return null;
  return `${server}.${n}.${String(apex).toLowerCase()}`;
}
