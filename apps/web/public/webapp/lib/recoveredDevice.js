// Which device of the account this browser is, after a cloud recovery or any unlock whose device id `.com` never
// confirmed (docs/multi-device.md "A recovered device"; the phones' RecoveredDeviceAdoption). The account's live
// devices come from `GET /api/users/:u/device-grants` under a read token the account key mints. In order:
//  1. the current id is a live device whose key this browser holds: keep it;
//  2. a live device whose key this browser holds (stored here), or derives for an id it has evidence for (the id
//     a takeover replaced): adopt that id;
//  3. otherwise register the current id once, as a member device the admin root can promote later.
// The settled id is saved and marked confirmed, so a later unlock never registers yet another device. A derived key
// alone never adopts another id: a member device still on its derived key would match too. If the device book
// can't be read, nothing is registered until the next try.

import { ed25519 } from "../vendor/noble-post-quantum/pq-seal.js";
import { accountDeviceSeedIsStored, bytesToHex, deriveAccountDeviceSeedFromSeed } from "../keystore.js";
import { accountReadFetch } from "./accountRead.js";
import { registerSelfDevice } from "./accountKeyChange.js";
import { controlApex } from "./apex.js";
import { addProfile } from "./profiles.js";

const CONFIRMED_PREFIX = "flagship.deviceConfirmed.";
const FORMER_PREFIX = "flagship.formerDeviceId.";
const DEVICE_ID = /^[0-9a-f]{32}$/;
const PUB = /^[0-9a-f]{64}$/;

function read(prefix, account) {
  try { return globalThis.localStorage?.getItem(prefix + String(account).toLowerCase()) ?? null; } catch { return null; }
}
function write(prefix, account, value) {
  try { globalThis.localStorage?.setItem(prefix + String(account).toLowerCase(), value); } catch { /* best effort */ }
}

/** The id this browser confirmed for `account`, or null. */
export function confirmedDeviceId(account) {
  return read(CONFIRMED_PREFIX, account);
}

/** A takeover gives this browser a new id: the one it held before stays evidence for step 2. */
export function rememberFormerDeviceId(account, deviceId) {
  if (DEVICE_ID.test(String(deviceId ?? ""))) write(FORMER_PREFIX, account, deviceId);
}

/** The live (unrevoked, unexpired) devices in a `/device-grants` body, one per device, sorted by id. */
export function liveDevices(body, account, now) {
  const user = String(account).toLowerCase();
  const list = Array.isArray(body) ? body : Array.isArray(body?.grants) ? body.grants : [];
  const byId = new Map();
  for (const raw of list) {
    const g = raw?.grant ?? raw;
    if (!g || String(g.username ?? "").toLowerCase() !== user) continue;
    const id = String(g.deviceId ?? "").toLowerCase();
    const pub = String(g.devicePubHex ?? g.devicePubKey ?? "").toLowerCase();
    if (!DEVICE_ID.test(id) || !PUB.test(pub)) continue;
    if (typeof g.expiresAt !== "number" || g.expiresAt <= now) continue;
    if (g.revokedAt !== undefined && g.revokedAt !== null) continue;
    if (!byId.has(id)) byId.set(id, pub);
  }
  return [...byId.entries()].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)).map(([deviceId, devicePubHex]) => ({ deviceId, devicePubHex }));
}

/**
 * Settle the device id. `deps`: confirmedId(), formerId(), grants() → body|null, storedKeyPub(id) → hex|null,
 * derivedKeyPub(id) → hex|null, register(id) → "registered"|"present"|other, adopt(id), confirm(id), now().
 * Resolves `{ state: "confirmed"|"kept"|"adopted"|"registered"|"unavailable", deviceId? }`.
 */
export async function settleDevice(account, currentId, deps) {
  const current = String(currentId ?? "").toLowerCase();
  if (!DEVICE_ID.test(current)) return { state: "unavailable" };
  if (String(deps.confirmedId() ?? "").toLowerCase() === current) return { state: "confirmed", deviceId: current };
  const body = await deps.grants();
  if (!body) return { state: "unavailable" };
  const live = liveDevices(body, account, (deps.now ?? Date.now)());
  const former = deps.formerId()?.toLowerCase() ?? null;
  const local = new Set([current, ...(former ? [former] : [])]);
  const ours = async (d) => {
    if ((await deps.storedKeyPub(d.deviceId)) === d.devicePubHex) return true;
    return local.has(d.deviceId) && (await deps.derivedKeyPub(d.deviceId)) === d.devicePubHex;
  };
  const settle = (id) => { if (id !== current) deps.adopt(id); deps.confirm(id); };
  const mine = live.find((d) => d.deviceId === current);
  if (mine && await ours(mine)) { settle(current); return { state: "kept", deviceId: current }; }
  for (const d of live) {
    if (d.deviceId !== current && await ours(d)) { settle(d.deviceId); return { state: "adopted", deviceId: d.deviceId }; }
  }
  const res = await deps.register(current);
  if (res === "registered" || res === "present") { settle(current); return { state: "registered", deviceId: current }; }
  return { state: "unavailable" };
}

const pubOf = (seed) => bytesToHex(ed25519.getPublicKey(seed));

/** The real keystore and network for {@link settleDevice}, for the unlocked `session` and active `profile`. */
export function settleOwnDevice({ session, profile }, overrides = {}) {
  const umk = session?.umk;
  const u = String(profile?.accountId ?? "").toLowerCase();
  if (!(umk instanceof Uint8Array) || !u || profile?.demoServer || !session?.irk?.privateKey) {
    return Promise.resolve({ state: "unavailable" });
  }
  return settleDevice(u, profile.deviceId, {
    confirmedId: () => confirmedDeviceId(u),
    formerId: () => read(FORMER_PREFIX, u),
    grants: async () => {
      const r = await accountReadFetch(`${controlApex()}/api/users/${encodeURIComponent(u)}/device-grants`, { cache: "no-store" }, { username: u });
      return r.ok ? r.json().catch(() => null) : null;
    },
    storedKeyPub: async (id) => ((await accountDeviceSeedIsStored(umk, u, id)) ? pubOf(await deriveAccountDeviceSeedFromSeed(umk, u, id)) : null),
    derivedKeyPub: async (id) => pubOf(await deriveAccountDeviceSeedFromSeed(umk, u, id)),
    register: (id) => registerSelfDevice({ session, profile: { ...profile, deviceId: id } }, {
      deriveAccountDeviceSeed: deriveAccountDeviceSeedFromSeed,
      signWithIrk: async (bytes) => new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, session.irk.privateKey, bytes)),
    }).catch(() => "failed"),
    adopt: (id) => addProfile({ ...profile, deviceId: id }, { setActive: false }),
    confirm: (id) => write(CONFIRMED_PREFIX, u, id),
    ...overrides,
  });
}
