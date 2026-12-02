// The account-key work a browser does on its own (docs/account-key-rotation.md): finish a change it started
// (the pending slot), take a change another admin device made (the receiver), and publish its receive key.
// Runs when the app comes to the foreground, when Home shows and when an `account-key-rotated` push asks;
// one run at a time.

import {
  adoptRegisteredIrk,
  adminRootPubHex,
  clearPendingRotation,
  deriveAccountDeviceSeedFromSeed,
  installSuccessorUmk,
  loadPendingRotation,
  loadReceiveKeySeed,
  persistAccountDeviceSeed,
  persistAdminRootSeed,
  persistReceiveKeySeed,
  putPendingRotation,
  retiredUmksFor,
  signWithAdminRoot,
  signWithIrk,
} from "../keystore.js";
import { getSession, unlockSession } from "./state.js";
import { getActiveProfile } from "./profiles.js";
import { accountReadFetch, clearAccountReadTokens } from "./accountRead.js";
import { controlApex } from "./apex.js";
import { buildServerRekeys, flushServerRekeys, queueServerRekeys, repairSessionsAfterKeyChange, resealDiskKeys, resendDueRekeys } from "./serverRekeys.js";
import { fetchDecryptedDirectory, signedDirectoryFetch, updateSelfDisplayName } from "./accountDirectory.js";
import {
  ACCOUNT_KEY_COPY,
  ensureReceiveKey,
  fetchAccountKeys,
  fetchServerKeyStatuses,
  migrateDerivedDeviceKey,
  postRotation,
  receiveAccountKey,
  resumePendingRotation,
  upkeepAdminRootPin,
} from "./accountKeyChange.js";
import { rememberAdminGrant } from "./adminByGrant.js";
import { settleOwnDevice } from "./recoveredDevice.js";
import { rolloverProgress, runIdentityRollovers } from "./identityRollover.js";
import { isAdminRootKey } from "./keyCustody.js";
import { tr } from "./i18n.js";

const MIN_GAP_MS = 60_000;
const DONE_PREFIX = "flagship.accountKeyChange.";
const RECOVERY_OFF_PREFIX = "flagship.recoveryOffAfterKeyChange.";
const WAITING_PREFIX = "flagship.accountKeyWaiting.";

/** The real keystore and network behind lib/accountKeyChange.js. */
export function accountKeyDeps(overrides = {}) {
  return {
    deriveAccountDeviceSeed: deriveAccountDeviceSeedFromSeed,
    loadReceiveKeySeed,
    persistReceiveKeySeed,
    persistAccountDeviceSeed,
    persistAdminRootSeed: (umk, seed) => persistAdminRootSeed(umk, seed),
    installSuccessorUmk: (oldUmk, newUmk, toEpoch) => installSuccessorUmk(oldUmk, newUmk, toEpoch),
    putPendingRotation: (umk, p) => putPendingRotation(umk, p),
    loadPendingRotation: (umk) => loadPendingRotation(umk),
    clearPendingRotation: () => clearPendingRotation(),
    adoptRegisteredIrk,
    unlockSession,
    clearAccountReadTokens,
    signedDirectoryFetch: (path, init) => signedDirectoryFetch(path, init),
    fetchAccountKeys: (u) => fetchAccountKeys(u),
    postRotation: (u, body) => postRotation(u, body),
    markRotationDone,
    adminRootPubHex: (seed) => adminRootPubHex(seed),
    signWithIrk: (umk, bytes) => signWithIrk(umk, bytes),
    signWithAdminRoot: (seed, bytes) => signWithAdminRoot(seed, bytes),
    buildServerRekeys,
    afterRotation,
    ...overrides,
  };
}

async function accountPods(username) {
  const r = await accountReadFetch(`${controlApex()}/api/users/${encodeURIComponent(username)}/pods`, { cache: "no-store" });
  return r.ok ? ((await r.json())?.pods ?? []) : [];
}

/** This device pairs itself again with every server it had a session on (the change ended them all). */
async function repairOwnSessions(username, pods = null) {
  const { buildPairingOrder, depositPairingOrder } = await import("./bootApproval.js");
  const { getSessionTokenForPod } = await import("./api.js");
  return repairSessionsAfterKeyChange(
    { pods: pods ?? (await accountPods(username)) },
    { sessionTokenFor: getSessionTokenForPod, buildPairingOrder, depositPairingOrder },
  );
}

/**
 * After a change this browser made (docs/account-key-rotation.md "Servers"): hand `.com` each server's
 * re-keys, seal the disk keys again to the new account key, and pair this browser again. Best-effort:
 * the re-keys stay in the outbox and go on the next pass.
 */
export async function afterRotation({ username, oldUmk, newUmk, rotation, rekeys, pods }) {
  const list = pods ?? (await accountPods(username).catch(() => []));
  queueServerRekeys(username, rekeys ?? []);
  await flushServerRekeys(username).catch(() => null);
  const reseal = { oldIrkPubHex: rotation.oldIrkPubHex, newIrkPubHex: rotation.newIrkPubHex, newIrkScheme: rotation.newIrkScheme, toEpoch: rotation.toEpoch };
  const failed = await resealDiskKeys({ username, pods: list, oldUmk, newUmk, ...reseal }).catch(() => null);
  // Tried again on the next pass with the retired key this browser keeps.
  write(RESEAL_PREFIX, username, failed === null || failed.length ? reseal : null);
  await repairOwnSessions(username, list).catch(() => null);
  await moveOtherPeoplesPlaces(username, rotation.toEpoch).catch(() => null);
}

const RESEAL_PREFIX = "flagship.diskKeyReseal.";
const ROLLOVER_PREFIX = "flagship.identityRolloverEpoch.";

/**
 * Move this browser's place on other people's servers and apps to the new account key (docs/account-key-rotation.md
 * "Other owners' servers"): every share in "Shared with me" and every app it joined. Runs after a change this
 * browser made or took, then on each pass until each one moved.
 */
export async function moveOtherPeoplesPlaces(username, toEpoch = read(ROLLOVER_PREFIX, username)?.toEpoch) {
  const session = getSession();
  const profile = getActiveProfile();
  if (!(session?.umk instanceof Uint8Array) || !profile?.deviceId || typeof toEpoch !== "number") return null;
  const retired = retiredUmksFor(session.umk);
  if (!retired.length) return null;
  write(ROLLOVER_PREFIX, username, { toEpoch });
  const res = await runIdentityRollovers({ username: String(username).toLowerCase(), deviceId: profile.deviceId, umk: session.umk, retiredUmks: retired, toEpoch });
  if (res.total > 0 && res.moved >= res.total) write(ROLLOVER_PREFIX, username, null);
  return res;
}

/** The progress card's count of places moved on other people's servers, while some still wait. */
export function otherPlacesProgress(username) {
  const t = read(ROLLOVER_PREFIX, username)?.toEpoch;
  return typeof t === "number" ? rolloverProgress(username, t) : null;
}

/** A disk-key reseal that did not finish, done with the retired account key for that change. */
async function retryDiskReseal(username, umk) {
  const r = read(RESEAL_PREFIX, username);
  if (!r) return;
  for (const oldUmk of retiredUmksFor(umk)) {
    const failed = await resealDiskKeys({ username, pods: await accountPods(username), oldUmk, newUmk: umk, ...r }).catch(() => null);
    if (failed && failed.length === 0) {
      write(RESEAL_PREFIX, username, null);
      return;
    }
  }
}

/**
 * The re-keys a server still reports due, rebuilt and sent again (docs/account-key-rotation.md "Servers"): a
 * browser that closed after `.com` took the change, before its outbox held them, lost them. While a change this
 * browser made is finishing, on an admin browser only (each re-key needs the bare admin root). Resolves the
 * servers it sent to.
 */
export async function resendLostRekeys(username, deps = {}) {
  const u = String(username ?? "").toLowerCase();
  const session = getSession();
  if (!u || !rotationInProgress(u) || !(session?.umk instanceof Uint8Array) || !isAdminRootKey(session.adminRootSeed)) return [];
  const account = await (deps.fetchAccountKeys ?? fetchAccountKeys)(u);
  const pods = await (deps.accountPods ?? accountPods)(u);
  const screensFetchForPod = deps.screensFetchForPod ?? (await import("./api.js")).screensFetchForPod;
  const statuses = await fetchServerKeyStatuses(pods, { screensFetchForPod });
  return resendDueRekeys({
    username: u, statuses, pods, keyEpoch: account.keyEpoch, umk: session.umk, retiredUmks: retiredUmksFor(session.umk),
    adminRootSeed: session.adminRootSeed, irkPubHex: account.irkPub,
  }, deps.rekeyDeps ?? {});
}

function key(prefix, accountId) {
  return prefix + String(accountId ?? "").toLowerCase();
}

function read(prefix, accountId) {
  try {
    const raw = globalThis.localStorage?.getItem(key(prefix, accountId));
    return raw ? JSON.parse(raw) : null;
  } catch {
    return null;
  }
}

function write(prefix, accountId, value) {
  try {
    if (value === null) globalThis.localStorage?.removeItem(key(prefix, accountId));
    else globalThis.localStorage?.setItem(key(prefix, accountId), JSON.stringify(value));
  } catch { /* best-effort */ }
}

/** After a change this browser made: what the progress card follows, and whether recovery must be set up again. */
export function markRotationDone({ keyEpoch, kept, recoveryWasOn }, accountId = getActiveProfile()?.accountId) {
  write(DONE_PREFIX, accountId, { keyEpoch, kept, at: Date.now() });
  if (recoveryWasOn) write(RECOVERY_OFF_PREFIX, accountId, { at: Date.now() });
}

export function rotationInProgress(accountId = getActiveProfile()?.accountId) {
  return read(DONE_PREFIX, accountId);
}

export function clearRotationProgress(accountId = getActiveProfile()?.accountId) {
  write(DONE_PREFIX, accountId, null);
}

export function recoveryOffAfterKeyChange(accountId = getActiveProfile()?.accountId) {
  return read(RECOVERY_OFF_PREFIX, accountId) !== null;
}

/** Cloud recovery was set up again under the new key: the warning goes. */
export function clearRecoveryOffWarning(accountId = getActiveProfile()?.accountId) {
  write(RECOVERY_OFF_PREFIX, accountId, null);
}

/** A push said a change waits (the tab may be locked): the unlock screen shows the banner. */
export function noteKeyChangeWaiting(accountId = getActiveProfile()?.accountId) {
  write(WAITING_PREFIX, accountId, { at: Date.now() });
}

export function keyChangeWaiting(accountId = getActiveProfile()?.accountId) {
  return read(WAITING_PREFIX, accountId) !== null;
}

const MIGRATE_PREFIX = "flagship.deviceKeyMove.";
const MIGRATE_RETRY_MS = 86_400_000;

/** Move an admin browser off a derived device key, at most one attempt a day; keeps its own name. */
export async function migrateOnce({ session, profile }, deps) {
  if (!isAdminRootKey(session?.adminRootSeed)) return "not-admin";
  const last = read(MIGRATE_PREFIX, profile.accountId);
  if (last?.done || (last?.at && Date.now() - last.at < MIGRATE_RETRY_MS)) return "skipped";
  const directory = await (deps.fetchDirectory ?? fetchDecryptedDirectory)();
  const me = directory?.devices?.find((d) => d.deviceId === profile.deviceId);
  const res = await migrateDerivedDeviceKey({ session, profile, grant: me?.grant ?? null }, deps);
  write(MIGRATE_PREFIX, profile.accountId, { at: Date.now(), done: res === "random" || res === "migrated" });
  if (res === "migrated" && me?.selfDisplayName) {
    const current = directory.selfProfiles.find((p) => p.deviceId === profile.deviceId) ?? null;
    await updateSelfDisplayName(me.selfDisplayName, current).catch(() => {});
  }
  return res;
}

const listeners = new Set();
/** `fn({ state, message })` on each step the banner shows: "checking", "updated", "failed". */
export function onAccountKeyState(fn) {
  listeners.add(fn);
  return () => listeners.delete(fn);
}
function emit(state, message) {
  for (const fn of listeners) {
    try { fn({ state, message }); } catch { /* a listener never stops the run */ }
  }
}

let running = null;
let lastRun = 0;

/**
 * One pass. `force` skips the one-a-minute limit (a push, a Retry). Resolves the receiver's state, or
 * "locked" / "skipped". Never throws: a failure is shown on the banner and tried again next time.
 */
export function runAccountKeyUpkeep({ force = false, deps: overrides = {} } = {}) {
  if (running) return running;
  if (!force && Date.now() - lastRun < MIN_GAP_MS) return Promise.resolve("skipped");
  lastRun = Date.now();
  running = (async () => {
    const session = getSession();
    let profile = getActiveProfile();
    if (!(session?.umk instanceof Uint8Array) || !profile?.accountId || profile.demoServer) return "locked";
    const deps = accountKeyDeps(overrides);
    let state = "current";
    try {
      // Which device of the account this browser is, before anything signs as it (lib/recoveredDevice.js).
      await (deps.settleDevice ?? settleOwnDevice)({ session, profile }).catch(() => null);
      profile = getActiveProfile();
      await resumePendingRotation({ session, profile }, deps);
      // Re-keys `.com` has not taken yet (a network failure after a change this browser made).
      await flushServerRekeys(String(profile.accountId).toLowerCase()).catch(() => null);
      await retryDiskReseal(String(profile.accountId).toLowerCase(), getSession().umk).catch(() => null);
      await resendLostRekeys(profile.accountId).catch(() => []);
      // Places on other people's servers and apps that have not moved yet (a server that was off).
      if (read(ROLLOVER_PREFIX, profile.accountId)) await moveOtherPeoplesPlaces(profile.accountId).catch(() => null);
      const own = isAdminRootKey(session.adminRootSeed) ? await adminRootPubHex(session.adminRootSeed) : null;
      const before = keyChangeWaiting(profile.accountId);
      const res = await receiveAccountKey({ session: getSession(), profile }, { ...deps, ownAdminRootPubHex: own });
      state = res.state;
      if (res.state === "updated") {
        // `.com` dropped every device's own profile at the change: this device publishes its own again.
        await updateSelfDisplayName(tr("This browser"), null).catch(() => {});
        // Every server ended its sessions at the change: pair this browser again under the new key.
        await repairOwnSessions(String(profile.accountId).toLowerCase()).catch(() => null);
        // Its shares and the apps it joined on other people's servers move to the new keys too.
        if (typeof res.toEpoch === "number") await moveOtherPeoplesPlaces(profile.accountId, res.toEpoch).catch(() => null);
        write(WAITING_PREFIX, profile.accountId, null);
        emit("updated", ACCOUNT_KEY_COPY.bannerDone);
      } else if (res.state === "current" && before) {
        write(WAITING_PREFIX, profile.accountId, null);
      }
      if (res.state === "current" || res.state === "updated") {
        // A device key derived from the account key is replaced once, on an admin browser (the admin root signs the
        // move: one passkey prompt). A closed prompt is asked again a day later, not on every foreground.
        await migrateOnce({ session: getSession(), profile }, deps).catch(() => "failed");
        await ensureReceiveKey({ session: getSession(), profile }, deps).catch(() => "failed");
        // A browser that joined before browsers pinned the admin root pins it now, and an admin browser publishes
        // the account key's statement of it; then an admin by grant learns (or loses) its standing.
        await upkeepAdminRootPin({ session: getSession(), profile }, deps).catch(() => "failed");
        if (!isAdminRootKey(getSession()?.adminRootSeed)) {
          await (deps.fetchDirectory ?? fetchDecryptedDirectory)()
            .then((directory) => rememberAdminGrant({ session: getSession(), profile, directory }))
            .catch(() => false);
        }
      }
    } catch (e) {
      console.error("account key upkeep failed", e);
      state = "failed";
      emit("failed", ACCOUNT_KEY_COPY.receiveFailed);
    }
    return state;
  })().finally(() => {
    running = null;
  });
  return running;
}

/** Wire the triggers. Idempotent. */
export function initAccountKeyUpkeep() {
  if (typeof document === "undefined" || initAccountKeyUpkeep._done) return;
  initAccountKeyUpkeep._done = true;
  document.addEventListener("flagship:view-shown", (ev) => {
    if (ev.detail?.id === "view-home") void runAccountKeyUpkeep();
  });
  document.addEventListener("visibilitychange", () => {
    if (document.visibilityState === "visible") void runAccountKeyUpkeep();
  });
  void keepPushText();
}

/** Leave the push sentence in this page's language where the service worker reads it (service-worker.js pushText). */
export async function keepPushText() {
  try {
    if (typeof caches === "undefined") return;
    const cache = await caches.open("flagship-push-text-v1");
    const text = { headers: { "content-type": "text/plain; charset=utf-8" } };
    await cache.put("/__flagship/push-text/account-key-rotated", new Response(ACCOUNT_KEY_COPY.pushBody, text));
    await cache.put("/__flagship/push-text/device-signed-in", new Response(tr("A new device was added to your account with your key file or recovery."), text));
  } catch { /* English then */ }
}

/** The account-key-rotated push reached an open tab. */
export function onAccountKeyRotatedPush() {
  noteKeyChangeWaiting();
  void runAccountKeyUpkeep({ force: true });
}

/** Test seam. */
export function _resetAccountKeyUpkeepForTests() {
  running = null;
  lastRun = 0;
  listeners.clear();
}
