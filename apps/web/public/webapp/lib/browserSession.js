// This browser profile's own credential as the webapp's session (Q01 P14; pq-suites.md §27, §28, §29; owner
// decision D1). An admin approved the credential's exact public keys and permissions (on the recovery surface, or on
// an admin phone over QR pipe v3); the webapp then signs every order as `flagship/command/v1` with it and never
// holds the account key (UMK), a recovery PRF output or a disk key.
//
// At rest (IndexedDB, app origin): the credential's seeds under a non-extractable AES-GCM key (lib/credential.js),
// the authorization chain from genesis, public, and the newest verified head receipt (§26.7, lib/receiptStore.js; R2:
// no checkpoint). A PIN lock adds one more layer:
// the seed ciphertext is encrypted again under a random lock key that only the PIN (with the device pepper,
// lib/pinLock.js) opens, so a locked browser cannot sign until the PIN is typed. Custody label: "software" (§27.3).
//
// Accepted (D1): script running on the app origin can use what this credential was granted.

import { loadBrowserCredential, openBrowserCredential, recordHash, saveBrowserCredential, signCredential, wipeSecrets } from "./credential.js";
import { credentialIn, isSelfRemoval, TAG_AUTH_STATE, verifyHop } from "./authState.js";
import { canonicalJsonBytes } from "./voiciCore.js";
import { commandNeedsReceipt, commandNonce, commandOpId, COMMAND_OP_RULES, permissionMatches, requiredPermissions, signCommand } from "./command.js";
import { interimReceiptFor, isFresh, receiptKeys, receiptRecord } from "./receiptStore.js";
import { openStoredEnrolSecrets } from "./enrolmentV3.js";
import { heldSubRoots, SUB_ROOT_PERMISSION } from "./subRoots.js";
import { controlApex } from "./apex.js";
import { clearPin, hasPin, setPin, unlockWithPin } from "./pinLock.js";
import { userError } from "./humanError.js";
import { tr } from "./i18n.js";

const CHAIN_V = 3;
const READ_TOKEN_MARGIN_MS = 60_000;

export const credentialRecordKey = (accountId) => `credential:${accountId}`;
export const chainRecordKey = (accountId) => `authChain:${accountId}`;

function coded(code, extra = {}) {
  return Object.assign(new Error(code), { code, ...extra });
}

async function kvOf(kv) {
  if (kv) return kv;
  const { kvGet, kvPut, kvDel } = await import("../keystore.js");
  return { get: kvGet, put: kvPut, del: kvDel };
}

/** The sentence for an order this credential was not granted (§28.4). */
export function needsApprovalText() {
  return tr("Needs approval on an admin device. Open your recovery window or an admin phone to allow it.");
}

/** Thrown before anything is signed when the credential lacks the op's permission. */
export function needsApprovalError(op, needed) {
  return userError(needsApprovalText(), { code: "needs-admin-device", op, needed });
}

/** The sentence for an F action (§29.5) while this browser holds no fresh head receipt (§26.7). */
export function waitingForStateText() {
  return tr("Waiting for the latest account state. Check your connection; this retries on its own.");
}

/** Thrown before an F op is signed when no fresh receipt covers the session's head, even after one refresh. */
export function waitingForStateError(op) {
  return userError(waitingForStateText(), { code: "auth-state-stale", op });
}

/**
 * What the session may do with `op` now (§28.4, §29.5): "ok"; "needs-approval" when its credential lacks the
 * permission (the screen shows `needsApprovalText`, or hides the action); "needs-fresh" when the op is F and no fresh
 * receipt covers the head (the screen shows `waitingForStateText`; signing refreshes once first).
 */
export function actionState(session, op, serverId = "*", payload = {}, now = Date.now) {
  if (!maySign(session, op, serverId, payload)) return "needs-approval";
  if (commandNeedsReceipt(op, payload) && !isFresh(session, now())) return "needs-fresh";
  return "ok";
}

/** Verifies hops from genesis (or on top of `prev`); returns the accepted state or throws the §28.3 code. */
export function verifyChain(hops, now, prev = null) {
  let state = prev;
  for (const hop of hops) {
    const r = verifyHop(state, hop, undefined, now);
    if (!r.ok) throw coded(r.code);
    state = r.state;
  }
  if (!state) throw coded("bad-encoding");
  return state;
}

/** The entry this credential has in `state`, with its record still the one we hold, or null (revoked/expired). */
function ownEntry(state, credId, record, now) {
  const e = credentialIn(state.body, credId, now);
  return e && e.recordHash === recordHash(record) ? e : null;
}

/**
 * Keeps what the recovery surface or an admin phone returned (lib/recoverySurface.js enrolThroughSurface, or the v3
 * join): the stored credential, and the public chain. The delivered secrets stay sealed to this credential's kemBackup
 * in their §31.5 stored form (`enrolSecrets`: the seals with the approver's delivery signature, re-verified by
 * openStoredEnrolSecrets before P15 opens them). Chain record v3 (v2 kept bare seals).
 */
export async function saveEnrolment(enrolled, kv) {
  const k = await kvOf(kv);
  const m = enrolled.result;
  await saveBrowserCredential(credentialRecordKey(enrolled.accountId), enrolled.stored, k);
  await k.put(chainRecordKey(enrolled.accountId), {
    v: CHAIN_V,
    genesisHash: m.genesisHash,
    hops: m.hops,
    receipt: enrolled.receipt ?? null,
    ...(enrolled.enrolSecrets ? { enrolSecrets: enrolled.enrolSecrets } : {}),
  });
}

/**
 * §31.5 (P15): the secrets an admin delivered to this credential, re-verified against its own chain (the state that
 * added it and the approver's record in the state before) and opened with its kemBackup seed.
 */
export async function openSessionEnrolSecrets(session, { kv, now = Date.now } = {}) {
  if (!session?.credential) throw coded("no-credential");
  const chain = await (await kvOf(kv)).get(chainRecordKey(session.accountId));
  const stored = chain?.enrolSecrets;
  if (!stored) return {};
  let prev = null;
  let at = null;
  for (const hop of chain.hops) {
    const r = verifyHop(prev, hop, undefined, now());
    if (!r.ok) throw coded(r.code);
    if (r.state.body.version === stored.version) {
      at = r.state;
      break;
    }
    prev = r.state;
  }
  const e = prev?.body.credentials.find((c) => c.id === stored.approver);
  const rec = e ? prev.records.get(e.recordHash) : null;
  if (!at || !rec) throw coded("enrol-mismatch");
  const seeds = await openBrowserCredential(session.credential);
  try {
    return openStoredEnrolSecrets(stored, {
      accountId: session.accountId, credId: session.credId, version: stored.version, stateHash: at.stateHash, umkEpoch: at.body.umkEpoch,
      approver: { credId: stored.approver, edPub: rec.edPub, mldsaPub: rec.mldsaPub },
    }, seeds.kemBackupSeed);
  } finally {
    wipeSecrets(seeds);
  }
}

/** The sub-roots and wallet key this session holds (P15), opened once and kept in memory until the session locks. */
export async function sessionSubRoots(session, opts = {}) {
  if (session?.subRoots) return session.subRoots;
  const held = heldSubRoots(await openSessionEnrolSecrets(session, opts));
  if (session) session.subRoots = held;
  return held;
}

/**
 * One sub-root (`visitor-root`, `directory-key`, `household-key`, `thread-seed-root`, `vault-root`) or `wallet`, or
 * the needs-approval sentence when this credential was not granted its `use:*` permission (§34.5).
 */
export async function sessionSubRoot(session, name, opts = {}) {
  if (!session?.credential) throw coded("no-credential");
  const v = (await sessionSubRoots(session, opts))[name];
  if (!v) throw needsApprovalError(`use:${name}`, [SUB_ROOT_PERMISSION[name]]);
  return v;
}

/** True when this browser keeps a credential for `accountId`. */
export async function hasCredential(accountId, kv) {
  if (!accountId) return false;
  return !!(await (await kvOf(kv)).get(credentialRecordKey(accountId)));
}

/** True when the stored credential is behind a PIN (opening it needs `unlockCredentialWithPin`). */
export async function credentialIsLocked(accountId, kv) {
  const rec = await (await kvOf(kv)).get(credentialRecordKey(accountId));
  return !!rec?.lock;
}

/**
 * Opens the session for `accountId`: the stored credential (already unlocked: `stored`, else from IndexedDB), the
 * chain verified from genesis, and this credential's entry in its head. Throws `locked` when a PIN guards it,
 * `no-credential` when none is kept, `credential-revoked` when the head no longer names it.
 */
export async function openCredentialSession({ accountId, username, stored = null, kv, now = Date.now } = {}) {
  const k = await kvOf(kv);
  const cred = stored ?? (await loadBrowserCredential(credentialRecordKey(accountId), k));
  if (!cred) throw coded("no-credential");
  if (cred.lock) throw coded("locked");
  const chain = await k.get(chainRecordKey(accountId));
  if (!chain || chain.v !== CHAIN_V) throw coded("unsupported-version", { got: String(chain?.v) });
  const state = verifyChain(chain.hops, now());
  if (state.body.accountId !== accountId) throw coded("enrol-mismatch");
  const entry = ownEntry(state, cred.credId, cred.record, now());
  if (!entry) throw coded("credential-revoked");
  const opened = { username, accountId, credId: cred.credId, credential: cred, authState: state, permissions: [...entry.permissions], receipt: chain.receipt ?? null };
  // P15: the delivered sub-roots are opened once here, so every derivation reads them synchronously for the session.
  try {
    opened.subRoots = await sessionSubRoots(opened, { kv: k, now });
  } catch {
    opened.subRoots = {};
  }
  return opened;
}

/** Does the session's credential hold `permission` (exact, or `name:*` for a server-scoped one)? */
export function holds(session, permission) {
  return !!session?.credential && permissionMatches(session.permissions ?? [], permission);
}

/** May the session sign `op` for `serverId` with `payload`? (The box and .com decide; this only avoids a prompt.) */
export function maySign(session, op, serverId = "*", payload = {}) {
  if (!session?.credential) return false;
  const need = requiredPermissions(op, serverId, payload);
  return need === null || need.some((n) => permissionMatches(session.permissions ?? [], n));
}

/**
 * Signs `op` as `flagship/command/v1` with the session's credential, on its head. Refuses with `needs-admin-device`
 * before opening any key when the credential lacks the op's permission. Every op carries an `opId` (§29.4): pass the
 * intent's own in `payload.opId` to retry it (the same payload, re-signed), else a new intent gets one now.
 */
export async function signSessionCommand(session, { op, serverId = "*", payload = {}, now = Date.now, windowMs, fetchImpl = globalThis.fetch, apex, kv } = {}) {
  if (!session?.credential) throw coded("no-credential");
  const rule = COMMAND_OP_RULES[op];
  if (!rule) throw coded("unsupported-version", { got: `op=${op}` });
  const need = requiredPermissions(op, serverId, payload);
  if (need !== null && !need.some((n) => permissionMatches(session.permissions ?? [], n))) throw needsApprovalError(op, need);
  if (commandNeedsReceipt(op, payload) && !isFresh(session, now())) {
    try {
      Object.assign(session, await refreshAuthState(session, { fetchImpl, apex, now, kv }));
    } catch (e) {
      if (e?.code === "credential-revoked") throw e;
    }
    if (!isFresh(session, now())) throw waitingForStateError(op);
  }
  const issuedAt = now();
  const cmd = {
    v: 1,
    op,
    accountId: session.accountId,
    serverId,
    signer: session.credId,
    authVersion: session.authState.body.version,
    stateHash: session.authState.stateHash,
    payload: typeof payload.opId === "string" ? payload : { ...payload, opId: commandOpId(issuedAt) },
    nonce: commandNonce(),
    issuedAt,
    expiresAt: issuedAt + Math.min(windowMs ?? rule[2], rule[2]),
  };
  const secrets = await openBrowserCredential(session.credential);
  try {
    return await signCommand(cmd, secrets.edSeed, secrets.mldsaSeed);
  } finally {
    wipeSecrets(secrets);
  }
}

const tokenCache = new Map();

/** A read token for the session's account (`com.read-token`, 30 days), minted by accountId so a rename keeps it. */
export async function sessionReadToken(session, { fetchImpl = fetch, apex = controlApex(), now = Date.now, force = false } = {}) {
  const cached = tokenCache.get(session.credId);
  if (!force && cached && cached.expiresAt - READ_TOKEN_MARGIN_MS > now()) return cached.token;
  const command = await signSessionCommand(session, { op: "com.read-token", payload: { scope: "account" }, now });
  const r = await fetchImpl(`${apex}/api/accounts/${encodeURIComponent(session.accountId)}/read-token`, {
    method: "POST",
    cache: "no-store",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ command }),
  });
  const body = await r.json().catch(() => ({}));
  if (!r.ok || typeof body.token !== "string") throw coded(typeof body.code === "string" ? body.code : "read-token-refused", { status: r.status });
  tokenCache.set(session.credId, { token: body.token, expiresAt: Number(body.expiresAt) || now(), username: typeof body.username === "string" ? body.username : null });
  return body.token;
}

/** The account's current name as `.com` answers it with a read token (a browser that joined knows only the accountId). */
export async function sessionAccountName(session, opts = {}) {
  await sessionReadToken(session, opts);
  return tokenCache.get(session.credId)?.username ?? null;
}

export function forgetReadTokens() {
  tokenCache.clear();
}

/**
 * Fetches the hops after the session's head, verifies each on top of it (a lower or different chain is refused:
 * `.com` can withhold, never rewrite), keeps them, and returns the new session fields (`credential-revoked` when the
 * new head drops this credential).
 */
export async function refreshAuthState(session, { fetchImpl = globalThis.fetch, apex = controlApex(), now = Date.now, kv } = {}) {
  const k = await kvOf(kv);
  const token = await sessionReadToken(session, { fetchImpl, apex, now });
  const r = await fetchImpl(`${apex}/api/accounts/${encodeURIComponent(session.accountId)}/auth-state?after=${session.authState.body.version}`, {
    cache: "no-store",
    headers: { authorization: `Bearer ${token}` },
  });
  const body = await r.json().catch(() => ({}));
  if (!r.ok) throw coded(typeof body.code === "string" ? body.code : "auth-state-unknown", { status: r.status });
  if (body.head?.version < session.authState.body.version) throw coded("auth-state-rollback");
  const hops = Array.isArray(body.hops) ? body.hops : [];
  const state = hops.length ? verifyChain(hops, now(), session.authState) : session.authState;
  if (state.body.version === session.authState.body.version && body.head?.stateHash && body.head.stateHash !== state.stateHash) throw coded("auth-state-fork");
  const entry = ownEntry(state, session.credId, session.credential.record, now());
  if (!entry) throw coded("credential-revoked");
  // The receipt for the head (§26.7): `.com`'s signed one under the certified keys, else the interim while no key is
  // certified yet (receiptStore.js).
  const keys = await receiptKeys({ fetchImpl, apex, now });
  const receipt = receiptRecord(body.receipt ?? null, state, now(), keys) ?? interimReceiptFor(body.head, state, now(), keys);
  const chain = await k.get(chainRecordKey(session.accountId));
  await k.put(chainRecordKey(session.accountId), { ...chain, hops: [...chain.hops, ...hops], receipt: receipt ?? chain.receipt ?? null });
  return { authState: state, permissions: [...entry.permissions], receipt: receipt ?? session.receipt ?? null };
}

/**
 * "Remove this browser" (§28.3 self-removal, P28 follow-up): this browser signs the `change` that removes its own
 * credential, on a fresh head, and publishes it (compare-and-set, two tries). Needs no recovery window: any credential
 * may leave by itself; the last admin cannot (`no-admin-left`). The caller then forgets the credential.
 */
export async function removeOwnCredential(session, { fetchImpl = globalThis.fetch, apex = controlApex(), now = Date.now, kv } = {}) {
  if (!session?.credential) throw coded("no-credential");
  for (let attempt = 1; attempt <= 2; attempt++) {
    Object.assign(session, await refreshAuthState(session, { fetchImpl, apex, now, kv }));
    const prev = session.authState;
    const body = {
      ...structuredClone(prev.body),
      version: prev.body.version + 1,
      prevHash: prev.stateHash,
      transition: "change",
      issuedAt: Math.max(now(), prev.body.issuedAt + 1),
      credentials: prev.body.credentials.filter((c) => c.id !== session.credId).map((c) => ({ ...c })),
    };
    if (!isSelfRemoval(prev.body, body, session.credId)) throw coded("bad-encoding");
    const secrets = await openBrowserCredential(session.credential);
    let sig;
    try {
      sig = await signCredential(secrets, TAG_AUTH_STATE, canonicalJsonBytes(body));
    } finally {
      wipeSecrets(secrets);
    }
    const hop = { body, sigs: [{ role: "credential", cred: sig.cred, ed: sig.ed, mldsa: sig.mldsa }], records: [] };
    const v = verifyHop(prev, hop, prev.records, now());
    if (!v.ok) throw coded(v.code);
    const r = await fetchImpl(`${apex}/api/accounts/${encodeURIComponent(session.accountId)}/auth-state`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ hops: [hop] }),
    });
    const out = await r.json().catch(() => ({}));
    if (r.ok) return { version: body.version };
    if (out.code !== "auth-state-conflict" || attempt === 2) throw coded(typeof out.code === "string" ? out.code : "auth-state-unknown", { status: r.status });
  }
  throw coded("auth-state-conflict");
}

/**
 * "Remove this device": the best-effort self-removal sent before the keys are wiped. Resolves false when `.com` could
 * not be reached (the wipe still happens and the person is told this browser is still listed); a refusal throws.
 */
export async function removeSelfIfReachable(session, { remove = removeOwnCredential } = {}) {
  try {
    await remove(session);
    return true;
  } catch (e) {
    if (e?.status && e.status < 500) throw e;
    if (e?.status || e instanceof TypeError) return false;
    throw e;
  }
}

/** What the person reads after a wipe that could not tell the account. */
export const stillListedNotice = () => ({
  title: tr("This browser is still on your account"),
  message: tr("Its keys are erased, but Flagship couldn't be reached to remove it. Remove it from an admin device: Settings, Trusted devices."),
});

// ── the PIN lock wraps the credential (never a UMK) ──────────────────────────

async function aesKey(raw) {
  return crypto.subtle.importKey("raw", raw, "AES-GCM", false, ["encrypt", "decrypt"]);
}

/**
 * Puts the stored credential behind `pin`: a fresh 32-byte lock key encrypts its seed ciphertext once more (AAD =
 * credId), and the PIN wraps that lock key (lib/pinLock.js: Argon2id + the non-extractable device pepper).
 */
export async function lockCredentialWithPin(accountId, pin, { kv, pinDeps } = {}) {
  const k = await kvOf(kv);
  const stored = await loadBrowserCredential(credentialRecordKey(accountId), k);
  if (!stored) throw coded("no-credential");
  const inner = stored.lock ? null : stored;
  if (!inner) throw coded("locked");
  const lockKey = crypto.getRandomValues(new Uint8Array(32));
  try {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: hexBytes(stored.credId) }, await aesKey(lockKey), stored.ct));
    await setPin(pin, lockKey, pinDeps);
    await k.put(credentialRecordKey(accountId), { ...stored, ct, lock: { v: 1, iv } });
  } finally {
    lockKey.fill(0);
  }
}

/**
 * Opens a PIN-locked credential for this session (the unlocked form stays in memory only). A wrong PIN throws
 * `{ remaining }`; the last wrong try erases the lock key, so the credential is gone: `{ lockedOut: true }`, and this
 * browser must be enrolled again.
 */
export async function unlockCredentialWithPin(accountId, pin, { kv, pinDeps } = {}) {
  const k = await kvOf(kv);
  const stored = await k.get(credentialRecordKey(accountId));
  if (!stored?.lock) return stored;
  let lockKey;
  try {
    lockKey = await unlockWithPin(pin, pinDeps);
  } catch (e) {
    if (e?.lockedOut) await forgetCredential(accountId, { kv: k });
    throw e;
  }
  try {
    const ct = new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: stored.lock.iv, additionalData: hexBytes(stored.credId) }, await aesKey(lockKey), stored.ct));
    const { lock: _lock, ...rest } = stored;
    return { ...rest, ct };
  } finally {
    lockKey.fill(0);
  }
}

/** Takes the PIN layer off (the PIN must open it first) and removes the PIN. */
export async function removeCredentialPin(accountId, pin, { kv, pinDeps } = {}) {
  const k = await kvOf(kv);
  const open = await unlockCredentialWithPin(accountId, pin, { kv: k, pinDeps });
  await k.put(credentialRecordKey(accountId), open);
  await clearPin(pinDeps);
  return open;
}

/** Erases this browser's credential and chain for `accountId` (sign out, PIN lockout). */
export async function forgetCredential(accountId, { kv } = {}) {
  const k = await kvOf(kv);
  await k.del(credentialRecordKey(accountId));
  await k.del(chainRecordKey(accountId));
  forgetReadTokens();
  try {
    await clearPin();
  } catch {
    /* no PIN */
  }
}

export { hasPin };

function hexBytes(h) {
  const out = new Uint8Array(h.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(h.slice(i * 2, i * 2 + 2), 16);
  return out;
}
