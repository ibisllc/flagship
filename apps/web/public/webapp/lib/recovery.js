// Cloud-shard recovery using a WebAuthn passkey's PRF output.
//
// As of Tasks #73 + #74 the passkey itself lives on a dedicated
// sub-origin: https://recovery.flagshipserver.com/. The webapp opens
// that page in a popup, sends the UMK seed (for enrolment) or just
// triggers the recover flow, and receives the result back via
// postMessage. The webapp keeps the IRK + identity logic — the
// sub-origin only owns the WebAuthn passkey and the AES-GCM wrap.
//
// Flow (enrol):
//   setupCloudRecovery(username)
//     → window.open(recovery.flagshipserver.com/#enroll)
//     → postMessage HELLO + {umk, username}
//     → sub-origin: navigator.credentials.create() + PRF wrap
//     → sub-origin postMessages back {credentialIdHex, wrappedUmkB64}
//     → webapp signs the upload envelope with IRK and POSTs /api/recovery
//
// Flow (recover):
//   recoverFromCloud(username)
//     → window.open(recovery.flagshipserver.com/#recover)
//     → postMessage HELLO
//     → sub-origin: user types username + passphrase, fetches from .com,
//       does WebAuthn get() + PRF unwrap
//     → sub-origin postMessages back the UMK seed bytes
//     → webapp persists via passphrase wrap as today.
//
// Why this isolation: prior to the split, an XSS on any apex page
// (marketing or webapp) could call navigator.credentials.get() against
// rpId=flagshipserver.com and exfiltrate the wrapped UMK. Putting the
// passkey behind a dedicated rpId — which the browser enforces is
// reachable only from same-origin code — means an apex XSS literally
// cannot invoke the passkey.

import { exportAdminRootSeed } from "./keyCustody.js";
import {
  bytesToHex,
  hexToBytes,
  signWithIrk,
  deriveIrkFromSeed,
  verifyWithEd25519Pub,
  loadAdminRootSeed,
  persistAdminRootSeed,
  profileIdFromCloudName,
} from "../keystore.js";
import { getSession } from "./state.js";
import { forgetRecoveryRecordState, recordStates } from "./recoveryRecordCache.js";
import { adminKeyFor } from "./adminRoot.js";
import { buildRecoveryEnvelope, ciphertextMismatch, verifySignedRecord } from "./recoveryRecord.js";
import { controlApex, recoveryOrigin } from "./apex.js";
import { throwIfRateLimited } from "./rateLimited.js";
import { toast } from "./toast.js";

import { tr, currentLanguage } from "./i18n.js";
import { recoveryUpdateAsked, markRecoveryUpdateAsked } from "./recoveryUpdateFlag.js";
const APEX = controlApex();

/** SEC-REPAIR-001: `.com`'s refusal codes on the recovery fetch, as the apps say them. */
export const RECOVERY_PASSKEY_ERRORS = Object.freeze({
  "passkey-required": tr("This recovery needs your passkey. Try again and choose your Flagship passkey."),
  "passkey-challenge": tr("The passkey check expired. Try again."),
  "passkey-invalid": tr("That passkey isn't the one your account recovery uses."),
  "passkey-unavailable": tr("Passkey recovery isn't available right now. Try again later."),
});

/** The sub-origin flow; tests replace it (the popup needs a real recovery origin). */
let subOriginFlow = (mode, payload) => runSubOriginFlow(mode, payload);
export function setRecoveryFlowForTests(fn) {
  subOriginFlow = fn ?? ((mode, payload) => runSubOriginFlow(mode, payload));
}
const RECOVERY_ORIGIN = recoveryOrigin();

/** Time-budget for the popup round-trip; covers WebAuthn UV ceremony. */
const POPUP_TIMEOUT_MS = 180_000;

/**
 * Register a new passkey, wrap the user's UMK seed with its PRF
 * output, and upload to .com. Returns { credentialId, updated }.
 */
export async function setupCloudRecovery(username) {
  const session = getSession();
  if (!session.umk) throw new Error("unlock first");
  if (!username) throw new Error("username required");

  // Slice D (D-3): escrow the admin master root UNDER the recovery credential
  // too, so credential recovery can later re-establish it (the admin root is NOT
  // UMK-derived — a UMK backup alone can't reconstruct it). We hand the
  // sub-origin the admin-root seed alongside the UMK; it wraps each secret as
  // its OWN mobile-identical blob (UMK under `flagship/recovery-wrap/v1`, admin
  // root under `flagship/recovery-admin-root-wrap/v1`) and returns a SEPARATE
  // `wrappedAdminRootB64` we escrow in the `wrappedAdminRoot` column — so an
  // iOS/Android device can unwrap it verbatim. Best-effort: an account with no
  // admin root (legacy) escrows the UMK alone.
  let adminRootSeed = null;
  try {
    // A passkey-sealed root is opened for this one escrow (lib/keyCustody.js) and wiped after.
    adminRootSeed = session.adminRootSeed ? await exportAdminRootSeed(session.adminRootSeed) : await loadAdminRootSeed(session.umk);
  } catch {
    adminRootSeed = null;
  }

  // Drive the sub-origin popup. It will receive the UMK seed +
  // username (+ admin root, when present), prompt the user for a passphrase
  // (Task #74), and postMessage back the wrap result.
  let result;
  try {
    result = await subOriginFlow("enroll", {
      umk: session.umk,
      username,
      ...(adminRootSeed ? { adminRootSeed } : {}),
    });
  } finally {
    adminRootSeed?.fill(0);
  }
  if (result.type !== "flagship-recovery-enroll-result") {
    throw new Error(`enroll: ${result.reason ?? tr("no result")}`);
  }
  const { credentialIdHex, wrappedUmkB64, wrappedAdminRootB64, fetchTokenHashHex, prfSaltHashHex, passkeyAttestationObject } = result;
  if (typeof credentialIdHex !== "string" || typeof wrappedUmkB64 !== "string") {
    throw new Error("enroll: bad payload from sub-origin");
  }
  // Task #74 — the sub-origin computed Argon2id over the user's
  // passphrase and split the result into a fetchToken (gates the
  // wrappedUmk fetch on .com) and a prfSalt (binds WebAuthn's PRF
  // input to the passphrase). The hashes ride the IRK-signed upload
  // envelope; .com persists them next to the ciphertext.
  if (typeof fetchTokenHashHex !== "string" || typeof prfSaltHashHex !== "string") {
    throw new Error("enroll: sub-origin omitted the passphrase hashes");
  }
  const out = await uploadRecord({
    session, username, credentialIdHex, wrappedUmkB64, wrappedAdminRootB64,
    fetchTokenHashHex, prfSaltHashHex, passkeyAttestationObject,
  });
  // A fresh record with the passkey's key is the update a legacy record was asked for.
  markRecoveryUpdateAsked(username);
  return out;
}

/**
 * `.com`'s attestation that the last `recoverFromCloud` call cleared the
 * recovery passphrase gate, parked here for the ceremony that follows.
 *
 * Why a module-level handoff instead of a return value: `recoverFromCloud`
 * returns the raw seed to a dozen call sites, and only the takeover needs
 * the proof. {@link takeRecoveryProof} is single-use — it clears on read,
 * so a proof can't linger past the ceremony that asked for it. In memory
 * only; never persisted (it is a bearer credential with a 15-minute life).
 */
let lastRecoveryProof = null;

/** True when the last cloud unwrap came from a v1 record whose escrow extras carry no signature. */
let lastRecordLegacy = false;

/** "updated" / "failed" when the last recovery also ran the one-time passkey update, else null. */
let lastRecoveryUpdate = null;
export function takeRecoveryUpdateOutcome() {
  const v = lastRecoveryUpdate;
  lastRecoveryUpdate = null;
  return v;
}
export function recoveredRecordWasLegacy() {
  return lastRecordLegacy;
}

async function recoveredKeySignedRecord(seed, { claim, signatureHex }) {
  // The record was signed by the account key in force when it was written, by whichever client
  // wrote it; the same UMK derives every client's key at every version (lib/irkLineage.js).
  const { findRegisteredIrk } = await import("./irkLineage.js");
  const irk = await findRegisteredIrk(seed, claim.irkPubHex);
  if (!irk) return false;
  return verifySignedRecord(claim, signatureHex, irk.publicKey, verifyWithEd25519Pub);
}

/**
 * Consume the recovery proof from the most recent cloud unwrap. Returns
 * `{ token, expiresAt }` or null; clears it either way.
 *
 * The re-pair initiate needs this: without it `.com` refuses to schedule
 * an account-key rotation (recovery is credential-only, and nothing else
 * in that request proves the caller owns the account).
 */
export function takeRecoveryProof() {
  const p = lastRecoveryProof;
  lastRecoveryProof = null;
  return p;
}

/**
 * Recover the UMK seed from a previously-uploaded record. Returns the
 * 32-byte UMK seed; caller is responsible for re-wrapping it under a
 * passphrase (or storing as-is) per the local-storage flow.
 *
 * Also parks the recovery proof for {@link takeRecoveryProof}.
 */
export async function recoverFromCloud(username) {
  if (!username) throw new Error("username required");
  let result;
  try {
    result = await subOriginFlow("recover", { hintUsername: username, askUpdate: !recoveryUpdateAsked(username) });
  } catch (e) {
    if (e?.code && RECOVERY_PASSKEY_ERRORS[e.code]) {
      const out = new Error(RECOVERY_PASSKEY_ERRORS[e.code]);
      out.code = e.code;
      throw out;
    }
    throw e;
  }
  if (result.type !== "flagship-recovery-recover-result") {
    throw new Error(`recover: ${result.reason ?? tr("no result")}`);
  }
  if (!Array.isArray(result.umk) || result.umk.length !== 32) {
    throw new Error("recover: malformed UMK payload");
  }
  const seed = new Uint8Array(result.umk);
  // N03: the recovered key must verify the owner's signed record. The sub-origin already matched
  // every ciphertext to its signed digest; this checks the signature itself. A legacy record has
  // no signature (its escrow extras are unsigned) and is let through labelled.
  if (result.signedRecord) {
    if (!(await recoveredKeySignedRecord(seed, result.signedRecord))) {
      throw new Error("the stored recovery record was not signed by this account's key; refusing to use it");
    }
  }
  lastRecordLegacy = !result.signedRecord;
  const who = typeof result.username === "string" && result.username ? result.username : username;
  lastRecoveryUpdate = null;
  if (result.updateDeclined === true || result.update) markRecoveryUpdateAsked(who);
  if (result.update && typeof result.update === "object") {
    // The owner said Update in the recovery window: the new record is written with the recovered
    // key. Best effort: a key rotated since the record was written cannot sign it, and the Settings
    // row still offers the update.
    lastRecoveryUpdate = await applyRecoveryUpdate(seed, who, result.update).then(() => "updated", () => "failed");
    if (lastRecoveryUpdate === "updated") toast(tr("Account recovery updated."), "ok");
  }
  lastRecoveryProof =
    result.recoveryProof && typeof result.recoveryProof.token === "string"
      ? result.recoveryProof
      : null;

  // Slice D (D-3 restore side): the sub-origin split `umk || adminRootSeed` back
  // out and returns the admin root as `adminRootSeed` when the escrow carried
  // one. Store it device-local NOW, under THIS account's profile record, so the
  // subsequent unlockSession (which loads the admin root from the keystore)
  // brings the recovered browser up as an ADMIN device (D-4 story 4). Keyed to
  // profileIdFromCloudName(username) — the SAME profile the recovered UMK lands
  // under in the takeover flow — so the two records stay together.
  // Best-effort: a legacy escrow (UMK alone) simply has no admin root to store.
  // Never silent: one retry, then the import waits in memory for {@link retryAdminKeyImport} and the caller says so.
  pendingAdminKeyImport = null;
  if (Array.isArray(result.adminRootSeed) && result.adminRootSeed.length === 32) {
    const args = { umkSeed: seed, adminRootSeed: new Uint8Array(result.adminRootSeed), username };
    if (!(await importAdminKey(args))) pendingAdminKeyImport = args;
  }
  // On an account that pins an admin root `.com` holds the escrowed copy back: ask for it now, while the recovery
  // proof is fresh; it comes back after the wait (docs/account-key-rotation.md "Lost the device that held the admin
  // key"). Best effort: Trusted devices offers it again.
  lastAdminKeyRecovery = null;
  adminKeyRecoveryNotStarted = false;
  if (result.adminRootHeldBack === true && Array.isArray(result.adminRootWrapKey) && result.adminRootWrapKey.length === 32 && lastRecoveryProof) {
    try {
      const { beginAdminKeyRecovery } = await import("./adminKeyRecovery.js");
      lastAdminKeyRecovery = await beginAdminKeyRecovery({
        username: who,
        umk: seed,
        wrapKey: new Uint8Array(result.adminRootWrapKey),
        proofToken: lastRecoveryProof.token,
        digestHex: typeof result.adminRootDigestHex === "string" ? result.adminRootDigestHex : null,
      });
    } catch (e) {
      console.warn("[recovery] admin key recovery not started", e?.code ?? e?.message ?? e);
      adminKeyRecoveryNotStarted = true;
    }
  }
  return seed;
}

let pendingAdminKeyImport = null;
let adminKeyRecoveryNotStarted = false;

async function importAdminKey(args, persist = persistRecoveredAdminRoot) {
  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      await persist(args);
      return true;
    } catch (e) {
      console.warn("[recovery] admin key import failed", e?.message ?? e);
    }
  }
  return false;
}

/** True when the last cloud recovery brought the admin key back but this browser could not store it. */
export function adminKeyImportFailed() {
  return pendingAdminKeyImport !== null;
}

/** Store the admin key the last recovery could not. Resolves true once it is stored. */
export async function retryAdminKeyImport({ persist } = {}) {
  if (!pendingAdminKeyImport) return true;
  if (!(await importAdminKey(pendingAdminKeyImport, persist))) return false;
  pendingAdminKeyImport.adminRootSeed.fill(0);
  pendingAdminKeyImport = null;
  return true;
}

/** Drop a failed import the owner chose not to retry (the key stays in cloud recovery). */
export function forgetAdminKeyImport() {
  pendingAdminKeyImport?.adminRootSeed.fill(0);
  pendingAdminKeyImport = null;
}

/** True once when the last recovery could not ask for the admin key `.com` holds back. */
export function takeAdminKeyRecoveryNotStarted() {
  const v = adminKeyRecoveryNotStarted;
  adminKeyRecoveryNotStarted = false;
  return v;
}

/** Test seam: what the last recovery left. */
export function setPendingAdminKeyImportForTests(args) {
  pendingAdminKeyImport = args;
}

let lastAdminKeyRecovery = null;
/** The admin-key recovery the last cloud recovery started (`{ state, completesAt, … }`), or null. */
export function lastStartedAdminKeyRecovery() {
  return lastAdminKeyRecovery;
}

/**
 * Persist a recovered admin master-root seed device-local, keyed to the
 * account's own profile record. Extracted (with injectable deps) so the
 * restore-side store is unit-testable without the sub-origin popup.
 *
 * @param {{
 *   umkSeed: Uint8Array,
 *   adminRootSeed: Uint8Array,
 *   username: string,
 *   persist?: (umkSeed: Uint8Array, adminSeed: Uint8Array, profileId: string) => Promise<void>,
 *   profileId?: string,
 * }} args
 */
export async function persistRecoveredAdminRoot({
  umkSeed, adminRootSeed, username, persist = persistAdminRootSeed, profileId,
}) {
  if (!(adminRootSeed instanceof Uint8Array) || adminRootSeed.length !== 32) {
    throw new Error("recovered admin root seed must be 32 bytes");
  }
  const pid = profileId ?? profileIdFromCloudName(username);
  await persist(umkSeed, adminRootSeed, pid);
}

/**
 * Delete the cloud recovery record. Requires the user to be unlocked
 * (we sign with IRK + pin to the current stored bytes via SHA-256).
 *
 * Delete still goes through the webapp directly (no sub-origin needed)
 * because we never have to touch the passkey to revoke — only sign
 * with the IRK over the current stored ciphertext's hash.
 */
export async function deleteCloudRecovery(username) {
  const session = getSession();
  if (!session.umk) throw new Error("unlock first");
  // N03: a delete is a signed v2 record naming the digest of the record it deletes, so a leaked
  // old signature cannot remove a record written since.
  const r = await fetch(`${APEX}/api/recovery/by-username/${encodeURIComponent(username)}`);
  if (r.status === 404) return { deleted: false };
  if (!r.ok) {
    await throwIfRateLimited(r);
    throw new Error(`fetch recovery failed: ${r.status}`);
  }
  const current = await r.json();
  const envelope = await buildRecoveryEnvelope({
    op: "delete",
    username,
    authority: await accountAuthority(session, username),
    current,
    credentialIdHex: current.credentialId,
    // A delete carries no ciphertext; the server checks only the chain and the signer. The fields
    // the claim must still name are the stored record's UMK digest and fixed zero hashes.
    wrappedUmkDigestHex: current.wrappedUmkHash,
    fetchTokenHashHex: "00".repeat(32),
    prfSaltHashHex: "00".repeat(32),
    sign: (bytes) => signWithIrk(session.umk, bytes),
    adminSign: await recoveryAdminSigner(session),
  });
  const del = await fetch(
    `${APEX}/api/recovery/by-username/${encodeURIComponent(username)}`,
    {
      method: "DELETE",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ claim: envelope.claim, signature: envelope.signature }),
    },
  );
  forgetRecoveryRecordState(username);
  if (!del.ok) {
    await throwIfRateLimited(del);
    const txt = await del.text().catch(() => "");
    throw new Error(`delete failed: ${del.status} ${txt}`.trim());
  }
  return { deleted: true };
}

/**
 * Register a fresh recovery passkey + wrap a caller-supplied UMK seed
 * with its PRF output, WITHOUT uploading the envelope to .com. Returns
 * `{ credentialIdHex, wrappedUmkB64, wrappedUmkBytes }`.
 *
 * Used by ceremonies that need to bundle the registration result into a
 * larger atomically-posted envelope (wipe-restart, where the new
 * envelope is swapped in by the Worker handler at the same instant the
 * IRK rotates — uploading separately first would create a window where
 * a passkey is registered against a username whose IRK hasn't yet
 * accepted it).
 *
 * The 32-byte `umk` IS the new account key — anyone holding it AND the
 * passkey can take over the account. Callers must scope its lifetime
 * to the ceremony.
 */
export async function enrollNewRecoveryPasskey(umk, username) {
  if (!(umk instanceof Uint8Array) || umk.length !== 32) {
    throw new Error("umk must be a 32-byte Uint8Array");
  }
  if (!username) throw new Error("username required");
  const result = await subOriginFlow("enroll", { umk, username });
  if (result.type !== "flagship-recovery-enroll-result") {
    throw new Error(`enroll: ${result.reason ?? tr("no result")}`);
  }
  const { credentialIdHex, wrappedUmkB64, passkeyAttestationObject } = result;
  if (typeof credentialIdHex !== "string" || typeof wrappedUmkB64 !== "string") {
    throw new Error("enroll: bad payload from sub-origin");
  }
  const wrappedUmkBytes = base64ToBytes(wrappedUmkB64);
  return {
    credentialIdHex,
    wrappedUmkB64,
    wrappedUmkBytes,
    ...(typeof passkeyAttestationObject === "string" && passkeyAttestationObject ? { passkeyAttestationObject } : {}),
  };
}

/**
 * Where the account's recovery stands for the update prompt: `exists` when `.com` holds a record,
 * `legacy` when that record predates the passkey check (`passkeyRequired: false`). Null when `.com`
 * cannot be asked.
 */
export async function recoveryPasskeyStatus(username, { fetchImpl } = {}) {
  if (!username) return null;
  try {
    const b = await recoveryRecordState(username, { fetchImpl });
    return b ? { exists: true, legacy: b?.passkeyRequired === false } : { exists: false, legacy: false };
  } catch {
    return null;
  }
}

/** Best-effort presence check used by views to decide UI state. */
export async function hasCloudRecovery(username) {
  if (!username) return false;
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



// ---- internals ----

/** `https://recovery.<apex>/#recover&lang=es`: the mode, then the language the webapp shows (recovery/recoveryI18n.js). */
export function recoveryWindowUrl(mode, lang = currentLanguage()) {
  return `${RECOVERY_ORIGIN}/#${mode}&lang=${encodeURIComponent(lang)}`;
}

/**
 * Drive a sub-origin popup ceremony.
 *
 * Opens the dedicated recovery origin, waits for its READY ping, sends
 * the enrolment payload if any, then resolves on the first matching
 * RESULT message (or rejects on ERROR / timeout / window-closed). The
 * popup is closed afterwards either way.
 */
async function runSubOriginFlow(mode, payload) {
  // The window speaks the language this page shows: its own origin cannot read our saved choice.
  const url = recoveryWindowUrl(mode);
  const popup = window.open(url, "flagship-recovery", "noopener=no,popup=yes,width=520,height=720");
  if (!popup) {
    throw new Error("recovery popup was blocked — allow pop-ups on this site");
  }

  return await new Promise((resolve, reject) => {
    let settled = false;
    let pollTimer = 0;

    const cleanup = () => {
      settled = true;
      window.removeEventListener("message", onMsg);
      if (pollTimer) clearInterval(pollTimer);
      try { popup.close(); } catch { /* ignore */ }
    };
    const fail = (e) => { if (!settled) { cleanup(); reject(e); } };
    const ok = (msg) => { if (!settled) { cleanup(); resolve(msg); } };

    const onMsg = (ev) => {
      if (ev.origin !== RECOVERY_ORIGIN) return;
      const m = ev.data;
      if (!m || typeof m !== "object") return;
      if (m.type === "flagship-recovery-ready") {
        if (mode === "enroll" && payload?.umk) {
          popup.postMessage({
            type: "flagship-recovery-enroll-payload",
            umk: Array.from(payload.umk),
            username: payload.username,
            // Slice D (D-3): the admin master root, escrowed alongside the UMK.
            ...(payload.adminRootSeed
              ? { adminRootSeed: Array.from(payload.adminRootSeed) }
              : {}),
          }, RECOVERY_ORIGIN);
        }
        return;
      }
      if (m.type === "flagship-recovery-error") {
        const e = new Error(m.reason || "sub-origin error");
        if (typeof m.code === "string") e.code = m.code;
        return fail(e);
      }
      if (m.type === "flagship-recovery-enroll-result" && mode === "enroll") return ok(m);
      if (m.type === "flagship-recovery-recover-result" && mode === "recover") return ok(m);
    };
    window.addEventListener("message", onMsg);

    // The sub-origin's load handler also self-announces. Send a HELLO
    // from our side too so the message arrives even if the popup was
    // ready before this listener was attached.
    const tryHello = () => {
      if (popup.closed) return fail(new Error("recovery popup closed"));
      try {
        popup.postMessage({ type: "flagship-recovery-hello", mode, ...(payload?.askUpdate === false ? { askUpdate: false } : {}) }, RECOVERY_ORIGIN);
      } catch {
        // The popup may still be loading; ignore.
      }
    };
    tryHello();
    pollTimer = setInterval(tryHello, 500);

    setTimeout(() => fail(new Error("recovery timed out")), POPUP_TIMEOUT_MS);
  });
}

/**
 * The keys a record is written under: this account's key, and the admin root `.com` holds for it
 * (`none` when it pins none). The server checks both, so a wrong answer only fails the write.
 */
async function accountAuthority(session, username) {
  const irkPubHex = bytesToHex((await deriveIrkFromSeed(session.umk)).publicKey);
  const r = await fetch(`${APEX}/api/username/${encodeURIComponent(username)}`);
  if (!r.ok) throw new Error(`account lookup failed: ${r.status}`);
  const body = await r.json();
  const admin = typeof body.adminRootPub === "string" ? body.adminRootPub.toLowerCase() : "none";
  return { irkPubHex, adminRootPubHex: admin };
}

/**
 * Write the record the recovery window re-made (a new passkey over the same passphrase), signed by
 * whichever rotation of the recovered key the account holds now.
 */
export async function applyRecoveryUpdate(seed, username, update) {
  const { credentialIdHex, wrappedUmkB64, wrappedAdminRootB64, fetchTokenHashHex, prfSaltHashHex, passkeyAttestationObject } = update ?? {};
  if (typeof credentialIdHex !== "string" || typeof wrappedUmkB64 !== "string" || typeof fetchTokenHashHex !== "string" || typeof prfSaltHashHex !== "string") {
    throw new Error("update: bad payload from sub-origin");
  }
  const r = await fetch(`${APEX}/api/username/${encodeURIComponent(username)}`);
  if (!r.ok) throw new Error(`account lookup failed: ${r.status}`);
  const acct = await r.json();
  const registered = String(acct.irkPub ?? acct.irkPubHex ?? "").toLowerCase();
  // Whichever client's derivation and version the account holds (lib/irkLineage.js).
  const { findRegisteredIrk } = await import("./irkLineage.js");
  const irk = await findRegisteredIrk(seed, registered);
  if (!irk) throw new Error("the account key moved since this recovery was written");
  return uploadRecord({
    session: { umk: seed },
    username,
    credentialIdHex,
    wrappedUmkB64,
    wrappedAdminRootB64: typeof wrappedAdminRootB64 === "string" ? wrappedAdminRootB64 : undefined,
    fetchTokenHashHex,
    prfSaltHashHex,
    passkeyAttestationObject,
    authority: { irkPubHex: registered, adminRootPubHex: typeof acct.adminRootPub === "string" ? acct.adminRootPub.toLowerCase() : "none" },
    sign: (bytes) => irk.sign(bytes),
  });
}

/** The admin's signer for a recovery record (the admin root, or an admin by grant's device key), or null. */
async function recoveryAdminSigner(session) {
  const admin = await adminKeyFor(session);
  return admin ? (bytes) => admin.sign(bytes) : null;
}

async function uploadRecord({
  session, username, credentialIdHex, wrappedUmkB64, wrappedAdminRootB64,
  fetchTokenHashHex, prfSaltHashHex, passkeyAttestationObject, authority, sign,
}) {
  // N03: the signature covers every value that changes what recovery does, and chains onto the
  // record it replaces. A stored v1 record is replaced once ("legacy"); any other stored record
  // is named by its digest, and the escrows we do not re-send are `keep:<digest>`.
  const meta = await fetch(`${APEX}/api/recovery/by-username/${encodeURIComponent(username)}`);
  if (meta.status !== 404 && !meta.ok) throw new Error(`recovery lookup failed: ${meta.status}`);
  const current = meta.status === 404 ? null : await meta.json();
  const envelope = await buildRecoveryEnvelope({
    op: "put",
    username,
    authority: authority ?? (await accountAuthority(session, username)),
    current,
    credentialIdHex,
    wrappedUmkB64,
    wrappedAdminRootB64,
    fetchTokenHashHex,
    prfSaltHashHex,
    sign: sign ?? ((bytes) => signWithIrk(session.umk, bytes)),
    adminSign: await recoveryAdminSigner(session),
  });
  // SEC-REPAIR-001: the passkey's public key rides beside the signed record; `.com` reads it from
  // the attestation object and checks the passkey before it ever releases this record.
  const body = typeof passkeyAttestationObject === "string" && passkeyAttestationObject ? { ...envelope, passkeyAttestationObject } : envelope;
  const r = await fetch(`${APEX}/api/recovery`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body),
  });
  forgetRecoveryRecordState(username);
  if (!r.ok) {
    const txt = await r.text().catch(() => "");
    throw new Error(`upload recovery failed: ${r.status} ${txt}`.trim());
  }
  return r.json();
}

function base64ToBytes(s) {
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

async function sha256Hex(b) {
  const h = new Uint8Array(await crypto.subtle.digest("SHA-256", b));
  return bytesToHex(h);
}
