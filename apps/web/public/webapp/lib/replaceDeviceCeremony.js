// P10 — Replace device (IRK rotation) ceremony.
//
// Mirror of FlagshipUI/ViewModels/ReplaceDeviceViewModel.swift. The
// webapp's Replace flow:
//
//   1. Derive OLD IRK (v1, the currently-registered key) and NEW IRK
//      (v(currentVersion+1)) locally from the session UMK using the
//      versioned HKDF in keystore.js.
//   2. Sign `flagship/re-pair-initiate/v1` canonical bytes — joined by
//      "|" with hex-encoded pubkeys — with the NEW IRK private key.
//      (The NEW key signs: proof of possession of the displacing
//      identity, per @flagship/protocol's RePairInitiate.)
//   3. POST `/api/users/:u/re-pair` with `{ request, signature }` and
//      the optional `If-Match` ETag captured from the most recent
//      /devices fetch. Worker returns:
//        - 200 + { ok, completesAt, graceMs, accountType, totpRequired }
//        - 412 (device list shifted — caller refreshes + retries)
//        - 409 (re-pair already pending)
//        - 401 (multi-device account: totpProof required — surfaced)
//        - 403 (stale request / mismatch)
//
// On success the caller persists the pending state locally (we don't
// have a Keystore-equivalent rotation counter on the webapp's session
// — single IRK version per browser profile — so the UI surfaces a
// "complete later" panel instead of bumping a slot).
//
// `complete()` is wired separately as a POST to `/re-pair/complete`
// after the grace expires. The server returns:
//   - 200 + { ok, newIrkPub, swappedAt, quarantineUntil, recoveryWipePolicy }
//   - 404 if no pending row exists (already completed / never initiated)
//   - 425 (Too Early) if the grace hasn't elapsed
//   - 409 if the pending row was objected or the IRK already rotated
//
// All network state lives in arguments; dependency injection lets the
// vitest suite drive the helpers without browser globals.

import { accountReadFetch } from "./accountRead.js";
import { rePairRefusalTextOf } from "./rePairRefusal.js";
import {
  deriveIrkFromSeed,
  deriveIrkVersioned,
  bytesToHex,
} from "../keystore.js";
import { requireOwnerProfile } from "./companionGuard.js";
import { controlApex } from "./apex.js";
import { throwIfRateLimited } from "./rateLimited.js";

import { tr } from "./i18n.js";
import { adminSignatureFor } from "./loginTakeover.js";
/** Canonical-bytes tag — MUST match @flagship/protocol TAG_RE_PAIR_INITIATE. */
export const TAG_RE_PAIR_INITIATE = "flagship/re-pair-initiate/v1";
/** MUST match packages/protocol/src/recovery.ts TAG_RE_PAIR_COMPLETE. */
export const TAG_RE_PAIR_COMPLETE = "flagship/re-pair-complete/v1";

const APEX = controlApex();

/**
 * Build the canonical bytes the NEW IRK signs. Pinned byte-for-byte to
 * @flagship/protocol's `canonicalRePairInitiate`:
 *
 *   "flagship/re-pair-initiate/v1|<username>|<hex(newIrkPub)>|<hex(oldIrkPub)>|<issuedAt>"
 *
 * Exported so the vitest test suite can pin the contract.
 */
export function canonicalRePairInitiateBytes({ username, newIrkPubHex, oldIrkPubHex, issuedAt }) {
  return new TextEncoder().encode(
    [TAG_RE_PAIR_INITIATE, username, newIrkPubHex, oldIrkPubHex, issuedAt].join("|"),
  );
}

/**
 * Run the Replace-device ceremony. Returns `{ ok: true, completesAt,
 * graceMs, newVersion, accountType, totpRequired }` on a 200; throws
 * with a tagged error code (`.code` is one of "412" | "409" | "401" |
 * "403" | "400" | "5xx" | "network") on a non-2xx so the calling UI
 * can map to user-facing copy.
 *
 * v1.2 — multi-device accounts: when the Worker responds 401 with
 * `{ error: "totpProof required for multi-device recovery",
 * accountType: "multi" }`, we open `deps.requestTotpProof()` (a UI
 * hook returning `{ code, method } | null`), then retry the POST with
 * the same signed envelope plus the `totpProof` field. A second 401
 * surfaces as a 401-coded error; a `null` from the prompt rejects as
 * "cancelled" with code "cancelled".
 *
 * @param {object} args
 * @param {string} args.username
 * @param {Uint8Array} args.umk           session UMK seed (32 bytes)
 * @param {number} [args.currentVersion]  current IRK rotation slot (default 1)
 * @param {string|null} [args.ifMatch]    devices-list ETag for the CAS fence
 * @param {object} [deps]
 * @param {typeof fetch} [deps.fetch]     injectable fetch
 * @param {string} [deps.origin]          override the .com origin (tests)
 * @param {() => number} [deps.now]       injectable clock
 * @param {() => Promise<{code: string, method?: "totp"|"recovery"} | null>} [deps.requestTotpProof]
 *   UI hook for the multi-device TOTP prompt. Returning `null` cancels.
 */
export async function runReplaceDeviceCeremony(args, deps = {}) {
  const { username, umk } = args;
  const currentVersion = args.currentVersion ?? 1;
  const ifMatch = args.ifMatch ?? null;
  if (!username) throw makeError("username required", "400");
  // P14 — companion sessions can't sign; refuse before deriving keys.
  (deps.requireOwnerProfile ?? requireOwnerProfile)();
  if (!(umk instanceof Uint8Array) || umk.length !== 32) {
    throw makeError("umk must be a 32-byte Uint8Array", "400");
  }
  const f = deps.fetch || fetch;
  const origin = deps.origin || APEX;
  const now = (deps.now || Date.now)();

  // 1 — derive OLD + NEW IRKs.
  const oldIrk = await deriveIrkVersioned(umk, currentVersion);
  const newVersion = currentVersion + 1;
  const newIrk = await deriveIrkVersioned(umk, newVersion);
  const oldIrkPubHex = bytesToHex(oldIrk.publicKey);
  const newIrkPubHex = bytesToHex(newIrk.publicKey);

  // 2 — sign canonical bytes with the NEW IRK.
  const issuedAt = now;
  const canonical = canonicalRePairInitiateBytes({
    username,
    newIrkPubHex,
    oldIrkPubHex,
    issuedAt,
  });
  const sigBytes = new Uint8Array(
    await crypto.subtle.sign({ name: "Ed25519" }, newIrk.privateKey, canonical),
  );
  // …and with the OLD (currently registered) IRK over the SAME bytes.
  // That second signature is the credential `.com` requires: the first
  // one is made by the key we're asking it to install, and `oldIrkPub`
  // is public, so neither proves we own the account. This device holds
  // the session UMK, so it can prove it outright.
  const oldSigBytes = new Uint8Array(
    await crypto.subtle.sign({ name: "Ed25519" }, oldIrk.privateKey, canonical),
  );

  // 3 — POST initiate.
  const url = `${origin}/api/users/${encodeURIComponent(username)}/re-pair`;
  const baseHeaders = { "content-type": "application/json" };
  if (ifMatch) baseHeaders["if-match"] = ifMatch;
  const baseBody = {
    request: { username, newIrkPub: newIrkPubHex, oldIrkPub: oldIrkPubHex, issuedAt },
    signature: bytesToHex(sigBytes),
    oldIrkSignature: bytesToHex(oldSigBytes),
    ...(await adminSignatureFor(canonical, deps.adminSign !== undefined ? { adminSign: deps.adminSign } : {}).then((h) => (h ? { adminSignature: h } : {}))),
  };

  async function post(body) {
    try {
      return await f(url, {
        method: "POST",
        headers: baseHeaders,
        body: JSON.stringify(body),
      });
    } catch (e) {
      if (e?.rateLimited) throw e;
      throw makeError(`network: ${e?.message ?? e}`, "network");
    }
  }

  let resp = await post(baseBody);

  if (resp.status === 401) {
    const text = await resp.text().catch(() => "");
    let parsed;
    try { parsed = JSON.parse(text); } catch { parsed = null; }
    // The Worker says totpProof is required — multi-device, or (#52) a
    // single-device account with a second factor enrolled (both carry
    // the load-bearing "totpProof" substring + `credentialRequired`).
    // Open the prompt (if wired) and retry once with the proof.
    const needsTotp =
      parsed && (
        parsed.accountType === "multi" ||
        Array.isArray(parsed.credentialRequired) ||
        (typeof parsed.error === "string" && parsed.error.includes("totpProof"))
      );
    if (needsTotp && typeof deps.requestTotpProof === "function") {
      const proof = await deps.requestTotpProof();
      if (!proof || typeof proof.code !== "string" || proof.code.length === 0) {
        throw makeError(tr("Recovery cancelled — TOTP code is required."), "cancelled");
      }
      const method = proof.method === "recovery" ? "recovery" : "totp";
      resp = await post({ ...baseBody, totpProof: { code: proof.code, method } });
      if (resp.status === 401) {
        const text2 = await resp.text().catch(() => "");
        throw makeError(tr("TOTP code rejected: {0}", text2 || "invalid code"), "401");
      }
    } else {
      throw makeError(
        tr("This account requires a TOTP code to recover. Open the app on a trusted device."),
        "401",
      );
    }
  }

  if (resp.status === 200) {
    const json = await resp.json().catch(() => ({}));
    return {
      ok: true,
      completesAt: json.completesAt,
      graceMs: json.graceMs,
      accountType: json.accountType,
      totpRequired: json.totpRequired ?? false,
      newVersion,
      newIrkPubHex,
      oldIrkPubHex,
    };
  }
  await throwIfRateLimited(resp);
  // Map the documented error statuses to the iOS-equivalent copy.
  const text = await resp.text().catch(() => "");
  if (resp.status === 412) {
    let parsed;
    try { parsed = JSON.parse(text); } catch { parsed = null; }
    throw makeError(
      tr("Your device list changed in the background. Refresh and try again."),
      "412",
      { currentEtag: parsed?.currentEtag ?? null },
    );
  }
  const refusal = rePairRefusalTextOf(text);
  if (refusal) {
    throw makeError(refusal, String(resp.status), { refusalCode: JSON.parse(text).code });
  }
  if (resp.status === 409) {
    throw makeError(tr("A device replacement is already pending on this account."), "409");
  }
  if (resp.status === 403) {
    throw makeError(tr("The server rejected the request — refresh and try again."), "403");
  }
  if (resp.status === 400) {
    throw makeError(tr("Bad request: {0}", text || resp.status), "400");
  }
  throw makeError(tr("Server error ({0}): {1}", resp.status, text), "5xx");
}

/**
 * Finalize the rotation after the grace window. Returns the parsed
 * 200 body; throws (with `.code` "425" | "409" | "404") on the
 * documented non-2xx statuses.
 *
 * Signed by the NEW (rotated) IRK — `.com` refuses an unsigned
 * finalization, so this needs the session UMK and the version the
 * ceremony rotated TO. The swap target still comes from the pending
 * row; the signature only authorizes it.
 *
 * @param {object} args
 * @param {string} args.username
 * @param {Uint8Array} args.umk          session UMK seed (32 bytes)
 * @param {number} args.newVersion       the rotation slot being installed
 * @param {object} [deps]
 * @param {typeof fetch} [deps.fetch]
 * @param {string} [deps.origin]
 * @param {() => number} [deps.now]
 */
export async function completeReplaceDeviceCeremony(args, deps = {}) {
  const { username, umk, newVersion } = args;
  if (!username) throw makeError("username required", "400");
  if (!(umk instanceof Uint8Array) || umk.length !== 32) {
    throw makeError("umk must be a 32-byte Uint8Array", "400");
  }
  if (!Number.isInteger(newVersion) || newVersion < 1) {
    throw makeError("newVersion required", "400");
  }
  const f = deps.fetch || fetch;
  const origin = deps.origin || APEX;
  const issuedAt = (deps.now || Date.now)();
  const newIrk = await deriveIrkVersioned(umk, newVersion);
  const newIrkPubHex = bytesToHex(newIrk.publicKey);
  const completeSig = new Uint8Array(
    await crypto.subtle.sign(
      { name: "Ed25519" },
      newIrk.privateKey,
      new TextEncoder().encode(
        [TAG_RE_PAIR_COMPLETE, username, newIrkPubHex, issuedAt].join("|"),
      ),
    ),
  );
  let resp;
  try {
    resp = await f(
      `${origin}/api/users/${encodeURIComponent(username)}/re-pair/complete`,
      {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          request: { username, newIrkPub: newIrkPubHex, issuedAt },
          signature: bytesToHex(completeSig),
        }),
      },
    );
  } catch (e) {
    throw makeError(`network: ${e?.message ?? e}`, "network");
  }
  if (resp.status === 200) {
    const body = await resp.json().catch(() => ({}));
    return { ok: true, ...body };
  }
  const text = await resp.text().catch(() => "");
  if (resp.status === 425) {
    throw makeError(tr("The 24-hour grace hasn't ended yet. Try again later."), "425");
  }
  if (resp.status === 409) {
    throw makeError(tr("This replacement was cancelled, or the account key has already changed. Local state stays unchanged."), "409");
  }
  if (resp.status === 404) {
    throw makeError(tr("No pending rotation found on the server."), "404");
  }
  if (resp.status === 410) {
    // #52 — the completion window (7d past the grace deadline) elapsed
    // and the server swept the stale row. Unlike 404 this is a dead
    // recovery, not an already-done one — start a new ceremony.
    throw makeError(tr("This rotation expired before it was completed. Start again."), "410");
  }
  throw makeError(tr("Server error ({0}): {1}", resp.status, text), "5xx");
}

/**
 * Run a 3-second confirmation countdown. Resolves true if it ran to
 * completion, false if `cancel()` was invoked. The on-tick callback
 * receives the integer seconds remaining (3, 2, 1, then "go").
 * Uses globalThis.setTimeout so vitest fake timers can drive it.
 */
export function startCountdown({ onTick, intervalMs = 1000, ticks = 3 } = {}) {
  let remaining = ticks;
  let cancelled = false;
  let timer = 0;
  let resolver = null;
  if (typeof onTick === "function") onTick(remaining);
  const promise = new Promise((resolve) => {
    resolver = resolve;
    const step = () => {
      if (cancelled) return resolve(false);
      remaining -= 1;
      if (typeof onTick === "function") onTick(remaining);
      if (remaining <= 0) return resolve(true);
      timer = setTimeout(step, intervalMs);
    };
    timer = setTimeout(step, intervalMs);
  });
  return {
    promise,
    cancel() {
      if (cancelled) return;
      cancelled = true;
      if (timer) clearTimeout(timer);
      if (resolver) resolver(false);
    },
  };
}

/**
 * GET the pending re-pair row, if any. Returns:
 *   - `{ pending: { newIrkPub, oldIrkPub, initiatedAt, completesAt,
 *      objectedAt } }` when one exists,
 *   - `{ pending: null }` when nothing is pending,
 *   - `{ pending: null, unavailable: true }` when the endpoint isn't
 *     wired (older Worker; the caller treats this the same as "no
 *     pending row" but can hide the banner gracefully).
 *
 * @param {object} args
 * @param {string} args.username
 * @param {object} [deps]
 * @param {typeof fetch} [deps.fetch]
 * @param {string} [deps.origin]
 */
export async function fetchPendingRePair(args, deps = {}) {
  const { username } = args;
  if (!username) throw makeError("username required", "400");
  const f = deps.fetch || fetch;
  const origin = deps.origin || APEX;
  // An account read since security report F3: the read token goes with it, as on /pods.
  const read = deps.accountReadFetch || accountReadFetch;
  let resp;
  try {
    resp = await read(
      `${origin}/api/users/${encodeURIComponent(username)}/re-pair`,
      { method: "GET", cache: "no-store" },
      { fetch: f },
    );
  } catch (e) {
    throw makeError(`network: ${e?.message ?? e}`, "network");
  }
  if (resp.status === 404 || resp.status === 405) {
    return { pending: null, unavailable: true };
  }
  // No token could be minted (the account is locked in this tab): like /pods,
  // the read pauses; the banner hides until the next unlock.
  if (resp.status === 401 || resp.status === 403) {
    return { pending: null, unavailable: true, unauthorized: true };
  }
  if (resp.status !== 200) {
    const text = await resp.text().catch(() => "");
    throw makeError(tr("Server error ({0}): {1}", resp.status, text), "5xx");
  }
  const body = await resp.json().catch(() => ({}));
  return { pending: body.pending ?? null };
}

function makeError(message, code, extra) {
  const e = new Error(message);
  e.code = code;
  if (extra) Object.assign(e, extra);
  return e;
}

// Re-export for tests that want to pin the helper exists.
export const _internal = { deriveIrkFromSeed };
