// The app origin's side of the recovery surface (docs/architecture-v2/pq-suites.md §32.5, §34.4; owner decision D1;
// Q01 P12). The recovery surface (`recovery.<apex>`, its own Worker and RP ID) makes the account and holds the UMK;
// this page only ever sends its browser credential's PUBLIC record and its proof of possession, and receives the
// public enrolment result (the chain, a receipt, the granted secrets sealed to this credential's own key), which it
// verifies like any device (acceptEnrolResult). The UMK, the recovery PRF output and every recovery seed stay there.
//
// Messages (postMessage, origin pinned both ways, the popup's window checked):
//   surface → app  { type: "flagship-recovery-ready", mode }
//   app → surface  { type: "flagship-recovery-signup", username, msg: enrol-request }     (#signup)
//                  { type: "flagship-recovery-enrol", account, msg: enrol-request }        (#enrol)
//   surface → app  { type: "flagship-recovery-msg", msg: enrol-challenge | enrol-result }
//   app → surface  { type: "flagship-recovery-msg", msg: enrol-proof }
//   surface → app  { type: "flagship-recovery-status", op, ok: false, code }

import { generateBrowserCredential, openBrowserCredential, wipeSecrets } from "./credential.js";
import { acceptEnrolResult, enrolProve } from "./enrolmentV3.js";
import { stateHash } from "./authState.js";
import { recoveryOrigin } from "./apex.js";
import { currentLanguage } from "./i18n.js";

/** What a new browser credential asks for: day-to-day orders, unlocks and the voucher wallet (orchestrator decision,
 *  2026-12-05: the first browser gets `wallet` by default; the user can untick any permission on the surface), never
 *  admin (§28.4). */
export const BROWSER_REQUESTED = ["order:apps", "order:lifecycle", "order:members", "unlock:*", "wallet"];
const DEFAULT_TIMEOUT_MS = 15 * 60_000;

export class RecoverySurfaceError extends Error {
  constructor(code) {
    super(`recovery-surface: ${code}`);
    this.code = code;
  }
}

/** `https://recovery.<apex>/#<mode>&lang=<lang>`. */
export function recoverySurfaceUrl(mode, lang = currentLanguage(), origin = recoveryOrigin()) {
  return `${origin}/#${mode}&lang=${encodeURIComponent(lang)}`;
}

/**
 * Runs one enrolment against an opened surface window. `win` = { post(msg), onMessage(handler) → unsubscribe,
 * close() }, already pinned to the surface's origin and window. Resolves the accepted result.
 */
export async function enrolThroughSurface({ mode, username, account, label, requested = BROWSER_REQUESTED, win, now = Date.now, credential, timeoutMs = DEFAULT_TIMEOUT_MS }) {
  const cred = credential ?? (await generateBrowserCredential());
  const req = [...new Set(requested)].sort();
  const request = { t: "enrol-request", record: cred.record, requested: req, label };
  return await new Promise((resolve, reject) => {
    let done = false;
    let unsubscribe = () => {};
    const timer = setTimeout(() => finish(new RecoverySurfaceError("timeout")), timeoutMs);
    const finish = (err, value) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      unsubscribe();
      try {
        win.close();
      } catch {
        /* already closed */
      }
      if (err) reject(err);
      else resolve(value);
    };
    unsubscribe = win.onMessage(async (m) => {
      try {
        if (m?.type === "flagship-recovery-ready") {
          win.post(mode === "signup" ? { type: "flagship-recovery-signup", username, msg: request } : { type: "flagship-recovery-enrol", account, msg: request });
        } else if (m?.type === "flagship-recovery-status" && m.ok === false) {
          finish(new RecoverySurfaceError(typeof m.code === "string" ? m.code : "refused"));
        } else if (m?.type === "flagship-recovery-msg" && m.msg?.t === "enrol-challenge") {
          const secrets = await openBrowserCredential(cred.stored);
          try {
            win.post({ type: "flagship-recovery-msg", msg: await enrolProve(secrets, { record: cred.record, credId: cred.credId, recordHash: cred.recordHash }, m.msg, null) });
          } finally {
            wipeSecrets(secrets);
          }
        } else if (m?.type === "flagship-recovery-msg" && m.msg?.t === "enrol-result") {
          const secrets = await openBrowserCredential(cred.stored);
          try {
            const accepted = acceptEnrolResult({
              message: m.msg, now: now(), credId: cred.credId, recordHash: cred.recordHash, requested: req, channel: "none",
              kemBackupSeed: secrets.kemBackupSeed, verifyReceipt: surfaceHeadReceipt(m.msg, now()),
            });
            finish(null, {
              stored: cred.stored, credId: cred.credId, accountId: accepted.state.body.accountId, state: accepted.state, permissions: accepted.permissions,
              secrets: accepted.secrets, enrolSecrets: accepted.stored, result: m.msg,
            });
          } finally {
            wipeSecrets(secrets);
          }
        }
      } catch (e) {
        finish(e instanceof RecoverySurfaceError ? e : new RecoverySurfaceError(e?.code ?? "bad-encoding"));
      }
    });
  });
}

/**
 * INTERIM until P46 / P14 part 2: `.com` signs no head receipt yet. The recovery surface (its own origin) has just
 * published the result's head, so its newest hop is taken as the fresh head. Replace with the P46 receipt verifier.
 */
function surfaceHeadReceipt(msg, at) {
  return () => {
    const last = Array.isArray(msg?.hops) ? msg.hops[msg.hops.length - 1] : null;
    if (!last?.body) return "receipt-bad";
    return { accountId: last.body.accountId, version: last.body.version, stateHash: stateHash(last.body), pending: "none", issuedAt: at, firstVerifiedAt: at, elapsedSinceVerifyMs: 0, verifiedThisBoot: true };
  };
}

/** Opens the surface as a top-level popup and wires `enrolThroughSurface`'s window to it (browser only). */
export function openRecoverySurface(mode, origin = recoveryOrigin()) {
  const popup = window.open(recoverySurfaceUrl(mode, undefined, origin), "flagship-recovery", "popup=yes,width=520,height=760");
  if (!popup) throw new RecoverySurfaceError("popup-blocked");
  return {
    post: (msg) => popup.postMessage(msg, origin),
    onMessage(handler) {
      const listener = (ev) => {
        if (ev.origin !== origin || ev.source !== popup) return;
        handler(ev.data);
      };
      window.addEventListener("message", listener);
      const poll = setInterval(() => {
        if (popup.closed) handler({ type: "flagship-recovery-status", ok: false, code: "cancelled" });
      }, 500);
      return () => {
        window.removeEventListener("message", listener);
        clearInterval(poll);
      };
    },
    close: () => popup.close(),
  };
}

/** Sign-up: the surface makes the account named `username` and enrols this browser. */
export async function signUpWithRecoverySurface({ username, label }) {
  return enrolThroughSurface({ mode: "signup", username, label, win: openRecoverySurface("signup") });
}

/** Another browser of an account this browser's recovery surface administers. */
export async function enrolWithRecoverySurface({ account, label }) {
  return enrolThroughSurface({ mode: "enrol", account, label, win: openRecoverySurface("enrol") });
}
