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
import { enrolReceiptVerifier, receiptKeys } from "./receiptStore.js";
import { recoveryOrigin } from "./apex.js";
import { currentLanguage } from "./i18n.js";

/** What a new browser credential asks for: day-to-day orders, unlocks, the voucher wallet, signing in to apps as the
 *  owner and the device directory (§34.5 R2 defaults `use:apps`, `use:directory`, `wallet`; the approver can untick
 *  any of them), never admin (§28.4). */
export const BROWSER_REQUESTED = ["order:apps", "order:lifecycle", "order:members", "unlock:*", "use:apps", "use:directory", "wallet"];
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
export async function enrolThroughSurface({ mode, username, account, label, requested = BROWSER_REQUESTED, win, now = Date.now, credential, timeoutMs = DEFAULT_TIMEOUT_MS, keys }) {
  const cred = credential ?? (await generateBrowserCredential());
  const receiptKeyList = keys ?? (await receiptKeys());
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
            let receipt = null;
            const accepted = acceptEnrolResult({
              message: m.msg, now: now(), credId: cred.credId, recordHash: cred.recordHash, requested: req, channel: "none",
              kemBackupSeed: secrets.kemBackupSeed, verifyReceipt: enrolReceiptVerifier(m.msg, now(), (r) => (receipt = r), receiptKeyList),
            });
            finish(null, {
              stored: cred.stored, credId: cred.credId, accountId: accepted.state.body.accountId, state: accepted.state, permissions: accepted.permissions,
              secrets: accepted.secrets, enrolSecrets: accepted.stored, result: m.msg, receipt,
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

/**
 * "Add a device" through this browser's recovery surface (§34 with the surface as the QR's displayer, rsFlows.js
 * runAddDevice). The surface makes the QR's key and seals every frame; this page only shows the QR it is handed (it
 * must be a v3 `enrol` link on the control apex) and carries the frames between the surface window and the relay.
 * `onQr(url)` shows the code; resolves `{ credId }` when the other browser was added.
 */
export async function addDeviceThroughSurface({ account, win, onQr, relay, parseQr, apexHost, timeoutMs = DEFAULT_TIMEOUT_MS }) {
  return await new Promise((resolve, reject) => {
    let done = false;
    let pipe = null;
    let unsubscribe = () => {};
    const timer = setTimeout(() => finish(new RecoverySurfaceError("timeout")), timeoutMs);
    const finish = (err, value) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      unsubscribe();
      if (err) pipe?.abort?.();
      else pipe?.close?.();
      try {
        win.close();
      } catch {
        /* already closed */
      }
      if (err) reject(err);
      else resolve(value);
    };
    const pump = async () => {
      for (;;) {
        let frame;
        try {
          frame = await pipe.next();
        } catch (e) {
          win.post({ type: "flagship-recovery-pipe", event: "closed", code: e?.code ?? "session-closed" });
          return;
        }
        win.post({ type: "flagship-recovery-pipe", frame });
      }
    };
    unsubscribe = win.onMessage(async (m) => {
      try {
        if (m?.type === "flagship-recovery-ready") {
          win.post({ type: "flagship-recovery-add", account });
        } else if (m?.type === "flagship-recovery-qr" && !pipe) {
          const qr = parseQr(String(m.url ?? ""));
          if (!qr || new URL(m.url).host !== apexHost) throw new RecoverySurfaceError("bad-encoding");
          pipe = await relay(qr.sid, "displayer");
          onQr(m.url);
          pipe.peerJoined().then(
            () => {
              win.post({ type: "flagship-recovery-pipe", event: "peer-joined" });
              void pump();
            },
            (e) => win.post({ type: "flagship-recovery-pipe", event: "closed", code: e?.code ?? "session-closed" }),
          );
        } else if (m?.type === "flagship-recovery-pipe" && pipe && m.frame !== undefined) {
          pipe.send(m.frame);
        } else if (m?.type === "flagship-recovery-status") {
          if (m.ok === true && m.op === "add") finish(null, { credId: m.credId });
          else if (m.ok === false) finish(new RecoverySurfaceError(typeof m.code === "string" ? m.code : "refused"));
        }
      } catch (e) {
        finish(e instanceof RecoverySurfaceError ? e : new RecoverySurfaceError(e?.code ?? "bad-encoding"));
      }
    });
  });
}

/**
 * "Remove from account", "Edit permissions" and "Managed name" through this browser's recovery surface (§33.1, P28;
 * rsFlows.js runCredentialEdit): a browser never holds `admin`, so the surface signs the `change`. `edit` = { op:
 * "revoke" | "permissions" | "label", device (a credentialDevices row), keep?, name? }. This page sends only what it
 * displayed (the surface checks it against the verified head) and can only remove, narrow or name. Resolves
 * `{ version, stateHash, revoked, rotation }`.
 */
export async function editThroughSurface({ account, edit, win, timeoutMs = DEFAULT_TIMEOUT_MS }) {
  const msg = {
    t: "credential-edit",
    op: edit.op,
    credId: edit.device.credId,
    claimed: { kind: edit.device.kind, custody: edit.device.custody, permissions: [...edit.device.permissions].sort() },
    ...(edit.op === "permissions" ? { keep: [...edit.keep].sort() } : {}),
    ...(edit.op === "label" ? { name: edit.name ?? null } : {}),
  };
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
    unsubscribe = win.onMessage((m) => {
      if (m?.type === "flagship-recovery-ready") win.post({ type: "flagship-recovery-edit", account, msg });
      else if (m?.type === "flagship-recovery-edited") finish(null, { version: m.version, stateHash: m.stateHash, revoked: Array.isArray(m.revoked) ? m.revoked : [], rotation: m.rotation });
      else if (m?.type === "flagship-recovery-status" && m.ok === false) finish(new RecoverySurfaceError(typeof m.code === "string" ? m.code : "refused"));
    });
  });
}

/** `editThroughSurface` in a popup of the surface opened at `#edit`. */
export async function editWithRecoverySurface({ account, edit }) {
  return editThroughSurface({ account, edit, win: openRecoverySurface("edit") });
}

/**
 * "Create a server" for a browser-only owner (§28.12, §36; owner decision 2026-12-05): ONE passkey confirmation on the
 * recovery surface reserves the server's slot, signs the recipe's account pin, `com.server-create` and `com.rck-register`.
 * `create` = { name, serial, delegatedPubKey, issuedAt, expiresAt, unlockMode, joinKey: { edPub, mldsaPub }, rckPub }
 * (all public; the surface builds the AuthCode itself and holds the ceiling). Resolves `{ authPin, serverCreate,
 * rckRegister, authCode, version, stateHash }`: public results, the two commands valid for four minutes.
 */
export async function createServerThroughSurface({ account, create, win, timeoutMs = DEFAULT_TIMEOUT_MS }) {
  const msg = { t: "server-create", ...create };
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
    unsubscribe = win.onMessage((m) => {
      if (m?.type === "flagship-recovery-ready") win.post({ type: "flagship-recovery-create", account, msg });
      else if (m?.type === "flagship-recovery-created") finish(null, { authPin: m.authPin, delegation: m.delegation, credential: m.credential, blob: m.blob, serverCreate: m.serverCreate, rckRegister: m.rckRegister, authCode: m.authCode, version: m.version, stateHash: m.stateHash });
      else if (m?.type === "flagship-recovery-status" && m.ok === false) finish(new RecoverySurfaceError(typeof m.code === "string" ? m.code : "refused"));
    });
  });
}

/** `createServerThroughSurface` in a popup of the surface opened at `#create`. */
export async function createServerWithRecoverySurface({ account, create }) {
  return createServerThroughSurface({ account, create, win: openRecoverySurface("create") });
}
