// The relay leg of QR pipe v3 (docs/architecture-v2/pq-suites.md §34.1, §34.3): `/qr-pipe/<sid>?role=…&v=3` on the
// control apex, a two-way pipe for one session (apps/com/src/buildRelay.ts "v3"). The displayer connects as
// `browser`, the scanner as `phone`. The relay sees only the key-agreement frames and AES-GCM boxes; every check is
// lib/qrPipeV3.js's. Relay notices (`{ kind }`) are kept apart from pipe frames (`{ t }`); any end of the session
// (peer left, expired, a bad frame, the socket closed) fails the next read with `session-closed` or `expired`.

import { controlHost } from "./apex.js";
import { QrPipeError, b64u } from "./qrPipeV3.js";

/**
 * Opens the relay for `sid` (16 bytes) as `role` ("displayer" | "scanner"). Resolves once the relay accepted the
 * socket: `{ send(frame), next() → frame text, peerJoined() (displayer), close() }`. `WebSocketImpl`/`host` for tests.
 */
export async function openQrRelayV3(sid, role, { WebSocketImpl = globalThis.WebSocket, host = controlHost() } = {}) {
  const r = role === "displayer" ? "browser" : role === "scanner" ? "phone" : null;
  if (!r || !(sid instanceof Uint8Array) || sid.length !== 16) throw new QrPipeError("bad-encoding");
  const ws = new WebSocketImpl(`wss://${host}/qr-pipe/${b64u(sid)}?role=${r}&v=3`);
  const frames = [];
  const waiters = [];
  let ended = null;
  let joined = false;
  const joinWaiters = [];
  const fail = (code) => {
    if (ended) return;
    ended = code;
    for (const w of waiters.splice(0)) w.reject(new QrPipeError(code));
    for (const w of joinWaiters.splice(0)) w.reject(new QrPipeError(code));
    try {
      ws.close();
    } catch {
      /* closed */
    }
  };
  const accepted = new Promise((resolve, reject) => {
    ws.addEventListener("message", (ev) => {
      const text = typeof ev.data === "string" ? ev.data : "";
      let o = null;
      try {
        o = JSON.parse(text);
      } catch {
        return fail("session-closed");
      }
      if (o && typeof o.kind === "string") {
        if (o.kind === "accepted") resolve();
        else if (o.kind === "peer-joined") {
          joined = true;
          for (const w of joinWaiters.splice(0)) w.resolve();
        } else if (o.kind === "expired") {
          reject(new QrPipeError("expired"));
          fail("expired");
        } else {
          reject(new QrPipeError("session-closed"));
          fail("session-closed");
        }
        return;
      }
      const w = waiters.shift();
      if (w) w.resolve(text);
      else frames.push(text);
    });
    ws.addEventListener("close", () => {
      reject(new QrPipeError("session-closed"));
      fail("session-closed");
    });
    ws.addEventListener("error", () => {
      reject(new QrPipeError("session-closed"));
      fail("session-closed");
    });
  });
  await accepted;
  return {
    send(frame) {
      if (ended) throw new QrPipeError(ended);
      ws.send(typeof frame === "string" ? frame : JSON.stringify(frame));
    },
    next() {
      if (frames.length) return Promise.resolve(frames.shift());
      if (ended) return Promise.reject(new QrPipeError(ended));
      return new Promise((resolve, reject) => waiters.push({ resolve, reject }));
    },
    peerJoined() {
      if (joined) return Promise.resolve();
      if (ended) return Promise.reject(new QrPipeError(ended));
      return new Promise((resolve, reject) => joinWaiters.push({ resolve, reject }));
    },
    /** Sends `{ t: "abort" }` (best effort) and closes: the session ends for both sides (§34.3 R2). */
    abort() {
      if (!ended) {
        try {
          ws.send(JSON.stringify({ t: "abort" }));
        } catch {
          /* closed */
        }
      }
      fail("session-closed");
    },
    close() {
      fail("session-closed");
    },
  };
}
