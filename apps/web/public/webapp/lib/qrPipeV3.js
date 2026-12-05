// QR pipe v3 in the browser (docs/architecture-v2/pq-suites.md §34.1-§34.3). Port of packages/protocol/src/qrPipeV3.ts:
// the displayer shows a commitment to a fresh X-Wing key, the scanner checks the revealed key against it and
// encapsulates, both derive the direction keys and the 6-digit SAS from the shared secret and the transcript T.
// One version only (§26.1). Vectors: packages/protocol/test-vectors/qr-pipe-v3/ (apps/web/tests/webappQrPipeV3.test.ts).

import { gcm, hkdf, ml_kem768_x25519, sha256 } from "../vendor/noble-post-quantum/pq-seal.js";
import {
  HYBRID_SEAL_ENC_LEN,
  HYBRID_SEAL_PUBLIC_KEY_LEN,
  HYBRID_SEAL_RANDOMNESS_LEN,
  canonicalJson,
  hybridSealKeygen,
  parseHybridSealPublicKey,
} from "./voiciCore.js";

export const TAG_QR_PIPE_V3 = "flagship/qr-pipe/v3";
export const TAG_QR_PIPE_V3_COMMIT = "flagship/qr-pipe/v3/commit";
export const QR_CHANNELS = ["enrol", "voici-sign-in", "call-handoff", "remote", "studio"];
export const QR_PATHS = { enrol: "join" };
export const QR_SID_LEN = 16;

export class QrPipeError extends Error {
  constructor(code, got) {
    super(got === undefined ? `qr-pipe-v3: ${code}` : `qr-pipe-v3: ${code} (${got})`);
    this.code = code;
    this.got = got;
  }
}

const enc = new TextEncoder();
const dec = new TextDecoder("utf-8", { fatal: true });

function concat(...parts) {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}

function lp8(s) {
  const b = enc.encode(s);
  if (b.length > 255) throw new Error("lp8: too long");
  return concat(Uint8Array.of(b.length), b);
}

const B64U = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/** base64url without padding. */
export function b64u(b) {
  let out = "";
  for (let i = 0; i < b.length; i += 3) {
    const n = (b[i] << 16) | ((b[i + 1] ?? 0) << 8) | (b[i + 2] ?? 0);
    out += B64U[(n >> 18) & 63] + B64U[(n >> 12) & 63];
    if (i + 1 < b.length) out += B64U[(n >> 6) & 63];
    if (i + 2 < b.length) out += B64U[n & 63];
  }
  return out;
}

/** Strict base64url without padding: any other alphabet, padding or a non-canonical tail is `bad-encoding`. */
export function unb64u(s) {
  if (typeof s !== "string" || !/^[A-Za-z0-9_-]*$/.test(s) || s.length % 4 === 1) throw new QrPipeError("bad-encoding");
  const out = new Uint8Array(Math.floor((s.length * 3) / 4));
  let o = 0;
  for (let i = 0; i < s.length; i += 4) {
    const c = [0, 1, 2, 3].map((k) => (i + k < s.length ? B64U.indexOf(s[i + k]) : 0));
    const n = (c[0] << 18) | (c[1] << 12) | (c[2] << 6) | c[3];
    out[o++] = (n >> 16) & 255;
    if (i + 2 < s.length) out[o++] = (n >> 8) & 255;
    if (i + 3 < s.length) out[o++] = n & 255;
  }
  if (b64u(out) !== s) throw new QrPipeError("bad-encoding");
  return out;
}

function checkChannel(channel) {
  if (typeof channel !== "string" || !QR_CHANNELS.includes(channel)) throw new QrPipeError("unsupported-version", String(channel));
  return channel;
}

// ── the QR (§34.1) ─────────────────────────────────────────────────────────

/** `commit = SHA-256(lp8("flagship/qr-pipe/v3/commit") ‖ lp8(channel) ‖ ekPub)`. */
export function qrCommit(channel, ekPub) {
  checkChannel(channel);
  return sha256(concat(lp8(TAG_QR_PIPE_V3_COMMIT), lp8(channel), ekPub));
}

/** `https://<apex>/<path>#v=3&c=<channel>&s=<sid>&k=<commit>`. */
export function qrUrlV3(apex, path, qr) {
  if (qr.sid.length !== QR_SID_LEN || qr.commit.length !== 32) throw new QrPipeError("bad-encoding");
  return `https://${apex}/${path}#v=3&c=${checkChannel(qr.channel)}&s=${b64u(qr.sid)}&k=${b64u(qr.commit)}`;
}

/** Parses a v3 QR link (or its fragment) to `{ channel, sid, commit }`. */
export function parseQrV3(link) {
  const hash = link.indexOf("#");
  const frag = hash >= 0 ? link.slice(hash + 1) : link;
  const fields = new Map();
  for (const part of frag.split("&")) {
    const eq = part.indexOf("=");
    if (eq <= 0) throw new QrPipeError("bad-encoding");
    const k = part.slice(0, eq);
    if (fields.has(k)) throw new QrPipeError("bad-encoding");
    fields.set(k, part.slice(eq + 1));
  }
  if (!fields.has("v")) throw new QrPipeError("bad-encoding");
  if (fields.get("v") !== "3") throw new QrPipeError("unsupported-version", `v=${fields.get("v")}`);
  if (fields.size !== 4 || !fields.has("c") || !fields.has("s") || !fields.has("k")) throw new QrPipeError("bad-encoding");
  const channel = checkChannel(fields.get("c"));
  const sid = unb64u(fields.get("s"));
  const commit = unb64u(fields.get("k"));
  if (sid.length !== QR_SID_LEN || commit.length !== 32) throw new QrPipeError("bad-encoding");
  return { channel, sid, commit };
}

// ── key agreement and keys (§34.2-§34.3) ───────────────────────────────────

/** §34.3: `{ T, kDS, kSD, sas }` from the shared secret and the transcript inputs. */
export function qrKeys(channel, sid, ekPub, ct, ss) {
  const T = sha256(concat(lp8(TAG_QR_PIPE_V3), lp8(checkChannel(channel)), sid, ekPub, ct));
  const salt = enc.encode(TAG_QR_PIPE_V3);
  const kDS = hkdf(sha256, ss, salt, concat(enc.encode("d2s"), T), 32);
  const kSD = hkdf(sha256, ss, salt, concat(enc.encode("s2d"), T), 32);
  const s = hkdf(sha256, ss, salt, concat(enc.encode("sas"), T), 4);
  const n = ((s[0] << 24) >>> 0) + (s[1] << 16) + (s[2] << 8) + s[3];
  return { T, kDS, kSD, sas: String(n % 1_000_000).padStart(6, "0") };
}

function frameOf(x, want) {
  let o = x;
  if (typeof x === "string") {
    try {
      o = JSON.parse(x);
    } catch {
      throw new QrPipeError("bad-encoding");
    }
  }
  if (typeof o !== "object" || o === null || Array.isArray(o)) throw new QrPipeError("bad-encoding");
  const field = want === "reveal" ? "ek" : want === "encap" ? "ct" : "c";
  const keys = Object.keys(o).sort();
  if (o.t !== want || keys.length !== 2 || keys[0] !== field || keys[1] !== "t") throw new QrPipeError("bad-encoding");
  return o;
}

/** The displayer's side: a fresh X-Wing key for one session (never stored). `ekSeed`/`sid` are for vectors only. */
export class QrDisplayer {
  #ekSeed;
  #used = false;

  constructor(channel, opts = {}) {
    this.channel = checkChannel(channel);
    this.#ekSeed = opts.ekSeed ? Uint8Array.from(opts.ekSeed) : crypto.getRandomValues(new Uint8Array(32));
    this.sid = opts.sid ? Uint8Array.from(opts.sid) : crypto.getRandomValues(new Uint8Array(QR_SID_LEN));
    if (this.sid.length !== QR_SID_LEN) throw new QrPipeError("bad-encoding");
    this.ekPub = hybridSealKeygen(this.#ekSeed).publicKey;
    this.commit = qrCommit(channel, this.ekPub);
  }

  qr() {
    return { channel: this.channel, sid: this.sid, commit: this.commit };
  }

  url(apex, path = QR_PATHS[this.channel] ?? this.channel) {
    return qrUrlV3(apex, path, this.qr());
  }

  /** §34.2 step 1. */
  reveal() {
    return { t: "reveal", ek: b64u(this.ekPub) };
  }

  /** §34.2 step 3: decapsulates S's ciphertext; the session key is erased from this object afterwards. */
  acceptEncap(frame) {
    if (this.#used) throw new QrPipeError("decrypt-failed");
    const ct = unb64u(frameOf(frame, "encap").ct);
    if (ct.length !== HYBRID_SEAL_ENC_LEN) throw new QrPipeError("bad-encoding");
    let ss;
    try {
      ss = ml_kem768_x25519.decapsulate(ct, this.#ekSeed);
    } catch {
      throw new QrPipeError("decrypt-failed");
    } finally {
      this.#used = true;
      this.#ekSeed.fill(0);
    }
    try {
      return qrKeys(this.channel, this.sid, this.ekPub, ct, ss);
    } finally {
      ss.fill(0);
    }
  }
}

/**
 * The scanner's side (§34.2 steps 1-2): checks the revealed key against the QR's commitment (`qr-commit-mismatch`),
 * then the key itself (`bad-public-key`), and encapsulates. `eseed` (64 bytes) is for vectors only.
 */
export function qrScannerAccept(qr, revealFrame, opts = {}) {
  const ekPub = unb64u(frameOf(revealFrame, "reveal").ek);
  if (ekPub.length !== HYBRID_SEAL_PUBLIC_KEY_LEN) throw new QrPipeError("bad-encoding");
  const want = qrCommit(qr.channel, ekPub);
  let d = 0;
  for (let i = 0; i < 32; i++) d |= want[i] ^ qr.commit[i];
  if (d !== 0) throw new QrPipeError("qr-commit-mismatch");
  try {
    parseHybridSealPublicKey(ekPub);
  } catch {
    throw new QrPipeError("bad-public-key");
  }
  const coins = opts.eseed ?? crypto.getRandomValues(new Uint8Array(HYBRID_SEAL_RANDOMNESS_LEN));
  if (coins.length !== HYBRID_SEAL_RANDOMNESS_LEN) throw new QrPipeError("bad-encoding");
  const { cipherText, sharedSecret } = ml_kem768_x25519.encapsulate(ekPub, coins);
  try {
    return { encap: { t: "encap", ct: b64u(cipherText) }, keys: qrKeys(qr.channel, qr.sid, ekPub, cipherText, sharedSecret) };
  } finally {
    sharedSecret.fill(0);
    if (!opts.eseed) coins.fill(0);
  }
}

function nonceOf(counter) {
  const n = new Uint8Array(12);
  new DataView(n.buffer).setBigUint64(4, BigInt(counter));
  return n;
}

/**
 * The encrypted leg (§34.3): D seals with kDS and opens with kSD, S the reverse. Counters start at 0 per direction
 * and advance by one per message; an out-of-order, repeated or altered frame is `decrypt-failed`.
 */
export class QrSecureChannel {
  #keys;
  #sendKey;
  #recvKey;
  #sendCounter = 0;
  #recvCounter = 0;

  constructor(keys, role) {
    this.#keys = keys;
    this.role = role;
    this.#sendKey = role === "displayer" ? keys.kDS : keys.kSD;
    this.#recvKey = role === "displayer" ? keys.kSD : keys.kDS;
  }

  get sas() {
    return this.#keys.sas;
  }

  get transcript() {
    return this.#keys.T;
  }

  seal(object) {
    const pt = enc.encode(canonicalJson(object));
    const c = gcm(this.#sendKey, nonceOf(this.#sendCounter), this.#keys.T).encrypt(pt);
    this.#sendCounter++;
    return { t: "box", c: b64u(c) };
  }

  open(frame) {
    const c = unb64u(frameOf(frame, "box").c);
    let pt;
    try {
      pt = gcm(this.#recvKey, nonceOf(this.#recvCounter), this.#keys.T).decrypt(c);
    } catch {
      throw new QrPipeError("decrypt-failed");
    }
    this.#recvCounter++;
    let o;
    try {
      o = JSON.parse(dec.decode(pt));
    } catch {
      throw new QrPipeError("bad-encoding");
    }
    if (typeof o !== "object" || o === null || Array.isArray(o)) throw new QrPipeError("bad-encoding");
    return o;
  }
}
