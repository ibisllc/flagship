/**
 * QR pipe v3 (docs/architecture-v2/pq-suites.md §34.1-§34.3): the post-quantum channel two devices open through a
 * QR code and the `/qr-pipe` relay. The displayer D shows a commitment to a fresh X-Wing key; the scanner S checks
 * the revealed key against it and encapsulates; both derive direction keys and a 6-digit SAS from the X-Wing shared
 * secret and the transcript. S authenticates D by the commitment; D authenticates S by the SAS the human compares.
 * One version only (§26.1). Vectors: test-vectors/qr-pipe-v3/ (scripts/q01-vectors/qr-pipe-v3.mjs).
 */
import { ml_kem768_x25519 } from "@noble/post-quantum/hybrid.js";
import { gcm } from "@noble/ciphers/aes";
import { expand, extract } from "@noble/hashes/hkdf";
import { sha256 } from "@noble/hashes/sha256";
import type { Bytes } from "./types.js";
import { HYBRID_SEAL_ENC_LEN, HYBRID_SEAL_PUBLIC_KEY_LEN, HYBRID_SEAL_RANDOMNESS_LEN, hybridSealKeygen, parseHybridSealPublicKey } from "./pqHybrid.js";
import { canonicalJson } from "./webEnvelope.js";

export const TAG_QR_PIPE_V3 = "flagship/qr-pipe/v3";
export const TAG_QR_PIPE_V3_COMMIT = "flagship/qr-pipe/v3/commit";
export const QR_CHANNELS = ["enrol", "voici-sign-in", "call-handoff", "remote", "studio"] as const;
export type QrChannel = (typeof QR_CHANNELS)[number];
/** §34.1 `<path>` per channel; the others are fixed by their packages (P09, P10). */
export const QR_PATHS: Partial<Record<QrChannel, string>> = { enrol: "join" };
export const QR_SID_LEN = 16;

export type QrPipeCode = "unsupported-version" | "bad-encoding" | "bad-public-key" | "qr-commit-mismatch" | "decrypt-failed";

export class QrPipeError extends Error {
  constructor(readonly code: QrPipeCode, readonly got?: string) {
    super(got === undefined ? `qr-pipe-v3: ${code}` : `qr-pipe-v3: ${code} (${got})`);
  }
}

const enc = new TextEncoder();
const dec = new TextDecoder("utf-8", { fatal: true });

function concat(...parts: Bytes[]): Bytes {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}

function lp8(s: string): Bytes {
  const b = enc.encode(s);
  if (b.length > 255) throw new Error("lp8: too long");
  return concat(Uint8Array.of(b.length), b);
}

const B64U = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/** base64url without padding. */
export function b64u(b: Bytes): string {
  let out = "";
  for (let i = 0; i < b.length; i += 3) {
    const n = (b[i]! << 16) | ((b[i + 1] ?? 0) << 8) | (b[i + 2] ?? 0);
    out += B64U[(n >> 18) & 63]! + B64U[(n >> 12) & 63]!;
    if (i + 1 < b.length) out += B64U[(n >> 6) & 63]!;
    if (i + 2 < b.length) out += B64U[n & 63]!;
  }
  return out;
}

/** Strict base64url without padding: any other alphabet, padding or a non-canonical tail is `bad-encoding`. */
export function unb64u(s: unknown): Bytes {
  if (typeof s !== "string" || !/^[A-Za-z0-9_-]*$/.test(s) || s.length % 4 === 1) throw new QrPipeError("bad-encoding");
  const out = new Uint8Array(Math.floor((s.length * 3) / 4));
  let o = 0;
  for (let i = 0; i < s.length; i += 4) {
    const c = [0, 1, 2, 3].map((k) => (i + k < s.length ? B64U.indexOf(s[i + k]!) : 0));
    const n = (c[0]! << 18) | (c[1]! << 12) | (c[2]! << 6) | c[3]!;
    out[o++] = (n >> 16) & 255;
    if (i + 2 < s.length) out[o++] = (n >> 8) & 255;
    if (i + 3 < s.length) out[o++] = n & 255;
  }
  if (b64u(out) !== s) throw new QrPipeError("bad-encoding");
  return out;
}

function checkChannel(channel: unknown): QrChannel {
  if (typeof channel !== "string" || !(QR_CHANNELS as readonly string[]).includes(channel)) {
    throw new QrPipeError("unsupported-version", String(channel));
  }
  return channel as QrChannel;
}

// ── the QR (§34.1) ─────────────────────────────────────────────────────────

/** `commit = SHA-256(lp8("flagship/qr-pipe/v3/commit") ‖ lp8(channel) ‖ ekPub)`. */
export function qrCommit(channel: QrChannel, ekPub: Bytes): Bytes {
  checkChannel(channel);
  return sha256(concat(lp8(TAG_QR_PIPE_V3_COMMIT), lp8(channel), ekPub));
}

export interface QrV3 {
  channel: QrChannel;
  sid: Bytes;
  commit: Bytes;
}

/** `https://<apex>/<path>#v=3&c=<channel>&s=<sid>&k=<commit>`. */
export function qrUrlV3(apex: string, path: string, qr: QrV3): string {
  if (qr.sid.length !== QR_SID_LEN || qr.commit.length !== 32) throw new QrPipeError("bad-encoding");
  return `https://${apex}/${path}#v=3&c=${checkChannel(qr.channel)}&s=${b64u(qr.sid)}&k=${b64u(qr.commit)}`;
}

/** Parses a v3 QR link (or its fragment): `unsupported-version` for another `v` or channel, `bad-encoding` otherwise. */
export function parseQrV3(link: string): QrV3 {
  const hash = link.indexOf("#");
  const frag = hash >= 0 ? link.slice(hash + 1) : link;
  const fields = new Map<string, string>();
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

export interface QrKeys {
  /** Transcript hash T. */
  T: Bytes;
  kDS: Bytes;
  kSD: Bytes;
  /** Six digits with leading zeros. */
  sas: string;
}

/** §34.3 from the shared secret and the transcript inputs. */
export function qrKeys(channel: QrChannel, sid: Bytes, ekPub: Bytes, ct: Bytes, ss: Bytes): QrKeys {
  const T = sha256(concat(lp8(TAG_QR_PIPE_V3), lp8(checkChannel(channel)), sid, ekPub, ct));
  const prk = extract(sha256, ss, enc.encode(TAG_QR_PIPE_V3));
  try {
    const kDS = expand(sha256, prk, concat(enc.encode("d2s"), T), 32);
    const kSD = expand(sha256, prk, concat(enc.encode("s2d"), T), 32);
    const s = expand(sha256, prk, concat(enc.encode("sas"), T), 4);
    const n = ((s[0]! << 24) >>> 0) + (s[1]! << 16) + (s[2]! << 8) + s[3]!;
    return { T, kDS, kSD, sas: String(n % 1_000_000).padStart(6, "0") };
  } finally {
    prk.fill(0);
  }
}

export type QrFrame = { t: "reveal"; ek: string } | { t: "encap"; ct: string } | { t: "box"; c: string };

function frameOf(x: unknown, want: "reveal" | "encap" | "box"): Record<string, unknown> {
  let o = x;
  if (typeof x === "string") {
    try {
      o = JSON.parse(x);
    } catch {
      throw new QrPipeError("bad-encoding");
    }
  }
  if (typeof o !== "object" || o === null || Array.isArray(o)) throw new QrPipeError("bad-encoding");
  const r = o as Record<string, unknown>;
  const field = want === "reveal" ? "ek" : want === "encap" ? "ct" : "c";
  const keys = Object.keys(r).sort();
  if (r.t !== want || keys.length !== 2 || keys[0] !== field || keys[1] !== "t") throw new QrPipeError("bad-encoding");
  return r;
}

/** The displayer's side: a fresh X-Wing key for one session (never stored). `ekSeed`/`sid` are for vectors only. */
export class QrDisplayer {
  readonly sid: Bytes;
  readonly ekPub: Bytes;
  readonly commit: Bytes;
  private ekSeed: Bytes;
  private used = false;

  constructor(readonly channel: QrChannel, opts: { ekSeed?: Bytes; sid?: Bytes } = {}) {
    checkChannel(channel);
    this.ekSeed = opts.ekSeed ? Uint8Array.from(opts.ekSeed) : crypto.getRandomValues(new Uint8Array(32));
    this.sid = opts.sid ? Uint8Array.from(opts.sid) : crypto.getRandomValues(new Uint8Array(QR_SID_LEN));
    if (this.sid.length !== QR_SID_LEN) throw new QrPipeError("bad-encoding");
    this.ekPub = hybridSealKeygen(this.ekSeed).publicKey;
    this.commit = qrCommit(channel, this.ekPub);
  }

  qr(): QrV3 {
    return { channel: this.channel, sid: this.sid, commit: this.commit };
  }

  url(apex: string, path = QR_PATHS[this.channel] ?? this.channel): string {
    return qrUrlV3(apex, path, this.qr());
  }

  /** §34.2 step 1. */
  reveal(): QrFrame {
    return { t: "reveal", ek: b64u(this.ekPub) };
  }

  /** §34.2 step 3: decapsulates S's ciphertext; the session key is erased from this object afterwards. */
  acceptEncap(frame: unknown): QrKeys {
    if (this.used) throw new QrPipeError("decrypt-failed");
    const ct = unb64u(frameOf(frame, "encap").ct);
    if (ct.length !== HYBRID_SEAL_ENC_LEN) throw new QrPipeError("bad-encoding");
    let ss: Bytes;
    try {
      ss = ml_kem768_x25519.decapsulate(ct, this.ekSeed);
    } catch {
      throw new QrPipeError("decrypt-failed");
    } finally {
      this.used = true;
      this.ekSeed.fill(0);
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
export function qrScannerAccept(qr: QrV3, revealFrame: unknown, opts: { eseed?: Bytes } = {}): { encap: QrFrame; keys: QrKeys } {
  const ekPub = unb64u(frameOf(revealFrame, "reveal").ek);
  if (ekPub.length !== HYBRID_SEAL_PUBLIC_KEY_LEN) throw new QrPipeError("bad-encoding");
  const want = qrCommit(qr.channel, ekPub);
  let d = 0;
  for (let i = 0; i < 32; i++) d |= want[i]! ^ qr.commit[i]!;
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

function nonceOf(counter: number): Bytes {
  const n = new Uint8Array(12);
  new DataView(n.buffer).setBigUint64(4, BigInt(counter));
  return n;
}

/**
 * The encrypted leg (§34.3): D seals with kDS and opens with kSD, S the reverse. Counters start at 0 per direction
 * and advance by one per message; an out-of-order, repeated or altered frame is `decrypt-failed`.
 */
export class QrSecureChannel {
  private sendCounter = 0;
  private recvCounter = 0;
  private readonly sendKey: Bytes;
  private readonly recvKey: Bytes;

  constructor(private readonly keys: QrKeys, readonly role: "displayer" | "scanner") {
    this.sendKey = role === "displayer" ? keys.kDS : keys.kSD;
    this.recvKey = role === "displayer" ? keys.kSD : keys.kDS;
  }

  get sas(): string {
    return this.keys.sas;
  }

  get transcript(): Bytes {
    return this.keys.T;
  }

  seal(object: Record<string, unknown>): QrFrame {
    const pt = enc.encode(canonicalJson(object));
    const c = gcm(this.sendKey, nonceOf(this.sendCounter), this.keys.T).encrypt(pt);
    this.sendCounter++;
    return { t: "box", c: b64u(c) };
  }

  open(frame: unknown): Record<string, unknown> {
    const c = unb64u(frameOf(frame, "box").c);
    let pt: Bytes;
    try {
      pt = gcm(this.recvKey, nonceOf(this.recvCounter), this.keys.T).decrypt(c);
    } catch {
      throw new QrPipeError("decrypt-failed");
    }
    this.recvCounter++;
    let o: unknown;
    try {
      o = JSON.parse(dec.decode(pt));
    } catch {
      throw new QrPipeError("bad-encoding");
    }
    if (typeof o !== "object" || o === null || Array.isArray(o)) throw new QrPipeError("bad-encoding");
    return o as Record<string, unknown>;
  }
}
