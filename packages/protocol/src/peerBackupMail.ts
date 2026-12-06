/**
 * The sealed envelope an owner sends to a holder's mailbox through the relay
 * (docs/peer-backup.md §5.3). The relay sees the mailbox id, sizes and
 * timing; nothing else.
 *
 *   request  = 0x02 ‖ enc(1120) ‖ nonce(12) ‖ AES-256-GCM(kReq, nonce, plaintext, aad = mailboxId)
 *   response = 0x02 ‖ nonce(12) ‖ AES-256-GCM(kResp, nonce, plaintext, aad = mailboxId)
 *   (enc, ss) = X-Wing.Encaps(holderXPub)   (ML-KEM-768 + X25519, 1216-byte key, 32-byte seed secret)
 *   kReq/kResp = HKDF(ss, salt = mailboxId, info "flagship/pb-mail/v2|req" / "|resp")
 *
 * Version 0x01 (classical X25519) is refused, never read (Q01 P36, B-17): the mail is box to box and both ends are ours.
 *   plaintext  = u32 BE headerLen ‖ header JSON (UTF-8) ‖ raw body
 */
import { gcm } from "@noble/ciphers/aes";
import { ml_kem768_x25519 } from "@noble/post-quantum/hybrid.js";
import { hkdf } from "@noble/hashes/hkdf";
import { sha256 } from "@noble/hashes/sha256";
import { HYBRID_SEAL_ENC_LEN, HYBRID_SEAL_RANDOMNESS_LEN, HYBRID_SEAL_SECRET_KEY_LEN, hybridSealKeygen, parseHybridSealPublicKey } from "./pqHybrid.js";
import type { Bytes } from "./types.js";

const te = new TextEncoder();
const td = new TextDecoder();
const VERSION = 0x02;
const ENC = HYBRID_SEAL_ENC_LEN;
const REQ_HEAD = 1 + ENC + 12;
const MAX_HEADER = 256 * 1024;

/**
 * AES-256-GCM. The default is pure JS (runs anywhere); a box passes
 * node:crypto's, which is far faster on multi-megabyte bricks.
 */
export interface PbAead {
  seal(key: Bytes, nonce: Bytes, aad: Bytes, plaintext: Bytes): Bytes;
  /** Throws when the tag doesn't verify. */
  open(key: Bytes, nonce: Bytes, aad: Bytes, ciphertext: Bytes): Bytes;
}

export const nobleAead: PbAead = {
  seal: (key, nonce, aad, pt) => gcm(key, nonce, aad).encrypt(pt),
  open: (key, nonce, aad, ct) => gcm(key, nonce, aad).decrypt(ct),
};

export interface PbMailMessage {
  header: Record<string, unknown>;
  body: Bytes;
}

export interface PbMailKeys {
  req: Bytes;
  resp: Bytes;
}

function keysFrom(shared: Bytes, mailboxId: string): PbMailKeys {
  const salt = te.encode(mailboxId);
  return {
    req: hkdf(sha256, shared, salt, te.encode("flagship/pb-mail/v2|req"), 32),
    resp: hkdf(sha256, shared, salt, te.encode("flagship/pb-mail/v2|resp"), 32),
  };
}

/** A holder's mail key: a 32-byte X-Wing seed and its 1216-byte public key. */
export function pbGenerateXKeypair(seed: Bytes = crypto.getRandomValues(new Uint8Array(HYBRID_SEAL_SECRET_KEY_LEN))): { secretKey: Bytes; publicKey: Bytes } {
  const k = hybridSealKeygen(seed);
  return { secretKey: k.secretKey, publicKey: k.publicKey };
}

export function pbXPublicKey(secretKey: Bytes): Bytes {
  return hybridSealKeygen(secretKey).publicKey;
}

export function encodePbMailPlaintext(m: PbMailMessage): Bytes {
  const h = te.encode(JSON.stringify(m.header));
  if (h.length > MAX_HEADER) throw new Error("mail header too large");
  const out = new Uint8Array(4 + h.length + m.body.length);
  new DataView(out.buffer).setUint32(0, h.length);
  out.set(h, 4);
  out.set(m.body, 4 + h.length);
  return out;
}

/** Decode a plaintext; also returns the exact header string (signatures cover it). */
export function decodePbMailPlaintext(p: Bytes): PbMailMessage & { headerJson: string } {
  if (p.length < 4) throw new Error("mail too short");
  const len = new DataView(p.buffer, p.byteOffset, p.byteLength).getUint32(0);
  if (len > MAX_HEADER || 4 + len > p.length) throw new Error("bad mail header length");
  const headerJson = td.decode(p.subarray(4, 4 + len));
  const header = JSON.parse(headerJson) as unknown;
  if (typeof header !== "object" || header === null || Array.isArray(header)) throw new Error("bad mail header");
  return { header: header as Record<string, unknown>, headerJson, body: p.subarray(4 + len) };
}

/** Owner side: seal a request. Keep `keys.resp` to open the reply. `opts.eseed` (64 bytes) is for vectors only. */
export function sealPbMailRequest(
  holderXPub: Bytes,
  mailboxId: string,
  plaintext: Bytes,
  opts: { eseed?: Bytes; nonce?: Bytes; aead?: PbAead } = {},
): { envelope: Bytes; keys: PbMailKeys } {
  parseHybridSealPublicKey(holderXPub);
  const { cipherText, sharedSecret } = ml_kem768_x25519.encapsulate(holderXPub, opts.eseed ?? crypto.getRandomValues(new Uint8Array(HYBRID_SEAL_RANDOMNESS_LEN)));
  const keys = keysFrom(sharedSecret, mailboxId);
  const nonce = opts.nonce ?? crypto.getRandomValues(new Uint8Array(12));
  const ct = (opts.aead ?? nobleAead).seal(keys.req, nonce, te.encode(mailboxId), plaintext);
  const envelope = new Uint8Array(REQ_HEAD + ct.length);
  envelope[0] = VERSION;
  envelope.set(cipherText, 1);
  envelope.set(nonce, 1 + ENC);
  envelope.set(ct, REQ_HEAD);
  return { envelope, keys };
}

/** Holder side: open a request. Throws on anything that isn't sealed to this key (a version 1 envelope included). */
export function openPbMailRequest(
  holderXSecret: Bytes,
  mailboxId: string,
  envelope: Bytes,
  aead: PbAead = nobleAead,
): { plaintext: Bytes; keys: PbMailKeys } {
  if (envelope.length < REQ_HEAD + 16 || envelope[0] !== VERSION) throw new Error("not a peer-backup envelope");
  const sharedSecret = ml_kem768_x25519.decapsulate(envelope.subarray(1, 1 + ENC), holderXSecret);
  const keys = keysFrom(sharedSecret, mailboxId);
  const plaintext = aead.open(keys.req, envelope.subarray(1 + ENC, REQ_HEAD), te.encode(mailboxId), envelope.subarray(REQ_HEAD));
  return { plaintext, keys };
}

export function sealPbMailResponse(keys: PbMailKeys, mailboxId: string, plaintext: Bytes, nonce?: Bytes, aead: PbAead = nobleAead): Bytes {
  const n = nonce ?? crypto.getRandomValues(new Uint8Array(12));
  const ct = aead.seal(keys.resp, n, te.encode(mailboxId), plaintext);
  const out = new Uint8Array(1 + 12 + ct.length);
  out[0] = VERSION;
  out.set(n, 1);
  out.set(ct, 13);
  return out;
}

export function openPbMailResponse(keys: PbMailKeys, mailboxId: string, envelope: Bytes, aead: PbAead = nobleAead): Bytes {
  if (envelope.length < 13 + 16 || envelope[0] !== VERSION) throw new Error("not a peer-backup reply");
  return aead.open(keys.resp, envelope.subarray(1, 13), te.encode(mailboxId), envelope.subarray(13));
}
