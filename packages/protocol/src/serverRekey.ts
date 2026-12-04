/**
 * Per-server re-keys after an account-key change (docs/account-key-rotation.md "Servers").
 *
 * A removed device that held the old UMK can still compute every key derived from it. The keys a
 * server holds that come from the UMK are the account's gossip key (CGK) and the server's own
 * workload key (SWK); each is replaced by the same derivation under the new UMK, hybrid-sealed to the
 * box's receive key (boxKem.ts, pq-suites.md §23) and signed by the admin root (`flagship/cgk-rekey/v1`, `flagship/swk-rekey/v1`,
 * accountKeyRotation.ts). An SWK re-key names the key it replaces by a commitment, so a box applies
 * it only on top of the key it holds:
 *
 *   swkCommit = SHA-256( UTF-8("flagship/swk-commit/v1|") || SWK )        (lowercase hex)
 *
 * The lane carrier (what `.com` keeps and the box reads, `POST|GET /api/server/:host/rekey-deposit`):
 *
 *   { "kind": "cgk-rekey" | "swk-rekey", "rekey": { ...fields }, "signatureHex": "<admin root>",
 *     "pqSignature"?: { "suite", "signature" } }
 *
 * `pqSignature` is the admin root's hybrid signature over the same canonical bytes; a strict box
 * takes a re-key only with it. Vectors: packages/protocol/test-vectors/server-rekey/vectors.json.
 *
 * The disk's keyslot (`flagship/disk-rekey/v1`, kind `disk-rekey`): a removed device may have kept the
 * disk passphrase, so the box puts a fresh one in a new keyslot and kills the old one. The admin device
 * sends the passphrase the disk opens with now (from `.com`'s copy), hybrid-sealed to the box's receive key
 * (purpose flagship/disk-rekey-seal/v1, context [serverDomain]) as
 *
 *   UTF-8 "flagship/disk-rekey-key/v1|<serverDomain>|<toEpoch>|<diskKeyHex>"
 *
 * (keyd opens a sealed message of exactly that shape and nothing else of the kind), signed by the admin
 * root like the others and confirmed by the new account key: `confirmHex` is the new IRK's signature over
 * the same canonical bytes.
 */
import { sha256 } from "@noble/hashes/sha256";
import { resolveMsgSigner, type MsgSigner } from "./canonicalBase.js";
import { canonicalCgkRekey, canonicalDiskRekey, canonicalSwkRekey, type CgkRekey, type DiskRekey, type SwkRekey } from "./accountKeyRotation.js";
import { PURPOSE_CGK_REKEY_SEAL, PURPOSE_DISK_REKEY_SEAL, PURPOSE_SWK_REKEY_SEAL, sealToBox } from "./boxKem.js";
import type { Bytes } from "./types.js";

export const TAG_SWK_COMMIT = "flagship/swk-commit/v1";
export const TAG_DISK_REKEY_KEY = "flagship/disk-rekey-key/v1";
export type RekeyKind = "cgk-rekey" | "swk-rekey" | "disk-rekey";

export interface RekeyPqSignature {
  suite: string;
  signature: string;
}

export type RekeyCarrier =
  | { kind: "cgk-rekey"; rekey: CgkRekey; signatureHex: string; pqSignature?: RekeyPqSignature }
  | { kind: "swk-rekey"; rekey: SwkRekey; signatureHex: string; pqSignature?: RekeyPqSignature }
  | { kind: "disk-rekey"; rekey: DiskRekey; signatureHex: string; confirmHex: string; pqSignature?: RekeyPqSignature };

const HEX = /^(?:[0-9a-f]{2})+$/;
const HEX64 = /^[0-9a-f]{64}$/;
const SIG = /^[0-9a-f]{128}$/;

function toHex(b: Bytes): string {
  return Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
}

export function swkCommitHex(swk: Bytes): string {
  if (swk.length !== 32) throw new Error("SWK must be 32 bytes");
  const tag = new TextEncoder().encode(`${TAG_SWK_COMMIT}|`);
  const buf = new Uint8Array(tag.length + 32);
  buf.set(tag, 0);
  buf.set(swk, tag.length);
  return toHex(sha256(buf));
}

/** The canonical bytes a carrier's signatures cover. Throws on a malformed re-key. */
export function rekeyCanonical(c: Pick<RekeyCarrier, "kind" | "rekey">): Bytes {
  if (c.kind === "disk-rekey") return canonicalDiskRekey(c.rekey as DiskRekey);
  return c.kind === "cgk-rekey" ? canonicalCgkRekey(c.rekey as CgkRekey) : canonicalSwkRekey(c.rekey as SwkRekey);
}

const DISK_KEY_PLAIN = /^flagship\/disk-rekey-key\/v1\|([a-z0-9.-]{1,253})\|(0|[1-9][0-9]{0,15})\|((?:[0-9a-f]{2}){16,256})$/;

/** What a disk re-key seals: the disk passphrase, bound to the box and the epoch. */
export function diskRekeyKeyPlain(serverDomain: string, toEpoch: number, diskKey: Bytes): Bytes {
  if (diskKey.length < 16 || diskKey.length > 256) throw new Error("a disk key is 16 to 256 bytes");
  return new TextEncoder().encode(`${TAG_DISK_REKEY_KEY}|${serverDomain.toLowerCase()}|${toEpoch}|${toHex(diskKey)}`);
}

/** The disk passphrase out of an opened disk re-key, or null when it is not one for this box and epoch. */
export function parseDiskRekeyKeyPlain(plain: Bytes, serverDomain: string, toEpoch: number): Uint8Array | null {
  let text: string;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(plain);
  } catch {
    return null;
  }
  const m = DISK_KEY_PLAIN.exec(text);
  if (!m || m[1] !== serverDomain.toLowerCase() || Number(m[2]) !== toEpoch) return null;
  return Uint8Array.from(m[3]!.match(/../g)!.map((h) => parseInt(h, 16)));
}

/** Phone side: the disk re-key for one box: the passphrase it opens with now, sealed to it; admin root and new IRK sign. */
export function buildDiskRekey(args: { serverDomain: string; toEpoch: number; diskKey: Bytes; boxKemPub: Bytes; issuedAt: number; adminRoot: MsgSigner; newIrk: MsgSigner }): RekeyCarrier {
  const serverDomain = args.serverDomain.toLowerCase();
  const sealed = sealToBox({ boxKemPub: args.boxKemPub, purpose: PURPOSE_DISK_REKEY_SEAL, serverDomain, plaintext: diskRekeyKeyPlain(serverDomain, args.toEpoch, args.diskKey), issuedAt: args.issuedAt });
  const rekey: DiskRekey = { serverDomain, toEpoch: args.toEpoch, sealedHex: toHex(sealed), issuedAt: args.issuedAt };
  const canonical = canonicalDiskRekey(rekey);
  return { kind: "disk-rekey", rekey, signatureHex: toHex(resolveMsgSigner(args.adminRoot)(canonical)), confirmHex: toHex(resolveMsgSigner(args.newIrk)(canonical)) };
}

/** Phone side: the CGK re-key for one box, sealed to its receive key and signed by the admin root. */
export function buildCgkRekey(args: { serverDomain: string; toEpoch: number; cgk: Bytes; boxKemPub: Bytes; issuedAt: number; adminRoot: MsgSigner }): RekeyCarrier {
  if (args.cgk.length !== 32) throw new Error("CGK must be 32 bytes");
  const serverDomain = args.serverDomain.toLowerCase();
  const sealed = sealToBox({ boxKemPub: args.boxKemPub, purpose: PURPOSE_CGK_REKEY_SEAL, serverDomain, toEpoch: args.toEpoch, plaintext: args.cgk, issuedAt: args.issuedAt });
  const rekey: CgkRekey = { serverDomain, toEpoch: args.toEpoch, sealedHex: toHex(sealed), issuedAt: args.issuedAt };
  return { kind: "cgk-rekey", rekey, signatureHex: toHex(resolveMsgSigner(args.adminRoot)(canonicalCgkRekey(rekey))) };
}

/** Phone side: the SWK re-key for one box (the old key's commitment, the new key sealed to the box). */
export function buildSwkRekey(args: { serverDomain: string; toEpoch: number; oldSwk: Bytes; newSwk: Bytes; boxKemPub: Bytes; issuedAt: number; adminRoot: MsgSigner }): RekeyCarrier {
  if (args.newSwk.length !== 32) throw new Error("SWK must be 32 bytes");
  const serverDomain = args.serverDomain.toLowerCase();
  const rekey: SwkRekey = {
    serverDomain,
    toEpoch: args.toEpoch,
    oldSwkCommitHex: swkCommitHex(args.oldSwk),
    sealedHex: toHex(sealToBox({ boxKemPub: args.boxKemPub, purpose: PURPOSE_SWK_REKEY_SEAL, serverDomain, toEpoch: args.toEpoch, plaintext: args.newSwk, issuedAt: args.issuedAt })),
    issuedAt: args.issuedAt,
  };
  return { kind: "swk-rekey", rekey, signatureHex: toHex(resolveMsgSigner(args.adminRoot)(canonicalSwkRekey(rekey))) };
}

function num(v: unknown): number | null {
  return typeof v === "number" && Number.isSafeInteger(v) && v >= 0 ? v : null;
}

/** Shape-checks an untrusted carrier (no signature check); null when anything is off. */
export function parseRekeyCarrier(raw: unknown): RekeyCarrier | null {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  const o = raw as Record<string, unknown>;
  const r = o.rekey as Record<string, unknown> | undefined;
  if (!r || typeof r !== "object") return null;
  if (typeof o.signatureHex !== "string" || !SIG.test(o.signatureHex)) return null;
  const serverDomain = typeof r.serverDomain === "string" ? r.serverDomain : null;
  const toEpoch = num(r.toEpoch);
  const issuedAt = num(r.issuedAt);
  const sealedHex = typeof r.sealedHex === "string" && HEX.test(r.sealedHex) && r.sealedHex.length <= 8192 ? r.sealedHex : null;
  if (!serverDomain || toEpoch === null || toEpoch < 1 || issuedAt === null || !sealedHex) return null;
  let pqSignature: RekeyPqSignature | undefined;
  if (o.pqSignature !== undefined && o.pqSignature !== null) {
    const p = o.pqSignature as Record<string, unknown>;
    if (typeof p !== "object" || typeof p.suite !== "string" || typeof p.signature !== "string" || !HEX.test(p.signature)) return null;
    pqSignature = { suite: p.suite, signature: p.signature };
  }
  let out: RekeyCarrier;
  if (o.kind === "cgk-rekey") {
    out = { kind: "cgk-rekey", rekey: { serverDomain, toEpoch, sealedHex, issuedAt }, signatureHex: o.signatureHex };
  } else if (o.kind === "disk-rekey") {
    if (typeof o.confirmHex !== "string" || !SIG.test(o.confirmHex)) return null;
    out = { kind: "disk-rekey", rekey: { serverDomain, toEpoch, sealedHex, issuedAt }, signatureHex: o.signatureHex, confirmHex: o.confirmHex };
  } else if (o.kind === "swk-rekey") {
    if (typeof r.oldSwkCommitHex !== "string" || !HEX64.test(r.oldSwkCommitHex)) return null;
    out = { kind: "swk-rekey", rekey: { serverDomain, toEpoch, oldSwkCommitHex: r.oldSwkCommitHex, sealedHex, issuedAt }, signatureHex: o.signatureHex };
  } else {
    return null;
  }
  try {
    rekeyCanonical(out);
  } catch {
    return null;
  }
  return pqSignature ? { ...out, pqSignature } : out;
}
