/**
 * The disk key `.com` keeps for an account's devices, quantum-safe (pq-suites.md §24, 0.5 gate B-12).
 *
 * Account receive key. An X-Wing seed derived from the account root like every other account key:
 *   accountKemSeed = HKDF-SHA256(UMK, salt = "", info = "flagship/account-kem/v1", 32)
 * so every device of the account and a cloud recovery open what is sealed to it, and an account-key change
 * (a new UMK) gives a new one. Its public half is vouched for by the account key (IRK) and kept on `.com`:
 *   flagship/account-kem-binding/v1|<username>|<irkPubHex>|<kemKeyIdHex>|<issuedAt>          (IRK, Ed25519)
 * (`PUT|GET /api/accounts/:u/account-kem`, D1 0182). The installer and the box (a keyslot change) verify it
 * under the IRK they pin before sealing.
 *
 * Deposit. The disk passphrase is `flagship/hybrid-seal/v1` to the account receive key, purpose
 * `flagship/luks-deposit/v2`, sender id 32 zero bytes, context [utf8(serverDomain)]. `.com` takes only that
 * form from a box. A box installed before 0.5 has a copy sealed to the IRK's X25519 form: a device that opens
 * it (the migration read, refused after `CLASSICAL_DEPOSIT_READ_UNTIL`) seals it again here and posts it with
 *   flagship/luks-deposit-hybrid/v1|<serverDomain>|<sealedKeyDigestHex>|<replacesDigestHex>|<issuedAt>  (IRK)
 * and `.com` replaces the classical copy (`POST /api/server/:host/sealed-luks-key/hybrid`). A classical copy is
 * never stored again.
 * Vectors: test-vectors/disk-deposit/vectors.json (tools/disk-deposit-vectors.ts).
 */
import { hkdf } from "@noble/hashes/hkdf";
import { sha256 } from "@noble/hashes/sha256";
import { ed, isAcceptableEd25519PublicKey } from "./edSync.js";
import { isV2Sealed } from "./bootUnlockV2.js";
import {
  SUITE_HYBRID_SEAL_V1,
  decodeEnvelopeHeader,
  hybridOpen,
  hybridSeal,
  hybridSealKeygen,
  hybridSealWithRandomness,
  parseHybridSealPublicKey,
  pqKeyId,
} from "./pqHybrid.js";
import type { Bytes } from "./types.js";

export const INFO_ACCOUNT_KEM = "flagship/account-kem/v1";
export const TAG_ACCOUNT_KEM_BINDING = "flagship/account-kem-binding/v1";
export const PURPOSE_LUKS_DEPOSIT_V2 = "flagship/luks-deposit/v2";
export const TAG_LUKS_DEPOSIT_HYBRID = "flagship/luks-deposit-hybrid/v1";
/** After this time `.com` serves no classical (X25519) copy any more: every box must have unlocked once to migrate. */
export const CLASSICAL_DEPOSIT_READ_UNTIL = Date.UTC(2027, 5, 30);

const DOMAIN = /^(?=.{1,253}$)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$/;
const USERNAME = /^[a-z0-9][a-z0-9-]{0,62}$/;
const HEX32 = /^[0-9a-f]{64}$/;
const enc = new TextEncoder();
const toHex = (b: Bytes) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
const fromHex = (h: string): Bytes => Uint8Array.from(h.match(/../g) ?? [], (x) => parseInt(x, 16));

export class DiskDepositError extends Error {
  constructor(readonly code: "account-kem-malformed" | "account-kem-irk" | "account-kem-signature" | "deposit-not-hybrid" | "deposit-malformed") {
    super(code);
    this.name = "DiskDepositError";
  }
}
const fail = (code: DiskDepositError["code"]): never => {
  throw new DiskDepositError(code);
};

/** The account receive key's seed from the account root. */
export function deriveAccountKemSeed(umkSeed: Bytes): Bytes {
  if (umkSeed.length !== 32) fail("account-kem-malformed");
  return hkdf(sha256, umkSeed, new Uint8Array(0), enc.encode(INFO_ACCOUNT_KEM), 32);
}

export function accountKemPublicKey(umkSeed: Bytes): Bytes {
  return hybridSealKeygen(deriveAccountKemSeed(umkSeed)).publicKey;
}

export function accountKemKeyIdHex(kemPub: Bytes): string {
  return toHex(pqKeyId(SUITE_HYBRID_SEAL_V1, kemPub));
}

export interface AccountKemStatement {
  username: string;
  irkPubHex: string;
  kemPubHex: string;
  issuedAt: number;
}
export interface AccountKemWire extends AccountKemStatement {
  v: 1;
  signature: string;
}

function checkStatement(s: AccountKemStatement): void {
  if (typeof s.username !== "string" || !USERNAME.test(s.username)) fail("account-kem-malformed");
  if (typeof s.irkPubHex !== "string" || !HEX32.test(s.irkPubHex)) fail("account-kem-malformed");
  if (typeof s.kemPubHex !== "string" || s.kemPubHex.length !== 2432 || !/^[0-9a-f]+$/.test(s.kemPubHex)) fail("account-kem-malformed");
  if (!Number.isSafeInteger(s.issuedAt) || s.issuedAt < 0) fail("account-kem-malformed");
  try {
    parseHybridSealPublicKey(fromHex(s.kemPubHex));
  } catch {
    fail("account-kem-malformed");
  }
}

export function canonicalAccountKemBinding(s: AccountKemStatement): Bytes {
  checkStatement(s);
  return enc.encode([TAG_ACCOUNT_KEM_BINDING, s.username, s.irkPubHex, accountKemKeyIdHex(fromHex(s.kemPubHex)), String(s.issuedAt)].join("|"));
}

/** Device side: the account receive key from the UMK, vouched for by the account key `irkSign`. */
export function signAccountKemBinding(args: { username: string; umkSeed: Bytes; irkPubHex: string; issuedAt: number; irkSign: (msg: Bytes) => Bytes }): AccountKemWire {
  const s = { username: args.username.toLowerCase(), irkPubHex: args.irkPubHex.toLowerCase(), kemPubHex: toHex(accountKemPublicKey(args.umkSeed)), issuedAt: args.issuedAt };
  return { v: 1, ...s, signature: toHex(args.irkSign(canonicalAccountKemBinding(s))) };
}

/**
 * Verifies the account receive key under the IRK the verifier pins (the installer: the recipe's authCode
 * key; the box: its owner key; `.com`: the account's registered key). Codes: `account-kem-malformed`,
 * `account-kem-irk` (another account or key), `account-kem-signature`.
 */
export function verifyAccountKemBinding(wire: unknown, expect: { username: string; irkPubHex: string }): Bytes {
  if (typeof wire !== "object" || wire === null || Array.isArray(wire)) return fail("account-kem-malformed");
  const o = wire as Record<string, unknown>;
  if (Object.keys(o).sort().join(",") !== "irkPubHex,issuedAt,kemPubHex,signature,username,v" || o.v !== 1) fail("account-kem-malformed");
  const w = o as unknown as AccountKemWire;
  checkStatement(w);
  if (typeof w.signature !== "string" || !/^[0-9a-f]{128}$/.test(w.signature)) fail("account-kem-malformed");
  if (w.username !== expect.username.toLowerCase() || w.irkPubHex !== expect.irkPubHex.toLowerCase()) fail("account-kem-irk");
  if (!isAcceptableEd25519PublicKey(fromHex(w.irkPubHex))) fail("account-kem-irk");
  let ok = false;
  try {
    ok = ed.verify(fromHex(w.signature), canonicalAccountKemBinding(w), fromHex(w.irkPubHex));
  } catch {
    ok = false;
  }
  if (!ok) fail("account-kem-signature");
  return fromHex(w.kemPubHex);
}

function depositContext(serverDomain: string): Bytes[] {
  const d = serverDomain.toLowerCase();
  if (!DOMAIN.test(d)) fail("deposit-malformed");
  return [enc.encode(d)];
}

/** The box's (or a device's) deposit: the disk passphrase sealed to the account receive key. */
export function sealDiskDeposit(args: { accountKemPub: Bytes; serverDomain: string; diskKey: Bytes; issuedAt: number; eseed?: Bytes }): Bytes {
  if (args.diskKey.length < 16 || args.diskKey.length > 256) fail("deposit-malformed");
  const opts = { purpose: PURPOSE_LUKS_DEPOSIT_V2, senderKeyId: new Uint8Array(32), issuedAt: args.issuedAt };
  const ctx = depositContext(args.serverDomain);
  return args.eseed
    ? hybridSealWithRandomness(args.accountKemPub, opts, ctx, args.diskKey, args.eseed)
    : hybridSeal(args.accountKemPub, opts, ctx, args.diskKey);
}

/** A device opens a hybrid deposit with the account receive key. Throws the hybrid seal's codes. */
export function openDiskDeposit(args: { umkSeed: Bytes; serverDomain: string; sealed: Bytes }): Bytes {
  return hybridOpen(deriveAccountKemSeed(args.umkSeed), PURPOSE_LUKS_DEPOSIT_V2, depositContext(args.serverDomain), args.sealed).plaintext;
}

/** Whether a stored deposit is the hybrid form (else the pre-0.5 X25519 copy, read only to migrate). */
export function isHybridDeposit(sealed: Bytes): boolean {
  return isV2Sealed(sealed);
}

/** `.com`'s shape check on a deposit it is asked to keep: a hybrid seal with the deposit purpose, public data only. */
export function checkHybridDeposit(sealed: Bytes): void {
  if (!isV2Sealed(sealed)) fail("deposit-not-hybrid");
  try {
    const { header } = decodeEnvelopeHeader(sealed);
    if (header.suite !== SUITE_HYBRID_SEAL_V1 || header.purpose !== PURPOSE_LUKS_DEPOSIT_V2) fail("deposit-not-hybrid");
  } catch (e) {
    if (e instanceof DiskDepositError) throw e;
    fail("deposit-not-hybrid");
  }
}

export interface LuksDepositHybrid {
  serverDomain: string;
  sealedKeyDigestHex: string;
  replacesDigestHex: string;
  issuedAt: number;
}

export function canonicalLuksDepositHybrid(m: LuksDepositHybrid): Bytes {
  if (!DOMAIN.test(m.serverDomain) || !HEX32.test(m.sealedKeyDigestHex) || !HEX32.test(m.replacesDigestHex) || !Number.isSafeInteger(m.issuedAt) || m.issuedAt < 0) {
    fail("deposit-malformed");
  }
  return enc.encode([TAG_LUKS_DEPOSIT_HYBRID, m.serverDomain, m.sealedKeyDigestHex, m.replacesDigestHex, String(m.issuedAt)].join("|"));
}

/**
 * Device side, once: the classical copy it just opened, sealed again to the account receive key, with the IRK's
 * consent naming the copy it replaces. The body of `POST /api/server/:host/sealed-luks-key/hybrid`.
 */
export function buildDiskDepositMigration(args: {
  serverDomain: string;
  diskKey: Bytes;
  classicalSealed: Bytes;
  umkSeed: Bytes;
  issuedAt: number;
  irkSign: (msg: Bytes) => Bytes;
}): { migration: LuksDepositHybrid; signatureHex: string; sealedKey: string } {
  const serverDomain = args.serverDomain.toLowerCase();
  const sealed = sealDiskDeposit({ accountKemPub: accountKemPublicKey(args.umkSeed), serverDomain, diskKey: args.diskKey, issuedAt: args.issuedAt });
  const migration = { serverDomain, sealedKeyDigestHex: toHex(sha256(sealed)), replacesDigestHex: toHex(sha256(args.classicalSealed)), issuedAt: args.issuedAt };
  return { migration, signatureHex: toHex(args.irkSign(canonicalLuksDepositHybrid(migration))), sealedKey: toHex(sealed) };
}

export function verifyLuksDepositHybrid(m: LuksDepositHybrid, signatureHex: string, irkPubHex: string): boolean {
  try {
    return ed.verify(fromHex(signatureHex), canonicalLuksDepositHybrid(m), fromHex(irkPubHex));
  } catch {
    return false;
  }
}
