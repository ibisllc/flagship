// The disk key's copy on `.com`, quantum-safe (pq-suites.md §24; packages/protocol/src/diskDeposit.ts, same bytes
// and codes). The copy is hybrid-sealed (X-Wing) to the account receive key, derived from the account root:
//   accountKemSeed = HKDF-SHA256(UMK, salt "", info "flagship/account-kem/v1")
// whose public half the account key (IRK) vouches for on `.com` (flagship/account-kem-binding/v1), so the installer
// and the box can seal to it. A server installed before 0.5 still has an X25519 copy: the browser that opens it
// seals the same key again and moves it (`/sealed-luks-key/hybrid`), once, before `.com` stops serving it.
// Vectors: packages/protocol/test-vectors/disk-deposit.

import { sha256 } from "../vendor/noble-post-quantum/pq-seal.js";
import { hybridOpen, hybridSeal, hybridSealKeygen, hybridSealWithRandomness, pqKeyId, SUITE_HYBRID_SEAL_V1 } from "./voiciCore.js";
import { hkdf32, bytesToHex, hexToBytes } from "../keystore.js";

export const INFO_ACCOUNT_KEM = "flagship/account-kem/v1";
export const TAG_ACCOUNT_KEM_BINDING = "flagship/account-kem-binding/v1";
export const PURPOSE_LUKS_DEPOSIT_V2 = "flagship/luks-deposit/v2";
export const TAG_LUKS_DEPOSIT_HYBRID = "flagship/luks-deposit-hybrid/v1";
const MAGIC = new TextEncoder().encode("flagship/envelope/v2");
const enc = new TextEncoder();

export async function deriveAccountKemSeed(umkSeed) {
  if (!(umkSeed instanceof Uint8Array) || umkSeed.length !== 32) throw new Error("account-kem-malformed");
  return hkdf32(umkSeed, INFO_ACCOUNT_KEM);
}

export async function accountKemPublicKey(umkSeed) {
  return hybridSealKeygen(await deriveAccountKemSeed(umkSeed)).publicKey;
}

export function accountKemKeyIdHex(kemPub) {
  return bytesToHex(pqKeyId(SUITE_HYBRID_SEAL_V1, kemPub));
}

export function canonicalAccountKemBinding({ username, irkPubHex, kemPubHex, issuedAt }) {
  return enc.encode([TAG_ACCOUNT_KEM_BINDING, username, irkPubHex, accountKemKeyIdHex(hexToBytes(kemPubHex)), String(issuedAt)].join("|"));
}

/** The binding wire, signed by the account key (`irkSign(bytes) -> signature`). */
export async function signAccountKemBinding({ username, umkSeed, irkPubHex, issuedAt, irkSign }) {
  const s = { username: String(username).toLowerCase(), irkPubHex: String(irkPubHex).toLowerCase(), kemPubHex: bytesToHex(await accountKemPublicKey(umkSeed)), issuedAt };
  return { v: 1, ...s, signature: bytesToHex(await irkSign(canonicalAccountKemBinding(s))) };
}

/** Whether a stored copy is the hybrid form. */
export function isHybridDeposit(sealed) {
  if (sealed.length < MAGIC.length + 1 || sealed[0] !== MAGIC.length) return false;
  for (let i = 0; i < MAGIC.length; i++) if (sealed[i + 1] !== MAGIC[i]) return false;
  return true;
}

function depositContext(serverDomain) {
  return [enc.encode(String(serverDomain).toLowerCase())];
}

export function sealDiskDeposit({ accountKemPub, serverDomain, diskKey, issuedAt, eseed }) {
  const opts = { purpose: PURPOSE_LUKS_DEPOSIT_V2, senderKeyId: new Uint8Array(32), issuedAt };
  return eseed
    ? hybridSealWithRandomness(accountKemPub, opts, depositContext(serverDomain), diskKey, eseed)
    : hybridSeal(accountKemPub, opts, depositContext(serverDomain), diskKey);
}

export async function openDiskDeposit({ umkSeed, serverDomain, sealed }) {
  return hybridOpen(await deriveAccountKemSeed(umkSeed), PURPOSE_LUKS_DEPOSIT_V2, depositContext(serverDomain), sealed).plaintext;
}

export function canonicalLuksDepositHybrid({ serverDomain, sealedKeyDigestHex, replacesDigestHex, issuedAt }) {
  return enc.encode([TAG_LUKS_DEPOSIT_HYBRID, serverDomain, sealedKeyDigestHex, replacesDigestHex, String(issuedAt)].join("|"));
}

/** The body of `POST /api/server/:host/sealed-luks-key/hybrid` (the move of a pre-0.5 copy). */
export async function buildDiskDepositMigration({ serverDomain, diskKey, classicalSealed, umkSeed, issuedAt, irkSign }) {
  const domain = String(serverDomain).toLowerCase();
  const sealed = sealDiskDeposit({ accountKemPub: await accountKemPublicKey(umkSeed), serverDomain: domain, diskKey, issuedAt });
  const migration = { serverDomain: domain, sealedKeyDigestHex: bytesToHex(sha256(sealed)), replacesDigestHex: bytesToHex(sha256(classicalSealed)), issuedAt };
  return { migration, signatureHex: bytesToHex(await irkSign(canonicalLuksDepositHybrid(migration))), sealedKey: bytesToHex(sealed) };
}

/**
 * Publish this account's receive key on `.com` when it has none for the account key (`PUT /api/accounts/:u/account-kem`).
 * Idempotent; the installer of a new server waits for it.
 */
export async function ensureAccountKem({ username, umkSeed, irkPubHex: irkHex, irkSign, comBase, fetch: f = fetch, now = Date.now }) {
  const u = String(username).toLowerCase();
  const irkPubHex = String(irkHex).toLowerCase();
  const kemPubHex = bytesToHex(await accountKemPublicKey(umkSeed));
  const url = `${comBase}/api/accounts/${encodeURIComponent(u)}/account-kem`;
  const cur = await f(url, { cache: "no-store" }).then((r) => (r.ok ? r.json() : null)).catch(() => null);
  if (cur && cur.irkPubHex === irkPubHex && cur.kemPubHex === kemPubHex) return "ok";
  const wire = await signAccountKemBinding({ username: u, umkSeed, irkPubHex, issuedAt: now(), irkSign });
  const r = await f(url, { method: "PUT", headers: { "content-type": "application/json" }, body: JSON.stringify(wire) });
  if (!r.ok) throw new Error(`account-kem: HTTP ${r.status}`);
  return "published";
}

/**
 * The disk key from the copy `.com` returned: the hybrid form opens with the account receive key of the first of
 * `umkSeeds` that opens it; the pre-0.5 X25519 form only through `openClassical` (the migration read). Returns
 * `{ diskKey, classical }`; throws when nothing opens it.
 */
export async function openDiskKeyCopy({ serverDomain, sealed, umkSeeds, openClassical }) {
  if (isHybridDeposit(sealed)) {
    for (const umk of umkSeeds) {
      if (!umk) continue;
      try {
        return { diskKey: await openDiskDeposit({ umkSeed: umk, serverDomain, sealed }), classical: false };
      } catch { /* the next account root */ }
    }
    throw new Error("couldn't open the disk key with this account's key");
  }
  if (!openClassical) throw new Error("this server's disk key copy is not quantum-safe yet");
  return { diskKey: await openClassical(sealed), classical: true };
}

/**
 * Move a pre-0.5 copy to the hybrid form once it has been opened. Best effort: a refusal (another device moved it
 * first, the copy changed) leaves the next opening to try again.
 */
export async function migrateClassicalCopy({ serverDomain, diskKey, classicalSealed, umkSeed, irkSign, comBase, fetch: f = fetch, now = Date.now }) {
  const body = await buildDiskDepositMigration({ serverDomain, diskKey, classicalSealed, umkSeed, issuedAt: now(), irkSign });
  const r = await f(`${comBase}/api/server/${encodeURIComponent(String(serverDomain).toLowerCase())}/sealed-luks-key/hybrid`, {
    method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body),
  });
  return r.ok;
}
