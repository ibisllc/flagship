// The account key's (IRK's) ML-DSA-65 half, derived (pq-suites.md §25, 0.5 gate B-1, Q-B1-1 (c)); port of
// packages/protocol/src/accountIrkPq.ts:
//   accountIrkMldsaSeed = HKDF-SHA256(IKM = the IRK's Ed25519 seed, salt "", info "flagship/account-irk-mldsa/v1", 32)
// The IRK seed is itself HKDF(UMK), so this browser signs as the account key under strict like every device of the
// account (v2 unlock replies, v3 leases, the account key's binding). Vectors: test-vectors/account-irk-pq.

import { hkdf32, irkSeedVersioned } from "../keystore.js";
import { signPqKeyBinding } from "./pqSign.js";

export const INFO_ACCOUNT_IRK_MLDSA = "flagship/account-irk-mldsa/v1";

/** The ML-DSA-65 seed from the IRK's 32-byte Ed25519 seed. */
export async function accountIrkMldsaSeed(irkSeed) {
  if (!(irkSeed instanceof Uint8Array) || irkSeed.length !== 32) throw Object.assign(new Error("account-irk-seed"), { code: "account-irk-seed" });
  return hkdf32(irkSeed, INFO_ACCOUNT_IRK_MLDSA);
}

/** The current IRK's two seeds from the account root: `{ edSeed, mldsaSeed }`; the caller wipes both. */
export async function accountIrkSeeds(umkSeed, version) {
  const edSeed = await irkSeedVersioned(umkSeed, version);
  return { edSeed, mldsaSeed: await accountIrkMldsaSeed(edSeed) };
}

/** The account key's `account-irk` binding under its derived half, both halves signing. */
export async function signAccountIrkBinding(umkSeed, username, issuedAt = Date.now(), opts = {}) {
  const { edSeed, mldsaSeed } = await accountIrkSeeds(umkSeed, opts.version);
  try {
    return await signPqKeyBinding({ role: "account-irk", subjectId: String(username).toLowerCase(), issuedAt }, edSeed, mldsaSeed, opts);
  } finally {
    edSeed.fill(0);
    mldsaSeed.fill(0);
  }
}

/** PUT the binding to `.com` (`/api/accounts/:u/pq-key-bindings`). True when `.com` holds this key (200 or stale). */
export async function publishAccountIrkBinding({ control, username, umkSeed, fetchImpl = fetch, now = Date.now }) {
  const wire = await signAccountIrkBinding(umkSeed, username, now());
  const r = await fetchImpl(`${control}/api/accounts/${encodeURIComponent(String(username).toLowerCase())}/pq-key-bindings`, {
    method: "PUT",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(wire),
  });
  if (r.ok) return true;
  const body = await r.json().catch(() => ({}));
  return r.status === 409 && body?.error === "stale";
}
