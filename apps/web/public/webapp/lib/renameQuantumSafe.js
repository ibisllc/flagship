// The quantum-safe part of a rename, done by the renaming browser (docs/naming-recovery-and-name-change.md §5,
// "Quantum-safe keys and the policy chain"). Two things were signed over the old name:
//
//  1. the admin root's key binding (`flagship/pq-key-binding/v1`, subject = the account): signed again for the new
//     name with the same ML-DSA key (`.com` refuses another one for the same Ed25519 key across the rename);
//  2. each scope's assurance-policy chain: one carry per scope (`flagship/assurance-policy-carry/v1`,
//     lib/assurancePolicy.js), naming the old head and the owner's rename order, so a strict server stays strict.
//     A strict scope is carried only hybrid; without this browser's bound ML-DSA half it waits for an admin phone.

import { ed25519 } from "../vendor/noble-post-quantum/pq-verify.js";
import { canonicalAssurancePolicyCarry, carryForRename, strictInForce } from "./assurancePolicy.js";
import { canonicalNameChangeBytes } from "./nameChange.js";
import { hybridEnvelope, signPqKeyBinding } from "./pqSign.js";

const hex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
const unhex = (h) => Uint8Array.from(String(h).match(/../g) ?? [], (x) => parseInt(x, 16));

async function bodyCode(res) {
  try {
    const b = await res.json();
    return String(b?.error ?? b?.code ?? "");
  } catch {
    return "";
  }
}

/** True when `order` is the owner's rename to `newName`, signed by this admin root. */
export function ownRenameOrder(order, adminRootPubHex, newName) {
  try {
    const r = order?.request;
    if (!r || String(r.newUsername).toLowerCase() !== String(newName).toLowerCase()) return false;
    return ed25519.verify(unhex(order.signatureHex), canonicalNameChangeBytes(r), unhex(adminRootPubHex), { zip215: false });
  } catch {
    return false;
  }
}

/**
 * `{ newName, edSeed, mldsaSeed (or null), pqBound (true, false or null) }` → `{ bound, carried, left }`.
 * `deps`: `{ fetch, readFetch (account read token), apex, now }`.
 */
export async function carryQuantumSafeToNewName({ newName, edSeed, mldsaSeed = null, pqBound = null }, deps) {
  const u = String(newName).toLowerCase();
  const base = `${deps.apex}/api/accounts/${encodeURIComponent(u)}`;
  const rootPub = hex(ed25519.getPublicKey(edSeed));
  let pq = !!mldsaSeed && pqBound !== false;
  let bound = false;
  if (pq) {
    const wire = await signPqKeyBinding({ role: "admin-root", subjectId: u, issuedAt: deps.now() }, edSeed, mldsaSeed);
    const res = await deps.fetch(`${base}/pq-key-bindings`, { method: "PUT", cache: "no-store", headers: { "content-type": "application/json" }, body: JSON.stringify(wire) });
    const code = res.ok ? "" : await bodyCode(res);
    bound = res.ok || (res.status === 409 && code.includes("stale"));
    // Another key holds the root's quantum-safe half (a phone bound it first): this browser signs classically.
    if (res.status === 409 && code.includes("pq-key-changed")) pq = false;
  }
  let carried = 0;
  let left = 0;
  // A chain renamed twice before it was carried needs one carry per rename: ask again until nothing moves.
  for (let round = 0; round < 4; round++) {
    const r = await deps.readFetch(`${base}/assurance-policy-carries`, { cache: "no-store" });
    if (!r.ok) break;
    const list = (await r.json().catch(() => null))?.carries;
    const carries = Array.isArray(list) ? list : [];
    left = 0;
    let moved = 0;
    for (const { state, renameOrder } of carries) {
      if (!state?.scope || !ownRenameOrder(renameOrder, rootPub, renameOrder?.request?.newUsername)) {
        left++;
        continue;
      }
      const strict = strictInForce(state);
      if (strict && !pq) {
        left++;
        continue;
      }
      const suite = pq ? "hybrid-ed25519-mldsa65/v1" : "ed25519/v1";
      const carry = carryForRename({ state, order: renameOrder.request, signerKind: "admin-root", signerKeyId: rootPub, suite, issuedAt: deps.now() });
      if (!carry) {
        left++;
        continue;
      }
      const bytes = canonicalAssurancePolicyCarry(carry);
      const signature = pq ? await hybridEnvelope(bytes, edSeed, mldsaSeed) : { suite, signature: hex(ed25519.sign(bytes, edSeed)) };
      const res = await deps.fetch(`${base}/assurance-policy`, {
        method: "POST",
        cache: "no-store",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ carry, signature }),
      });
      if (res.ok) moved++;
      else left++;
    }
    carried += moved;
    if (moved === 0 || left === 0) break;
  }
  return { bound, carried, left, pq };
}
