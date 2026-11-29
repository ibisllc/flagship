// Admin orders signed hybrid from the browser (docs/webapp-key-custody.md items 4 and 6).
//
// One passkey prompt opens the admin root and its ML-DSA half (lib/keyCustody.js); the order gets
// its Ed25519 signature and, when `.com` holds this browser's ML-DSA key for the admin root, the
// hybrid companion (`pqSignature`, flagship/hybrid-sig/ed25519-mldsa65/v1) a strict server needs.
// Both seeds are wiped when the order is signed.
//
// The admin root's binding (`flagship/pq-key-binding/v1`, role admin-root) is sent to `.com` the
// first time the ML-DSA half exists. `.com` keeps the first ML-DSA key per Ed25519 key
// (pq-suites.md §11.2): when a phone bound the admin root first, this browser keeps signing
// classically for that root and says so.

import { bytesToHex, signWithAdminRoot } from "../keystore.js";
import { controlApex } from "./apex.js";
import { getSession } from "./state.js";
import { isAdminRootKey, setCustodyBindHook, withAdminRoot } from "./keyCustody.js";
import { nameChoicePendingFor } from "./chooseName.js";
import { SENSITIVE_TAGS, canonicalTag, sensitiveSigner } from "./adminRoot.js";
import { hybridEnvelope, signPqKeyBinding } from "./pqSign.js";
import { isAdminByGrant } from "./adminByGrant.js";
import { strictInForce } from "./assurancePolicy.js";
import { accountReadFetch } from "./accountRead.js";
import { userError } from "./humanError.js";
import { tr } from "./i18n.js";

/**
 * What an admin by grant reads when a strict server would refuse its order. A browser keeps no quantum-safe key
 * for its own device key (it holds an ML-DSA half only for the admin root, under its passkey), so an order it
 * signs as an admin by grant has no hybrid half, and a server under quantum-safe protection refuses it.
 */
export const STRICT_NEEDS_PQ_SENTENCE = () =>
  tr("This server is under quantum-safe protection and takes this only signed quantum-safe, which a browser can't do with its own key. Use an admin phone, or a browser that holds the admin key.");

/** Whether `.com` serves a strict, enforced installation policy for `serverDomain` (false when it can't tell). */
export async function serverIsStrict(username, serverDomain, deps = {}) {
  const f = deps.accountReadFetch ?? accountReadFetch;
  try {
    const r = await f(`${deps.apex ?? controlApex()}/api/accounts/${encodeURIComponent(String(username).toLowerCase())}/assurance-policy/installation/${encodeURIComponent(String(serverDomain).toLowerCase())}`, { cache: "no-store" });
    if (!r.ok) return false;
    const served = await r.json();
    return !!served?.state && strictInForce(served.state);
  } catch {
    return false;
  }
}

/**
 * Signs `canonical` with the admin root. Returns `{ signature, signatureHex, pqSignature }`, where
 * `pqSignature` is `{ suite, signature }` or null (no bound ML-DSA half on this browser).
 */
export async function signAdminOrder(key, canonical, { reason = "" } = {}) {
  if (!isAdminRootKey(key)) throw Object.assign(new Error("not-admin"), { code: "not-admin" });
  return withAdminRoot(
    key,
    async ({ edSeed, mldsaSeed, pqBound }) => {
      const signature = await signWithAdminRoot(edSeed, canonical);
      const pqSignature = mldsaSeed && pqBound ? await hybridEnvelope(canonical, edSeed, mldsaSeed) : null;
      return { signature, signatureHex: bytesToHex(signature), pqSignature };
    },
    { reason },
  );
}

/**
 * The sensitive-order signer, hybrid where it can be: `(umk, bytes) => { signature, pqSignature }`.
 * A sensitive tag on a device holding the admin root signs both halves under one passkey prompt;
 * anything else goes through the classical gated signer (lib/adminRoot.js) with no companion.
 */
export function sensitiveHybridSigner(session = getSession()) {
  const classical = sensitiveSigner();
  return async (umk, bytes) => {
    const key = session?.adminRootSeed;
    if (isAdminRootKey(key) && SENSITIVE_TAGS.has(canonicalTag(bytes))) {
      const s = await signAdminOrder(key, bytes);
      return { signature: s.signature, pqSignature: s.pqSignature };
    }
    return { signature: await classical(umk, bytes), pqSignature: null };
  };
}

/** A signer's answer as `{ signature, pqSignature }`, whether it returned bytes or that object. */
export function signedParts(r) {
  if (r instanceof Uint8Array) return { signature: r, pqSignature: null };
  return { signature: r.signature, pqSignature: r.pqSignature ?? null };
}

/** PUT the admin root's binding; true when `.com` holds this ML-DSA key, false when another key holds the root. */
export async function bindAdminRootPq({ edSeed, mldsaSeed }, deps = {}) {
  const username = (deps.username ?? getSession()?.username ?? "").toLowerCase();
  if (!username) return null;
  // Not while "Choose your own account name" is unfinished: the binding signs the account name, so it waits for the
  // name the account keeps (the rename's own step binds it under the new name). Null leaves the record unbound, so the
  // next use binds it.
  if (nameChoicePendingFor(username, deps.storage)) return null;
  const f = deps.fetch ?? fetch;
  const wire = await signPqKeyBinding({ role: "admin-root", subjectId: username, issuedAt: (deps.now ?? Date.now)() }, edSeed, mldsaSeed);
  const res = await f(`${deps.apex ?? controlApex()}/api/accounts/${encodeURIComponent(username)}/pq-key-bindings`, {
    method: "PUT",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(wire),
  });
  if (res.ok) return true;
  if (res.status === 409) {
    let code = "";
    try {
      const body = await res.json();
      code = String(body?.error ?? body?.code ?? body?.reason ?? "");
    } catch {
      /* no body */
    }
    if (code.includes("pq-key-changed")) return false;
    if (code.includes("stale")) return true;
  }
  return null;
}

/** Wires the binding into lib/keyCustody.js (once, at start-up). */
export function installAdminRootBinding() {
  setCustodyBindHook((seeds) => bindAdminRootPq(seeds));
}

/**
 * An order this browser deposits on `.com` for a server to read (decommission, migration): with the admin root it
 * carries the hybrid half when the browser holds a bound ML-DSA half; signed by an admin by grant it has none, so
 * for a strict server it is refused here with a sentence instead of silently by the server. `{ signature, pqSignature }`.
 */
export async function signDepositedOrder({ umk, bytes, signWithIrk, username, serverDomain }, deps = {}) {
  const session = deps.session ?? getSession();
  const key = session?.adminRootSeed;
  if (isAdminRootKey(key) && SENSITIVE_TAGS.has(canonicalTag(bytes))) {
    const s = await (deps.signAdminOrder ?? signAdminOrder)(key, bytes);
    return { signature: s.signature, pqSignature: s.pqSignature };
  }
  if ((deps.isAdminByGrant ?? isAdminByGrant)() && (await (deps.serverIsStrict ?? serverIsStrict)(username, serverDomain))) {
    throw userError(STRICT_NEEDS_PQ_SENTENCE(), { code: "strict-needs-pq" });
  }
  return signedParts(await signWithIrk(umk, bytes));
}
