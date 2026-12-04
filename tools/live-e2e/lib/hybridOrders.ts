// Boxes are strict from their first boot (0.5 PQ gate B-1, pq-suites.md §21.4): an owner order that reaches a box
// through `.com` (an update, decommission, migration or self-delete deposit) needs the signer's hybrid half
// (`pqSignature`), and a box keeps its siblings only through a server order signed hybrid that names each sibling's
// PQ key id (`pqKeyIds`, §16.1). The gym signs them as an admin phone does:
//   - a demo account's admin root has the ML-DSA half demo provisioning bound for it (derived from the KEK);
//   - a real account's admin root gets a fresh ML-DSA key, bound on `.com` the first time it is needed here.
import { randomBytes } from "node:crypto";
import { canonicalServerOrder, signServerOrder, type ServerOrder } from "@flagship/protocol";
import { deriveDemoAdminRootMldsaSeed } from "@flagship/control-plane";
import type { Account } from "./fleet.js";
import { CONTROL, KEK, http, short } from "./harness.js";
import { bindingWire, boxBinding, hybridKeyFor, orderPqSignature, type HybridKey } from "./pqPhone.js";

const held = new Map<string, HybridKey>();

/** The admin root's hybrid key for `acct` (bound on `.com` for a real account, once per run). */
export async function adminRootHybrid(acct: Account): Promise<HybridKey> {
  const cached = held.get(acct.username);
  if (cached) return cached;
  let key: HybridKey;
  if (acct.demo) {
    if (!KEK) throw new Error("a demo account's admin-root hybrid half needs the demo KEK (GYM_DEMO_IRK_KEK)");
    key = hybridKeyFor(acct.keys.adminRoot.privateKey, deriveDemoAdminRootMldsaSeed(Buffer.from(KEK, "hex"), acct.username));
  } else {
    key = hybridKeyFor(acct.keys.adminRoot.privateKey, new Uint8Array(randomBytes(32)));
    const r = await http(`https://${CONTROL}/api/accounts/${encodeURIComponent(acct.username)}/pq-key-bindings`, {
      method: "PUT",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(bindingWire("admin-root", acct.username, key)),
    }, 20_000);
    if (r.status !== 200 && r.status !== 201) throw new Error(`the admin root's hybrid binding: ${r.status} ${short(r.text)}`);
  }
  held.set(acct.username, key);
  return key;
}

/** `{ pqSignature }` to spread into a deposit body: the admin root's hybrid half over the order's canonical bytes. */
export async function depositPq(acct: Account, canonical: Uint8Array): Promise<{ pqSignature: { suite: string; signature: string } }> {
  return { pqSignature: orderPqSignature(await adminRootHybrid(acct), canonical) };
}

/** The hybrid key id of each server's box-stk binding, in order (`-` for a server `.com` has none for). */
export async function pqKeyIdsFor(servers: ReadonlyArray<{ fqdn: string; stk: string }>): Promise<string[]> {
  const out: string[] = [];
  for (const s of servers) out.push(await boxBinding(`https://${CONTROL}`, s.fqdn, s.stk).then((b) => b.keyIdHex, () => "-"));
  return out;
}

/**
 * A server order signed classically and hybrid by the admin root, with `pqKeyIds` when `servers` names each STK's
 * server: the body `.com`'s `/server-order` and a box's `/api/screens/server-order` take.
 */
export async function hybridServerOrder(
  acct: Account,
  order: ServerOrder,
  servers?: ReadonlyArray<{ fqdn: string; stk: string }>,
): Promise<{ order: ServerOrder; signature: string; pqSignature: { suite: string; signature: string } }> {
  const o: ServerOrder = servers ? { ...order, pqKeyIds: await pqKeyIdsFor(servers) } : order;
  const canonical = canonicalServerOrder(o);
  const key = await adminRootHybrid(acct);
  return { order: o, signature: signServerOrder(o, acct.keys.adminRoot), pqSignature: orderPqSignature(key, canonical) };
}

