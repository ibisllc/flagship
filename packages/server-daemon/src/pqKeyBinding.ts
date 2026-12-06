/**
 * Architecture v2 milestone 1 (docs/architecture-v2/pq-suites.md §9): the box's STK binds its
 * ML-DSA-65 key, which keyd generated and holds next to the STK. Both keys sign one statement
 * (`flagship/pq-key-binding/v1`, role box-stk, subject = this server), so the binding proves
 * possession of each. `.com` stores it under the registered STK; clients verify it under the
 * STK they pinned and pin the ML-DSA key too.
 */
import { signBoxKemBinding, signPqKeyBinding, verifyPqKeyBinding, type HybridMsgSigner, type VerifiedPqKeyBinding } from "@flagship/protocol";

export async function ensureStkPqBinding(args: {
  serverDomain: string;
  stkPubHex: string;
  mldsaPubHex: string;
  /** keyd's `sign.hybrid` (STK AND its ML-DSA key). */
  stkHybrid: HybridMsgSigner;
  controlPlaneBaseUrl: string;
  now?: () => number;
  fetch?: typeof fetch;
}): Promise<{ status: "ok" | "bound"; binding: VerifiedPqKeyBinding; /** The binding as it travels, for the tunnel hello. */ wire: unknown }> {
  const f = args.fetch ?? fetch;
  const now = (args.now ?? Date.now)();
  const domain = args.serverDomain.toLowerCase();
  const url = `${args.controlPlaneBaseUrl.replace(/\/+$/, "")}/api/server/${encodeURIComponent(domain)}/pq-key-binding`;
  const expect = { role: "box-stk" as const, subjectId: domain, ed25519PubHex: args.stkPubHex.toLowerCase(), mldsaPubHex: args.mldsaPubHex, now };
  const res = await f(url, { headers: { accept: "application/json" } });
  if (res.ok) {
    try {
      const wire: unknown = await res.json();
      return { status: "ok", binding: verifyPqKeyBinding(wire, expect), wire };
    } catch {
      // `.com` holds none for these keys (or a broken one): sign a fresh one below.
    }
  } else if (res.status !== 404) {
    throw new Error(`pq key binding check failed: HTTP ${res.status}`);
  }
  const wire = signPqKeyBinding(
    { role: "box-stk", subjectId: domain, ed25519PubHex: expect.ed25519PubHex, mldsaPubHex: args.mldsaPubHex, issuedAt: now },
    args.stkHybrid,
  );
  const put = await f(url, { method: "PUT", headers: { "content-type": "application/json" }, body: JSON.stringify(wire) });
  if (!put.ok) throw new Error(`pq key binding refused: HTTP ${put.status}`);
  return { status: "bound", binding: verifyPqKeyBinding(wire, expect), wire };
}

/**
 * The box's X-Wing receive key (packages/protocol/src/boxKem.ts, pq-suites.md §23), vouched for by
 * the STK's hybrid key and kept on `.com` (`PUT|GET /api/server/:host/box-kem`): phones seal the
 * SWK, the CGK and re-keys to it. Sent again when `.com` holds none, another key, or another STK.
 */
export async function ensureBoxKemBinding(args: {
  serverDomain: string;
  stkPubHex: string;
  kemPubHex: string;
  stkHybrid: HybridMsgSigner;
  controlPlaneBaseUrl: string;
  now?: () => number;
  fetch?: typeof fetch;
}): Promise<"ok" | "bound"> {
  const f = args.fetch ?? fetch;
  const domain = args.serverDomain.toLowerCase();
  const stkPubHex = args.stkPubHex.toLowerCase();
  const url = `${args.controlPlaneBaseUrl.replace(/\/+$/, "")}/api/server/${encodeURIComponent(domain)}/box-kem`;
  const res = await f(url, { headers: { accept: "application/json" } });
  if (res.ok) {
    const cur = (await res.json().catch(() => null)) as { stkPubHex?: unknown; kemPubHex?: unknown } | null;
    if (cur && cur.stkPubHex === stkPubHex && cur.kemPubHex === args.kemPubHex) return "ok";
  } else if (res.status !== 404) {
    throw new Error(`receive key check failed: HTTP ${res.status}`);
  }
  const wire = signBoxKemBinding({ serverDomain: domain, stkPubHex, kemPubHex: args.kemPubHex, issuedAt: (args.now ?? Date.now)() }, (m) => args.stkHybrid(m));
  const put = await f(url, { method: "PUT", headers: { "content-type": "application/json" }, body: JSON.stringify(wire) });
  if (!put.ok) throw new Error(`receive key refused: HTTP ${put.status}`);
  return "bound";
}
