// The phone's quantum-safe paths as the gym plays them (docs/architecture-v2/pq-suites.md §13, §21.1): a device's
// hybrid key bound on `.com` (`flagship/pq-key-binding/v1`, role `device`), a `flagship/pq-session/v1` channel to a box
// under the box's own STK binding (the box answers from its device book), and the hybrid half (`pqSignature`) a `.com`
// deposit carries. The session code is the protocol's (startPqSession / finishPqSession / the inner record), the same
// the box's `pqSessionFetch` runs box to box; here the initiator is a device, as on iOS and Android.
import { randomBytes } from "node:crypto";
import {
  TAG_PQ_KEY_BINDING,
  canonicalPqKeyBinding,
  decodeInnerResponse,
  encodeInner,
  finishPqSession,
  hybridSign,
  hybridSigKeygen,
  messagePurpose,
  startPqSession,
  verifyPqKeyBinding,
  type PqKeyBindingWire,
  type PqSessionChannel,
  type PqSessionIdentity,
  type VerifiedPqKeyBinding,
} from "@flagship/protocol";

const hex = (b: Uint8Array): string => Buffer.from(b).toString("hex");
export const HYBRID_SUITE = "hybrid-ed25519-mldsa65/v1";

export interface HybridKey {
  /** Ed25519 seed (32) ‖ ML-DSA-65 seed (32): what hybridSign takes. */
  secretKey: Uint8Array;
  publicKey: Uint8Array;
}

/** A hybrid key over an existing Ed25519 seed, with the given (or a fresh) ML-DSA seed. */
export function hybridKeyFor(edSeed: Uint8Array, mldsaSeed: Uint8Array = new Uint8Array(randomBytes(32))): HybridKey {
  return hybridSigKeygen(edSeed, mldsaSeed);
}

/** The binding statement for `key`, signed by it, as a phone PUTs it to `/api/accounts/:u/pq-key-bindings`. */
export function bindingWire(role: "device" | "admin-root" | "account-irk" | "box-stk", subjectId: string, key: HybridKey, issuedAt = Date.now() - 60_000): PqKeyBindingWire {
  const st = { role, subjectId, ed25519PubHex: hex(key.publicKey.subarray(0, 32)), mldsaPubHex: hex(key.publicKey.subarray(32)), issuedAt };
  return { v: 1, ...st, signature: hex(hybridSign(key.secretKey, TAG_PQ_KEY_BINDING, canonicalPqKeyBinding(st as never))) };
}

/** A device's session identity: its verified binding and its hybrid signer. */
export function deviceIdentity(deviceId: string, key: HybridKey, now = Date.now()): { wire: PqKeyBindingWire; identity: PqSessionIdentity } {
  const wire = bindingWire("device", deviceId, key);
  const binding = verifyPqKeyBinding(wire, { role: "device", subjectId: deviceId, ed25519PubHex: wire.ed25519PubHex, now });
  return { wire, identity: { binding, sign: (purpose, payload) => hybridSign(key.secretKey, purpose, payload) } };
}

/** The hybrid half of an order a deposit carries beside its classical signature (`pqSignature: { suite, signature }`). */
export function orderPqSignature(key: HybridKey, canonical: Uint8Array): { suite: string; signature: string } {
  return { suite: HYBRID_SUITE, signature: hex(hybridSign(key.secretKey, messagePurpose(canonical), canonical)) };
}

/**
 * The box's STK binding from `.com` (`GET /api/server/:d/pq-key-binding`), verified under the STK the phone knows
 * (`/pods` identityPubKey): the key the phone pins for the box's side of the handshake.
 */
export async function boxBinding(control: string, fqdn: string, stkHex: string, f: typeof fetch = fetch): Promise<VerifiedPqKeyBinding> {
  const r = await f(`${control.replace(/\/+$/, "")}/api/server/${encodeURIComponent(fqdn)}/pq-key-binding`, { headers: { accept: "application/json" }, signal: AbortSignal.timeout(30_000) });
  if (!r.ok) throw new Error(`${fqdn}'s PQ binding: HTTP ${r.status} ${(await r.text()).slice(0, 120)}`);
  return verifyPqKeyBinding(await r.json(), { role: "box-stk", subjectId: fqdn.toLowerCase(), ed25519PubHex: stkHex.toLowerCase(), now: Date.now() });
}

export class PqChannelRefused extends Error {
  constructor(
    readonly step: "hello" | "finish" | "call",
    readonly status: number,
    readonly body: string,
  ) {
    super(`the quantum-safe session's ${step}: HTTP ${status} ${body.slice(0, 160)}`);
  }
}

/**
 * A fetch that carries every request to a box over a `flagship/pq-session/v1` channel opened by this device: one
 * session per host, reopened when the box forgets it (410). The box runs each inner request through its own handler
 * chain as having come over the channel from this device. `opened()` counts the handshakes (for the checks).
 */
export function devicePqFetch(opts: {
  identity: PqSessionIdentity;
  responder: (host: string) => Promise<VerifiedPqKeyBinding>;
  fetchImpl?: typeof fetch;
  now?: () => number;
}): typeof fetch & { opened(): number } {
  const f = opts.fetchImpl ?? fetch;
  const now = opts.now ?? Date.now;
  const open = new Map<string, { ch: PqSessionChannel; id: string }>();
  let handshakes = 0;
  const post = async (step: "hello" | "finish" | "call", url: string, body: unknown) => {
    const r = await f(url, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body), signal: AbortSignal.timeout(60_000) });
    return r;
  };

  async function connect(origin: string, host: string) {
    const responderBinding = await opts.responder(host);
    const st = startPqSession({ responder: host, responderBinding, initiatorRole: "device", identity: opts.identity, now: now() });
    const h = await post("hello", `${origin}/api/pq-session/hello`, { hello: st.hello });
    if (!h.ok) throw new PqChannelRefused("hello", h.status, await h.text());
    const hb = (await h.json()) as { handshake: string; accept: unknown };
    const { finish, session } = await finishPqSession(st, hb.accept, now());
    const fr = await post("finish", `${origin}/api/pq-session/finish`, { handshake: hb.handshake, finish });
    if (!fr.ok) throw new PqChannelRefused("finish", fr.status, await fr.text());
    const fb = (await fr.json()) as { session: string };
    if (fb.session !== session.sessionIdHex) throw new PqChannelRefused("finish", 200, "the box named another session");
    handshakes++;
    const s = { ch: session, id: fb.session };
    open.set(host, s);
    return s;
  }

  const fn = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = new URL(typeof input === "string" ? input : input instanceof URL ? input.href : input.url);
    const host = url.hostname.toLowerCase();
    const headers: Record<string, string> = {};
    new Headers(init?.headers).forEach((v, k) => (headers[k.toLowerCase()] = v));
    const raw = init?.body === undefined || init.body === null ? Buffer.alloc(0) : Buffer.from(typeof init.body === "string" ? init.body : new Uint8Array(await new Response(init.body).arrayBuffer()));
    const inner = encodeInner({ method: (init?.method ?? "GET").toUpperCase(), path: url.pathname + url.search, headers, body: raw.toString("base64") });
    for (let attempt = 0; attempt < 2; attempt++) {
      const s = open.get(host) ?? (await connect(url.origin, host));
      const { seq, record } = s.ch.sealRequest(inner, now());
      const r = await post("call", `${url.origin}/api/pq-session/call`, { session: s.id, record: Buffer.from(record).toString("base64") });
      if (r.status === 410) {
        open.delete(host);
        continue;
      }
      if (!r.ok) throw new PqChannelRefused("call", r.status, await r.text());
      const body = (await r.json()) as { record: string };
      const ans = decodeInnerResponse(s.ch.openResponse(seq, Buffer.from(body.record, "base64")));
      return new Response(ans.status === 204 || ans.status === 304 ? null : Buffer.from(ans.body, "base64"), { status: ans.status, headers: ans.headers });
    }
    throw new PqChannelRefused("call", 410, "the box forgot the session twice");
  }) as typeof fetch & { opened(): number };
  fn.opened = () => handshakes;
  return fn;
}

/** JSON over any fetch (the channel's or the plain one), in the harness's `{status, json, text}` shape. */
export async function jsonVia(f: typeof fetch, url: string, init: { method?: string; body?: unknown; headers?: Record<string, string> } = {}) {
  const r = await f(url, {
    method: init.method ?? (init.body === undefined ? "GET" : "POST"),
    headers: { ...(init.body === undefined ? {} : { "content-type": "application/json" }), ...(init.headers ?? {}) },
    ...(init.body === undefined ? {} : { body: JSON.stringify(init.body) }),
  });
  const text = await r.text();
  let json: any = null;
  try {
    json = JSON.parse(text);
  } catch {
    /* not JSON */
  }
  return { status: r.status, json, text };
}
