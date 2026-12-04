// The browser's reader of the signed feature rights (lib/featureRights.js) against the shared vectors
// packages/protocol/test-vectors/feature-rights and ca-key-pq, and what the screens are told.
import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import {
  canonicalFeatureRights,
  loadAccountRights,
  pendingChangeOf,
  rightsStatusOf,
  rightsUpdateRefusal,
  verifyCaKeyPq,
  verifyFeatureRights,
} from "../public/webapp/lib/featureRights.js";

const root = join(__dirname, "../../..");
const K = JSON.parse(readFileSync(join(root, "packages/protocol/test-vectors/ca-key-pq/vectors.json"), "utf8"));
const V = JSON.parse(readFileSync(join(root, "packages/protocol/test-vectors/feature-rights/vectors.json"), "utf8"));
const base = { authorizedCaKeys: [K.caEd25519PubHex], holderBindings: [K.holderBinding], pin: K.pin };

describe("webapp: the CA's hybrid key (ca-key-pq vectors)", () => {
  it("verifies the holder's statement", async () => {
    const v = await verifyCaKeyPq(K.caPq, { ...base, now: V.now });
    expect(v.ok && v.binding.ed25519PubHex).toBe(K.caEd25519PubHex);
  });
  it.each(K.refused)("refuses $why", async (r: any) => {
    expect(await verifyCaKeyPq(r.caPq, { authorizedCaKeys: r.authorizedCaKeys ?? base.authorizedCaKeys, holderBindings: r.holderBindings, pin: K.pin, now: V.now })).toEqual({ ok: false, reason: r.reason });
  });
  it("without a ca-track pin nothing verifies", async () => {
    expect(await verifyCaKeyPq(K.caPq, { ...base, pin: { version: 1, keyIds: [], legacyLeases: [] }, now: V.now })).toEqual({ ok: false, reason: "ca-pq-pin-unconfigured" });
  });
});

describe("webapp: the signed feature-rights document (feature-rights vectors)", () => {
  it.each(V.accepted)("accepts $why", async (a: any) => {
    expect(new TextDecoder().decode(canonicalFeatureRights(a.signed))).toBe(a.canonicalUtf8);
    const r = await verifyFeatureRights(a.signed, { ...a.expect, ...base, now: V.now });
    expect(r.ok).toBe(true);
    if (r.ok) expect(r.value.rights).toEqual(a.knownRights);
  });
  it.each(V.refused)("refuses $why", async (r: any) => {
    expect(await verifyFeatureRights(r.doc, { ...r.expect, ...base, now: r.now ?? V.now })).toEqual({ ok: false, reason: r.reason });
  });
  it.each(V.running)("running: $why", async (r: any) => {
    const v = await verifyFeatureRights(r.doc, { ...r.expect, ...base, now: r.now });
    expect(v.ok && v.value.fresh).toBe(r.fresh);
  });
  it.each(V.updates)("update rule: $why", (u: any) => {
    expect(rightsUpdateRefusal(u.held, u.next)).toBe(u.refusal);
  });
});

describe("webapp: what the screens are told", () => {
  const doc = V.accepted[0].signed;
  const memStore = () => {
    const m = new Map<string, string>();
    return { getItem: (k: string) => m.get(k) ?? null, setItem: (k: string, v: string) => void m.set(k, v), removeItem: (k: string) => void m.delete(k), key: (i: number) => [...m.keys()][i] ?? null, get length() { return m.size; } };
  };
  const answer = (status: number, body: unknown) => async () => new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });

  it("a verified document is known with its plan and dates; offline it stays known until expiry, then unknown", async () => {
    const store = memStore();
    const got = await loadAccountRights("alice", { readFetch: answer(200, doc), trust: base, pin: K.pin, store, now: () => V.now, apex: "https://x" });
    const s = rightsStatusOf(got, V.now);
    expect(s).toMatchObject({ status: "known", plan: "pro", paidThrough: doc.paidThrough, graceUntil: doc.graceUntil, inGrace: false, offline: false });
    const off = await loadAccountRights("alice", { readFetch: async () => { throw new Error("offline"); }, trust: base, pin: K.pin, store, now: () => V.now + 1, apex: "https://x" });
    expect(rightsStatusOf(off, V.now + 1)).toMatchObject({ status: "known", offline: true });
    expect(rightsStatusOf(off, doc.expiresAt).status).toBe("unknown");
  });

  it("a format this build can't read asks for an update; nothing is never Free", async () => {
    const got = await loadAccountRights("bob", { readFetch: answer(200, { ...doc, version: 2 }), trust: base, store: memStore(), now: () => V.now, apex: "https://x" });
    expect(rightsStatusOf(got, V.now).status).toBe("update");
    expect(rightsStatusOf(null).status).toBe("checking");
    const down = await loadAccountRights("carol", { readFetch: answer(503, { code: "rights-issuer-unavailable" }), trust: base, store: memStore(), now: () => V.now, apex: "https://x" });
    expect(rightsStatusOf(down, V.now).status).toBe("unknown");
  });

  it("an older document never replaces the held one", async () => {
    const store = memStore();
    await loadAccountRights("alice", { readFetch: answer(200, doc), trust: base, pin: K.pin, store, now: () => V.now, apex: "https://x" });
    const older = V.refused.find((r: any) => r.reason === "ca-pq-signature")!.doc;
    const again = await loadAccountRights("alice", { readFetch: answer(200, older), trust: base, pin: K.pin, store, now: () => V.now, apex: "https://x" });
    expect(again.doc.signature).toBe(doc.signature);
    expect(again.error).toBe("refused");
  });

  it("a pending reduction is shown only while ahead and only for rights this build knows", () => {
    const pending = { revision: 3, activatesAt: V.now + 1000, rights: [{ id: "sync.apps", from: 1, to: 0 }, { id: "future.thing", from: 1, to: 0 }] };
    expect(pendingChangeOf({ ...doc, pendingChange: pending }, V.now)).toEqual({ revision: 3, activatesAt: V.now + 1000, rights: [{ id: "sync.apps", from: 1, to: 0 }] });
    expect(pendingChangeOf({ ...doc, pendingChange: pending }, V.now + 1000)).toBeNull();
  });
});
