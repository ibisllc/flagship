/**
 * The webapp's identity rollovers (lib/identityRollover.js) against the shared vectors
 * (packages/protocol/test-vectors/identity-rollover), and the run after an account-key change: "Shared with me"
 * moves to the new key's list, every share and joined app is sent its move once, a server that knew an older key is
 * asked with it, and a network failure waits for the next pass.
 */
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { beforeEach, describe, expect, it } from "vitest";
import * as R from "../public/webapp/lib/identityRollover.js";
import { deriveShareMemberKey } from "../public/webapp/lib/serverShare.js";

const V = JSON.parse(readFileSync(join(__dirname, "../../../packages/protocol/test-vectors/identity-rollover/vectors.json"), "utf8"));
const bytes = (h: string) => Uint8Array.from(Buffer.from(h, "hex"));
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const utf8 = (b: Uint8Array) => new TextDecoder().decode(b);
const oldUmk = bytes(V.umk.oldSeedHex);
const newUmk = bytes(V.umk.newSeedHex);

describe("webapp identity rollover vectors", () => {
  it("derives the keys", async () => {
    const s = V.share.fields;
    expect(hex((await deriveShareMemberKey(oldUmk, s.shareId)).publicKey)).toBe(s.oldMemberPubHex);
    expect(hex((await deriveShareMemberKey(newUmk, s.shareId)).publicKey)).toBe(s.newMemberPubHex);
    expect(hex((await R.deriveShareRolloverKey(newUmk, s.serverDomain, s.shareId)).publicKey)).toBe(s.rolloverKeyPubHex);
    const a = V.app.fields;
    expect(hex((await R.deriveAppAidPair(oldUmk, a.accountZone, a.appRef)).publicKey)).toBe(a.oldAidPubHex);
    expect(hex((await R.deriveAppAidPair(newUmk, a.accountZone, a.appRef)).publicKey)).toBe(a.newAidPubHex);
    expect(hex((await R.deriveAppRolloverKey(newUmk, a.accountZone, a.appRef)).publicKey)).toBe(a.rolloverKeyPubHex);
  });

  it("builds and signs both statements and the request byte for byte, and refuses every refuse case", async () => {
    expect(utf8(R.canonicalShareMemberRollover(V.share.fields))).toBe(V.share.canonical);
    expect(utf8(R.canonicalAppAidRollover(V.app.fields))).toBe(V.app.canonical);
    expect(utf8(R.canonicalRolloverKeyAttestationRequest(V.request.fields))).toBe(V.request.canonical);
    const s = V.share.fields;
    const signed = await R.signShareMemberRollover(
      s,
      { old: { seed: bytes(V.share.keys.oldMemberSeedHex) }, new: { seed: bytes(V.share.keys.newMemberSeedHex) }, rollover: { seed: bytes(V.share.keys.rolloverSeedHex) } },
      { attested: true },
    );
    expect([signed.oldSignature, signed.newSignature, signed.rolloverSignature]).toEqual([V.share.oldSignature, V.share.newSignature, V.share.rolloverSignature]);
    const a = V.app.fields;
    const app = await R.signAppAidRollover(
      a,
      { old: { seed: bytes(V.app.keys.oldAidSeedHex) }, new: { seed: bytes(V.app.keys.newAidSeedHex) }, rollover: { seed: bytes(V.app.keys.rolloverSeedHex) } },
      {},
    );
    expect([app.oldSignature, app.newSignature, app.rolloverSignature]).toEqual([V.app.oldSignature, V.app.newSignature, V.app.rolloverSignature]);
    const keys = { oldHex: a.oldAidPubHex, newHex: a.newAidPubHex, rolloverHex: a.rolloverKeyPubHex };
    expect(await R.verifyRolloverSignatures(R.canonicalAppAidRollover(a), keys, app)).toBe(true);
    expect(await R.verifyRolloverSignatures(R.canonicalAppAidRollover(a), keys, { ...app, newSignature: app.oldSignature })).toBe(false);
    for (const c of V.refuse) {
      const build = c.kind === "share" ? R.canonicalShareMemberRollover : R.canonicalAppAidRollover;
      expect(() => build(c.fields), c.name).toThrow();
    }
  });
});

describe("the run after an account-key change", () => {
  const store = new Map<string, string>();
  beforeEach(() => {
    store.clear();
    (globalThis as { localStorage?: unknown }).localStorage = {
      getItem: (k: string) => store.get(k) ?? null,
      setItem: (k: string, v: string) => void store.set(k, v),
      removeItem: (k: string) => void store.delete(k),
    };
  });

  const SHARE = { entryId: "e1", shareId: V.share.fields.shareId, serverDomain: V.share.fields.serverDomain, serverName: "Home", secretHex: "aa".repeat(32), acceptedAt: 1 };
  const book = { "home.alice.flagship.services": { ownerAid: "bb".repeat(32), serviceRefs: ["alice--chess"] } };
  const thirdUmk = new Uint8Array(32).fill(0x53);

  function deps(answer: (url: string, body: any) => { status: number; code?: string }) {
    const inbox: Record<string, typeof SHARE[]> = { [hex(oldUmk)]: [SHARE], [hex(newUmk)]: [] };
    const posted: Array<{ url: string; body: any }> = [];
    const attested: string[] = [];
    return {
      inbox,
      posted,
      attested,
      d: {
        now: () => 1_795_000_000_000,
        apex: "flagship.services",
        book: () => book,
        deriveDeviceKey: async () => {
          const k = await crypto.subtle.generateKey({ name: "Ed25519" }, false, ["sign", "verify"]);
          return k as CryptoKeyPair;
        },
        listSharedWithMe: async ({ umk }: { umk: Uint8Array }) => inbox[hex(umk)] ?? [],
        putInboxEntry: async (e: typeof SHARE, { umk }: { umk: Uint8Array }) => void (inbox[hex(umk)] ??= []).push({ ...e, entryId: "n1" }),
        deleteInboxEntry: async (id: string, { umk }: { umk: Uint8Array }) => void (inbox[hex(umk)] = (inbox[hex(umk)] ?? []).filter((e) => e.entryId !== id)),
        signedDirectoryFetch: async (_path: string, init: { body: string }) => {
          attested.push(JSON.parse(init.body).request.keyPubHex);
          return { ok: true, json: async () => ({ attestation: { kind: "AccountKeyAttestation", keyKind: "rollover" } }) };
        },
        fetch: async (url: string, init: { body: string }) => {
          const body = JSON.parse(init.body);
          posted.push({ url, body });
          const a = answer(url, body);
          return { status: a.status, json: async () => (a.code ? { code: a.code } : { ok: true }) };
        },
      },
    };
  }

  it("moves \"Shared with me\" and sends one move per share and per joined app, once", async () => {
    const x = deps(() => ({ status: 200 }));
    const res = await R.runIdentityRollovers({ username: "bob", deviceId: "fe".repeat(16), umk: newUmk, retiredUmks: [oldUmk], toEpoch: 1 }, x.d);
    expect(res).toEqual({ moved: 2, total: 2 });
    expect(x.inbox[hex(newUmk)]!.map((e) => e.shareId)).toEqual([SHARE.shareId]);
    expect(x.inbox[hex(oldUmk)]).toEqual([]);
    expect(x.posted.map((p) => p.url)).toEqual([
      `https://${SHARE.serverDomain}/api/shares/rollover`,
      "https://home.alice.flagship.services/api/service-access/aid-rollover",
    ]);
    const share = x.posted[0]!.body.rollover;
    expect(share.rollover).toMatchObject({ oldMemberPubHex: V.share.fields.oldMemberPubHex, newMemberPubHex: V.share.fields.newMemberPubHex, rolloverKeyPubHex: V.share.fields.rolloverKeyPubHex });
    expect(await R.verifyRolloverSignatures(R.canonicalShareMemberRollover(share.rollover), { oldHex: share.rollover.oldMemberPubHex, newHex: share.rollover.newMemberPubHex, rolloverHex: share.rollover.rolloverKeyPubHex }, share)).toBe(true);
    // Each move asks `.com` about its own rollover key only: nothing ties the two together.
    expect(x.attested).toEqual([V.share.fields.rolloverKeyPubHex, x.posted[1]!.body.rollover.rollover.rolloverKeyPubHex]);
    expect(R.rolloverProgress("bob", 1)).toEqual({ moved: 2, total: 2 });
    const again = await R.runIdentityRollovers({ username: "bob", deviceId: "fe".repeat(16), umk: newUmk, retiredUmks: [oldUmk], toEpoch: 1 }, x.d);
    expect(again).toEqual({ moved: 2, total: 2 });
    expect(x.posted).toHaveLength(2);
  });

  it("asks with an older key when the server knows the change before, and keeps a server that was off for later", async () => {
    // Two changes: the share's box never saw the first, so it still knows the oldest key.
    const x = deps((url, body) => {
      if (url.includes("/api/shares/")) return body.rollover.rollover.oldMemberPubHex === V.share.fields.oldMemberPubHex ? { status: 200 } : { status: 403, code: "not-this-share" };
      return { status: 0 };
    });
    x.inbox[hex(thirdUmk)] = [];
    const res = await R.runIdentityRollovers({ username: "bob", deviceId: "fe".repeat(16), umk: thirdUmk, retiredUmks: [newUmk, oldUmk], toEpoch: 2 }, { ...x.d, fetch: async (url: string, init: { body: string }) => {
      const body = JSON.parse(init.body);
      x.posted.push({ url, body });
      if (url.includes("/aid-rollover")) throw new Error("offline");
      const ok = body.rollover.rollover.oldMemberPubHex === V.share.fields.oldMemberPubHex;
      return { status: ok ? 200 : 403, json: async () => (ok ? { ok: true } : { code: "not-this-share" }) };
    } });
    expect(res).toEqual({ moved: 1, total: 2 });
    expect(x.posted.filter((p) => p.url.includes("/api/shares/")).length).toBe(2);
    expect(R.rolloverProgress("bob", 2)).toEqual({ moved: 1, total: 2 });
  });
});
