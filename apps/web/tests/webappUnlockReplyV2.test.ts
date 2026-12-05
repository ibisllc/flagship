// The webapp answers a box's start-up unlock with a v2 reply only (pq-suites.md §19, 0.5 gate B-1): the request is
// checked under the boot key's hybrid key, the disk key is sealed to the request's reply key with the account key's
// hybrid signature inside, and the box opens it. Without v2 material or a bound account key nothing is read or sent.
import { describe, expect, it, vi } from "vitest";
import {
  bootKeyBindingToWire, ed, hybridSealKeygen, hybridSigKeygen, openBootReplyV2,
  signBootKeyBinding, signSecretRequestV2,
} from "@flagship/protocol";
import { approveUnlock } from "../public/webapp/lib/bootApproval.js";
import { getSession } from "../public/webapp/lib/state.js";
import { pinServerKey } from "../public/webapp/lib/serverPins.js";
import { pqOwner, pqUnlockDeps } from "./helpers/pqUnlockFixture.js";

const NOW = 1_800_000_000_000;
const DOMAIN = "attic.plucky-avocet.flagship.services";
const USER = "plucky-avocet";
const fill = (v: number) => new Uint8Array(32).fill(v);
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const unhex = (h: string) => Uint8Array.from(Buffer.from(h, "hex"));
const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
const umk = fill(0x07);
const stkSeed = fill(0x0e);
const stkHex = hex(ed.getPublicKey(stkSeed));
const bootSeed = fill(0x2b);
const bootHex = hex(ed.getPublicKey(bootSeed));
const bootHybrid = hybridSigKeygen(bootSeed, fill(0x2c));
const replyKem = hybridSealKeygen(fill(0x2d));
const nonceHex = "5c".repeat(32);
const diskKey = new Uint8Array(64).map((_, i) => 255 - i);
pinServerKey(DOMAIN, stkHex);

function world() {
  const b = { serverDomain: DOMAIN, bootPubHex: bootHex, issuedAt: NOW - 1000 };
  const posted: unknown[] = [];
  const fetch = vi.fn(async (url: string, init?: RequestInit) => {
    if (url.endsWith("/boot-key")) return json(200, bootKeyBindingToWire(b, signBootKeyBinding(b, { privateKey: stkSeed, publicKey: unhex(stkHex) })));
    if (url.endsWith("/api/boot/response")) {
      posted.push(JSON.parse(String(init!.body)));
      return json(200, { ok: true });
    }
    return json(404, {});
  });
  return { fetch, posted };
}

const request = (pq: unknown) => ({
  id: `${DOMAIN}#${nonceHex}`, serverDomain: DOMAIN, purpose: "unlock-key", requestNonceHex: nonceHex, directoryStkPubHex: stkHex,
  recipientPubHex: bootHex, deviceInfo: null, firstContact: null, requestIssuedAt: NOW, pq,
});
const signedPq = () => signSecretRequestV2(
  { serverDomain: DOMAIN, bootPubHex: bootHex, purpose: "unlock-key", nonceHex, replyKemPubHex: hex(replyKem.publicKey), issuedAt: NOW },
  bootHybrid.secretKey,
);
const material = async () => ({ serverDomain: DOMAIN, bootPubHex: bootHex, bootHybridPublicKey: bootHybrid.publicKey });

describe("webapp start-up unlock v2", () => {
  Object.assign(getSession(), { umk, username: USER });
  const deps = (w: ReturnType<typeof world>, over: Record<string, unknown> = {}) => ({
    fetch: w.fetch, comBase: "https://c.example", bootBase: "https://boot.example", now: () => NOW,
    signWithIrk: async () => new Uint8Array(64), pqMaterial: material, ownerSigner: pqUnlockDeps.ownerSigner, ...over,
  });

  it("sends a hybrid reply the box opens under the account key's hybrid key", async () => {
    const w = world();
    await approveUnlock(request(signedPq()), deps(w, { readDiskKey: async () => diskKey.slice() }));
    expect(w.fetch.mock.calls.some((c) => String(c[0]).endsWith("/sealed-luks-key"))).toBe(false);
    expect(w.posted).toHaveLength(1);
    const sealed = unhex((w.posted[0] as { response: { sealed: string } }).response.sealed);
    const key = openBootReplyV2({ sealed, ctx: { serverDomain: DOMAIN, bootPubHex: bootHex, nonceHex }, replyKemSecretKey: replyKem.secretKey, ownerHybridPublicKey: pqOwner.publicKey });
    expect(key).toEqual(diskKey);
  });

  it("with no disk-unlock wrap it sends nothing and never reads `.com`'s backup copy (pq-suites.md §31.2)", async () => {
    const w = world();
    await expect(approveUnlock(request(signedPq()), deps(w))).rejects.toMatchObject({ code: "no-disk-key" });
    expect(w.fetch.mock.calls.some((c) => String(c[0]).endsWith("/sealed-luks-key"))).toBe(false);
    expect(w.posted).toHaveLength(0);
  });

  it("refuses before reading the disk key: no hybrid request, no material, a bad request, another bound key", async () => {
    const cases: Array<[unknown, Record<string, unknown>, string]> = [
      [null, {}, "box-has-no-v2"],
      [signedPq(), { pqMaterial: async () => null }, "box-has-no-v2"],
      [{ ...signedPq(), replyKemPubHex: hex(hybridSealKeygen(fill(0x2e)).publicKey) }, {}, "request-signature"],
      [signedPq(), { ownerSigner: async () => null }, "phone-cannot-sign-hybrid"],
    ];
    for (const [pq, over, code] of cases) {
      const w = world();
      await expect(approveUnlock(request(pq), deps(w, over))).rejects.toMatchObject({ code });
      expect(w.fetch.mock.calls.some((c) => String(c[0]).endsWith("/sealed-luks-key"))).toBe(false);
      expect(w.posted).toHaveLength(0);
    }
  });
});
