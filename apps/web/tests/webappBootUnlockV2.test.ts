// The webapp's port of boot unlock v2 (lib/bootUnlockV2.js, pq-suites.md §19) against
// packages/protocol/test-vectors/boot-unlock-v2: the material and request checks with every refusal, the reply and
// v3 lease byte for byte (deterministic signatures, fixed seal randomness), opened by the TS box side.
import { beforeAll, describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { openBootReplyV2, openLeaseV3 } from "@flagship/protocol";
import { setMldsaWasmBytesForTests } from "../public/webapp/lib/mldsaWasm.js";
import { hybridSign } from "../public/webapp/lib/pqSign.js";
import { verifyPqKeyBinding } from "../public/webapp/lib/pqBinding.js";
import { buildBootReplyV2, isV2Sealed, sealLeaseV3, verifyBootPq, verifySecretRequestV2 } from "../public/webapp/lib/bootUnlockV2.js";

const ROOT = join(__dirname, "../../..");
const V = JSON.parse(readFileSync(join(ROOT, "packages/protocol/test-vectors/boot-unlock-v2/vectors.json"), "utf8"));
const b = (h: string) => Uint8Array.from(Buffer.from(h, "hex"));
const hex = (x: Uint8Array) => Buffer.from(x).toString("hex");
const code = async (f: () => unknown): Promise<string> => {
  try {
    await f();
    return "ok";
  } catch (e) {
    return (e as { code?: string }).code ?? String(e);
  }
};

describe("webapp boot unlock v2", () => {
  beforeAll(() => setMldsaWasmBytesForTests(new Uint8Array(readFileSync(join(ROOT, "apps/web/public/webapp/vendor/mldsa-wasm/mldsa65.wasm")))));
  const stkBinding = () => verifyPqKeyBinding(V.stkBinding, { role: "box-stk", subjectId: V.serverDomain, ed25519PubHex: V.stkBinding.ed25519PubHex, now: V.now });

  it("verifies the material and refuses every bad case with the TS code", async () => {
    for (const c of V.material.cases) {
      expect([c.name, await code(() => verifyBootPq(c.wire, { serverDomain: V.serverDomain, bootPubHex: c.bootPubHex, stkBinding: stkBinding(), now: V.now }))]).toEqual([c.name, c.expect]);
    }
  });

  it("verifies the request and refuses every bad case", async () => {
    const material = verifyBootPq(V.material.wire, { serverDomain: V.serverDomain, bootPubHex: V.keys.boot.pubHex, stkBinding: stkBinding(), now: V.now });
    for (const c of V.request.cases) {
      expect([c.name, await code(() => verifySecretRequestV2(c.v1, c.pq, material))]).toEqual([c.name, c.expect]);
    }
    expect(verifySecretRequestV2(V.request.cases[0].v1, V.request.cases[0].pq, material)).toBe(V.request.fields.replyKemPubHex);
  });

  const ownerSign = (purpose: string, payload: Uint8Array) => hybridSign(b(V.keys.owner.edSeed), b(V.keys.owner.mldsaSeed), purpose, payload, { deterministic: true });

  it("builds the reply byte for byte and the box opens it", async () => {
    const sealed = await buildBootReplyV2({ ctx: V.reply.ctx, diskKey: b(V.diskKey), ownerHybridPublicKey: b(V.keys.owner.publicKey), sign: ownerSign, issuedAt: V.reply.issuedAt, randomness: b(V.reply.randomness) });
    expect(hex(sealed)).toBe(V.reply.sealed);
    expect(isV2Sealed(sealed)).toBe(true);
    const { replyKemPubHex: _r, ...ctx } = V.reply.ctx;
    expect(hex(openBootReplyV2({ sealed, ctx, replyKemSecretKey: b(V.keys.replyKem.seed), ownerHybridPublicKey: b(V.keys.owner.publicKey) }))).toBe(V.diskKey);
  });

  it("seals the v3 lease byte for byte and the box opens it", async () => {
    const sealed = await sealLeaseV3({ lease: V.lease.fields, leaseKemPublicKey: b(V.keys.leaseKem.publicKey), diskKey: b(V.diskKey), ownerHybridPublicKey: b(V.keys.owner.publicKey), sign: ownerSign, randomness: b(V.lease.randomness) });
    expect(hex(sealed)).toBe(V.lease.sealedKey);
    expect(hex(openLeaseV3({ lease: V.lease.fields, sealedKey: sealed, leaseKemSecretKey: b(V.keys.leaseKem.seed), ownerHybridPublicKey: b(V.keys.owner.publicKey), nowMs: V.now + 1000 }))).toBe(V.diskKey);
  });
});
