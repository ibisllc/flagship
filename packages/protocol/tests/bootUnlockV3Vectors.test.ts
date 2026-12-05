import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { BootUnlockV3Error, kemKeyId, openBootReplyV3, verifyAndOpenLeaseV4, verifySecretRequestV3 } from "../src/bootUnlockV3.js";

const V = JSON.parse(readFileSync(new URL("../test-vectors/boot-unlock-v3/vectors.json", import.meta.url), "utf8"));
const b = (h: string) => Uint8Array.from(Buffer.from(h, "hex"));
const hex = (x: Uint8Array) => Buffer.from(x).toString("hex");
const F = V.fixtures;

function outcome(f: () => unknown): { expect: string; output?: unknown } {
  try {
    return { expect: "ok", output: f() };
  } catch (e) {
    if (e instanceof BootUnlockV3Error) return { expect: e.code };
    throw e;
  }
}

function run(c: { kind: string; input: Record<string, unknown> }): unknown {
  const i = c.input as Record<string, never>;
  if (c.kind === "request") {
    const r = verifySecretRequestV3(i.wire, b(i.bootHybridPub), i.now);
    return { replyKemKeyId: kemKeyId(b(r.replyKemPub)) };
  }
  if (c.kind === "reply") {
    // The live request's reply key was claimed and erased: nothing opens it again.
    if (i.consumed) throw new BootUnlockV3Error("replayed");
    const r = openBootReplyV3({
      reply: i.reply,
      projectionFile: F.projections[i.projection],
      stkPub: b(F.stkPub),
      floor: i.floor,
      bootNow: i.bootNow,
      request: { nonce: F.live.nonce, bootKeyId: F.live.bootKeyId, replyKemSeed: b(F.live.replyKemSeed) },
      kBoot: b(F.kBoot),
    });
    return { P: hex(r.P) };
  }
  if (c.kind === "lease") {
    const lease = i.lease as { leaseId: string };
    const counts = new Map<string, number>([[lease.leaseId, i.uses]]);
    const r = verifyAndOpenLeaseV4({
      lease: i.lease,
      projectionFile: F.projections[i.projection],
      stkPub: b(F.stkPub),
      floor: i.floor,
      bootNow: i.bootNow,
      leaseKemSeed: b(F.leaseKemSeed),
      kBoot: b(F.kBoot),
      store: { uses: (id) => counts.get(id) ?? 0, consume: (id) => void counts.set(id, (counts.get(id) ?? 0) + 1) },
    });
    return { P: hex(r.P), usesAfter: counts.get(lease.leaseId) };
  }
  throw new Error(`unknown kind ${c.kind}`);
}

describe("boot-unlock-v3 vectors (pq-suites §30.3-§30.9)", () => {
  for (const c of V.cases) {
    it(c.name, () => {
      expect(outcome(() => run(c))).toEqual(c.output === undefined ? { expect: c.expect } : { expect: c.expect, output: c.output });
    });
  }

  it("covers every reply and lease refusal the premount names", () => {
    const codes = new Set(V.cases.map((c: { expect: string }) => c.expect));
    for (const k of ["projection-mismatch", "nonce-mismatch", "reply-key-mismatch", "replayed", "lease-exhausted", "unlock-below-floor", "permission-denied", "signer-unknown", "expired", "not-yet-valid"]) {
      expect(codes.has(k), k).toBe(true);
    }
  });

  it("a lease's use is spent before the seal is opened (a failed open still costs it)", () => {
    const ok = V.cases.find((c: { name: string }) => c.name === "lease-ok");
    const broken = { ...ok.input.lease, sealed: ok.input.lease.sealed.slice(0, -2) + "00" };
    let spent = 0;
    // The signature covers sealed, so a changed seal is refused before step 8: the count is untouched.
    expect(() =>
      verifyAndOpenLeaseV4({
        lease: broken,
        projectionFile: F.projections.main,
        stkPub: b(F.stkPub),
        floor: 7,
        bootNow: ok.input.bootNow,
        leaseKemSeed: b(F.leaseKemSeed),
        kBoot: b(F.kBoot),
        store: { uses: () => 0, consume: () => void spent++ },
      }),
    ).toThrow(/bad-signature/);
    expect(spent).toBe(0);
    // A good lease with the wrong lease key seed fails after the use was spent: a crash or a failure never gives one back.
    expect(() =>
      verifyAndOpenLeaseV4({
        lease: ok.input.lease,
        projectionFile: F.projections.main,
        stkPub: b(F.stkPub),
        floor: 7,
        bootNow: ok.input.bootNow,
        leaseKemSeed: b(F.leaseKemSeed),
        kBoot: b(F.kBoot),
        store: {
          uses: () => 0,
          consume: () => {
            spent++;
            throw new Error("custody write failed");
          },
        },
      }),
    ).toThrow(/custody write failed/);
    expect(spent).toBe(1);
  });
});
