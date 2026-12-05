/** pq-suites.md §30.1-§30.2 vectors (test-vectors/disk-unlock-wrap, scripts/q01-vectors/disk-unlock-wrap.mjs). */
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import {
  UnlockWrapError,
  bootShareId,
  needsShareRotation,
  openUnlockWrap,
  sealUnlockWrap,
  unlockHoldersFrom,
  verifyUnlockWrapsDeposit,
  xorShare,
} from "../src/diskUnlockWrap.js";

const v = JSON.parse(readFileSync(join(__dirname, "../test-vectors/disk-unlock-wrap/vectors.json"), "utf8"));
const unhex = (h: string) => Uint8Array.from(Buffer.from(h, "hex"));
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");

function run(c: { kind: string; input: Record<string, any> }): unknown {
  const i = c.input;
  switch (c.kind) {
    case "share-id":
      return { shareId: bootShareId(i.shareGen, unhex(i.kBoot)) };
    case "share": {
      const S = xorShare(unhex(i.P), unhex(i.kBoot));
      return { S: hex(S), PfromS: hex(xorShare(S, unhex(i.kBoot))) };
    }
    case "holders":
      return { holders: unlockHoldersFrom(i.credentials, (h) => i.records[h], i.serverId, i.now) };
    case "rotate":
      return { rotate: needsShareRotation(i.wrapped, i.holders) };
    case "seal": {
      const wire = sealUnlockWrap({ ...(i as any), holder: { id: i.credId, kemUnlockPub: i.kemUnlockPub }, share: unhex(i.share) }, unhex(i.eseed));
      expect(hex(openUnlockWrap(unhex(i.kemUnlockSeed), wire, { accountId: i.accountId, serverId: i.serverId, credId: i.credId }).share)).toBe(i.share);
      return { wire };
    }
    case "open":
      return { share: hex(openUnlockWrap(unhex(i.kemUnlockSeed), i.wire, i.expect).share) };
    case "deposit":
      return { wraps: verifyUnlockWrapsDeposit(i.deposit, unhex(i.stkPub), i.serverId).wraps.length };
  }
  throw new Error(`unknown kind ${c.kind}`);
}

describe("disk-unlock-wrap vectors", () => {
  for (const c of v.cases) {
    it(`${c.kind}: ${c.name}`, () => {
      if (c.expect === "ok") expect(run(c)).toEqual(c.output);
      else {
        let got = "ok";
        try {
          run(c);
        } catch (e) {
          if (!(e instanceof UnlockWrapError)) throw e;
          got = e.code;
        }
        expect(got).toBe(c.expect);
      }
    });
  }
});
