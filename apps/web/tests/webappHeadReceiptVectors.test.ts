/** The webapp's verify-only port of head receipts (lib/headReceipt.js) against packages/protocol/test-vectors/head-receipt (P46). */
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import {
  crossCheck,
  decisionVerifier,
  equivocationProofId,
  freshness,
  receiptKeysFrom,
  verifyEquivocationProof,
  verifyHeadReceipt,
  verifyReceiptKeyCert,
  verifyRecoveryDecision,
} from "../public/webapp/lib/headReceipt.js";

const V = JSON.parse(readFileSync(join(__dirname, "../../../packages/protocol/test-vectors/head-receipt/vectors.json"), "utf8"));
const now: number = V.now;
const pin = V.fixtures.caPin;
const keys = receiptKeysFrom(V.fixtures.certs, pin, now);

// eslint-disable-next-line @typescript-eslint/no-explicit-any
function run(c: { kind: string; input: Record<string, any> }): { got: string; output?: unknown; reason?: string } {
  const i = c.input;
  switch (c.kind) {
    case "cert": {
      const r = verifyReceiptKeyCert(i.cert, pin, i.now ?? now);
      return r.ok ? { got: "ok", output: { keyId: r.key.keyId, notBefore: r.key.notBefore, notAfter: r.key.notAfter } } : { got: r.code };
    }
    case "receipt": {
      const r = verifyHeadReceipt(i.receipt, receiptKeysFrom(i.certs ?? V.fixtures.certs, pin, now));
      return r.ok ? { got: "ok", output: r.receipt } : { got: r.code };
    }
    case "decision": {
      const r = verifyRecoveryDecision(i.decision, keys);
      return "ok" in r ? { got: r.code } : { got: "ok", output: r };
    }
    case "freshness": {
      const got = freshness(i.head, i.held, { ...i.clock, keys });
      return got === "auth-state-stale" ? { got } : { got, output: { freshness: got } };
    }
    case "crosscheck": {
      const r = crossCheck(i.a, i.b, keys);
      if (r.ok) return { got: "ok", output: { consistent: true } };
      return r.code === "equivocation" ? { got: r.code, reason: r.proof.reason } : { got: r.code };
    }
    case "proof": {
      const r = verifyEquivocationProof(i.proof, keys);
      return r.ok ? { got: "ok", output: { reason: r.proof.reason, id: equivocationProofId(r.proof) } } : { got: r.code };
    }
    default:
      throw new Error(`unknown kind ${c.kind}`);
  }
}

describe("webapp head-receipt vectors (pq-suites §26.7, §32.3; P46)", () => {
  it("has every kind and both receipt keys", () => {
    expect(new Set(V.cases.map((c: { kind: string }) => c.kind))).toEqual(new Set(["cert", "receipt", "decision", "freshness", "crosscheck", "proof"]));
    expect(keys.length).toBe(V.fixtures.certs.length);
  });
  for (const c of V.cases) {
    it(`${c.kind}: ${c.name} → ${c.expect}`, () => {
      const r = run(c);
      expect(r.got).toBe(c.expect);
      if (c.output !== undefined) expect(r.output).toEqual(c.output);
      if (c.reason !== undefined) expect(r.reason).toBe(c.reason);
    });
  }
});

describe("webapp head receipts", () => {
  it("decisionVerifier refuses a receipt signature in the decision role", () => {
    const d = V.cases.find((c: { name: string }) => c.name === "decision-effective").input.decision;
    const verify = decisionVerifier(keys);
    expect(verify(d)).toMatchObject({ outcome: "effective", cancelDigest: "none" });
    expect(verify({ ...d, sig: { ...d.sig, role: "head-receipt" } })).toEqual({ ok: false, code: "receipt-bad" });
  });

  it("no receipt key verifies without the pin naming its CA", () => {
    expect(receiptKeysFrom(V.fixtures.certs, { keyIds: [] }, now)).toEqual([]);
  });
});
