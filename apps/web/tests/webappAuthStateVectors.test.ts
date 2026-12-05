/** The webapp's verify-only port of the authorization state (lib/authState.js) against packages/protocol/test-vectors/auth-state (R2). */
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import {
  decisionFields,
  effectiveHead,
  holderCheck,
  hopTouchesPerson,
  receiptFreshness,
  recoveryStep,
  stateHash,
  verifyHop,
  verifyProposal,
  verifyRecoveryCancel,
} from "../public/webapp/lib/authState.js";

const V = JSON.parse(readFileSync(join(__dirname, "../../../packages/protocol/test-vectors/auth-state/vectors.json"), "utf8"));
const NOW: number = V.now;
const hopOf = (h: unknown) => (typeof h === "string" ? V.fixtures.hops[h] : h);
const nameOf = (h: unknown) => Object.keys(V.fixtures.hops).find((k) => V.fixtures.hops[k] === h);
// eslint-disable-next-line @typescript-eslint/no-explicit-any
function chain(names: string[]): any {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  let st: any = null;
  for (const n of names) {
    const r = verifyHop(st, V.fixtures.hops[n], undefined, NOW);
    if (!r.ok) throw new Error(`fixture ${n}: ${r.code}`);
    st = r.state;
  }
  return st;
}

describe("webapp auth-state vectors (pq-suites §28 R2)", () => {
  it("fixture state hashes", () => {
    for (const n of ["g1", "g2", "g2b", "g3", "g2e", "g4", "g4x", "d1"]) expect(stateHash(V.fixtures.hops[n].body)).toBe(V.fixtures.stateHashes[n]);
  });
  // The /boot projection is the box's (Rust keyd, Go premount); the browser has no use for it.
  for (const c of V.cases.filter((x: { kind: string }) => x.kind !== "projection")) {
    it(`${c.kind}: ${c.name} → ${c.expect}`, () => {
      const i = c.input;
      if (c.kind === "hop") {
        const r = verifyHop(chain(i.chain), i.hopJson ?? hopOf(i.hop), undefined, NOW);
        expect(r.ok ? "ok" : r.code).toBe(c.expect);
        if (r.ok) expect({ version: r.state.body.version, stateHash: r.state.stateHash }).toEqual(c.output);
      } else if (c.kind === "proposal") {
        const r = verifyProposal(chain(i.base), hopOf(i.hop), NOW);
        expect(r.ok ? "ok" : r.code).toBe(c.expect);
        if (r.ok) expect({ proposalHash: r.proposal.proposalHash, person: r.proposal.person, cancelBy: r.proposal.cancelBy }).toEqual(c.output);
      } else if (c.kind === "effective") {
        const r = effectiveHead(i.entries.map(hopOf), {
          now: NOW,
          holder: i.holder,
          verifyDecision: i.decisions === false ? undefined : decisionFields,
          waitPassed: () => i.waitPassed === true,
          ...(i.receiptVersion !== undefined ? { receiptVersion: i.receiptVersion } : {}),
        });
        expect(r.ok ? "ok" : r.code).toBe(c.expect);
        if (r.ok) {
          expect({ version: r.result.head.body.version, stateHash: r.result.head.stateHash, at: r.result.at, pending: r.result.pending, ...(r.result.stop ? { stop: r.result.stop } : {}) }).toEqual(c.output);
        }
      } else if (c.kind === "cancel") {
        const base = chain(i.base);
        const p = verifyProposal(base, V.fixtures.hops[i.proposal], NOW);
        if (!p.ok) throw new Error("fixture proposal");
        const r = verifyRecoveryCancel(base, p.proposal, i.cancel, i.head ? chain(i.head) : undefined, NOW);
        expect(r.ok ? "ok" : r.code).toBe(c.expect);
        if (r.ok) expect({ canceller: r.cancel.canceller, ...(r.retired ? { retiredHash: r.retired.stateHash } : {}) }).toEqual(c.output);
      } else if (c.kind === "recovery") {
        const rec = i.record ? { ...i.record, hop: V.fixtures.hops[i.record.hop] } : null;
        const ev = i.event.type === "proposal" ? { ...i.event, proposal: { ...i.event.proposal, hop: V.fixtures.hops[i.event.proposal.hop] } } : i.event;
        const r = recoveryStep(rec, chain(i.head), ev, i.now ?? NOW, i.holder);
        expect(r.ok ? (r.record ? r.record.state : "ok") : r.code).toBe(c.expect);
        if (r.ok) expect({ record: r.record ? { ...r.record, hop: nameOf(r.record.hop) } : null, effect: !!r.effect, retire: !!r.retire }).toEqual(c.output);
      } else if (c.kind === "touches") {
        expect({ touches: hopTouchesPerson(chain(i.chain).body, V.fixtures.hops[i.hop].body, i.person) }).toEqual(c.output);
      } else if (c.kind === "freshness") {
        expect(receiptFreshness(i.head, i.receipts)).toBe(c.expect);
      } else if (c.kind === "holder") {
        const acc = i.accepted ? new Map(Object.entries(i.accepted).map(([k, v]) => [Number(k), v])) : undefined;
        const r = holderCheck(i.floor, i.offered, acc);
        expect(r.ok ? "ok" : r.code).toBe(c.expect);
        if (r.ok) expect({ result: r.result }).toEqual(c.output);
      } else throw new Error(`unknown kind ${c.kind}`);
    });
  }
});
