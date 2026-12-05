/** The webapp's verify-only port of the authorization state (lib/authState.js) against packages/protocol/test-vectors/auth-state. */
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { canCancelRecoveryIn, freshness, freshnessDetail, holderCheck, recoveryStep, stateHash, verifyHop } from "../public/webapp/lib/authState.js";

const V = JSON.parse(readFileSync(join(__dirname, "../../../packages/protocol/test-vectors/auth-state/vectors.json"), "utf8"));
const NOW: number = V.now;
const hopOf = (h: unknown) => (typeof h === "string" ? V.fixtures.hops[h] : h);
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

describe("webapp auth-state vectors (pq-suites §28)", () => {
  it("fixture state hashes", () => {
    for (const [n, h] of Object.entries(V.fixtures.stateHashes)) expect(stateHash(hopOf(n).body)).toBe(h);
  });
  // The /boot projection is the box's (Rust keyd, Go premount); the browser has no use for it.
  for (const c of V.cases.filter((x: { kind: string }) => x.kind !== "projection")) {
    it(`${c.kind}: ${c.name} → ${c.expect}`, () => {
      if (c.kind === "hop") {
        const r = verifyHop(chain(c.input.chain), c.input.hopJson ?? hopOf(c.input.hop), undefined, NOW);
        expect(r.ok ? "ok" : r.code).toBe(c.expect);
        if (r.ok) expect({ version: r.state.body.version, stateHash: r.state.stateHash }).toEqual(c.output);
      } else if (c.kind === "freshness") {
        const d = freshnessDetail(chain(c.input.head), c.input.checkpoints, NOW, c.input.command);
        expect(d === "fresh" ? "ok" : d).toBe(c.expect);
        expect(freshness(chain(c.input.head), c.input.checkpoints, NOW, c.input.command)).toBe(d === "fresh" || d === "needs-fetch" ? d : "auth-state-stale");
      } else if (c.kind === "recovery") {
        const rec = c.input.record ? { ...c.input.record, hop: hopOf(c.input.record.hop) } : null;
        const head = chain(c.input.head);
        const at = c.input.now ?? NOW;
        let ev = c.input.event;
        if (ev.type === "proposal") ev = { ...ev, hop: hopOf(ev.hop) };
        if (ev.type === "cancel" || ev.type === "hop") {
          const { signer, ...rest } = ev;
          ev = { ...rest, qualified: canCancelRecoveryIn(head, signer, at) };
        }
        const r = recoveryStep(rec, head, ev, at, c.input.holder);
        expect(r.ok ? "ok" : r.code).toBe(c.expect);
        if (r.ok) {
          const name = r.record ? Object.keys(V.fixtures.hops).find((k) => V.fixtures.hops[k] === r.record.hop) : undefined;
          const out = r.record ? { ...r.record, hop: name ?? "?" } : null;
          expect({ record: out, accept: !!r.accept }).toEqual(c.output);
        }
      } else if (c.kind === "holder") {
        const acc = c.input.accepted ? new Map(Object.entries(c.input.accepted).map(([k, v]) => [Number(k), v])) : undefined;
        const r = holderCheck(c.input.floor, c.input.offered, acc);
        expect(r.ok ? "ok" : r.code).toBe(c.expect);
        if (r.ok) expect({ result: r.result }).toEqual(c.output);
      } else throw new Error(`unknown kind ${c.kind}`);
    });
  }
});
