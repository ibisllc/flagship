import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import {
  activeUnlockers,
  decisionFields,
  effectiveHead,
  holderCheck,
  hopTouchesPerson,
  isSensitive,
  parseHop,
  receiptFreshness,
  recoveryStep,
  requireEffective,
  stateHash,
  unlockProjection,
  verifyChain,
  verifyHop,
  verifyProposal,
  verifyRecoveryCancel,
  verifyUnlockProjection,
  type AuthState,
  type RecoveryPendingRecord,
} from "../src/index.js";

// packages/protocol/test-vectors/auth-state/vectors.json (pq-suites.md §28, §26.7.3, §30.3, §32.2-§32.6, R2).
const ROOT = resolve(import.meta.dirname, "../../..");
const V = JSON.parse(readFileSync(resolve(ROOT, "packages/protocol/test-vectors/auth-state/vectors.json"), "utf8"));
const NOW: number = V.now;
const unhex = (h: string) => Uint8Array.from(Buffer.from(h, "hex"));
const hopOf = (h: unknown): unknown => (typeof h === "string" ? V.fixtures.hops[h] : h);

function chain(names: string[]): AuthState | null {
  let st: AuthState | null = null;
  for (const n of names) {
    const r = verifyHop(st, V.fixtures.hops[n], undefined, NOW);
    if (!r.ok) throw new Error(`fixture ${n}: ${r.code}`);
    st = r.state;
  }
  return st;
}
const nameOf = (h: unknown) => Object.keys(V.fixtures.hops).find((k) => V.fixtures.hops[k] === h);

describe("auth-state vectors (§28 R2)", () => {
  it("are what the generator writes", async () => {
    const reg = await import("../../../scripts/q01-vectors.mjs");
    const gen = await import("../../../scripts/q01-vectors/auth-state.mjs");
    const fresh = reg.sortKeys(await gen.generate({ fixtures: reg.fixtures(), fx: reg.fx, now: reg.NOW, caseRandom: reg.caseRandom }));
    expect(JSON.stringify(fresh, null, 2) + "\n").toBe(readFileSync(resolve(ROOT, "packages/protocol/test-vectors/auth-state/vectors.json"), "utf8"));
    expect(reg.checkSet("auth-state", fresh)).toEqual([]);
  }, 60_000);

  it("fixture hashes", () => {
    for (const n of ["g1", "g2", "g2b", "g3", "g2e", "g4", "g4x", "d1"]) expect(stateHash(V.fixtures.hops[n].body)).toBe(V.fixtures.stateHashes[n]);
  });

  for (const c of V.cases) {
    it(`${c.kind}: ${c.name} → ${c.expect}`, () => {
      const i = c.input;
      if (c.kind === "hop") {
        const r = verifyHop(chain(i.chain), i.hopJson ?? hopOf(i.hop), undefined, NOW);
        expect(r.ok ? "ok" : r.code).toBe(c.expect);
        if (r.ok) expect({ version: r.state.body.version, stateHash: r.state.stateHash }).toEqual(c.output);
        if (!r.ok && r.code === "unsupported-version") expect(typeof r.got).toBe("string");
      } else if (c.kind === "proposal") {
        const r = verifyProposal(chain(i.base)!, hopOf(i.hop), NOW);
        expect(r.ok ? "ok" : r.code).toBe(c.expect);
        if (r.ok) expect({ proposalHash: r.proposal.proposalHash, person: r.proposal.person, cancelBy: r.proposal.cancelBy }).toEqual(c.output);
      } else if (c.kind === "effective") {
        const r = effectiveHead((i.entries as unknown[]).map(hopOf), {
          now: NOW,
          holder: i.holder,
          verifyDecision: i.decisions === false ? undefined : decisionFields,
          waitPassed: () => i.waitPassed === true,
          ...(i.receiptVersion !== undefined ? { receiptVersion: i.receiptVersion } : {}),
        });
        expect(r.ok ? "ok" : r.code).toBe(c.expect);
        if (r.ok) {
          const out = { version: r.result.head.body.version, stateHash: r.result.head.stateHash, at: r.result.at, pending: r.result.pending, ...(r.result.stop ? { stop: r.result.stop } : {}) };
          expect(out).toEqual(c.output);
        }
      } else if (c.kind === "cancel") {
        const base = chain(i.base)!;
        const p = verifyProposal(base, V.fixtures.hops[i.proposal], NOW);
        if (!p.ok) throw new Error("fixture proposal");
        const r = verifyRecoveryCancel(base, p.proposal, i.cancel, i.head ? chain(i.head)! : undefined, NOW);
        expect(r.ok ? "ok" : r.code).toBe(c.expect);
        if (r.ok) expect({ canceller: r.cancel.canceller, ...(r.retired ? { retiredHash: r.retired.stateHash } : {}) }).toEqual(c.output);
      } else if (c.kind === "recovery") {
        const rec = i.record ? ({ ...i.record, hop: V.fixtures.hops[i.record.hop] } as RecoveryPendingRecord) : null;
        const ev = i.event.type === "proposal" ? { ...i.event, proposal: { ...i.event.proposal, hop: V.fixtures.hops[i.event.proposal.hop] } } : i.event;
        const r = recoveryStep(rec, chain(i.head)!, ev, i.now ?? NOW, i.holder);
        expect(r.ok ? (r.record ? r.record.state : "ok") : r.code).toBe(c.expect);
        if (r.ok) {
          const out = r.record ? { ...r.record, hop: nameOf(r.record.hop) } : null;
          expect({ record: out, effect: !!r.effect, retire: !!r.retire }).toEqual(c.output);
        }
      } else if (c.kind === "touches") {
        expect({ touches: hopTouchesPerson(chain(i.chain)!.body, V.fixtures.hops[i.hop].body, i.person) }).toEqual(c.output);
      } else if (c.kind === "freshness") {
        expect(receiptFreshness(i.head, i.receipts)).toBe(c.expect);
      } else if (c.kind === "holder") {
        const acc = i.accepted ? new Map(Object.entries(i.accepted).map(([k, v]) => [Number(k), v as string])) : undefined;
        const r = holderCheck(i.floor, i.offered, acc);
        expect(r.ok ? "ok" : r.code).toBe(c.expect);
        if (r.ok) expect({ result: r.result }).toEqual(c.output);
      } else if (c.kind === "projection") {
        const r = verifyUnlockProjection(i.file, unhex(i.stkPub), i.floor);
        expect(r.ok ? "ok" : r.code).toBe(c.expect);
        if (r.ok) {
          const body = unlockProjection(chain(i.head)!, i.serverId, { shareGen: i.shareGen, shareId: i.shareId, issuedAt: i.issuedAt });
          expect(body).toEqual(c.output.body);
          expect(r.body).toEqual(c.output.body);
          expect(activeUnlockers(r.body, i.bootNow).map((u) => `${u.id}:${u.perm}`)).toEqual(c.output.activeAtBootNow);
        }
      } else throw new Error(`unknown kind ${c.kind}`);
    });
  }
});

describe("auth-state helpers", () => {
  it("verifies the fixture chain whole and names the failing hop", () => {
    const ok = verifyChain(["g1", "g2", "g3"].map((n) => V.fixtures.hops[n]), NOW);
    expect(ok.ok && ok.state.stateHash).toBe(V.fixtures.stateHashes.g3);
    const bad = verifyChain([V.fixtures.hops.g1, V.fixtures.hops.g2, V.fixtures.hops.g2], NOW);
    expect(bad.ok ? null : [bad.code, bad.at]).toEqual(["bad-encoding", 2]);
  });

  it("refuses an old version with the value it got", () => {
    const h = JSON.parse(JSON.stringify(V.fixtures.hops.g1));
    h.body.v = 0;
    expect(parseHop(h)).toEqual({ ok: false, code: "unsupported-version", got: "0" });
    expect(parseHop("{not json")).toEqual({ ok: false, code: "bad-encoding" });
  });

  it("a gym build alone accepts another recovery delay", () => {
    const h = JSON.parse(JSON.stringify(V.fixtures.hops.g1));
    h.body.recoveryDelaySec = 60;
    expect(parseHop(h).ok).toBe(false);
    expect(parseHop(h, { gym: true }).ok).toBe(true);
  });

  it("classes sensitive permissions (§28.4) and lets an op row override", () => {
    expect(["admin", "order:lifecycle", "order:debug", `restore-to:*`].map((p) => isSensitive(p))).toEqual([true, true, true, true]);
    expect(["order:apps", "order:members", "unlock:*", "restore-unlock", "backup-open:*", "use:apps"].map((p) => isSensitive(p))).toEqual(
      [false, false, false, false, false, false],
    );
    expect(isSensitive("members.rank")).toBe(true);
    expect(isSensitive({ op: "members.invite", payload: { rank: "member" } })).toBe(false);
    expect(isSensitive({ op: "members.invite", payload: { rank: "manager" } })).toBe(true);
    expect(() => isSensitive("root")).toThrow();
  });

  it("names a pending descendant, a fork and a stale use against the effective head", () => {
    const h = { version: 4, stateHash: "aa".repeat(32) };
    expect(requireEffective(h, h)).toBe("ok");
    expect(requireEffective(h, { version: 5, stateHash: "bb".repeat(32) })).toBe("authority-pending");
    expect(requireEffective(h, { version: 4, stateHash: "bb".repeat(32) })).toBe("auth-state-fork");
    expect(requireEffective(h, { version: 3, stateHash: "bb".repeat(32) })).toBe("auth-state-stale");
  });

  it("refuses a projection for a server outside the state", () => {
    const head = chain(["g1", "g2"])!;
    expect(unlockProjection(head, "00".repeat(32), { shareGen: 1, shareId: "00".repeat(16), issuedAt: NOW })).toEqual({ ok: false, code: "wrong-server" });
  });
});
