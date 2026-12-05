import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import {
  freshness,
  freshnessDetail,
  holderCheck,
  isSensitive,
  parseHop,
  recoveryStep,
  canCancelRecoveryIn,
  stateHash,
  unlockProjection,
  verifyChain,
  verifyHop,
  verifyUnlockProjection,
  type AuthHop,
  type AuthState,
  type RecoveryPendingRecord,
} from "../src/index.js";

// packages/protocol/test-vectors/auth-state/vectors.json (pq-suites.md §28, §30.3, §32.3).
const ROOT = resolve(import.meta.dirname, "../../..");
const V = JSON.parse(readFileSync(resolve(ROOT, "packages/protocol/test-vectors/auth-state/vectors.json"), "utf8"));
const NOW: number = V.now;
const unhex = (h: string) => Uint8Array.from(Buffer.from(h, "hex"));

function chain(names: string[]): AuthState | null {
  let st: AuthState | null = null;
  for (const n of names) {
    const r = verifyHop(st, V.fixtures.hops[n], undefined, NOW);
    if (!r.ok) throw new Error(`fixture ${n}: ${r.code}`);
    st = r.state;
  }
  return st;
}
const hopOf = (h: unknown): AuthHop => (typeof h === "string" ? V.fixtures.hops[h] : h) as AuthHop;

describe("auth-state vectors (§28)", () => {
  it("are what the generator writes", async () => {
    const reg = await import("../../../scripts/q01-vectors.mjs");
    const gen = await import("../../../scripts/q01-vectors/auth-state.mjs");
    const fresh = reg.sortKeys(await gen.generate({ fixtures: reg.fixtures(), fx: reg.fx, now: reg.NOW, caseRandom: reg.caseRandom }));
    expect(JSON.stringify(fresh, null, 2) + "\n").toBe(readFileSync(resolve(ROOT, "packages/protocol/test-vectors/auth-state/vectors.json"), "utf8"));
    expect(reg.checkSet("auth-state", fresh)).toEqual([]);
  }, 60_000);

  it("fixture hashes", () => {
    for (const [n, h] of Object.entries(V.fixtures.stateHashes)) expect(stateHash(hopOf(n).body)).toBe(h);
  });

  for (const c of V.cases) {
    it(`${c.kind}: ${c.name} → ${c.expect}`, () => {
      if (c.kind === "hop") {
        const r = verifyHop(chain(c.input.chain), hopOf(c.input.hop), undefined, NOW);
        expect(r.ok ? "ok" : r.code).toBe(c.expect);
        if (r.ok) expect({ version: r.state.body.version, stateHash: r.state.stateHash }).toEqual(c.output);
        if (!r.ok && r.code === "unsupported-version") expect(typeof r.got).toBe("string");
      } else if (c.kind === "freshness") {
        const d = freshnessDetail(chain(c.input.head)!, c.input.checkpoints, NOW, c.input.command);
        expect(d === "fresh" ? "ok" : d).toBe(c.expect);
        const f = freshness(chain(c.input.head)!, c.input.checkpoints, NOW, c.input.command);
        expect(f).toBe(d === "fresh" || d === "needs-fetch" ? d : "auth-state-stale");
      } else if (c.kind === "recovery") {
        const rec = c.input.record ? ({ ...c.input.record, hop: hopOf(c.input.record.hop) } as RecoveryPendingRecord) : null;
        const head = chain(c.input.head)!;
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
          const name = r.record ? Object.keys(V.fixtures.hops).find((k) => V.fixtures.hops[k] === r.record!.hop) : undefined;
          const out = r.record ? { ...r.record, hop: name ?? "?" } : null;
          expect({ record: out, accept: !!r.accept }).toEqual(c.output);
          if (r.accept) expect(stateHash(r.accept.body)).toBe(r.record!.proposalHash);
        }
      } else if (c.kind === "holder") {
        const acc = c.input.accepted ? new Map(Object.entries(c.input.accepted).map(([k, v]) => [Number(k), v as string])) : undefined;
        const r = holderCheck(c.input.floor, c.input.offered, acc);
        expect(r.ok ? "ok" : r.code).toBe(c.expect);
        if (r.ok) expect({ result: r.result }).toEqual(c.output);
      } else if (c.kind === "projection") {
        const r = verifyUnlockProjection(c.input.file, unhex(c.input.stkPub), c.input.floor);
        expect(r.ok ? "ok" : r.code).toBe(c.expect);
        if (r.ok) {
          const body = unlockProjection(chain(c.input.head)!, c.input.serverId, { shareGen: c.input.shareGen, shareId: c.input.shareId, issuedAt: c.input.issuedAt });
          expect(body).toEqual(c.output.body);
          expect(r.body).toEqual(c.output.body);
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
    expect(bad.ok ? null : [bad.code, bad.at]).toEqual(["bad-encoding", 2]) // its records are already in the store (§28.2 "first appears");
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
    expect(["order:apps", "order:members", "unlock:*", "restore-unlock", "checkpoint", "backup-open:*"].map((p) => isSensitive(p))).toEqual(
      [false, false, false, false, false, false],
    );
    expect(isSensitive({ op: "server.backup-now" })).toBe(false);
    expect(isSensitive("server.backup-now")).toBe(false);
    expect(isSensitive("members.rank")).toBe(true);
    expect(isSensitive({ op: "members.invite", payload: { rank: "member" } })).toBe(false);
    expect(isSensitive({ op: "members.invite", payload: { rank: "manager" } })).toBe(true);
    expect(isSensitive("wallet")).toBe(false);
    expect(() => isSensitive("root")).toThrow();
  });

  it("a stateless verifier does not take a recovery-replace as a holder's head", () => {
    const head = chain(["g1", "g2"])!;
    const r = recoveryStep(null, head, { type: "proposal", hop: V.fixtures.hops.rr }, NOW);
    expect(r.ok && r.record?.state).toBe("pending");
    expect(r.ok && r.accept).toBeUndefined();
  });

  it("refuses a projection for a server outside the state", () => {
    const head = chain(["g1", "g2"])!;
    expect(unlockProjection(head, "00".repeat(32), { shareGen: 1, shareId: "00".repeat(16), issuedAt: NOW })).toEqual({ ok: false, code: "wrong-server" });
  });
});
