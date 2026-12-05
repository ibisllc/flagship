// The TypeScript reader of test-vectors/umk-migration (pq-suites.md §33.2-§33.4; P27). The webapp, Swift and Kotlin read
// the same file.
import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { verifyHop, type AuthState } from "../src/authState.js";
import { openEscrowUmk } from "../src/recoveryRecordV4.js";
import {
  UmkRotationError,
  advanceMigration,
  archiveRewrapStatement,
  diskExposure,
  migrationPath,
  nextMigrationStep,
  oldMaterialDestroyable,
  openUmkDelivery,
  umkHolders,
} from "../src/umkRotation.js";
import { hexToBytes } from "../src/webEnvelope.js";

const ROOT = resolve(__dirname, "../../..");
const V = JSON.parse(readFileSync(resolve(ROOT, "packages/protocol/test-vectors/umk-migration/vectors.json"), "utf8"));
const CV = JSON.parse(readFileSync(resolve(ROOT, "packages/protocol/test-vectors/credential/vectors.json"), "utf8"));
const reg = await import("../../../scripts/q01-vectors.mjs");
const F = reg.fixtures();
const h = (b: Uint8Array) => Buffer.from(b).toString("hex");
const code = (f: () => unknown): string => {
  try {
    f();
    return "ok";
  } catch (e) {
    if (e instanceof UmkRotationError) return e.code;
    throw e;
  }
};
const statesOf = (hops: unknown[]): AuthState[] => {
  const out: AuthState[] = [];
  for (const hop of hops) {
    const r = verifyHop(out[out.length - 1] ?? null, hop, undefined, V.now);
    if (!r.ok) throw new Error(r.code);
    out.push(r.state);
  }
  return out;
};

describe("umk-migration vectors", () => {
  it("are what the generator writes", async () => {
    const gen = await import("../../../scripts/q01-vectors/umk-migration.mjs");
    const fresh = reg.sortKeys(await gen.generate({ fixtures: reg.fixtures(), fx: reg.fx, now: reg.NOW, caseRandom: reg.caseRandom }));
    expect(JSON.stringify(fresh, null, 2) + "\n").toBe(readFileSync(resolve(ROOT, "packages/protocol/test-vectors/umk-migration/vectors.json"), "utf8"));
  }, 120_000);

  for (const c of V.cases) {
    it(`${c.kind}: ${c.name} → ${c.expect}`, () => {
      const i = c.input;
      if (c.kind === "stage") {
        if (c.expect !== "ok") return; // a refusal of the initiator's own inputs: the generator's check
        const st = statesOf([...i.chain, c.output.hop]);
        const head = st[st.length - 1]!;
        expect(head.stateHash).toBe(c.output.stateHash);
        expect(head.body.umkEpoch).toBe(c.output.toEpoch);
        expect(umkHolders(head.body, CV.fixtures.credentials[i.initiator].credId)).toEqual(c.output.holders);
        const seeds: Record<string, string> = { [V.fixtures.personA]: F.recoveryAuthorities.ra.escrowKemSeed, [V.fixtures.personB]: F.recoveryAuthorities.ra2.escrowKemSeed };
        for (const s of c.output.umkSeals) {
          const o = openEscrowUmk(hexToBytes(seeds[s.personId]!), V.fixtures.accountId, s.personId, c.output.toEpoch, s.umkSeal);
          expect([h(o.umk), h(o.srk)]).toEqual([V.fixtures.umk2, V.fixtures.newSrk]);
        }
      } else if (c.kind === "open") {
        const st = statesOf(i.hops);
        const f = CV.fixtures.credentials[i.holder];
        const run = () => openUmkDelivery({ delivery: i.delivery, states: st, entries: i.hops, head: st[st.length - 1]!, credId: f.credId, kemBackupSeed: hexToBytes(F.credentials[i.holder].kemBackupSeed), now: V.now });
        expect(code(run)).toBe(c.expect);
        if (c.expect === "ok") {
          const r = run();
          expect({ migrationId: r.migrationId, toEpoch: r.toEpoch, newUmk: h(r.newUmk), oldUmk: h(r.oldUmk), newSrk: h(r.newSrk), ...(r.oldSrk ? { oldSrk: h(r.oldSrk) } : {}) }).toEqual(c.output);
        }
      } else if (c.kind === "journal") {
        expect({ path: migrationPath(i.record), next: nextMigrationStep(i.record), exposure: diskExposure(i.record) }).toEqual(c.output);
      } else if (c.kind === "advance") {
        const run = () => advanceMigration(i.record, i.to, c.at ?? V.now);
        expect(code(run)).toBe(c.expect);
        if (c.expect === "ok") expect(run()).toEqual(c.output.record);
      } else if (c.kind === "destroy") {
        expect(oldMaterialDestroyable(i.records)).toBe(c.output.destroyable);
      } else if (c.kind === "archive") {
        expect(archiveRewrapStatement(i)).toBe(c.output.statement);
      } else throw new Error(`unknown kind ${c.kind}`);
    });
  }
});
