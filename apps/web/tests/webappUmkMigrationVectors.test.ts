// The recovery surface's UMK-rotation port (public/recovery/rsRotation.js) against packages/protocol/test-vectors/
// umk-migration (pq-suites.md §33.2-§33.4; P27): opening a delivery with derive and compare, the staged rotation's
// hop, seals and holders, and the box journal's rules.
import { beforeAll, describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { setMldsaWasmBytesForTests } from "../public/recovery/lib/mldsaWasm.js";
import { verifyHop } from "../public/recovery/lib/authState.js";
import { openEscrowUmk } from "../public/recovery/rsSurface.js";
import {
  UmkRotationError,
  advanceMigration,
  archiveRewrapStatement,
  diskExposure,
  migrationPath,
  nextMigrationStep,
  oldMaterialDestroyable,
  openUmkDelivery,
  stageUmkRotation,
  umkHolders,
} from "../public/recovery/rsRotation.js";

const ROOT = join(__dirname, "../../..");
const V = JSON.parse(readFileSync(join(ROOT, "packages/protocol/test-vectors/umk-migration/vectors.json"), "utf8"));
const CV = JSON.parse(readFileSync(join(ROOT, "packages/protocol/test-vectors/credential/vectors.json"), "utf8"));
const b = (x: string) => Uint8Array.from(Buffer.from(x, "hex"));
const h = (x: Uint8Array) => Buffer.from(x).toString("hex");
const fx = (l: string) => require("node:crypto").createHash("sha256").update(`flagship/q01-fixture/v1|${l}`).digest("hex") as string;
const code = async (f: () => Promise<unknown>) => {
  try {
    await f();
    return "ok";
  } catch (e) {
    if (e instanceof UmkRotationError) return (e as { code: string }).code;
    throw e;
  }
};
const statesOf = (hops: unknown[]) => {
  const out: any[] = [];
  for (const hop of hops) {
    const r = verifyHop(out[out.length - 1] ?? null, hop, undefined, V.now);
    if (!r.ok) throw new Error(r.code);
    out.push(r.state);
  }
  return out;
};

beforeAll(() => setMldsaWasmBytesForTests(new Uint8Array(readFileSync(join(ROOT, "apps/web/public/webapp/vendor/mldsa-wasm/mldsa65.wasm")))));

describe("umk-migration vectors (recovery surface)", () => {
  for (const c of V.cases) {
    it(`${c.kind}: ${c.name} → ${c.expect}`, async () => {
      const i = c.input;
      if (c.kind === "stage") {
        if (c.expect !== "ok") return;
        const st = statesOf([...i.chain, c.output.hop]);
        expect(st.at(-1).stateHash).toBe(c.output.stateHash);
        expect(umkHolders(st.at(-1).body, CV.fixtures.credentials[i.initiator].credId)).toEqual(c.output.holders);
        const seeds: Record<string, string> = { [V.fixtures.personA]: fx("ra/escrow-kem"), [V.fixtures.personB]: fx("ra2/escrow-kem") };
        for (const s of c.output.umkSeals) {
          const o = openEscrowUmk(b(seeds[s.personId]!), V.fixtures.accountId, s.personId, c.output.toEpoch, s.umkSeal);
          expect([h(o.umk), h(o.srk)]).toEqual([V.fixtures.umk2, V.fixtures.newSrk]);
        }
      } else if (c.kind === "open") {
        const st = statesOf(i.hops);
        const run = () => openUmkDelivery({ delivery: i.delivery, states: st, entries: i.hops, head: st.at(-1), credId: CV.fixtures.credentials[i.holder].credId, kemBackupSeed: b(fx(`${i.holder}/kem-backup`)), now: V.now });
        expect(await code(run)).toBe(c.expect);
        if (c.expect === "ok") {
          const r = await run();
          expect({ migrationId: r.migrationId, toEpoch: r.toEpoch, newUmk: h(r.newUmk), oldUmk: h(r.oldUmk), newSrk: h(r.newSrk), ...(r.oldSrk ? { oldSrk: h(r.oldSrk) } : {}) }).toEqual(c.output);
        }
      } else if (c.kind === "journal") {
        expect({ path: migrationPath(i.record), next: nextMigrationStep(i.record), exposure: diskExposure(i.record) }).toEqual(c.output);
      } else if (c.kind === "advance") {
        expect(await code(async () => advanceMigration(i.record, i.to, c.at ?? V.now))).toBe(c.expect);
        if (c.expect === "ok") expect(advanceMigration(i.record, i.to, c.at ?? V.now)).toEqual(c.output.record);
      } else if (c.kind === "destroy") {
        expect(oldMaterialDestroyable(i.records)).toBe(c.output.destroyable);
      } else if (c.kind === "archive") {
        expect(archiveRewrapStatement(i)).toBe(c.output.statement);
      } else throw new Error(c.kind);
    });
  }
});

describe("stageUmkRotation (recovery surface)", () => {
  it("stages a rotation another holder opens, with seals every admin person's factors open", async () => {
    const stage = V.cases.find((c: { name: string }) => c.name === "stage-compromise");
    const base = statesOf(stage.input.chain);
    const records = new Map(Object.values(CV.fixtures.credentials).map((c: any) => [c.credId, c.record]));
    const initiator = { credId: CV.fixtures.credentials["admin-phone"].credId, secrets: { edSeed: b(fx("admin-phone/ed")), mldsaSeed: b(fx("admin-phone/mldsa")) } };
    const staged = await stageUmkRotation({
      head: base.at(-1), initiator, oldUmk: b(V.fixtures.umk), oldSrk: b(V.fixtures.oldSrk), rotateSrk: true, compromise: true, records, issuedAt: V.now - 30_000,
    });
    const after = statesOf([...stage.input.chain, staged.hop]);
    expect(after.at(-1).body.umkEpoch).toBe(2);
    expect(staged.deliveries.map((d: { credId: string }) => d.credId)).toEqual(stage.output.holders);
    const holder = "admin-phone-2";
    const opened = await openUmkDelivery({
      delivery: staged.deliveries.find((d: { credId: string }) => d.credId === CV.fixtures.credentials[holder].credId),
      states: after, entries: [...stage.input.chain, staged.hop], head: after.at(-1), credId: CV.fixtures.credentials[holder].credId,
      kemBackupSeed: b(fx(`${holder}/kem-backup`)), now: V.now,
    });
    expect(h(opened.newUmk)).toBe(h(staged.newUmk));
    expect(h(opened.oldSrk!)).toBe(V.fixtures.oldSrk);
    const o = openEscrowUmk(b(fx("ra2/escrow-kem")), V.fixtures.accountId, V.fixtures.personB, 2, staged.umkSeals.find((x: { personId: string }) => x.personId === V.fixtures.personB).umkSeal);
    expect(h(o.umk)).toBe(h(staged.newUmk));
  });
});
