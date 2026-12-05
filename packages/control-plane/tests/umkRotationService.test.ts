// `.com`'s side of a UMK rotation (pq-suites.md §33.2 R2, Q01 P27): staging, the commit that activates the staged
// seals, the deliveries a holder fetches and the end of the rotation. Driven by the umk-migration vectors.
import { describe, expect, it } from "vitest";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { InMemoryCommandReplayStore, signCredential } from "@flagship/protocol";
import { InMemoryAuthStateStorage, InMemoryRecoveryRecordV4Storage, InMemoryUmkRotationStorage } from "@flagship/storage";
import { handlePostAuthState, storeGenesis } from "../src/authStateService.js";
import { handleGetDeliveries, handleStageUmkRotation, handleUmkRotationDone, umkRotationDoneStatement, type UmkServiceDeps } from "../src/umkRotationService.js";

const V = JSON.parse(readFileSync(resolve(__dirname, "../../protocol/test-vectors/umk-migration/vectors.json"), "utf8"));
const CV = JSON.parse(readFileSync(resolve(__dirname, "../../protocol/test-vectors/credential/vectors.json"), "utf8"));
const stage = V.cases.find((c: { name: string }) => c.name === "stage-compromise");
const [g1, g2] = stage.input.chain;
const hop = stage.output.hop;
const fx = (label: string) => new Uint8Array(createHash("sha256").update(`flagship/q01-fixture/v1|${label}`).digest());

async function account() {
  const umk = new InMemoryUmkRotationStorage();
  const store = new InMemoryAuthStateStorage(new InMemoryRecoveryRecordV4Storage(), umk);
  let now = g1.body.issuedAt;
  const deps: UmkServiceDeps = { store, umk, replay: () => new InMemoryCommandReplayStore(), now: () => now };
  const g = await storeGenesis(deps, "rotator", g1);
  if (!g.ok) throw new Error(g.code);
  now = g2.body.issuedAt;
  const r = await handlePostAuthState(deps, V.fixtures.accountId, { hops: [g2] });
  if (r.status !== 200) throw new Error(JSON.stringify(r.body));
  now = hop.body.issuedAt;
  return { deps, umk, store };
}
const body = (over: Record<string, unknown> = {}) => ({ hop, umkSeals: stage.output.umkSeals, deliveries: stage.output.deliveries, compromise: true, ...over });

describe("UMK rotation on .com", () => {
  it("refuses to commit a umk-rotate nobody staged", async () => {
    const { deps } = await account();
    const r = await handlePostAuthState(deps, V.fixtures.accountId, { hops: [hop] });
    expect(r.status).toBe(409);
    expect((r.body as { code: string }).code).toBe("umk-rotation-not-staged");
  });

  it("refuses a staging without every holder's delivery or every person's seal", async () => {
    const { deps } = await account();
    expect((await handleStageUmkRotation(deps, V.fixtures.accountId, body({ deliveries: stage.output.deliveries.slice(1) }))).body).toMatchObject({ code: "delivery-mismatch" });
    expect((await handleStageUmkRotation(deps, V.fixtures.accountId, body({ umkSeals: stage.output.umkSeals.slice(1) }))).body).toMatchObject({ code: "umk-seals" });
    const swapped = stage.output.umkSeals.map((s: { personId: string }, i: number, all: { umkSeal: string }[]) => ({ ...s, umkSeal: all[(i + 1) % all.length]!.umkSeal }));
    expect((await handleStageUmkRotation(deps, V.fixtures.accountId, body({ umkSeals: swapped }))).body).toMatchObject({ code: "umk-seals" });
  });

  it("stages, commits with the seals and serves each holder its delivery until the rotation is done", async () => {
    const { deps, umk, store } = await account();
    const s = await handleStageUmkRotation(deps, V.fixtures.accountId, body());
    expect(s.status).toBe(200);
    const migrationId = (s.body as { migrationId: string }).migrationId;
    expect(migrationId).toBe(V.fixtures.migrationId);
    const holder = CV.fixtures.credentials["admin-phone-2"].credId;
    expect(((await handleGetDeliveries(deps, V.fixtures.accountId, holder)).body as { umk: unknown[] }).umk).toEqual([]);
    const c = await handlePostAuthState(deps, V.fixtures.accountId, { hops: [hop] });
    expect(c.status).toBe(200);
    expect((await store.head(V.fixtures.accountId))?.version).toBe(3);
    expect((await umk.get(V.fixtures.accountId, migrationId))?.state).toBe("committed");
    const got = (await handleGetDeliveries(deps, V.fixtures.accountId, holder)).body as { umk: { credId: string }[]; migrations: { compromise: boolean }[] };
    expect(got.umk.map((d) => d.credId)).toEqual([holder]);
    expect(got.migrations[0]!.compromise).toBe(true);
    // Only an admin credential of the head ends it.
    const member = { edSeed: fx("member-phone/ed"), mldsaSeed: fx("member-phone/mldsa") };
    const admin = { edSeed: fx("admin-phone/ed"), mldsaSeed: fx("admin-phone/mldsa") };
    const stmt = new TextEncoder().encode(umkRotationDoneStatement(V.fixtures.accountId, migrationId));
    expect((await handleUmkRotationDone(deps, V.fixtures.accountId, migrationId, { sig: signCredential(member, "flagship/umk-rotation-done/v1", stmt) })).status).toBe(403);
    expect((await handleUmkRotationDone(deps, V.fixtures.accountId, migrationId, { sig: signCredential(admin, "flagship/umk-rotation-done/v1", stmt) })).status).toBe(200);
    expect(((await handleGetDeliveries(deps, V.fixtures.accountId, holder)).body as { umk: unknown[] }).umk).toEqual([]);
  });
});

describe("grant deliveries on .com", () => {
  const EV = JSON.parse(readFileSync(resolve(__dirname, "../../protocol/test-vectors/enrolment-v3/vectors.json"), "utf8"));
  const ok = EV.cases.find((c: { name: string }) => c.name === "grant-widened-member-phone");
  const [e1, e2, e3] = ok.input.hops;
  it("keeps a delivery signed by the widening hop's signer and refuses one naming another approver", async () => {
    const umk = new InMemoryUmkRotationStorage();
    const store = new InMemoryAuthStateStorage(undefined, umk);
    let now = e1.body.issuedAt;
    const deps: UmkServiceDeps = { store, umk, replay: () => new InMemoryCommandReplayStore(), now: () => now };
    expect((await storeGenesis(deps, "widener", e1)).ok).toBe(true);
    for (const h of [e2, e3]) {
      now = h.body.issuedAt;
      expect((await handlePostAuthState(deps, EV.fixtures.accountId, { hops: [h] })).status).toBe(200);
    }
    const { handlePostGrantDelivery } = await import("../src/umkRotationService.js");
    const bad = await handlePostGrantDelivery(deps, EV.fixtures.accountId, { ...ok.input.message, approver: ok.input.message.credId });
    expect(bad.body).toMatchObject({ code: "delivery-mismatch" });
    expect((await handlePostGrantDelivery(deps, EV.fixtures.accountId, ok.input.message)).status).toBe(200);
    const got = (await handleGetDeliveries(deps, EV.fixtures.accountId, ok.input.message.credId)).body as { grants: unknown[] };
    expect(got.grants).toEqual([ok.input.message]);
  });
});
