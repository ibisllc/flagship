/**
 * The rights policy at `.com`: the resolver, the compare-and-set admin publish (validation, activation, audit),
 * re-activation as a higher revision, and fail-closed reads, over the D1 adapter (node:sqlite, every migration).
 */
import { afterEach, describe, expect, it } from "vitest";
import { SEED_RIGHTS_POLICY, rightsPolicyDigest } from "@flagship/protocol";
import { D1RightsPolicyStorage } from "@flagship/storage";
import {
  activeRightsPolicy,
  handleRightsPolicyAdminRead,
  handleRightsPolicyPublic,
  handleRightsPolicyPublish,
  publishRightsPolicy,
  resolveTierRights,
} from "../src/index.js";
import { createSqliteD1, type SqliteD1 } from "../../storage/tests/support/sqliteD1.js";

let db: SqliteD1 | undefined;
afterEach(() => {
  db?.close();
  db = undefined;
});
const store = () => new D1RightsPolicyStorage((db = createSqliteD1()));
const changed = (sync: number) => {
  const p = JSON.parse(JSON.stringify(SEED_RIGHTS_POLICY));
  p.plans.free["sync.apps"] = sync;
  return p;
};

describe("rights policy", () => {
  it("two readers at one revision get identical rights", async () => {
    const s = store();
    const [a, b] = await Promise.all([activeRightsPolicy(s, 1000), activeRightsPolicy(new D1RightsPolicyStorage(db!), 1000)]);
    expect(a.ok && b.ok).toBe(true);
    if (!a.ok || !b.ok) return;
    expect(a.active.revision).toBe(b.active.revision);
    expect(a.active.digest).toBe(rightsPolicyDigest(SEED_RIGHTS_POLICY));
    expect(resolveTierRights(a.active.policy, "hobby")).toEqual(resolveTierRights(b.active.policy, "hobby"));
    expect(resolveTierRights(a.active.policy, "maker")["sync.apps"]).toBe("unlimited");
    expect(resolveTierRights(a.active.policy, "unknown-tier")).toEqual(SEED_RIGHTS_POLICY.plans.free);
  });

  it("an invalid publish leaves the old policy active", async () => {
    const s = store();
    const bad = changed(1);
    delete bad.plans.pro["outbound-proxy"];
    const r = await publishRightsPolicy(s, { prevRevision: 1, policy: bad, publishedBy: "ops" }, 10);
    expect(r).toMatchObject({ ok: false, status: 400, code: "rights-policy-invalid" });
    const a = await activeRightsPolicy(s, 10);
    expect(a.ok && a.active.revision).toBe(1);
    expect((await s.list(10)).length).toBe(1);
  });

  it("concurrent publishes against one revision: one lands, the other is a conflict", async () => {
    const s = store();
    const [x, y] = await Promise.all([
      publishRightsPolicy(s, { prevRevision: 1, policy: changed(1), publishedBy: "ops-a" }, 10),
      publishRightsPolicy(s, { prevRevision: 1, policy: changed(2), publishedBy: "ops-b" }, 10),
    ]);
    expect([x.ok, y.ok].filter(Boolean)).toHaveLength(1);
    expect([x, y].find((r) => !r.ok)).toMatchObject({ status: 409, code: "rights-policy-conflict" });
    const a = await activeRightsPolicy(s, 10);
    expect(a.ok && a.active.revision).toBe(2);
    // The rights and the revision come from one row: the winner's.
    const winner = (x.ok ? 1 : 2) as number;
    expect(a.ok && a.active.policy.plans.free["sync.apps"]).toBe(winner);
  });

  it("re-activates an older policy as a new, higher revision", async () => {
    const s = store();
    expect((await publishRightsPolicy(s, { prevRevision: 1, policy: changed(1), publishedBy: "ops" }, 10)).ok).toBe(true);
    const r = await publishRightsPolicy(s, { prevRevision: 2, reactivate: 1, publishedBy: "ops", note: "roll back" }, 20);
    expect(r).toMatchObject({ ok: true, revision: 3, digest: rightsPolicyDigest(SEED_RIGHTS_POLICY) });
    const a = await activeRightsPolicy(s, 20);
    expect(a.ok && a.active.revision).toBe(3);
    expect(a.ok && a.active.policy.plans.free["sync.apps"]).toBe(0);
    expect((await s.get(3))?.reactivates).toBe(1);
  });

  it("activation: scheduled ahead, never in the past, never before the newest one's", async () => {
    const s = store();
    expect(await publishRightsPolicy(s, { prevRevision: 1, policy: changed(1), publishedBy: "ops", activatesAt: 5 }, 10)).toMatchObject({ code: "rights-policy-bad-activation" });
    expect((await publishRightsPolicy(s, { prevRevision: 1, policy: changed(1), publishedBy: "ops", activatesAt: 1000 }, 10)).ok).toBe(true);
    expect((await activeRightsPolicy(s, 999)).ok && (await activeRightsPolicy(s, 999) as any).active.revision).toBe(1);
    expect((await activeRightsPolicy(s, 1000) as any).active.revision).toBe(2);
    expect(await publishRightsPolicy(s, { prevRevision: 2, policy: changed(2), publishedBy: "ops", activatesAt: 500 }, 10)).toMatchObject({ code: "rights-policy-bad-activation" });
  });

  it("a tampered stored row fails closed instead of granting", async () => {
    const s = store();
    db!.raw.exec(`UPDATE rights_policies SET policy_json = replace(policy_json, '"sync.apps":0', '"sync.apps":"unlimited"') WHERE revision = 1`);
    const a = await activeRightsPolicy(s, 10);
    expect(a).toMatchObject({ ok: false, error: "rights-policy-unavailable" });
    expect((await handleRightsPolicyPublic(s, 10)).status).toBe(503);
  });

  it("the admin routes publish with an audit label and read the history", async () => {
    const s = store();
    expect((await handleRightsPolicyPublish(s, { prevRevision: 1, policy: changed(1), publishedBy: "harry yubikey" }, 10)).status).toBe(200);
    expect((await handleRightsPolicyPublish(s, { prevRevision: 2, policy: changed(1), publishedBy: "bad\nlabel" }, 10)).status).toBe(400);
    expect((await handleRightsPolicyPublish(s, { prevRevision: 2, policy: changed(1), reactivate: 1, publishedBy: "ops" }, 10)).status).toBe(400);
    const read = (await handleRightsPolicyAdminRead(s, 10)).body as any;
    expect(read.active.revision).toBe(2);
    expect(read.history.map((h: any) => [h.revision, h.publishedBy])).toEqual([[2, "harry yubikey"], [1, "migration-0176"]]);
  });
});
