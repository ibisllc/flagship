/**
 * The rights policy at `.com`: the resolver, the compare-and-set admin publish (validation, activation, audit),
 * re-activation as a higher revision, and fail-closed reads, over the D1 adapter (node:sqlite, every migration).
 */
import { afterEach, describe, expect, it } from "vitest";
import { CURRENT_RIGHTS_POLICY, SEED_RIGHTS_POLICY, rightsPolicyDigest } from "@flagship/protocol";
import { D1RightsPolicyStorage } from "@flagship/storage";
import {
  activeRightsPolicy,
  handleRightsPolicyAdminRead,
  handleRightsPolicyPublic,
  handleRightsPolicyPublish,
  effectiveMaxAheadDays,
  pendingRightsReduction,
  publishRightsPolicy as publishWith,
  resolveTierRights,
  spendMaxAheadDays,
  type RightsPolicyPublish,
} from "../src/index.js";
import { createSqliteD1, type SqliteD1 } from "../../storage/tests/support/sqliteD1.js";

let db: SqliteD1 | undefined;
afterEach(() => {
  db?.close();
  db = undefined;
});
const store = () => new D1RightsPolicyStorage((db = createSqliteD1()));
// The migrations leave revision 2 (0179) active: the seed with Business cluster backup on every server.
const changed = (sync: number) => {
  const p = JSON.parse(JSON.stringify(CURRENT_RIGHTS_POLICY));
  p.plans.free["sync.apps"] = sync;
  return p;
};
const MAX_AHEAD = 35;
const DAY = 86_400_000;
const publishRightsPolicy = (s: Parameters<typeof publishWith>[0], req: Omit<RightsPolicyPublish, "maxAheadDays">, now: number) => publishWith(s, { maxAheadDays: MAX_AHEAD, ...req }, now);

describe("rights policy", () => {
  it("two readers at one revision get identical rights", async () => {
    const s = store();
    const [a, b] = await Promise.all([activeRightsPolicy(s, 1000), activeRightsPolicy(new D1RightsPolicyStorage(db!), 1000)]);
    expect(a.ok && b.ok).toBe(true);
    if (!a.ok || !b.ok) return;
    expect(a.active.revision).toBe(b.active.revision);
    expect(a.active.revision).toBe(2);
    expect(a.active.digest).toBe(rightsPolicyDigest(CURRENT_RIGHTS_POLICY));
    expect(a.active.policy.plans.business["cluster-backup.servers"]).toBe("unlimited");
    expect(resolveTierRights(a.active.policy, "hobby")).toEqual(resolveTierRights(b.active.policy, "hobby"));
    expect(resolveTierRights(a.active.policy, "maker")["sync.apps"]).toBe("unlimited");
    expect(resolveTierRights(a.active.policy, "unknown-tier")).toEqual(SEED_RIGHTS_POLICY.plans.free);
  });

  it("an invalid publish leaves the old policy active", async () => {
    const s = store();
    const bad = changed(1);
    delete bad.plans.pro["outbound-proxy"];
    const r = await publishRightsPolicy(s, { prevRevision: 2, policy: bad, publishedBy: "ops" }, 10);
    expect(r).toMatchObject({ ok: false, status: 400, code: "rights-policy-invalid" });
    const a = await activeRightsPolicy(s, 10);
    expect(a.ok && a.active.revision).toBe(2);
    expect((await s.list(10)).length).toBe(2);
  });

  it("concurrent publishes against one revision: one lands, the other is a conflict", async () => {
    const s = store();
    const [x, y] = await Promise.all([
      publishRightsPolicy(s, { prevRevision: 2, policy: changed(1), publishedBy: "ops-a" }, 10),
      publishRightsPolicy(s, { prevRevision: 2, policy: changed(2), publishedBy: "ops-b" }, 10),
    ]);
    expect([x.ok, y.ok].filter(Boolean)).toHaveLength(1);
    expect([x, y].find((r) => !r.ok)).toMatchObject({ status: 409, code: "rights-policy-conflict" });
    const a = await activeRightsPolicy(s, 10);
    expect(a.ok && a.active.revision).toBe(3);
    // The rights and the revision come from one row: the winner's.
    const winner = (x.ok ? 1 : 2) as number;
    expect(a.ok && a.active.policy.plans.free["sync.apps"]).toBe(winner);
  });

  it("re-activates an older policy as a new, higher revision (one that lowers nothing at once)", async () => {
    const s = store();
    // Reactivating revision 1 lowers Business's cluster backup: it needs the notice period.
    expect(await publishRightsPolicy(s, { prevRevision: 2, reactivate: 1, publishedBy: "ops" }, 10)).toMatchObject({ status: 409, code: "reduction-too-soon" });
    expect((await publishRightsPolicy(s, { prevRevision: 2, policy: changed(1), publishedBy: "ops" }, 10)).ok).toBe(true);
    const r = await publishRightsPolicy(s, { prevRevision: 3, reactivate: 3, publishedBy: "ops", note: "again" }, 20);
    expect(r).toMatchObject({ ok: true, revision: 4, digest: rightsPolicyDigest(changed(1)) });
    expect((await s.get(4))?.reactivates).toBe(3);
  });

  it("activation: scheduled ahead, never in the past, never before the newest one's", async () => {
    const s = store();
    expect(await publishRightsPolicy(s, { prevRevision: 2, policy: changed(1), publishedBy: "ops", activatesAt: 5 }, 10)).toMatchObject({ code: "rights-policy-bad-activation" });
    expect((await publishRightsPolicy(s, { prevRevision: 2, policy: changed(1), publishedBy: "ops", activatesAt: 1000 }, 10)).ok).toBe(true);
    expect(((await activeRightsPolicy(s, 999)) as any).active.revision).toBe(2);
    expect(((await activeRightsPolicy(s, 1000)) as any).active.revision).toBe(3);
    expect(await publishRightsPolicy(s, { prevRevision: 3, policy: changed(2), publishedBy: "ops", activatesAt: 500 }, 10)).toMatchObject({ code: "rights-policy-bad-activation" });
  });

  describe("a reduction needs maxAheadDays + 2 days of notice (owner, 2026-12-04)", () => {
    const T = 1_800_000_000_000;
    const reduced = () => {
      const p = JSON.parse(JSON.stringify(CURRENT_RIGHTS_POLICY));
      p.plans.pro["sync.apps"] = 0;
      p.plans["pro-max"]["custom-domains.count"] = 3;
      return p;
    };

    it("refuses a reduction that activates too soon, at once included", async () => {
      const s = store();
      expect(await publishRightsPolicy(s, { prevRevision: 2, policy: reduced(), publishedBy: "ops" }, T)).toMatchObject({ ok: false, status: 409, code: "reduction-too-soon", earliest: T + 37 * DAY });
      expect(await publishRightsPolicy(s, { prevRevision: 2, policy: reduced(), publishedBy: "ops", activatesAt: T + 37 * DAY - 1 }, T)).toMatchObject({ code: "reduction-too-soon" });
      expect((await s.latest())?.revision).toBe(2);
    });

    it("accepts it exactly at the boundary, from the payments config's current maxAheadDays", async () => {
      const s = store();
      expect(await publishRightsPolicy(s, { prevRevision: 2, policy: reduced(), publishedBy: "ops", activatesAt: T + 37 * DAY }, T)).toMatchObject({ ok: true, revision: 3 });
      const s2 = store();
      expect(await publishWith(s2, { prevRevision: 2, policy: reduced(), publishedBy: "ops", activatesAt: T + 37 * DAY, maxAheadDays: 60 }, T)).toMatchObject({ code: "reduction-too-soon", earliest: T + 62 * DAY });
    });

    it("a raise or an unchanged policy is not a reduction: it may activate at once", async () => {
      const s = store();
      expect((await publishRightsPolicy(s, { prevRevision: 2, policy: changed(3), publishedBy: "ops" }, T)).ok).toBe(true);
      expect((await publishRightsPolicy(s, { prevRevision: 3, policy: changed(3), publishedBy: "ops" }, T)).ok).toBe(true);
      expect(await pendingRightsReduction(s, T)).toBeNull();
    });

    it("exposes the pending reduction from publication until activation", async () => {
      const s = store();
      await publishRightsPolicy(s, { prevRevision: 2, policy: reduced(), publishedBy: "ops", activatesAt: T + 40 * DAY }, T);
      const p = await pendingRightsReduction(s, T + DAY);
      expect(p).toMatchObject({ revision: 3, publishedAt: T, activatesAt: T + 40 * DAY });
      expect(p?.reductions).toEqual([
        { plan: "pro", id: "sync.apps", from: 1, to: 0 },
        { plan: "pro-max", id: "custom-domains.count", from: "unlimited", to: 3 },
      ]);
      const pub = (await handleRightsPolicyPublic(s, T + DAY)).body as any;
      expect(pub.revision).toBe(2);
      expect(pub.pendingChange.activatesAt).toBe(T + 40 * DAY);
      expect(await pendingRightsReduction(s, T + 40 * DAY)).toBeNull();
    });

    it("a later raise of maxAheadDays can't carry spends past a pending reduction (checked again at each spend)", async () => {
      const s = store();
      await publishRightsPolicy(s, { prevRevision: 2, policy: reduced(), publishedBy: "ops", activatesAt: T + 37 * DAY }, T);
      // The config now says 90 days ahead; while the reduction is pending a spend may still go only 35.
      expect(await spendMaxAheadDays(s, 90, T + DAY)).toBe(35);
      expect(await spendMaxAheadDays(s, 20, T + DAY)).toBe(20);
      expect(await spendMaxAheadDays(s, 90, T + 37 * DAY)).toBe(90);
      expect(effectiveMaxAheadDays(90, null)).toBe(90);
      // A publish under the raised config needs the raised notice.
      const lower = reduced();
      lower.plans.free["voici.names"] = 1;
      expect(await publishWith(s, { prevRevision: 3, policy: lower, publishedBy: "ops", activatesAt: T + 40 * DAY, maxAheadDays: 90 }, T)).toMatchObject({ code: "reduction-too-soon", earliest: T + 92 * DAY });
    });
  });

  it("a tampered stored row fails closed instead of granting", async () => {
    const s = store();
    db!.raw.exec(`UPDATE rights_policies SET policy_json = replace(policy_json, '"sync.apps":0', '"sync.apps":"unlimited"') WHERE revision = 2`);
    const a = await activeRightsPolicy(s, 10);
    expect(a).toMatchObject({ ok: false, error: "rights-policy-unavailable" });
    expect((await handleRightsPolicyPublic(s, 10)).status).toBe(503);
  });

  it("the admin routes publish with an audit label and read the history", async () => {
    const s = store();
    expect((await handleRightsPolicyPublish(s, { prevRevision: 2, policy: changed(1), publishedBy: "harry yubikey" }, 10, MAX_AHEAD)).status).toBe(200);
    expect((await handleRightsPolicyPublish(s, { prevRevision: 3, policy: changed(1), publishedBy: "bad\nlabel" }, 10, MAX_AHEAD)).status).toBe(400);
    expect((await handleRightsPolicyPublish(s, { prevRevision: 3, policy: changed(1), reactivate: 1, publishedBy: "ops" }, 10, MAX_AHEAD)).status).toBe(400);
    const refused = await handleRightsPolicyPublish(s, { prevRevision: 3, policy: changed(0), publishedBy: "ops" }, 10, MAX_AHEAD);
    expect(refused).toMatchObject({ status: 409, body: { code: "reduction-too-soon", earliest: 10 + 37 * DAY } });
    const read = (await handleRightsPolicyAdminRead(s, 10)).body as any;
    expect(read.active.revision).toBe(3);
    expect(read.history.map((h: any) => [h.revision, h.publishedBy])).toEqual([[3, "harry yubikey"], [2, "migration-0179"], [1, "migration-0176"]]);
  });
});
