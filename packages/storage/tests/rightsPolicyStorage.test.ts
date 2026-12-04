/**
 * RightsPolicyStorage (migration 0176): append-only revisions, the compare-and-set publish and activation by time,
 * against the InMemory adapter and the D1 adapter over a fully migrated node:sqlite (which holds the seed and 0179's
 * revision 2).
 */
import { afterAll, describe, expect, it } from "vitest";
import { RIGHTS_POLICY_REVISION_2, SEED_RIGHTS_POLICY, rightsPolicyDigest, rightsPolicyText } from "@flagship/protocol";
import { D1RightsPolicyStorage, InMemoryRightsPolicyStorage, type RightsPolicyStorage } from "../src/index.js";
import { createSqliteD1, type SqliteD1 } from "./support/sqliteD1.js";

const handles: SqliteD1[] = [];
afterAll(() => {
  for (const h of handles) h.close();
});

const seedRow = {
  policyJson: rightsPolicyText(SEED_RIGHTS_POLICY),
  digest: rightsPolicyDigest(SEED_RIGHTS_POLICY),
  activatesAt: 0,
  publishedAt: 0,
  publishedBy: "migration-0176",
  note: "seed: the rights enforced on 2026-12-04",
  reactivates: null,
};

const adapters: Array<[string, () => RightsPolicyStorage]> = [
  ["InMemory", () => new InMemoryRightsPolicyStorage(seedRow)],
  [
    "D1",
    () => {
      const s = createSqliteD1();
      handles.push(s);
      return new D1RightsPolicyStorage(s);
    },
  ],
];

const next = (at: number, note = "") => ({ ...seedRow, activatesAt: at, publishedAt: at, publishedBy: "ops", note });

describe("RightsPolicyStorage (D1 migrations)", () => {
  it("holds the seed as revision 1 and 0179's Business cluster backup as revision 2, both exactly the protocol's", async () => {
    const h = createSqliteD1();
    handles.push(h);
    const s = new D1RightsPolicyStorage(h);
    expect(await s.get(1)).toEqual({ revision: 1, ...seedRow });
    const r2 = await s.get(2);
    expect(r2?.policyJson).toBe(rightsPolicyText(RIGHTS_POLICY_REVISION_2));
    expect(r2?.digest).toBe(rightsPolicyDigest(RIGHTS_POLICY_REVISION_2));
    expect((await s.active(1))?.revision).toBe(2);
    expect((await s.latest())?.revision).toBe(2);
  });
});

describe.each(adapters)("RightsPolicyStorage (%s)", (_name, make) => {
  const top = async (s: RightsPolicyStorage) => (await s.latest())!.revision;

  it("publishes revision n+1 only against the newest revision", async () => {
    const s = make();
    const n = await top(s);
    expect(await s.publish(n - 1, next(5))).toEqual({ ok: false, reason: "conflict" });
    expect(await s.publish(n, next(5))).toEqual({ ok: true, revision: n + 1 });
    expect(await s.publish(n, next(6))).toEqual({ ok: false, reason: "conflict" });
    expect((await s.list(10))[0]?.revision).toBe(n + 1);
  });

  it("two publishers racing on one revision: exactly one wins", async () => {
    const s = make();
    const n = await top(s);
    const rs = await Promise.all([s.publish(n, next(5, "a")), s.publish(n, next(5, "b"))]);
    expect(rs.filter((r) => r.ok)).toHaveLength(1);
    expect((await s.latest())?.revision).toBe(n + 1);
  });

  it("the active revision is the highest whose time has come", async () => {
    const s = make();
    const n = await top(s);
    await s.publish(n, next(100));
    expect((await s.active(99))?.revision).toBe(n);
    expect((await s.active(100))?.revision).toBe(n + 1);
    expect((await s.get(n + 1))?.publishedBy).toBe("ops");
  });
});
