import { describe, expect, it } from "vitest";
import { D1Storage, InMemoryOrgStorage, InMemoryStorage, type OrgStorage } from "@flagship/storage";
import { createSqliteD1 } from "../../storage/tests/support/sqliteD1.js";
import { handleEnterpriseCodeCreate, handleEnterpriseCodeVoid, handleEnterpriseGrant, handleEnterpriseRedeem, orgEnterpriseActive } from "../src/orgEnterprise.js";
import type { OrgDeps } from "../src/orgs.js";

const DAY = 86_400_000;
const NOW = 1_800_000_000_000;
const A = "a".repeat(32);
const B = "b".repeat(32);

const stores: [string, () => OrgStorage][] = [["memory", () => new InMemoryOrgStorage()], ["D1", () => new D1Storage(createSqliteD1()).orgs]];

describe.each(stores)("the Enterprise plan (%s)", (_name, make) => {
  const setup = async () => {
    const orgs = make();
    for (const [orgId, name] of [[A, "acme"], [B, "beta"]] as const) {
      await orgs.createOrg({ orgId, name, genesisHash: "00".repeat(32), planTier: "enterprise-trial", seatLimit: 10, paidUntil: null, createdAt: NOW });
    }
    const deps: OrgDeps = { orgs, usernames: new InMemoryStorage().usernames, now: () => NOW };
    const code = async (days: number) => ((await handleEnterpriseCodeCreate(deps, { days })).body as { code: string }).code;
    return { orgs, deps, code };
  };

  it("is not given by the trial", async () => {
    const t = await setup();
    expect(await orgEnterpriseActive(t.orgs, A, NOW)).toBe(false);
  });

  it("comes from a code once, and only for the org that used it", async () => {
    const t = await setup();
    const c = await t.code(30);
    expect((await handleEnterpriseRedeem(t.deps, A, { code: c })).body).toEqual({ enterpriseUntil: NOW + 30 * DAY });
    expect((await handleEnterpriseRedeem(t.deps, A, { code: c })).body).toEqual({ enterpriseUntil: NOW + 30 * DAY });
    expect((await handleEnterpriseRedeem(t.deps, B, { code: c })).body).toMatchObject({ code: "payment-invalid" });
    expect((await handleEnterpriseRedeem(t.deps, A, { code: await t.code(10) })).body).toEqual({ enterpriseUntil: NOW + 40 * DAY });
    const voided = await t.code(5);
    expect((await handleEnterpriseCodeVoid(t.deps, { code: voided })).status).toBe(200);
    expect((await handleEnterpriseRedeem(t.deps, B, { code: voided })).status).toBe(400);
  });

  it("is granted and ended by the operator", async () => {
    const t = await setup();
    await handleEnterpriseGrant(t.deps, A, { days: 7 });
    expect(await orgEnterpriseActive(t.orgs, A, NOW + 6 * DAY)).toBe(true);
    await handleEnterpriseGrant(t.deps, A, { days: 0 });
    expect(await orgEnterpriseActive(t.orgs, A, NOW)).toBe(false);
  });
});
