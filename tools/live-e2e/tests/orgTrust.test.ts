// The org-trust group's flow (lib/orgTrustFlow.ts) against the real Worker routes on a real D1 schema, offline: the
// live run does the same against the gym's `.com`. The removal's 7-day wait itself is covered by apps/com/test/orgNoticeRoutes.test.ts.
import { describe, expect, it } from "vitest";
import type { D1Database } from "@flagship/storage";
import { tryControlPlane, type ControlPlaneEnv } from "../../../apps/com/src/controlPlaneRoutes.js";
import { createSqliteD1 } from "../../../packages/storage/tests/support/sqliteD1.js";
import { orgTrustFlow } from "../lib/orgTrustFlow.js";
import { RELEASE_05_GROUPS } from "../groups/release05/index.js";
import { GROUPS } from "../groups/index.js";
import { orgTrust } from "../groups/release05/orgTrust.js";

const ORIGIN = "https://gym.flagshipserver.com";

function worker() {
  const sqlite = createSqliteD1();
  const env = { DB: sqlite as unknown as D1Database, ACCOUNT_READ_TOKEN_SECRET: "k".repeat(64), SERVICES_APEX: "gym.flagship.services" } as ControlPlaneEnv;
  const fetchImpl = (async (input: string | URL, init?: RequestInit) => (await tryControlPlane(new Request(String(input), init), env)) ?? new Response("not found", { status: 404 })) as typeof fetch;
  return { sqlite, fetchImpl };
}

describe("org trust flow (the org-trust gym group)", () => {
  it("runs every step green against the Worker", async () => {
    const w = worker();
    try {
      const flow = orgTrustFlow({ control: ORIGIN, servicesApex: "gym.flagship.services", fetchImpl: w.fetchImpl });
      expect(await flow.createOrg()).toMatch(/^org gymtrust/);
      expect(await flow.inviteRead()).toMatch(/answer as an unknown seat/);
      expect(await flow.inviteAccept()).toMatch(/one accept waiting/);
      expect(await flow.inviteWithdraw()).toMatch(/again 409/);
      expect(await flow.founderNotice()).toMatch(/applying now 403 org-/);
      expect(await flow.founderVeto()).toMatch(/a new notice opens/);
      expect(await flow.enrolmentBound()).toMatch(/registers home\.gymtrust/);
    } finally {
      w.sqlite.close();
    }
  });

  it("is registered once, in the 0.5 groups, with no box", () => {
    expect(RELEASE_05_GROUPS).toContain(orgTrust);
    expect(GROUPS.filter((g) => g.name === "org-trust")).toHaveLength(1);
    expect(orgTrust.needs).toEqual([]);
  });
});
