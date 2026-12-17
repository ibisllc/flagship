import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { InMemoryOrgStorage, InMemoryStorage } from "@flagship/storage";
import { handleOrgCreate, type OrgDeps } from "../src/orgs.js";
import { handleOrgPageContentPut, handleOrgPagePut, liveOrgPage } from "../src/orgPages.js";

// Requests the Android page editor made (OrgPageTest.publishThenReadBack, ORG_PAGE_INTEROP_OUT=<this file>).
const F = JSON.parse(readFileSync(resolve(import.meta.dirname, "../../protocol/test-vectors/desk-device/android-publish.json"), "utf8"));

describe("a page published from Android", () => {
  it("is accepted and served", async () => {
    const d: OrgDeps = { orgs: new InMemoryOrgStorage(), usernames: new InMemoryStorage().usernames, now: () => F.now };
    const orgId = F.genesis.record.orgId as string;
    expect((await handleOrgCreate(d, { name: "acme", entry: F.genesis })).status).toBe(200);
    await d.orgs.setEnterpriseUntil(orgId, F.now + 1, F.now);
    expect(await handleOrgPagePut(d, orgId, F.page)).toMatchObject({ status: 200 });
    expect(await handleOrgPageContentPut(d, orgId, F.pageContent)).toMatchObject({ status: 200 });
    const live = await liveOrgPage(d, "acme");
    expect(live?.page.settings.displayName).toBe("Acme Assurance");
    expect(live?.content?.deck.map((s) => s.layout)).toEqual(["cover", "list", "form"]);
  });
});
