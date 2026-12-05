// The webapp's "Update this server" client (Q01 P29): a `server.update` command v1 naming the release, the running
// release and the signed manifest the box listed; and the box's update verdict in the update card.
import { describe, expect, it, vi } from "vitest";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";

function load(rel: string) {
  const path = resolve(__dirname, "../public/webapp", rel);
  return import(pathToFileURL(path).href);
}
const loadServerUpdate = () => load("lib/serverUpdate.js");

const SESSION = { authState: { body: { servers: [{ serverId: "5e".repeat(32), domain: "home.alice.flagship.services" }] } } };

describe("webapp depositUpdateOrder — the server.update command", () => {
  it("signs release, from and the listed manifest digest for the server's serverId, straight to the box", async () => {
    const { depositUpdateOrder } = await loadServerUpdate();
    const send = vi.fn(async (payload: unknown) => ({ via: "box", command: { issuedAt: 42, payload } }));
    const out = await depositUpdateOrder(
      { serverDomain: "home.alice.flagship.services", targetCommit: "b".repeat(40), fromCommit: "a".repeat(40), endorsementDigest: "cd".repeat(32) },
      { session: SESSION, send },
    );
    expect(send).toHaveBeenCalledWith({ release: "b".repeat(40), from: "a".repeat(40), endorsementDigest: "cd".repeat(32) });
    expect(out).toMatchObject({ ok: true, via: "box", order: { targetCommit: "b".repeat(40), fromCommit: "a".repeat(40), issuedAt: 42 } });
  });

  it("refuses a malformed target, a missing running release, an unlisted release and a server outside the state", async () => {
    const { depositUpdateOrder } = await loadServerUpdate();
    const send = vi.fn();
    const base = { serverDomain: "home.alice.flagship.services", targetCommit: "b".repeat(40), fromCommit: "a".repeat(40), endorsementDigest: "cd".repeat(32) };
    await expect(depositUpdateOrder({ ...base, targetCommit: "main" }, { session: SESSION, send })).rejects.toThrow();
    await expect(depositUpdateOrder({ ...base, fromCommit: "" }, { session: SESSION, send })).rejects.toThrow();
    await expect(depositUpdateOrder({ ...base, endorsementDigest: undefined }, { session: SESSION, send })).rejects.toThrow(/release list/);
    await expect(depositUpdateOrder({ ...base, serverDomain: "other.alice.flagship.services" }, { session: SESSION, send })).rejects.toThrow(/isn't in the account/);
    expect(send).not.toHaveBeenCalled();
  });
});

describe("describeLastUpdate — the box's update verdict in the update card", () => {
  const A = "a".repeat(40);
  const B = "b".repeat(40);

  it("names both commits for a rollback", async () => {
    const { describeLastUpdate } = await loadServerUpdate();
    expect(describeLastUpdate({ outcome: "rolled-back", at: 1, previousCommit: A, targetCommit: B })).toBe(
      "The last update to bbbbbbbb didn't start cleanly, so the server went back to aaaaaaaa on its own.",
    );
  });

  it("explains a refusal and stays quiet when there is nothing to say", async () => {
    const { describeLastUpdate } = await loadServerUpdate();
    expect(describeLastUpdate({ outcome: "refused", at: 1, reason: "unendorsed" })).toBe(
      "The server refused the last update: Flagship's maintainers haven't endorsed that release.",
    );
    expect(describeLastUpdate({ outcome: "refused", at: 1, reason: "something-new" })).toBe(
      "The server refused the last update.",
    );
    expect(describeLastUpdate({ outcome: "applied", at: 1, targetCommit: B })).toBe(
      "Last update: bbbbbbbb installed and running.",
    );
    expect(describeLastUpdate(null)).toBeNull();
    expect(describeLastUpdate(undefined)).toBeNull();
  });

  it("gives every refusal reason as one whole sentence", async () => {
    const { describeLastUpdate } = await loadServerUpdate();
    const said = ["unendorsed", "from-commit-mismatch", "apply-failed"].map((reason) =>
      describeLastUpdate({ outcome: "refused", at: 1, reason }),
    );
    expect(new Set(said).size).toBe(3);
    for (const s of said) expect(s).toMatch(/^The server refused the last update: [A-Za-z].*\.$/);
    const src = (await import("node:fs")).readFileSync(resolve(__dirname, "..", "public", "webapp", "lib", "serverUpdate.js"), "utf8");
    expect(src).toContain('tr("The server refused the last update: it couldn\'t download or build the new version. Nothing changed.")');
    expect(src).not.toContain('tr("The server refused the last update: {0}"');
  });

  it("says a rollback the floor refused left the server on the new release in recovery, not that it went back", async () => {
    const { describeLastUpdate, lastUpdateNeedsAttention } = await loadServerUpdate();
    const stuck = { outcome: "rolled-back", at: 1, previousCommit: A, targetCommit: B, rollbackRefused: true };
    expect(describeLastUpdate(stuck)).toBe(
      "The update to bbbbbbbb didn't start cleanly, and the version before it is too old to go back to safely. The server stays on bbbbbbbb in recovery mode until a fixed update arrives: install it from this card when it's offered. Your apps and data are kept.",
    );
    expect(describeLastUpdate(stuck)).not.toContain("on its own");
    expect(describeLastUpdate({ outcome: "rolled-back", at: 1, rollbackRefused: true })).toContain("recovery mode");
    expect(lastUpdateNeedsAttention(stuck)).toBe(true);
    expect(lastUpdateNeedsAttention({ outcome: "rolled-back", at: 1, targetCommit: B })).toBe(false);
    expect(lastUpdateNeedsAttention({ outcome: "refused", at: 1 })).toBe(true);
  });
});

describe("Share update results — the box's /api/update-reports choice", () => {
  const loadReports = () => load("lib/updateReports.js");

  it("reads the box's choice and posts only a boolean", async () => {
    const { readUpdateReports, setUpdateReports, UPDATE_REPORTS_PATH } = await loadReports();
    expect(UPDATE_REPORTS_PATH).toBe("/api/update-reports");
    const calls: [string, any][] = [];
    const fetchBox = async (path: string, init?: any) => {
      calls.push([path, init]);
      return init?.method === "POST" ? { share: JSON.parse(init.body).share } : { share: true, source: "owner", sends: ["release"] };
    };
    expect(await readUpdateReports(fetchBox)).toEqual({ share: true, source: "owner" });
    expect(await setUpdateReports(fetchBox, false)).toEqual({ share: false });
    expect(calls[1]).toEqual(["/api/update-reports", { method: "POST", body: '{"share":false}' }]);
    expect(await readUpdateReports(async () => ({ share: "yes" }))).toEqual({ share: false, source: "default" });
  });

  it("uses the support doc's wording through tr()", async () => {
    const src = (await import("node:fs")).readFileSync(resolve(__dirname, "..", "public", "webapp", "lib", "updateReports.js"), "utf8");
    expect(src).toContain('tr("Share update results")');
    expect(src).toContain(
      `tr("Send Flagship an anonymous note after each update: the release, whether it started cleanly and whether it went back. Never your server's name, your account or anything about your apps.")`,
    );
    const view = (await import("node:fs")).readFileSync(resolve(__dirname, "..", "public", "webapp", "views", "server-detail.js"), "utf8");
    expect(view).toContain("wireUpdateReportsSwitch");
  });
});

describe("release list — what the update dialog offers", () => {
  const CUR = "a".repeat(40);
  const NEWEST = "b".repeat(40);
  const NEWER = "c".repeat(40);
  const OLD = "d".repeat(40);
  const entry = (commit: string, tag: string, relation: string) => ({
    commit,
    releaseId: `r-${tag}`,
    tag,
    endorsedAt: "2026-10-11T12:00:00.000Z",
    relation,
  });
  const catalog = {
    checkedAt: 1,
    currentCommit: CUR,
    latest: entry(NEWEST, "v3", "newer"),
    releases: [entry(NEWEST, "v3", "newer"), entry(NEWER, "v2", "newer"), entry(CUR, "v1", "current"), entry(OLD, "v0", "older")],
  };

  it("asks the box for its list, refreshing only on request", async () => {
    const { releaseCatalogPath } = await loadServerUpdate();
    expect(releaseCatalogPath()).toBe("/api/screens/updates");
    expect(releaseCatalogPath(true)).toBe("/api/screens/updates?refresh=1");
  });

  it("asks flagshipserver.com for a box too old to list its own releases", async () => {
    const { loadReleaseCatalog } = await loadServerUpdate();
    const boxSays = (status: number) => async () => {
      throw Object.assign(new Error("box"), { status });
    };
    const asked: string[] = [];
    const fetch = (async (u: string) => {
      asked.push(u);
      return new Response(JSON.stringify(catalog), { status: 200 });
    }) as unknown as typeof globalThis.fetch;
    const got = await loadReleaseCatalog({ fetchBox: boxSays(404), currentCommit: CUR, fetch, comBase: "https://c" });
    expect(got.latest.commit).toBe(NEWEST);
    expect(asked).toEqual([`https://c/api/releases?current=${CUR}`]);
    await loadReleaseCatalog({ fetchBox: boxSays(404), currentCommit: CUR, refresh: true, fetch, comBase: "https://c" });
    expect(asked[1]).toBe(`https://c/api/releases?current=${CUR}&refresh=1`);
    // A box that can list but failed keeps its own error; its own list wins.
    await expect(loadReleaseCatalog({ fetchBox: boxSays(502), currentCommit: CUR, fetch })).rejects.toThrow("box");
    expect(await loadReleaseCatalog({ fetchBox: async () => ({ mine: true }), currentCommit: CUR, fetch })).toEqual({ mine: true });
    expect(asked).toHaveLength(2);
  });

  it("splits latest, other newer and older releases", async () => {
    const { groupReleases } = await loadServerUpdate();
    const g = groupReleases(catalog);
    expect(g.latest.commit).toBe(NEWEST);
    expect(g.currentTag).toBe("v1");
    expect(g.otherNewer.map((r: { commit: string }) => r.commit)).toEqual([NEWER]);
    expect(g.older.map((r: { commit: string }) => r.commit)).toEqual([OLD]);
    expect(g.stale).toBe(false);
  });

  it("handles an up-to-date, stale or missing list", async () => {
    const { groupReleases } = await loadServerUpdate();
    const upToDate = groupReleases({ checkedAt: 1, currentCommit: CUR, latest: null, releases: [entry(CUR, "v1", "current")], stale: true });
    expect(upToDate.latest).toBeNull();
    expect(upToDate.stale).toBe(true);
    expect(groupReleases(null)).toEqual({ latest: null, currentTag: null, otherNewer: [], older: [], stale: false });
    expect(groupReleases({ latest: { commit: "nope", tag: "v9" }, releases: [{ commit: "short", relation: "newer" }] }).latest).toBeNull();
  });
});
