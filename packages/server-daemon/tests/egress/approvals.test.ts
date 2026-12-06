import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { DEFAULT_ACCESS_LIST, accessListSha256, parseAccessList, withRule, type Command } from "@flagship/protocol";
import { AppAccessStore } from "../../src/egress/accessStore.js";
import {
  accessRequestAppName,
  accessSummary,
  appAccessListExecutor,
  appEgressExecutor,
  buildAppAccessHttp,
  egressView,
  type AppAccessHttpOptions,
} from "../../src/egress/approvals.js";
import { CommandEffectError } from "../../src/commandRoute.js";
import { buildScreensHttp } from "../../src/screens/screensHttp.js";
import type { HttpRequest } from "../../src/runtime.js";

const NOW = 1_800_000_000_000;

/** A stand-in SWK seal: reversible, and visibly not plaintext on disk. */
const swk = {
  sealWithSwk: (pt: Uint8Array) => ({ nonce: new Uint8Array(12).fill(1), ciphertext: Uint8Array.from(pt, (b) => b ^ 0x5a) }),
  openWithSwk: (b: { nonce: Uint8Array; ciphertext: Uint8Array }) => Uint8Array.from(b.ciphertext, (x) => x ^ 0x5a),
};
const unseal = (path: string) =>
  JSON.parse(Buffer.from(swk.openWithSwk({ nonce: new Uint8Array(12), ciphertext: Buffer.from(readFileSync(path, "utf8"), "hex").subarray(12) })).toString());
const reseal = (path: string, obj: unknown) => {
  const b = swk.sealWithSwk(new TextEncoder().encode(JSON.stringify(obj)));
  writeFileSync(path, Buffer.concat([Buffer.from(b.nonce), Buffer.from(b.ciphertext)]).toString("hex"));
};

const APPS: Record<string, { name: string; declared: string[] }> = {
  "harry--weather": { name: "weather", declared: ["api.open-meteo.com", "*.tile.openstreetmap.org"] },
  "harry--notes": { name: "notes", declared: [] },
};

function setup(extra: Partial<AppAccessHttpOptions> = {}, path: string | null = null) {
  const store = new AppAccessStore(path, path ? swk : null, { now: () => NOW });
  const changes: string[] = [];
  const app = (id: string) => APPS[id] ?? null;
  const handle = buildAppAccessHttp({ store, app, ...extra });
  const cmds = { store, app, onChange: (id: string) => changes.push(id) };
  return { store, handle, changes, listExec: appAccessListExecutor(cmds), egressExec: appEgressExecutor(cmds) };
}

const req = (method: string, path: string, body?: unknown): HttpRequest =>
  ({ method, path, headers: {}, body: body === undefined ? Buffer.alloc(0) : Buffer.from(typeof body === "string" ? body : JSON.stringify(body)) }) as HttpRequest;
type Handle = ReturnType<typeof setup>["handle"];
async function call(h: Handle, method: string, path: string, body?: unknown) {
  const res = await h(path, method, req(method, path, body));
  return { status: res!.status, body: JSON.parse(String(res!.body)) as Record<string, any> };
}

// ---- app.access-list ---------------------------------------------------------

const A = "/api/screens/services/harry--weather/access";
const P = "/api/screens/services/harry--weather/egress";
const sha = (t: string) => createHash("sha256").update(t, "utf8").digest("hex");
const hexOf = (t: string) => Buffer.from(t, "utf8").toString("hex");
const cmd = (payload: Record<string, unknown>): Command => ({ issuedAt: NOW - 1000, payload: { opId: "0".repeat(16), ...payload } }) as unknown as Command;

/** The command a client signs for `list`: every allowed and denied host, the list's digest, the list beside it. */
function listCommand(list: string, over: Record<string, unknown> = {}) {
  const rules = parseAccessList(list).rules;
  const names = (a: string) => [...new Set(rules.filter((r) => r.action === a).map((r) => r.target))].sort();
  return { command: cmd({ ref: "harry--weather", allow: names("allow"), deny: names("deny"), listDigest: sha(list), ...over }), beside: { attachment: hexOf(list) } };
}
async function sendList(x: ReturnType<typeof setup>, list: string, over: Record<string, unknown> = {}) {
  const c = listCommand(list, over);
  return x.listExec(c.command, c.beside);
}
const refusal = async (p: Promise<unknown>) => ((await p.then(() => null, (e) => e)) as CommandEffectError | null)?.code;

describe("GET /api/screens/services/:id/access and app.access-list", () => {
  it("an app starts with the default list and no rules", async () => {
    const { handle, store } = setup();
    const r = await call(handle, "GET", A);
    expect(r).toEqual({
      status: 200,
      body: { list: DEFAULT_ACCESS_LIST, listSha256: accessListSha256(DEFAULT_ACCESS_LIST), pending: [], draft: null },
    });
    expect(accessSummary(store, "harry--weather")).toEqual({ rules: 0, pending: 0 });
  });

  it("applies the owner's list and tells the gateway", async () => {
    const x = setup();
    const list = withRule(DEFAULT_ACCESS_LIST, "allow", "api.open-meteo.com");
    await sendList(x, list);
    expect(x.store.rules("harry--weather")).toEqual([{ line: 1, action: "allow", target: "api.open-meteo.com" }]);
    expect(x.changes).toEqual(["harry--weather"]);
    expect((await call(x.handle, "GET", A)).body.list).toBe(list);
  });

  it("refuses a list with errors, one that isn't normalized, or no longer matches what was signed", async () => {
    const x = setup();
    expect(await refusal(sendList(x, "allow good.com\ndeny\nallow x..com\n"))).toBe("bad-list");
    expect(await refusal(sendList(x, "allow a.com\r\n"))).toBe("list-not-normalized");
    const c = listCommand("allow a.com\n");
    expect(await refusal(x.listExec(c.command, { attachment: hexOf("allow all\n") }))).toBe("attachment-mismatch");
    expect(await refusal(x.listExec(cmd({ ...c.command.payload, allow: ["b.com"] }), c.beside))).toBe("list-mismatch");
    expect(await refusal(x.listExec(cmd({ ...c.command.payload, listDigest: undefined }), c.beside))).toBe("attachment-unbound");
    expect(await refusal(x.listExec(c.command, {}))).toBe("attachment-missing");
    expect(await refusal(sendList(x, "allow a.com\n", { ref: "harry--gone" }))).toBe("no-such-app");
    expect(x.store.rules("harry--weather")).toEqual([]);
    expect((await call(x.handle, "PUT", A, {})).status).toBe(405);
    expect((await call(x.handle, "POST", A, {})).status).toBe(405);
  });

  it("host lists alone mean the denies, then the allows, then the default list", async () => {
    const x = setup();
    await x.listExec(cmd({ ref: "harry--weather", allow: ["api.open-meteo.com"], deny: ["ads.example.com"] }), {});
    expect(x.store.list("harry--weather")).toBe(`deny ads.example.com\nallow api.open-meteo.com\n${DEFAULT_ACCESS_LIST}`);
    await x.listExec(cmd({ ref: "harry--weather", allow: [], deny: [] }), {});
    expect(x.store.list("harry--weather")).toBe(DEFAULT_ACCESS_LIST);
  });

  it("an answer clears the requests it decides; dismiss clears one without a command", async () => {
    const x = setup();
    const { handle, store } = x;
    for (const h of ["api.github.com", "api.open-meteo.com", "sync.example.com"]) store.recordAttempt("harry--weather", h);
    expect((await call(handle, "GET", A)).body.pending.map((p: { host: string }) => p.host).sort()).toEqual([
      "api.github.com",
      "api.open-meteo.com",
      "sync.example.com",
    ]);
    const list = withRule(DEFAULT_ACCESS_LIST, "deny", "api.github.com");
    await sendList(x, list);
    expect(store.pending("harry--weather").map((p) => p.host).sort()).toEqual(["api.open-meteo.com", "sync.example.com"]);
    const d = await call(handle, "POST", `${A}/dismiss`, { host: "API.Open-Meteo.com" });
    expect(d.status).toBe(200);
    expect(d.body.access.pending.map((p: { host: string }) => p.host)).toEqual(["sync.example.com"]);
    expect(store.list("harry--weather")).toBe(list);
    expect((await call(handle, "POST", `${A}/dismiss`, {})).status).toBe(400);
    expect((await call(handle, "POST", "/api/screens/services/harry--gone/access/dismiss", { host: "a.com" })).status).toBe(404);
  });

  it("lists every app's requests with the app's name", async () => {
    const { handle, store } = setup();
    await store.draftFromDeclared("harry--weather", [{ host: "api.open-meteo.com", why: "forecasts" }]);
    await store.draftFromDeclared("harry--gone", [{ host: "x.example.com" }]);
    store.recordAttempt("harry--notes", "sync.example.com");
    store.recordAttempt("harry--gone", "x.example.com");
    const r = await call(handle, "GET", "/api/screens/access-requests");
    expect(r.status).toBe(200);
    expect(r.body.requests).toEqual([
      {
        serviceId: "harry--weather",
        appName: "Weather",
        kind: "draft",
        hosts: [{ host: "api.open-meteo.com", why: "forecasts" }],
        createdAt: NOW,
      },
      { serviceId: "harry--notes", appName: "Notes", host: "sync.example.com", source: "attempt", attempts: 1, firstSeen: NOW, lastSeen: NOW },
    ]);
  });
});

describe("accessRequestAppName", () => {
  it("names the app by its display name, never its bare slug", () => {
    expect(accessRequestAppName("river-otter--notes", "notes")).toBe("Notes");
    expect(accessRequestAppName("river-otter--chess-club", " chess-club ")).toBe("Chess Club");
    expect(accessRequestAppName("river-otter--chess-club", "Club d'échecs")).toBe("Club d'échecs");
    expect(accessRequestAppName("river-otter--notes", "Notes")).toBe("Notes");
    expect(accessRequestAppName("river-otter--chess-club", "")).toBe("Chess Club");
    expect(accessRequestAppName("river-otter--chess-club", null)).toBe("Chess Club");
    expect(accessRequestAppName("budget", undefined)).toBe("Budget");
  });
});

// ---- suggested lists (drafts) ------------------------------------------------

describe("drafts from the manifest's network.egress", () => {
  const WEATHER = [
    { host: "api.open-meteo.com", why: "weather forecasts" },
    { host: "*.tile.openstreetmap.org" },
  ];

  it("puts an allow line per suggested host on top of the current list, with its reason", async () => {
    const { store } = setup();
    const d = await store.draftFromDeclared("harry--weather", WEATHER);
    expect(d).not.toBeNull();
    expect(d!.list).toBe(`allow api.open-meteo.com   # weather forecasts\nallow *.tile.openstreetmap.org\n${DEFAULT_ACCESS_LIST}`);
    expect(d!.listSha256).toBe(accessListSha256(d!.list));
    expect(d!.hosts).toEqual(WEATHER);
    // A draft opens nothing and is not a per-host request.
    expect(store.rules("harry--weather")).toEqual([]);
    expect(store.pending("harry--weather")).toEqual([]);
    expect(accessSummary(store, "harry--weather")).toEqual({ rules: 0, pending: 0, draft: true });
  });

  it("drafts nothing when nothing is new, and only hosts the list doesn't decide", async () => {
    const x = setup();
    const { store } = x;
    const signed = `${withRule(withRule(DEFAULT_ACCESS_LIST, "deny", "ads.example.com"), "allow", "api.open-meteo.com")}deny all\n`;
    await sendList(x, signed);
    expect(await store.draftFromDeclared("harry--weather", [{ host: "api.open-meteo.com" }, { host: "ads.example.com" }])).toBeNull();
    // `deny all` is not an answer about one host: still suggested.
    const d = await store.draftFromDeclared("harry--weather", [{ host: "api.open-meteo.com" }, { host: "cdn.example.com", why: "images" }]);
    expect(d!.hosts).toEqual([{ host: "cdn.example.com", why: "images" }]);
    expect(d!.list).toBe(`allow cdn.example.com   # images\n${signed}`);
    // The same hosts again (a redeploy that adds nothing): no new draft, the old one stays.
    expect(await store.draftFromDeclared("harry--weather", [{ host: "cdn.example.com", why: "images" }])).toBeNull();
    expect(store.draft("harry--weather")!.list).toBe(d!.list);
  });

  it("an edit that adds a host replaces the unanswered draft; a dismissed one stays quiet until then", async () => {
    const { handle, store } = setup();
    await store.draftFromDeclared("harry--weather", [WEATHER[0]!]);
    const g = await call(handle, "GET", A);
    expect(g.body.draft.hosts).toEqual([WEATHER[0]]);
    const dis = await call(handle, "POST", `${A}/draft/dismiss`);
    expect(dis.status).toBe(200);
    expect(dis.body.access.draft).toBeNull();
    expect(await store.draftFromDeclared("harry--weather", [WEATHER[0]!])).toBeNull();
    const next = await store.draftFromDeclared("harry--weather", WEATHER);
    expect(next!.hosts.map((h) => h.host)).toEqual(["api.open-meteo.com", "*.tile.openstreetmap.org"]);
    expect((await call(handle, "GET", A)).body.draft.list).toBe(next!.list);
    expect((await call(handle, "GET", `${A}/draft/dismiss`)).status).toBe(405);
    expect((await call(handle, "POST", "/api/screens/services/harry--gone/access/draft/dismiss")).status).toBe(404);
  });

  it("approving it (possibly edited) applies the list and drops the draft", async () => {
    const x = setup();
    const { handle, store } = x;
    const d = await store.draftFromDeclared("harry--weather", WEATHER);
    const edited = d!.list.replace("allow *.tile.openstreetmap.org\n", "");
    await sendList(x, edited);
    expect(store.draft("harry--weather")).toBeNull();
    expect(store.rules("harry--weather").map((x) => x.target)).toEqual(["api.open-meteo.com"]);
    expect((await call(handle, "GET", "/api/screens/access-requests")).body.requests).toEqual([]);
  });

  it("survives a restart, sealed", async () => {
    const dir = mkdtempSync(join(tmpdir(), "access-draft-"));
    const path = join(dir, "app-access.sealed");
    const a = setup({}, path);
    await a.store.draftFromDeclared("harry--weather", WEATHER);
    await a.store.flush();
    expect(readFileSync(path, "utf8")).not.toContain("open-meteo");
    const b = setup({}, path);
    await b.store.load();
    expect(b.store.draft("harry--weather")!.hosts).toEqual(WEATHER);
    expect(await b.store.draftFromDeclared("harry--weather", WEATHER)).toBeNull();
    await b.store.forget("harry--weather");
    expect(b.store.draft("harry--weather")).toBeNull();
  });
});

// ---- app.egress ----------------------------------------------------------------

describe("app.egress (older apps)", () => {
  it("becomes allow lines above the default list, and the egress view is derived from the list", async () => {
    const { handle, store, changes, egressExec } = setup();
    await egressExec(cmd({ ref: "harry--weather", allow: ["*.tile.openstreetmap.org", "api.open-meteo.com"], deny: [] }), {});
    expect(store.list("harry--weather")).toBe(`allow *.tile.openstreetmap.org\nallow api.open-meteo.com\n${DEFAULT_ACCESS_LIST}`);
    expect(changes).toEqual(["harry--weather"]);
    expect((await call(handle, "GET", P)).body).toEqual({ declared: APPS["harry--weather"]!.declared, approved: APPS["harry--weather"]!.declared });
  });

  it("a list shows through the egress view", async () => {
    const x = setup();
    await sendList(x, "allow api.open-meteo.com\n");
    expect((await call(x.handle, "GET", P)).body.approved).toEqual(["api.open-meteo.com"]);
  });

  it("refuses undeclared hosts, denies and apps that aren't installed; an empty list closes them all", async () => {
    const { store, egressExec } = setup();
    expect(await refusal(egressExec(cmd({ ref: "harry--weather", allow: ["evil.example.com"], deny: [] }), {}))).toBe("undeclared-host");
    expect(await refusal(egressExec(cmd({ ref: "harry--weather", allow: [], deny: ["a.com"] }), {}))).toBe("bad-list");
    expect(await refusal(egressExec(cmd({ ref: "harry--gone", allow: [], deny: [] }), {}))).toBe("no-such-app");
    await egressExec(cmd({ ref: "harry--weather", allow: ["api.open-meteo.com"], deny: [] }), {});
    await egressExec(cmd({ ref: "harry--weather", allow: [], deny: [] }), {});
    expect(store.rules("harry--weather")).toEqual([]);
  });
});

// ---- the sealed access store -----------------------------------------------------

describe("the sealed access store", () => {
  it("persists sealed, reloads, and drops lists that no longer parse", async () => {
    const dir = mkdtempSync(join(tmpdir(), "access-"));
    const path = join(dir, "data", "app-access.sealed");
    const x = setup({}, path);
    await sendList(x, "allow api.open-meteo.com\n");
    expect(readFileSync(path, "utf8")).toMatch(/^[0-9a-f]+$/);
    expect(Buffer.from(readFileSync(path, "utf8"), "hex").toString("latin1")).not.toContain("open-meteo");

    const reloaded = new AppAccessStore(path, swk);
    expect(await reloaded.load()).toEqual({ dropped: 0 });
    expect(reloaded.list("harry--weather")).toBe("allow api.open-meteo.com\n");
    expect(reloaded.held("harry--weather")).toEqual({ issuedAt: NOW - 1000 });

    const plain = unseal(path);
    plain.lists[0].list = "allow x..com\n";
    reseal(path, plain);
    const tampered = new AppAccessStore(path, swk);
    expect((await tampered.load()).dropped).toBe(1);
    expect(tampered.list("harry--weather")).toBe(DEFAULT_ACCESS_LIST);
  });

  it("keeps requests and alert history across a restart; uninstall forgets everything", async () => {
    const dir = mkdtempSync(join(tmpdir(), "access-"));
    mkdirSync(join(dir, "data"), { recursive: true });
    const path = join(dir, "data", "app-access.sealed");
    const x = setup({}, path);
    const { store } = x;
    await sendList(x, "allow a.com\n");
    store.recordAttempt("harry--weather", "b.example.com");
    expect(store.takeAlert("harry--weather", "b.example.com")).toBe(true);
    await store.flush();
    const reloaded = new AppAccessStore(path, swk, { now: () => NOW });
    await reloaded.load();
    expect(reloaded.pending("harry--weather").map((r) => r.host)).toEqual(["b.example.com"]);
    expect(reloaded.takeAlert("harry--weather", "b.example.com")).toBe(false);
    await reloaded.forget("harry--weather");
    expect(reloaded.list("harry--weather")).toBe(DEFAULT_ACCESS_LIST);
    expect(reloaded.pending("harry--weather")).toEqual([]);
    expect(reloaded.serviceIds()).toEqual([]);
    const after = new AppAccessStore(path, swk, { now: () => NOW });
    await after.load();
    expect(after.serviceIds()).toEqual([]);
  });
});

// ---- through the screens API -------------------------------------------------------

describe("through the screens API", () => {
  const app = {
    serviceId: "harry--weather",
    creator: "harry",
    slug: "weather",
    urlLabel: "weather",
    installedAt: 1,
    manifest: { name: "weather", version: "1.0.0", network: { egress: APPS["harry--weather"]!.declared } },
    membership: { members: { list: () => [] } },
  };
  const platform = { list: () => [app], byServiceId: (id: string) => (id === app.serviceId ? app : undefined) };

  function screens(companion = false) {
    const x = setup();
    const { handle, store } = x;
    const http = buildScreensHttp({
      gate: { check: () => null },
      serverFqdn: "home.harry.flagship.services",
      username: "harry",
      daemonVersion: "t",
      startedAt: 0,
      servicePlatform: platform as never,
      pairedSessions: companion ? ({ list: () => [], isCompanionRequest: () => true } as never) : null,
      appEgress: { handle, view: (id, declared) => egressView(store, id, declared), access: (id) => accessSummary(store, id) },
    });
    return { http, store, x };
  }
  const r = (method: string, path: string, body?: unknown) => req(method, path, body);

  it("routes the access endpoints and shows access + egress on the list and detail", async () => {
    const { http, store, x } = screens();
    store.recordAttempt("harry--weather", "api.github.com");
    await sendList(x, withRule(DEFAULT_ACCESS_LIST, "allow", "api.open-meteo.com"));
    const apps = JSON.parse(String((await http(r("GET", "/api/screens/apps-list")))!.body)).apps;
    expect(apps[0].access).toEqual({ rules: 1, pending: 1 });
    expect(apps[0].egress).toEqual({ declared: APPS["harry--weather"]!.declared, approved: ["api.open-meteo.com"] });
    const detail = JSON.parse(String((await http(r("GET", "/api/screens/app-detail/harry--weather")))!.body));
    expect(detail.app.access).toEqual({ rules: 1, pending: 1 });
    const reqs = JSON.parse(String((await http(r("GET", "/api/screens/access-requests")))!.body));
    expect(reqs.requests).toHaveLength(1);
    const dismissed = await http(r("POST", `${A}/dismiss`, { host: "api.github.com" }));
    expect(dismissed!.status).toBe(200);
  });

  it("a companion session can read but never dismiss", async () => {
    const { http } = screens(true);
    for (const [p, b] of [
      [`${A}/dismiss`, { host: "a.com" }],
      [`${A}/draft/dismiss`, {}],
    ] as const) {
      const res = await http(r("POST", p, b));
      expect(res!.status, p).toBe(403);
      expect(JSON.parse(String(res!.body)).code).toBe("companion-write-not-allowed");
    }
    expect((await http(r("GET", A)))!.status).toBe(200);
    expect((await http(r("GET", "/api/screens/access-requests")))!.status).toBe(200);
  });
});
