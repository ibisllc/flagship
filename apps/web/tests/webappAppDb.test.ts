// The owner's Database section on the webapp (docs/app-apis.md §6): the
// box calls (stores, paged rows, read-only query, CSV), the needsGrant → app.db-write
// command resend flow and 409 re-sign, who sees the entry, and the page wiring.

import { describe, expect, it, vi } from "vitest";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { buildServer } from "../src/server.js";
// @ts-expect-error — plain-JS webapp module, no types
import { ScreensError } from "../public/webapp/lib/api.js";

async function load(rel: string) {
  return import(pathToFileURL(resolve(__dirname, "..", "public", "webapp", rel)).href);
}
const loadDb = () => load("lib/appDb.js");

async function asset(path: string): Promise<string> {
  const app = buildServer();
  const r = await app.inject({ method: "GET", url: path });
  expect(r.statusCode).toBe(200);
  return r.body;
}

const owner = { requireOwnerProfile: () => {} };
const err = (status: number, body: Record<string, unknown>) => new ScreensError(String(body.error ?? ""), status, body);

const session = { authState: { body: { servers: [{ domain: "home.harry.flagship.services", serverId: "ab".repeat(32) }] } }, receipt: { raw: { r: 1 } } };
const signed = async (p: Record<string, unknown>) => ({ op: "app.db-write", payload: { ...p, opId: "0".repeat(16) } });

describe("database — the box calls", () => {
  it("lists the stores defensively, and returns null when the box 404s (older box)", async () => {
    const { fetchDbStores } = await loadDb();
    const fetchJson = vi.fn(async () => ({
      stores: [
        {
          store: "default",
          tables: [
            { name: "items", kind: "table", rows: 1234, bytes: 81920 },
            { name: "audit.log", kind: "view", rows: null, bytes: 0 },
            { kind: "table" },
          ],
        },
        { tables: [] },
      ],
    }));
    expect(await fetchDbStores("harry-weather", fetchJson)).toEqual([
      {
        store: "default",
        tables: [
          { name: "items", kind: "table", rows: 1234, bytes: 81920 },
          { name: "audit.log", kind: "view", rows: null, bytes: 0 },
        ],
      },
    ]);
    expect(fetchJson).toHaveBeenCalledWith("/api/screens/services/harry-weather/db");
    const older = vi.fn(async () => { throw err(404, { error: "not found" }); });
    expect(await fetchDbStores("harry-weather", older)).toBeNull();
    const down = vi.fn(async () => { throw err(503, { error: "connection refused" }); });
    await expect(fetchDbStores("harry-weather", down)).rejects.toMatchObject({ status: 503 });
  });

  it("pages a table 100 rows at a time", async () => {
    const { fetchTableRows, hasNextPage, pageRangeText, DB_PAGE_SIZE } = await loadDb();
    expect(DB_PAGE_SIZE).toBe(100);
    const fetchJson = vi.fn(async () => ({
      columns: [{ name: "id", type: "integer" }, { name: "title", type: "text" }],
      rows: Array.from({ length: 100 }, (_, i) => [i + 101, `t${i}`]),
      total: 250,
    }));
    const page = await fetchTableRows({ serviceId: "harry-weather", store: "default", table: "audit.log", offset: 100, fetchJson });
    expect(fetchJson).toHaveBeenCalledWith("/api/screens/services/harry-weather/db/default/tables/audit.log?offset=100&limit=100");
    expect(page.columns).toEqual([{ name: "id", type: "integer" }, { name: "title", type: "text" }]);
    expect(page.rows).toHaveLength(100);
    expect(page.total).toBe(250);
    expect(pageRangeText({ offset: 100, rows: 100, total: 250 })).toBe("Rows 101–200 of 250");
    expect(hasNextPage({ offset: 100, rows: 100, limit: 100, total: 250 })).toBe(true);
    expect(hasNextPage({ offset: 200, rows: 50, limit: 100, total: 250 })).toBe(false);
    expect(hasNextPage({ offset: 0, rows: 100, limit: 100, total: null })).toBe(true);
    expect(pageRangeText({ offset: 0, rows: 0, total: 0 })).toBe("No rows");
  });

  it("runs a query read-only, unsigned", async () => {
    const { executeSql } = await loadDb();
    const fetchJson = vi.fn(async () => ({
      command: "SELECT",
      columns: [{ name: "n", type: "bigint" }],
      rows: [["3"]],
      rowCount: 1,
      truncated: false,
    }));
    const confirm = vi.fn();
    const signer = vi.fn();
    const out = await executeSql({ serviceId: "harry-weather", store: "default", sql: "SELECT count(*) AS n FROM items", fetchJson, confirm, signer }, owner);
    expect(out).toEqual({
      result: { command: "SELECT", columns: [{ name: "n", type: "bigint" }], rows: [["3"]], rowCount: 1, truncated: false },
      signed: false,
    });
    const [path, init] = fetchJson.mock.calls[0] as unknown as [string, { method: string; body: string }];
    expect(path).toBe("/api/screens/services/harry-weather/db/default/query");
    expect(init.method).toBe("POST");
    expect(JSON.parse(init.body)).toEqual({ sql: "SELECT count(*) AS n FROM items" });
    expect(confirm).not.toHaveBeenCalled();
    expect(signer).not.toHaveBeenCalled();
  });

  it("a write (400 needsGrant) asks to confirm, then sends an app.db-write command with the statement", async () => {
    const { executeSql, appDbSqlSha256 } = await loadDb();
    const bodies: Record<string, any>[] = [];
    const fetchJson = vi.fn(async (_path: string, init: { body: string }) => {
      const b = JSON.parse(init.body);
      bodies.push(b);
      if (!b.command) throw err(400, { error: "cannot execute UPDATE in a read-only transaction", sqlState: "25006", needsGrant: true });
      return { command: "UPDATE", columns: [], rows: [], rowCount: 1, truncated: false };
    });
    const confirm = vi.fn(async () => true);
    const sql = "UPDATE items SET done = true";
    const out = await executeSql(
      { serviceId: "harry--weather", store: "default", sql, fetchJson, confirm, signer: () => ({ serverDomain: "home.harry.flagship.services" }) },
      { ...owner, session, sign: signed },
    );
    expect(confirm).toHaveBeenCalledWith("");
    expect(out).toMatchObject({ signed: true, result: { command: "UPDATE", rowCount: 1 } });
    expect(bodies).toHaveLength(2);
    expect(bodies[1]).toMatchObject({ sql, receipt: { r: 1 }, command: { op: "app.db-write", payload: { ref: "harry--weather", store: "default", statementDigest: await appDbSqlSha256(sql) } } });
  });

  it("declining the confirmation sends nothing signed; other refusals throw", async () => {
    const { executeSql } = await loadDb();
    const fetchJson = vi.fn(async () => { throw err(400, { error: "x", needsGrant: true }); });
    const signer = vi.fn();
    const out = await executeSql({ serviceId: "s", store: "default", sql: "DELETE FROM t", fetchJson, confirm: async () => false, signer }, owner);
    expect(out).toEqual({ cancelled: true });
    expect(fetchJson).toHaveBeenCalledTimes(1);
    expect(signer).not.toHaveBeenCalled();
    const syntax = vi.fn(async () => { throw err(400, { error: 'syntax error at or near "SELEC"', sqlState: "42601", position: 1 }); });
    await expect(
      executeSql({ serviceId: "s", store: "default", sql: "SELEC 1", fetchJson: syntax, confirm: vi.fn(), signer }, owner),
    ).rejects.toMatchObject({ status: 400 });
  });

  it("409 (the statement already ran) asks again and signs a new command", async () => {
    const { executeSql } = await loadDb();
    let sent = 0;
    const fetchJson = vi.fn(async (_p: string, init: { body: string }) => {
      const b = JSON.parse(init.body);
      if (!b.command) throw err(400, { error: "read-only", needsGrant: true });
      if (sent++ === 0) throw err(409, { error: "this signed order was already used: sign it again" });
      return { command: "DELETE", columns: [], rows: [], rowCount: 2, truncated: false };
    });
    const notes: string[] = [];
    const sign = vi.fn(signed);
    const out = await executeSql(
      { serviceId: "harry--weather", store: "default", sql: "DELETE FROM t", fetchJson, confirm: async (note: string) => { notes.push(note); return true; }, signer: () => ({ serverDomain: "home.harry.flagship.services" }) },
      { ...owner, session, sign },
    );
    expect(out).toMatchObject({ signed: true, result: { rowCount: 2 } });
    expect(notes).toEqual(["", "That confirmation was already used. Confirm again to run it."]);
    expect(sign).toHaveBeenCalledTimes(2);
  });

  it("won't sign on a companion, or without the paired box", async () => {
    const { runSignedQuery } = await loadDb();
    const sign = vi.fn();
    const fetchJson = vi.fn();
    const args = { serverDomain: "home.harry.flagship.services", serviceId: "s", store: "default", sql: "DELETE FROM t", fetchJson };
    await expect(runSignedQuery(args, { requireOwnerProfile: () => { throw new Error("A remote browser can't sign"); }, session, sign })).rejects.toThrow(/can't sign/);
    await expect(runSignedQuery({ ...args, serverDomain: "" }, { ...owner, session, sign })).rejects.toThrow(/Pair/);
    await expect(runSignedQuery({ ...args, serverDomain: "other.example" }, { ...owner, session, sign })).rejects.toThrow(/isn't in the account/);
    expect(sign).not.toHaveBeenCalled();
    expect(fetchJson).not.toHaveBeenCalled();
  });

  it("exports a table as CSV with the session token, and says 413 plainly", async () => {
    const { fetchTableCsv, dbErrorMessage } = await loadDb();
    const makeError = (m: string, s: number, b: unknown) => new ScreensError(m, s, b);
    const fetchImpl = vi.fn(async () => ({
      ok: true,
      status: 200,
      headers: new Headers({ "content-disposition": 'attachment; filename="audit.log.csv"' }),
      blob: async () => new Blob(["id,title\n1,a\n"], { type: "text/csv" }),
    }));
    const out = await fetchTableCsv({ serviceId: "harry-weather", store: "default", table: "audit.log", base: "https://home.example/", token: "tok", fetchImpl, makeError });
    expect(fetchImpl).toHaveBeenCalledWith("https://home.example/api/screens/services/harry-weather/db/default/tables/audit.log/export.csv", {
      headers: { "x-flagship-session": "tok" },
    });
    expect(out.filename).toBe("audit.log.csv");
    expect(await out.blob.text()).toBe("id,title\n1,a\n");
    const big = vi.fn(async () => ({ ok: false, status: 413, text: async () => JSON.stringify({ error: "the table is over 64 MB as CSV" }) }));
    const e = await fetchTableCsv({ serviceId: "s", store: "default", table: "t", base: "https://h", token: "tok", fetchImpl: big, makeError }).catch((x: unknown) => x);
    expect(e).toMatchObject({ status: 413 });
    expect(dbErrorMessage(e)).toMatch(/too big to export/);
  });

  it("says the box's refusals plainly", async () => {
    const { dbErrorMessage } = await loadDb();
    expect(dbErrorMessage(err(400, { error: 'syntax error at or near "SELEC"', position: 1 }))).toBe('syntax error at or near "SELEC" (at character 1)');
    expect(dbErrorMessage(err(403, { error: "the order is stale: sign it again" }))).toMatch(/clock/);
    expect(dbErrorMessage(err(403, { error: "the order is for a different server" }))).toMatch(/different server/);
    expect(dbErrorMessage(err(403, { error: "invalid signature" }))).toMatch(/signature/);
    expect(dbErrorMessage(err(404, { error: "no such table" }))).toMatch(/isn't on this server/);
    expect(dbErrorMessage(err(503, { error: "connection refused" }))).toMatch(/couldn't reach/);
    expect(dbErrorMessage(err(413, { error: "the statement is too long" }))).toMatch(/too long/);
  });
});

describe("database — the screens", () => {
  it("lists each store's tables with approximate rows and size", async () => {
    const { renderDbTablesHtml } = await load("views/app-db.js");
    const html: string = renderDbTablesHtml([
      { store: "default", tables: [{ name: "items", kind: "table", rows: 1234, bytes: 81920 }, { name: "v<x>", kind: "view", rows: null, bytes: 0 }] },
    ]);
    expect(html).toContain('data-db-table="items"');
    expect(html).toContain("~1,234 rows");
    expect(html).toContain("82 KB");
    expect(html).toContain("v&lt;x&gt;");
    expect(html).toContain("rows unknown");
    expect(html).toContain('id="app-db-sql"');
    const many: string = renderDbTablesHtml([{ store: "a", tables: [] }, { store: "b", tables: [] }]);
    expect(many).toContain("No tables yet.");
    expect(many).toContain(">a</div>");
  });

  it("shows rows with column types, NULLs, paging and Export CSV", async () => {
    const { renderDbTablePageHtml } = await load("views/app-db.js");
    const html: string = renderDbTablePageHtml({
      columns: [{ name: "id", type: "integer" }, { name: "note", type: "text" }],
      rows: [[1, null], [2, "<b>"]],
      total: 2,
      offset: 0,
      limit: 100,
    });
    expect(html).toContain('class="db-grid-wrap"');
    expect(html).toContain('<div class="db-col-type">integer</div>');
    expect(html).toContain('<td class="db-null">NULL</td>');
    expect(html).toContain("&lt;b&gt;");
    expect(html).toContain("Rows 1–2 of 2");
    expect(html).toContain('id="app-db-export"');
    expect(html).toContain('id="app-db-prev" class="secondary" disabled');
    expect(html).toContain('id="app-db-next" class="secondary" disabled');
  });

  it("shows a result's command, row count and truncated note, and the confirm prompt", async () => {
    const { renderQueryResultHtml, renderNeedsGrantHtml } = await load("views/app-db.js");
    const r: string = renderQueryResultHtml({ command: "SELECT", columns: [{ name: "n", type: "int4" }], rows: [[1]], rowCount: 1000, truncated: true });
    expect(r).toContain("SELECT · 1,000 rows");
    expect(r).toContain("data-db-truncated");
    const w: string = renderQueryResultHtml({ command: "UPDATE", columns: [], rows: [], rowCount: 1, truncated: false });
    expect(w).toContain("UPDATE · 1 row");
    expect(w).not.toContain("data-db-truncated");
    const ask: string = renderNeedsGrantHtml("That confirmation was already used. Confirm again to run it.");
    expect(ask).toContain("This changes data. Confirm to run it.");
    expect(ask).toContain('id="app-db-confirm"');
    expect(ask).toContain("already used");
    // A device that isn't an admin device can't sign the write: no button, the reason instead.
    const locked: string = renderNeedsGrantHtml("", { refusal: "Only an admin device can change this app's data." });
    expect(locked).not.toContain('id="app-db-confirm"');
    expect(locked).toContain("Only an admin device can change this app's data.");
  });

  it("the app's page shows Database for an owner with stores; hidden for a companion, a restricted device, an older box or no stores", async () => {
    const { renderDatabaseEntry, databaseEntryVisible } = await load("views/service-detail.js");
    const stores = [{ store: "default", tables: [{ name: "items", kind: "table", rows: 1, bytes: 1 }] }];
    const html: string = renderDatabaseEntry({ stores });
    expect(html).toContain("Database");
    expect(html).toContain("1 table");
    expect(html).toContain('id="sd-db-open"');
    expect(renderDatabaseEntry({ stores: null })).toBe("");
    expect(renderDatabaseEntry({ stores: [] })).toBe("");
    expect(renderDatabaseEntry({ error: "Your server couldn't reach this app's database." })).toContain('id="sd-db-open"');
    expect(databaseEntryVisible({ companion: false, deviceCapability: null })).toBe(true);
    expect(databaseEntryVisible({ companion: true, deviceCapability: null })).toBe(false);
    expect(databaseEntryVisible({ companion: false, deviceCapability: { scopes: ["browse"] } })).toBe(false);
  });

  it("the pages wire it and the shell precaches it", async () => {
    const detail = await asset("/webapp/views/service-detail.js");
    expect(detail).toContain('<div id="sd-database"></div>');
    expect(detail).toContain("void loadDatabaseEntry(s);");
    expect(detail).toContain("if (!databaseEntryVisible()) return;");
    const view = await asset("/webapp/views/app-db.js");
    expect(view).toContain('registerView("view-app-db")');
    expect(view).toContain("serverDomain: podServerDomain()");
    expect(view).toContain("executeSql({");
    const html = await asset("/webapp/index.html");
    expect(html).toContain('<section id="view-app-db" class="hidden">');
    const app = await asset("/webapp/app.js");
    expect(app).toContain("initAppDbView()");
    const sw = await asset("/webapp/service-worker.js");
    for (const p of ['"/lib/appDb.js"', '"/views/app-db.js"']) expect(sw).toContain(p);
    expect(sw).toContain('SHELL_VERSION = "v332"');
  });
});
