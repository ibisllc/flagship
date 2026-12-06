/**
 * The owner's Database section: an app's LIVE data, over the owner's paired
 * session only (docs/app-apis.md §6). Never reachable through MCP or by any
 * build tool: the AI's tools only ever see the staging copy's sample data
 * (buildmodes/staging.ts).
 *
 *   GET  /api/screens/services/:id/db                                → { stores:[{store, tables:[{name, kind, rows, bytes}]}] }
 *   GET  /api/screens/services/:id/db/:store/tables/:table?offset&limit → { columns:[{name, type}], rows, total }
 *   GET  /api/screens/services/:id/db/:store/tables/:table/export.csv  → text/csv
 *   POST /api/screens/services/:id/db/:store/query  { sql }           → { command, columns, rows, rowCount, truncated }  (READ ONLY)
 *   POST …/query  { sql, command, receipt? }  → the same, read-write (`app.db-write`)
 *
 * Everything runs as the app's own Postgres role (from its stored
 * credentials, never the admin), with a 15 s statement timeout and at most
 * 1000 rows returned. A write is the owner's `app.db-write` command (Q01 P30b, pq-suites §29.5): the box command gate
 * has verified the credential, its `order:apps` permission, a head receipt and the window and runs it once; the
 * statement rides beside it (the signed payload carries its SHA-256) and the executor runs it and hands the rows
 * back to the one request that sent it (never stored). Companion sessions get 403 (screensHttp denies them before
 * this handler runs).
 */
import { appDbSqlSha256, type Command } from "@flagship/protocol";
import { CommandEffectError, commandStatus, type CommandBeside, type CommandExecution } from "../commandRoute.js";
import type { HttpRequest, HttpResponse } from "../runtime.js";
import type { AppDataCredentials } from "./provisioner.js";
import { AppSqlError, ExportTooLargeError, NoSuchTableError, type SqlResult, type AppSqlRunner } from "./appSql.js";

export const OWNER_DB_TIMEOUT_MS = 15_000;
export const OWNER_DB_MAX_ROWS = 1000;
export const OWNER_DB_DEFAULT_LIMIT = 100;
export const OWNER_DB_MAX_SQL_BYTES = 256 * 1024;
export const OWNER_DB_EXPORT_MAX_BYTES = 64 * 1024 * 1024;

const J = { "content-type": "application/json" } as const;
const DB_RE = /^\/api\/screens\/services\/([^/]+)\/db$/;
const TABLE_RE = /^\/api\/screens\/services\/([^/]+)\/db\/([^/]+)\/tables\/([^/]+)$/;
const EXPORT_RE = /^\/api\/screens\/services\/([^/]+)\/db\/([^/]+)\/tables\/([^/]+)\/export\.csv$/;
const QUERY_RE = /^\/api\/screens\/services\/([^/]+)\/db\/([^/]+)\/query$/;

export function isAppDbPath(path: string): boolean {
  return DB_RE.test(path) || TABLE_RE.test(path) || EXPORT_RE.test(path) || QUERY_RE.test(path);
}

/** The rows a write statement returned: the reply of that one run, held until its request takes it, never stored. */
export class DbWriteHandOver {
  private readonly held = new Map<string, SqlResult>();
  put(opId: string, r: SqlResult): void {
    this.held.set(opId, r);
    if (this.held.size > 32) this.held.delete(this.held.keys().next().value!);
  }
  take(opId: string): SqlResult | undefined {
    const r = this.held.get(opId);
    this.held.delete(opId);
    return r;
  }
}

export interface DbWriteOptions {
  /** An installed service's data credentials; null when it isn't installed. */
  app: (serviceId: string) => { data: AppDataCredentials | null } | null;
  sql: AppSqlRunner;
  handOver: DbWriteHandOver;
  /** True when the command's signer is a share credential (shares never write an app's data). */
  signerIsShare?: (signer: string) => boolean;
  log?: (m: string) => void;
}

/** `app.db-write`: the statement rides as the command's attachment (hex of UTF-8); its digest is signed. */
export function appDbWriteExecutor(o: DbWriteOptions) {
  return async (cmd: Command, beside: CommandBeside): Promise<CommandExecution> => {
    const p = cmd.payload as { ref: string; store: string; statementDigest: string; opId: string };
    if (o.signerIsShare?.(cmd.signer)) throw new CommandEffectError("share-cannot-write-data", "another account cannot change this app's data");
    const a = beside.attachment;
    if (typeof a !== "string" || a.length % 2 !== 0 || !/^[0-9a-f]*$/.test(a)) throw new CommandEffectError("attachment-missing", "the statement is missing");
    const sql = Buffer.from(a, "hex").toString("utf8");
    if (Buffer.byteLength(sql, "utf8") > OWNER_DB_MAX_SQL_BYTES || sql.trim().length === 0) throw new CommandEffectError("bad-statement", "the statement is empty or too long");
    if (appDbSqlSha256(sql) !== p.statementDigest) throw new CommandEffectError("attachment-mismatch", "the statement is not the one that was signed");
    const app = o.app(p.ref);
    if (!app) throw new CommandEffectError("no-such-app", "no such service");
    const stores = app.data?.postgres ?? {};
    const cred = Object.prototype.hasOwnProperty.call(stores, p.store) ? stores[p.store] : undefined;
    if (!cred) throw new CommandEffectError("no-such-store", "no such store");
    try {
      const r = await o.sql.query({ pgUrl: cred.url, sql, readOnly: false, multiStatement: true, maxRows: OWNER_DB_MAX_ROWS, timeoutMs: OWNER_DB_TIMEOUT_MS });
      (o.log ?? (() => {}))(`[db] ${p.ref}/${p.store}: signed statement ran (${r.command || "ok"})`);
      o.handOver.put(p.opId, r);
      return { outcome: { command: r.command ?? null } };
    } catch (e) {
      if (e instanceof AppSqlError) throw new CommandEffectError("sql-failed", e.message);
      throw new CommandEffectError("sql-failed", (e as Error).message ?? "database error");
    }
  };
}

export interface OwnerDbHttpOptions {
  /** An installed service's data credentials; null when it isn't installed. */
  app: (serviceId: string) => { data: AppDataCredentials | null } | null;
  sql: AppSqlRunner;
  handOver: DbWriteHandOver;
  /** Runs the command through the box command gate (`BoxCommandRouter.submit`). */
  submit: (command: unknown, beside: CommandBeside) => Promise<{ ok: true; state?: string } | { ok: false; code: string; detail?: string }>;
}

function decode(s: string): string | null {
  try {
    return decodeURIComponent(s);
  } catch {
    return null;
  }
}

function intParam(q: URLSearchParams, name: string, dflt: number): number | null {
  const v = q.get(name);
  if (v === null || v === "") return dflt;
  if (!/^\d{1,9}$/.test(v)) return null;
  return Number(v);
}

function csvFilename(table: string): string {
  const safe = table.replace(/[^A-Za-z0-9._-]+/g, "_").slice(0, 80) || "table";
  return `${safe}.csv`;
}

export function buildOwnerDbHttp(opts: OwnerDbHttpOptions) {
  const json = (status: number, body: unknown): HttpResponse => ({ status, headers: J, body: JSON.stringify(body) });
  const err = (status: number, error: string, extra: Record<string, unknown> = {}): HttpResponse =>
    json(status, { error, ...extra });

  function sqlFailure(e: unknown): HttpResponse {
    if (e instanceof NoSuchTableError) return err(404, e.message);
    if (e instanceof ExportTooLargeError) return err(413, e.message);
    if (e instanceof AppSqlError) {
      if (e.sqlState === "08006") return err(503, e.message);
      return err(400, e.message, {
        sqlState: e.sqlState,
        ...(e.position != null ? { position: e.position } : {}),
        ...(e.readOnlyViolation ? { needsGrant: true } : {}),
      });
    }
    return err(500, (e as Error).message ?? "database error");
  }

  async function postQuery(serviceId: string, store: string, pgUrl: string, req: HttpRequest): Promise<HttpResponse> {
    if (req.body.length > OWNER_DB_MAX_SQL_BYTES + 4096) return err(413, "the statement is too long");
    let body: { sql?: unknown; command?: unknown; receipt?: unknown };
    try {
      body = JSON.parse(req.body.toString("utf8")) as typeof body;
    } catch {
      return err(400, "invalid json");
    }
    if (typeof body?.sql !== "string" || body.sql.trim().length === 0) return err(400, "sql required");
    const sql = body.sql;
    if (Buffer.byteLength(sql, "utf8") > OWNER_DB_MAX_SQL_BYTES) return err(413, "the statement is too long");
    if (body.command !== undefined) {
      const c = body.command as { op?: unknown; payload?: { ref?: unknown; store?: unknown; opId?: unknown; statementDigest?: unknown } } | null;
      if (!c || c.op !== "app.db-write" || c.payload?.ref !== serviceId || typeof c.payload.opId !== "string") return err(400, "send an app.db-write command for this app");
      if (c.payload.store !== store) return err(400, "the order is for a different store");
      if (c.payload.statementDigest !== appDbSqlSha256(sql)) return err(403, "the statement is not the one that was signed");
      const r = await opts.submit(body.command, { ...(body.receipt !== undefined ? { receipt: body.receipt } : {}), attachment: Buffer.from(sql, "utf8").toString("hex") });
      if (!r.ok) return json(commandStatus(r), r);
      if ("state" in r && r.state !== "done") return json(commandStatus(r as never), r);
      const out = opts.handOver.take(c.payload.opId);
      if (!out) return json(409, { ok: false, code: "already-ran", error: "This statement already ran. Sign a new order." });
      return json(200, out);
    }
    try {
      const r = await opts.sql.query({ pgUrl, sql, readOnly: true, multiStatement: false, maxRows: OWNER_DB_MAX_ROWS, timeoutMs: OWNER_DB_TIMEOUT_MS });
      return json(200, r);
    } catch (e) {
      return sqlFailure(e);
    }
  }

  return async function handle(path: string, method: string, req: HttpRequest): Promise<HttpResponse | null> {
    const m = DB_RE.exec(path) ?? EXPORT_RE.exec(path) ?? TABLE_RE.exec(path) ?? QUERY_RE.exec(path);
    if (!m) return null;
    const serviceId = decode(m[1]!);
    if (serviceId === null) return err(400, "bad service id");
    const app = opts.app(serviceId);
    if (!app) return err(404, "no such service");
    const stores = app.data?.postgres ?? {};

    if (DB_RE.test(path)) {
      if (method !== "GET") return err(405, "method not allowed");
      const out: Array<{ store: string; tables: Array<{ name: string; kind: string; rows: number | null; bytes: number }> }> = [];
      for (const [store, cred] of Object.entries(stores)) {
        try {
          const tables = await opts.sql.listTables({ pgUrl: cred.url, timeoutMs: OWNER_DB_TIMEOUT_MS, columns: false });
          out.push({ store, tables: tables.map((t) => ({ name: t.name, kind: t.kind, rows: t.rows, bytes: t.bytes })) });
        } catch (e) {
          return sqlFailure(e);
        }
      }
      return json(200, { stores: out });
    }

    const store = decode(m[2]!);
    if (store === null) return err(400, "bad store");
    const cred = Object.prototype.hasOwnProperty.call(stores, store) ? stores[store] : undefined;
    if (!cred) return err(404, "no such store");

    if (QUERY_RE.test(path)) {
      if (method !== "POST") return err(405, "method not allowed");
      return postQuery(serviceId, store, cred.url, req);
    }

    const table = decode(m[3]!);
    if (table === null || table.length === 0 || table.length > 200) return err(400, "bad table");
    if (method !== "GET") return err(405, "method not allowed");

    if (EXPORT_RE.test(path)) {
      try {
        const csv = await opts.sql.exportCsv({
          pgUrl: cred.url,
          table,
          timeoutMs: OWNER_DB_TIMEOUT_MS,
          maxBytes: OWNER_DB_EXPORT_MAX_BYTES,
        });
        return {
          status: 200,
          headers: {
            "content-type": "text/csv; charset=utf-8",
            "content-disposition": `attachment; filename="${csvFilename(table)}"`,
            "cache-control": "no-store",
          },
          body: csv,
        };
      } catch (e) {
        return sqlFailure(e);
      }
    }

    const q = new URLSearchParams(req.path.includes("?") ? req.path.slice(req.path.indexOf("?") + 1) : "");
    const offset = intParam(q, "offset", 0);
    const limit = intParam(q, "limit", OWNER_DB_DEFAULT_LIMIT);
    if (offset === null || limit === null) return err(400, "offset and limit must be whole numbers");
    try {
      const r = await opts.sql.tableRows({
        pgUrl: cred.url,
        table,
        offset,
        limit: Math.min(limit, OWNER_DB_MAX_ROWS),
        timeoutMs: OWNER_DB_TIMEOUT_MS,
      });
      return json(200, r);
    } catch (e) {
      return sqlFailure(e);
    }
  };
}
