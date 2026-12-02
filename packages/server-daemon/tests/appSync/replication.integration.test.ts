/**
 * Live sync against real Postgres (docs/app-sync-and-failover.md §4): a primary and a standby of the box's pinned image,
 * every replication byte (the base backup and the WAL stream) through the app-sync tunnel. Needs Docker:
 * FLAGSHIP_PG_REPLICATION_IT=1 (and FLAGSHIP_DOCKER="sudo docker" where the user is not in the docker group).
 */
import { execFile } from "node:child_process";
import { createServer, type Server, type Socket } from "node:http";
import { promisify } from "node:util";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { DEDICATED_PG_IMAGE } from "../../src/dataLayer/dedicated.js";
import { acceptStreamUpgrade, openStreamListener } from "../../src/appSync/tunnel.js";
import { APP_SYNC_STREAM_PATH } from "../../src/appSync/wire.js";

const RUN = process.env["FLAGSHIP_PG_REPLICATION_IT"] === "1";
const DOCKER = (process.env["FLAGSHIP_DOCKER"] ?? "docker").split(" ");
const exec = promisify(execFile);
const docker = (args: string[]) => exec(DOCKER[0]!, [...DOCKER.slice(1), ...args], { maxBuffer: 16 * 1024 * 1024 });
const id = Math.random().toString(16).slice(2, 8);
const P = `fsit-p-${id}`;
const S = `fsit-s-${id}`;
const VOL = `fsit-s-${id}`;
const ADMIN = "flagship_admin";
const ADMIN_PW = "admin-pw";
const REPL = "flagship_repl_test";
const REPL_PW = "repl-pw";
const SLOT = "flagship_slot_test";
let primaryPort = 0;
let tunnelServer: Server;
let listener: { port: number; close(): Promise<void> };

const sql = async (c: string, q: string, db = "postgres", port = 5432) =>
  (await docker(["exec", "-e", `PGPASSWORD=${ADMIN_PW}`, c, "psql", "-h", "127.0.0.1", "-p", String(port), "-U", ADMIN, "-d", db, "-tAc", q])).stdout.trim();

async function waitReady(c: string, port = 5432): Promise<void> {
  for (let i = 0; i < 60; i++) {
    try {
      await docker(["exec", c, "pg_isready", "-h", "127.0.0.1", "-p", String(port), "-U", ADMIN, "-q"]);
      return;
    } catch {
      await new Promise((r) => setTimeout(r, 1000));
    }
  }
  throw new Error(`${c} not ready`);
}

describe.skipIf(!RUN)("app sync: streaming replication through the tunnel (real Postgres)", () => {
  beforeAll(async () => {
    await docker(["run", "-d", "--name", P, "-p", "127.0.0.1::5432", "-e", `POSTGRES_USER=${ADMIN}`, "-e", `POSTGRES_PASSWORD=${ADMIN_PW}`, "-e", "POSTGRES_DB=postgres",
      "-e", "POSTGRES_INITDB_ARGS=--auth-local=scram-sha-256 --auth-host=scram-sha-256", DEDICATED_PG_IMAGE, "postgres", "-c", "max_slot_wal_keep_size=128MB"]);
    await waitReady(P);
    primaryPort = Number((await docker(["port", P, "5432/tcp"])).stdout.trim().split(":").pop());
    await sql(P, `CREATE ROLE ${REPL} REPLICATION LOGIN PASSWORD '${REPL_PW}'`);
    await docker(["exec", P, "sh", "-c", `echo 'host replication ${REPL} all scram-sha-256' >> "$PGDATA/pg_hba.conf"`]);
    await sql(P, "SELECT pg_reload_conf()");
    await sql(P, `SELECT pg_create_physical_replication_slot('${SLOT}')`);
    await sql(P, "CREATE DATABASE app_db");
    await sql(P, "CREATE TABLE notes(id serial primary key, body text); INSERT INTO notes(body) VALUES ('first')", "app_db");

    // The primary's side of the tunnel: an HTTP server whose upgrades go to acceptStreamUpgrade.
    tunnelServer = createServer();
    tunnelServer.on("upgrade", (req, socket: Socket, head: Buffer) => {
      acceptStreamUpgrade(
        { socket: socket as never, method: req.method ?? "GET", path: req.url ?? "", headers: req.headers as Record<string, string>, headBuffer: head },
        { verify: async (h, sig) => (h.from === "cabin.alice.flagship.services" && sig === "ok" ? { ok: true, host: "127.0.0.1", port: primaryPort } : { ok: false, status: 403, reason: "no" }) },
      );
    });
    await new Promise<void>((r) => tunnelServer.listen(0, "127.0.0.1", () => r()));
    const tport = (tunnelServer.address() as { port: number }).port;
    listener = await openStreamListener({
      url: `ws://127.0.0.1:${tport}${APP_SYNC_STREAM_PATH}`,
      host: "127.0.0.1",
      hello: () => ({
        hello: { from: "cabin.alice.flagship.services", to: "home.alice.flagship.services", serviceId: "alice--notes", channel: "stream", orderIssuedAt: 1, term: 0, issuedAt: Date.now() },
        signature: "ok",
      }),
    });

    // The standby: a base backup through the tunnel into its own volume, then Postgres on that data (host network, so it
    // reaches the loopback listener).
    await docker(["volume", "create", VOL]);
    await docker(["run", "--rm", "--network", "host", "-v", `${VOL}:/var/lib/postgresql`, "--entrypoint", "sh", DEDICATED_PG_IMAGE, "-c",
      `mkdir -p /var/lib/postgresql/18/docker && chown -R postgres /var/lib/postgresql && su postgres -c "PGPASSWORD=${REPL_PW} pg_basebackup -h 127.0.0.1 -p ${listener.port} -U ${REPL} -D /var/lib/postgresql/18/docker -R -X stream -S ${SLOT}"`]);
    await docker(["run", "-d", "--name", S, "--network", "host", "-v", `${VOL}:/var/lib/postgresql`, DEDICATED_PG_IMAGE, "postgres", "-c", "port=55432"]);
    await waitReady(S, 55432);
  }, 240_000);

  afterAll(async () => {
    await listener?.close();
    await new Promise<void>((r) => (tunnelServer ? tunnelServer.close(() => r()) : r()));
    await docker(["rm", "-f", P, S]).catch(() => {});
    await docker(["volume", "rm", VOL]).catch(() => {});
  }, 60_000);

  const standby = (q: string) => sql(S, q, "app_db", 55432);

  it("the standby is a read-only copy streaming through the tunnel", async () => {
    expect(await sql(S, "select pg_is_in_recovery()", "postgres", 55432)).toBe("t");
    expect(await standby("select body from notes")).toBe("first");
    expect(await sql(P, "select count(*) from pg_stat_replication where state = 'streaming'")).toBe("1");
    await expect(standby("insert into notes(body) values ('nope')")).rejects.toThrow(/read-only/);
  }, 60_000);

  it("replays schema changes, extensions, bulk loads, renames, drops and truncates", async () => {
    await sql(P, [
      "ALTER TABLE notes ADD COLUMN tags text[]",
      "CREATE INDEX ON notes(body)",
      "CREATE EXTENSION IF NOT EXISTS vector",
      "CREATE TABLE emb(id int, v vector(3))",
      "INSERT INTO emb VALUES (1,'[1,2,3]')",
      "INSERT INTO notes(body) SELECT 'bulk '||g FROM generate_series(1,20000) g",
      "ALTER TABLE notes RENAME TO posts",
      "CREATE TABLE junk(x int)",
      "DROP TABLE junk",
      "TRUNCATE emb",
      "INSERT INTO emb VALUES (2,'[4,5,6]')",
    ].join("; "), "app_db");
    let same = false;
    for (let i = 0; i < 30 && !same; i++) {
      same = (await sql(P, "select replay_lsn = sent_lsn from pg_stat_replication")) === "t";
      if (!same) await new Promise((r) => setTimeout(r, 500));
    }
    expect(same).toBe(true);
    expect(await standby("select count(*) from posts")).toBe("20001");
    expect(await standby("select v from emb")).toBe("[4,5,6]");
    expect(await standby("select to_regclass('junk') is null")).toBe("t");
    expect(await standby("select count(*) from information_schema.columns where table_name = 'posts' and column_name = 'tags'")).toBe("1");
  }, 90_000);

  it("takes over: the primary stops, the standby promotes and takes writes", async () => {
    await docker(["stop", P]);
    expect(await sql(S, "select pg_promote(true, 30)", "postgres", 55432)).toBe("t");
    await standby("insert into posts(body) values ('after takeover')");
    expect(await standby("select count(*) from posts")).toBe("20002");
  }, 90_000);
});
