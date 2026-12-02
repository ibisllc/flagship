/**
 * The sync's Postgres operations on real instances laid out as a server lays them out (named data and socket volumes,
 * an apps network, the standby's listener on that network's gateway). Needs Docker: FLAGSHIP_PG_REPLICATION_IT=1
 * (and FLAGSHIP_DOCKER="sudo docker" where the user is not in the docker group).
 */
import { execFile, spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { createServer, type Server, type Socket } from "node:http";
import { promisify } from "node:util";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { DEDICATED_ADMIN_USER, DEDICATED_PG_IMAGE, dedicatedContainer, dedicatedSocketVolume, dedicatedVolume } from "../../src/dataLayer/dedicated.js";
import { createPgSyncOps, type PairInfo } from "../../src/appSync/postgresOps.js";
import { acceptStreamUpgrade, openStreamListener } from "../../src/appSync/tunnel.js";
import { APP_SYNC_STREAM_PATH } from "../../src/appSync/wire.js";
import type { CommandRunner } from "../../src/serviceRunner.js";

const RUN = process.env["FLAGSHIP_PG_REPLICATION_IT"] === "1";
const DOCKER = (process.env["FLAGSHIP_DOCKER"] ?? "docker").split(" ");
const exec = promisify(execFile);
const docker = (args: string[]) => exec(DOCKER[0]!, [...DOCKER.slice(1), ...args], { maxBuffer: 16 * 1024 * 1024 });

/** The runner the ops get: `docker` mapped onto FLAGSHIP_DOCKER, env passed through sudo with --preserve-env. */
const cmd: CommandRunner = {
  run: async (c, args, o) => void (await cmd.capture!(c, args, o)),
  capture: (c, args, o) =>
    new Promise((resolve, reject) => {
      const base = c === "docker" ? DOCKER : [c];
      const pre = base[0] === "sudo" ? ["sudo", `--preserve-env=${Object.keys(o?.env ?? {}).join(",") || "PATH"}`, ...base.slice(1)] : base;
      const child = spawn(pre[0]!, [...pre.slice(1), ...args], { env: { ...process.env, ...(o?.env ?? {}) } });
      let stdout = "";
      let stderr = "";
      child.stdout.on("data", (b) => (stdout += b));
      child.stderr.on("data", (b) => (stderr += b));
      child.on("close", (code) => (code === 0 ? resolve({ stdout, stderr }) : reject(new Error(`${args.slice(0, 2).join(" ")}: ${stderr.trim()}`))));
      if (o?.input !== undefined) child.stdin.end(o.input);
      else child.stdin.end();
    }),
};

const id = randomBytes(3).toString("hex");
const NET = `fsit-net-${id}`;
const KP = randomBytes(12).toString("hex");
const KS = randomBytes(12).toString("hex");
const ADMIN_P = randomBytes(18).toString("base64url");
const ADMIN_S = randomBytes(18).toString("base64url");
const APP_PW = randomBytes(18).toString("base64url");
const APP_PW_S = randomBytes(18).toString("base64url");
const GRANT = { role: "flagship_repl_cabin", slot: "flagship_slot_cabin", password: randomBytes(18).toString("base64url") };
let tunnelServer: Server;
let listener: { port: number; close(): Promise<void> };
let gateway = "";
const ops = createPgSyncOps({ cmd, network: NET });

function runInstance(key: string, adminPw: string): Promise<unknown> {
  return docker(["run", "-d", "--name", dedicatedContainer(key), "--network", NET, "-p", "127.0.0.1::5432",
    "-e", `POSTGRES_USER=${DEDICATED_ADMIN_USER}`, "-e", `POSTGRES_PASSWORD=${adminPw}`, "-e", "POSTGRES_DB=postgres",
    "-e", "POSTGRES_INITDB_ARGS=--auth-local=scram-sha-256 --auth-host=scram-sha-256",
    "--mount", `type=volume,src=${dedicatedVolume(key)},dst=/var/lib/postgresql`,
    "--mount", `type=volume,src=${dedicatedSocketVolume(key)},dst=/var/run/postgresql`, DEDICATED_PG_IMAGE, "postgres"]);
}
const q = async (key: string, pw: string, sql: string, db = "postgres", user = DEDICATED_ADMIN_USER) =>
  (await docker(["exec", "-e", `PGPASSWORD=${pw}`, dedicatedContainer(key), "psql", "-h", "/var/run/postgresql", "-U", user, "-d", db, "-tAc", sql])).stdout.trim();
async function ready(key: string): Promise<void> {
  for (let i = 0; i < 90; i++) {
    try {
      await docker(["exec", dedicatedContainer(key), "pg_isready", "-h", "/var/run/postgresql", "-q"]);
      return;
    } catch {
      await new Promise((r) => setTimeout(r, 1000));
    }
  }
  throw new Error("not ready");
}

describe.skipIf(!RUN)("app sync: Postgres operations on server-shaped instances (real Postgres)", () => {
  beforeAll(async () => {
    await docker(["network", "create", NET]);
    gateway = (await docker(["network", "inspect", NET, "-f", "{{(index .IPAM.Config 0).Gateway}}"])).stdout.trim();
    await runInstance(KP, ADMIN_P);
    await runInstance(KS, ADMIN_S);
    await ready(KP);
    await ready(KS);
    await q(KP, ADMIN_P, `CREATE ROLE app_role_home LOGIN PASSWORD '${APP_PW}'`);
    await q(KP, ADMIN_P, "CREATE DATABASE app_db_home OWNER app_role_home");
    await q(KP, APP_PW, "CREATE TABLE notes(id serial primary key, body text); INSERT INTO notes(body) VALUES ('first')", "app_db_home", "app_role_home");
    await ops.preparePrimary(KP, ADMIN_P, [GRANT], 256);
    const primaryPort = Number((await docker(["port", dedicatedContainer(KP), "5432/tcp"])).stdout.trim().split(":").pop());
    tunnelServer = createServer();
    tunnelServer.on("upgrade", (req, socket: Socket, head: Buffer) => {
      acceptStreamUpgrade(
        { socket: socket as never, method: req.method ?? "GET", path: req.url ?? "", headers: req.headers as Record<string, string>, headBuffer: head },
        { verify: async () => ({ ok: true, host: "127.0.0.1", port: primaryPort }) },
      );
    });
    await new Promise<void>((r) => tunnelServer.listen(0, "127.0.0.1", () => r()));
    const tport = (tunnelServer.address() as { port: number }).port;
    listener = await openStreamListener({
      url: `ws://127.0.0.1:${tport}${APP_SYNC_STREAM_PATH}`,
      host: gateway,
      hello: () => ({ hello: { from: "cabin.a.flagship.services", to: "home.a.flagship.services", serviceId: "a--notes", channel: "stream", orderIssuedAt: 1, term: 0, issuedAt: Date.now() }, signature: "x" }),
    });
  }, 300_000);

  afterAll(async () => {
    await listener?.close();
    await new Promise<void>((r) => (tunnelServer ? tunnelServer.close(() => r()) : r()));
    await docker(["rm", "-f", dedicatedContainer(KP), dedicatedContainer(KS)]).catch(() => {});
    await docker(["volume", "rm", dedicatedVolume(KP), dedicatedVolume(KS), dedicatedSocketVolume(KP), dedicatedSocketVolume(KS)]).catch(() => {});
    await docker(["network", "rm", NET]).catch(() => {});
  }, 120_000);

  const pair = (): PairInfo => ({ ...GRANT, adminPassword: ADMIN_P, stores: { main: { db: "app_db_home", role: "app_role_home" } } });

  it("prepares the primary idempotently: role, slot, a managed pg_hba block", async () => {
    await ops.preparePrimary(KP, ADMIN_P, [GRANT], 256);
    expect(await q(KP, ADMIN_P, "select count(*) from pg_replication_slots where slot_name = 'flagship_slot_cabin'")).toBe("1");
    const hba = (await docker(["exec", dedicatedContainer(KP), "sh", "-c", 'grep -c flagship_repl_cabin "$PGDATA/pg_hba.conf"'])).stdout.trim();
    expect(hba).toBe("1");
    expect(await q(KP, ADMIN_P, "show max_slot_wal_keep_size")).toBe("256MB");
  }, 60_000);

  it("clones the standby through the tunnel; it restarts as a streaming, read-only copy", async () => {
    await ops.cloneFrom(KS, pair(), gateway, listener.port);
    await ready(KS);
    // The copy carries the primary's admin password.
    expect(await q(KS, ADMIN_P, "select pg_is_in_recovery()")).toBe("t");
    await q(KP, APP_PW, "INSERT INTO notes(body) SELECT 'n'||g FROM generate_series(1,500) g; ALTER TABLE notes ADD COLUMN done bool", "app_db_home", "app_role_home");
    let n = "";
    for (let i = 0; i < 40 && n !== "501"; i++) {
      n = await q(KS, ADMIN_P, "select count(*) from notes", "app_db_home").catch(() => "");
      if (n !== "501") await new Promise((r) => setTimeout(r, 500));
    }
    expect(n).toBe("501");
    // It survives a restart of its container (primary_conninfo points at the gateway listener).
    await docker(["restart", dedicatedContainer(KS)]);
    await ready(KS);
    await q(KP, APP_PW, "INSERT INTO notes(body) VALUES ('after restart')", "app_db_home", "app_role_home");
    for (let i = 0; i < 40 && n !== "502"; i++) {
      n = await q(KS, ADMIN_P, "select count(*) from notes", "app_db_home").catch(() => "");
      if (n !== "502") await new Promise((r) => setTimeout(r, 500));
    }
    expect(n).toBe("502");
  }, 300_000);

  it("drops a standby the order no longer names", async () => {
    const other = { role: "flagship_repl_vps", slot: "flagship_slot_vps", password: randomBytes(18).toString("base64url") };
    await ops.preparePrimary(KP, ADMIN_P, [GRANT, other], 256);
    expect(await q(KP, ADMIN_P, "select count(*) from pg_replication_slots where slot_name = 'flagship_slot_vps'")).toBe("1");
    await ops.preparePrimary(KP, ADMIN_P, [GRANT], 256);
    expect(await q(KP, ADMIN_P, "select count(*) from pg_replication_slots where slot_name = 'flagship_slot_vps'")).toBe("0");
    expect(await q(KP, ADMIN_P, "select count(*) from pg_roles where rolname = 'flagship_repl_vps'")).toBe("0");
  }, 60_000);

  it("promotes after the primary stops and takes this server's own names and passwords", async () => {
    await docker(["stop", dedicatedContainer(KP)]);
    await ops.promote(KS, pair(), { stores: { main: { db: "app_db_cabin", role: "app_role_cabin", password: APP_PW_S } }, adminPassword: ADMIN_S });
    expect(await q(KS, ADMIN_S, "select pg_is_in_recovery()")).toBe("f");
    await q(KS, APP_PW_S, "INSERT INTO notes(body) VALUES ('on cabin')", "app_db_cabin", "app_role_cabin");
    expect(await q(KS, APP_PW_S, "select count(*) from notes", "app_db_cabin", "app_role_cabin")).toBe("503");
    expect(await q(KS, ADMIN_S, "select tableowner from pg_tables where tablename = 'notes'", "app_db_cabin")).toBe("app_role_cabin");
  }, 120_000);

  it("demotes: the data moves aside, the instance stops", async () => {
    await ops.demote(KS, 2);
    const ls = (await docker(["run", "--rm", "--mount", `type=volume,src=${dedicatedVolume(KS)},dst=/v`, "--entrypoint", "ls", DEDICATED_PG_IMAGE, "/v/18"])).stdout;
    expect(ls).toContain("pre-demote-2");
    expect(ls).not.toMatch(/^docker$/m);
  }, 120_000);
});
