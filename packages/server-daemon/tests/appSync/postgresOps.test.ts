import { describe, expect, it } from "vitest";
import { dockerExec } from "../../../privd/src/policy.js";
import { createPgSyncOps, adoptLocalNamesSql, dropStandbysSql, hbaLine, parsePairInfo, primarySettingsSql, standbyGrantSql } from "../../src/appSync/postgresOps.js";

const pw = "A".repeat(24);
describe("app sync SQL builders", () => {
  it("allows primary setup through the broker's Docker policy", async () => {
    const commands: string[][] = [];
    const ops = createPgSyncOps({
      network: "flagship-apps",
      cmd: {
        run: async (_program, args) => {
          dockerExec({ argv: args });
          commands.push(args);
        },
      },
    });
    await ops.preparePrimary("a".repeat(24), pw, [{ role: "flagship_repl_0123456789abcdef", slot: "flagship_slot_0123456789abcdef", password: pw }], 128);
    expect(commands.some((args) => args.includes("--set=ON_ERROR_STOP=1"))).toBe(true);
    const shell = commands.find((args) => args.includes("flagship-sync-hba"))!;
    expect(() => dockerExec({ argv: [...shell, "host replication postgres all scram-sha-256"] })).toThrow();
    expect(() => dockerExec({ argv: shell.map((arg) => arg === "-c" ? "-cx" : arg) })).toThrow();
    expect(() => dockerExec({ argv: shell.map((arg) => arg.replace("sed -i", "sed -i; id")) })).toThrow();
  });

  it("allows only the fixed clone and demotion helpers through the broker", async () => {
    const commands: string[][] = [];
    const ops = createPgSyncOps({
      network: "flagship-apps",
      cmd: { run: async (_program, args) => { dockerExec({ argv: args }); commands.push(args); } },
    });
    const pair = {
      role: "flagship_repl_0123456789abcdef",
      slot: "flagship_slot_0123456789abcdef",
      password: pw,
      adminPassword: pw,
      stores: { main: { db: "db_x", role: "role_x" } },
    };
    await ops.cloneFrom("a".repeat(24), pair, "127.0.0.1", 40000);
    await ops.demote("a".repeat(24), 7);
    const clone = commands.find((args) => args.includes("flagship-sync-clone"))!;
    const demote = commands.find((args) => args.includes("flagship-sync-demote"))!;
    expect(clone).toBeDefined();
    expect(demote).toBeDefined();
    expect(() => dockerExec({ argv: clone.map((arg) => arg.replace("type=volume", "type=bind")) })).toThrow();
    expect(() => dockerExec({ argv: clone.map((arg) => arg === "127.0.0.1" ? "127.0.0.1;id" : arg) })).toThrow();
    expect(() => dockerExec({ argv: clone.map((arg) => arg === "flagship_slot_0123456789abcdef" ? "flagship_slot_ffffffffffffffff" : arg) })).toThrow();
    expect(() => dockerExec({ argv: demote.map((arg) => arg === "7" ? "7;id" : arg) })).toThrow();
  });

  it("builds a standby's grant", () => {
    const sql = standbyGrantSql({ role: "flagship_repl_ab", slot: "flagship_slot_ab", password: pw }).join("\n");
    expect(sql).toContain(`ALTER ROLE "flagship_repl_ab" WITH REPLICATION LOGIN PASSWORD '${pw}'`);
    expect(sql).toContain("pg_create_physical_replication_slot('flagship_slot_ab')");
  });
  it("refuses names and passwords outside the generated shapes", () => {
    expect(() => standbyGrantSql({ role: "x'; drop", slot: "s", password: pw })).toThrow();
    expect(() => standbyGrantSql({ role: "flagship_repl_a", slot: "s'", password: pw })).toThrow();
    expect(() => standbyGrantSql({ role: "flagship_repl_a", slot: "s", password: "short" })).toThrow();
    expect(() => standbyGrantSql({ role: "flagship_repl_a", slot: "s", password: "a'".repeat(10) })).toThrow();
    expect(() => hbaLine("a b")).toThrow();
    expect(() => dropStandbysSql(["ok", "Bad"], [])).toThrow();
    expect(() => adoptLocalNamesSql({ from: { main: { db: "a", role: "r" } }, to: { main: { db: "b\"", role: "r", password: pw } }, adminPassword: pw })).toThrow();
    expect(() => adoptLocalNamesSql({ from: {}, to: { main: { db: "b", role: "r", password: pw } }, adminPassword: pw })).toThrow(/no store/);
    expect(() => primarySettingsSql(10)).toThrow();
  });
  it("only renames what differs, and always resets the passwords and the standby settings", () => {
    const sql = adoptLocalNamesSql({ from: { main: { db: "d", role: "r1" } }, to: { main: { db: "d", role: "r2", password: pw } }, adminPassword: pw });
    expect(sql.some((s) => s.includes("ALTER DATABASE"))).toBe(false);
    expect(sql).toContain('ALTER ROLE "r1" RENAME TO "r2"');
    expect(sql).toContain("ALTER SYSTEM RESET primary_conninfo");
  });
  it("keeps no roles or slots when the order names no standby", () => {
    expect(dropStandbysSql([], []).join("\n")).toContain("NOT IN ('')");
  });
  it("parses a pairing only in the generated shapes", () => {
    const ok = { role: "flagship_repl_a", slot: "flagship_slot_a", password: pw, adminPassword: pw, stores: { main: { db: "db_x", role: "role_x" } } };
    expect(parsePairInfo(ok)).toEqual(ok);
    expect(parsePairInfo({ ...ok, stores: { main: { db: "x;y", role: "r" } } })).toBeNull();
    expect(parsePairInfo({ ...ok, stores: { "../x": { db: "d", role: "r" } } })).toBeNull();
    expect(parsePairInfo({ ...ok, adminPassword: 5 })).toBeNull();
  });
});
