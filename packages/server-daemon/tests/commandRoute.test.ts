/**
 * The box command route (Q01 P29): one gate on the holder's head, executors per op, `POST /api/commands`, `.com`'s
 * lane, and the server order as a `server.order` command (pq-suites.md §29.5).
 */
import { randomBytes } from "node:crypto";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { commandOpId, signCommand, stateHash, type CommandUnsigned } from "@flagship/protocol";
import { BoxAuthStateHolder } from "../src/authState/holder.js";
import { BoxCommandRouter, CommandEffectError, serverIdForDomain } from "../src/commandRoute.js";
import { buildServerOrderHolder } from "../src/serverOrderHolder.js";
import { Chain, FakeSource, newServer, type Cred } from "./authState/fixture.js";

const T0 = Date.UTC(2026, 11, 1);
const HOUR = 3_600_000;
let dir: string;
let now: number;

beforeEach(async () => {
  dir = await mkdtemp(join(tmpdir(), "cmd-route-"));
  now = T0 + 24 * HOUR;
});
afterEach(async () => {
  await rm(dir, { recursive: true, force: true });
});

function command(c: Chain, by: Cred, op: string, payload: Record<string, unknown>, serverId: string = c.server.entry.serverId) {
  const unsigned: CommandUnsigned = {
    v: 1,
    op,
    accountId: c.accountId,
    serverId,
    signer: by.id,
    authVersion: c.head.body.version,
    stateHash: stateHash(c.head.body),
    payload: { ...payload, opId: commandOpId(now) },
    nonce: randomBytes(16).toString("hex"),
    issuedAt: now,
    expiresAt: now + 60_000,
  };
  return signCommand(unsigned, by.secret.subarray(0, 32), by.secret.subarray(32));
}

async function setup(c: Chain) {
  const src = new FakeSource(c, () => now);
  src.hopsServed = [...c.entries];
  const holder = new BoxAuthStateHolder({ dataDir: dir, pin: { accountId: c.accountId, genesisHash: c.genesisHash }, source: src, now: () => now, receiptKeys: () => c.authority.keys(now) });
  await holder.load();
  await holder.sync();
  await holder.offerReceipt(c.receipt(now));
  const fqdn = c.server.entry.domain;
  const router = new BoxCommandRouter({ dataDir: dir, serverFqdn: fqdn, hooks: () => holder.commandGateHooks(), serverId: () => serverIdForDomain(holder.head(), fqdn, c.server.entry), now: () => now, log: () => {} });
  return { holder, router, src };
}

const req = (body: unknown) => ({ method: "POST", path: "/api/commands", headers: {}, body: Buffer.from(JSON.stringify(body)) });

describe("the box command route", () => {
  it("runs a registered op once, refuses one with no executor before reserving it, and records an executor's refusal", async () => {
    const c = new Chain(T0);
    c.change({ credentials: [c.entry(c.admin, ["admin", "order:lifecycle", "unlock:*"])] });
    const { router } = await setup(c);
    let ran = 0;
    let after = 0;
    router.register("server.power", async () => {
      ran++;
      return { outcome: { scheduled: true }, afterRecorded: () => after++ };
    });
    const cmd = command(c, c.admin, "server.power", { action: "restart" });
    const r1 = await router.handle(req({ command: cmd }));
    expect(r1?.status).toBe(200);
    expect(JSON.parse(String(r1!.body))).toMatchObject({ ok: true, state: "done", outcome: { scheduled: true } });
    // The same operation again (a re-signed retry with the same opId): answered, never run twice.
    const again = await router.submit({ ...cmd });
    expect(again).toMatchObject({ ok: true, alreadyDone: true });
    expect(ran).toBe(1);
    expect(after).toBe(1);
    expect(await router.submit(command(c, c.admin, "server.backup-now", {}))).toMatchObject({ ok: false, code: "unsupported-version", got: "op=server.backup-now" });
    router.register("server.backup-now", async () => {
      throw new CommandEffectError("backup-busy", "a backup is already running");
    });
    expect(await router.submit(command(c, c.admin, "server.backup-now", {}))).toMatchObject({ ok: false, code: "backup-busy" });
  });

  it("refuses a command for another server and a signer without the permission", async () => {
    const c = new Chain(T0);
    c.change({ credentials: [c.entry(c.admin, ["admin", "order:lifecycle", "unlock:*"]), c.entry(c.member, ["order:apps", "unlock:*"])].sort((a, b) => (a.id < b.id ? -1 : 1)) });
    const { router } = await setup(c);
    router.register("server.power", async () => ({ outcome: null }));
    expect(await router.submit(command(c, c.member, "server.power", { action: "restart" }))).toMatchObject({ ok: false, code: "permission-denied" });
    expect(await router.submit(command(c, c.admin, "server.power", { action: "restart" }, "ab".repeat(32)))).toMatchObject({ ok: false, code: "wrong-server" });
  });

  it("reads `.com`'s lane and settles each command once; a stale answer is tried again later", async () => {
    const c = new Chain(T0);
    c.change({ credentials: [c.entry(c.admin, ["admin", "order:lifecycle", "unlock:*"])] });
    const { router, holder } = await setup(c);
    let ran = 0;
    router.register("server.update", async () => {
      ran++;
      return { outcome: { applied: true } };
    });
    const cmd = command(c, c.admin, "server.update", { release: "a".repeat(40), from: "b".repeat(40), endorsementDigest: "cd".repeat(32) });
    let asked = 0;
    const fetchImpl = (async (url: string) => {
      asked++;
      expect(url).toBe(`https://com.test/api/box-commands/${c.accountId}/${c.server.entry.serverId}`);
      return new Response(JSON.stringify({ commands: [{ command: cmd }] }), { status: 200 });
    }) as unknown as typeof fetch;
    expect(await router.pollLane({ controlOrigin: "https://com.test", accountId: c.accountId, fetchImpl })).toBe(1);
    expect(await router.pollLane({ controlOrigin: "https://com.test", accountId: c.accountId, fetchImpl })).toBe(0);
    expect(ran).toBe(1);
    expect(asked).toBe(2);
    expect(holder.head()).not.toBeNull();
  });
});

describe("a migration's new box", () => {
  it("judges the old server's server.migrate as the named target, without running or reserving it", async () => {
    const cabin = newServer("cabin");
    const c = new Chain(T0, undefined, [cabin]);
    c.change({ credentials: [c.entry(c.admin, ["admin", "order:lifecycle", "unlock:*"]), c.entry(c.member, ["order:apps", "unlock:*"])].sort((a, b) => (a.id < b.id ? -1 : 1)) });
    const { holder } = await setup(c);
    const asCabin = new BoxCommandRouter({ dataDir: dir, serverFqdn: cabin.entry.domain, hooks: () => holder.commandGateHooks(), serverId: () => serverIdForDomain(holder.head(), cabin.entry.domain, cabin.entry), now: () => now, log: () => {} });
    const home = c.server.entry.serverId;
    const ok = command(c, c.admin, "server.migrate", { target: cabin.entry.serverId }, home);
    expect(await asCabin.verifyMigrateAsTarget(ok)).toEqual({ ok: true, sourceServerId: home });
    // Judged, not run: the same command can be witnessed again, and a member phone's is refused.
    expect((await asCabin.verifyMigrateAsTarget(ok)).ok).toBe(true);
    expect(await asCabin.verifyMigrateAsTarget(command(c, c.member, "server.migrate", { target: cabin.entry.serverId }, home))).toEqual({ ok: false, code: "permission-denied" });
    // A command that names another server as its target is not this box's to act on.
    expect(await asCabin.verifyMigrateAsTarget(command(c, c.admin, "server.migrate", { target: home }, cabin.entry.serverId))).toEqual({ ok: false, code: "wrong-server" });
    expect(await asCabin.verifyMigrateAsTarget(command(c, c.admin, "server.power", { action: "restart" }, home))).toEqual({ ok: false, code: "wrong-server" });
  });
});

describe("the server order as a command", () => {
  it("adopts a newer verified order, ranks by STK through the head, and keeps the floor across a lost file", async () => {
    const second = newServer("cabin");
    const c = new Chain(T0, undefined, [second]);
    c.change({ credentials: [c.entry(c.admin, ["admin", "order:lifecycle", "unlock:*"])] });
    const { router, holder } = await setup(c);
    const path = join(dir, "server-order.json");
    const order = buildServerOrderHolder({ path, stkOf: (sid) => holder.head()?.body.servers.find((s) => s.serverId === sid)?.stkEd ?? null, now: () => now });
    router.register("server.order", async (cmd) => ({ outcome: { adopted: await order.adoptVerified(cmd, "test") } }));
    const cmd = command(c, c.admin, "server.order", { order: [second.entry.serverId, c.server.entry.serverId] }, "*");
    expect(await router.submit(cmd)).toMatchObject({ ok: true, outcome: { adopted: true } });
    expect(order.rankOf(second.entry.stkEd)).toBe(0);
    expect(order.rankOf(c.server.entry.stkEd)).toBe(1);
    // A foreign server in the payload is refused by the gate (§29.3 step 6).
    expect(await router.submit(command(c, c.admin, "server.order", { order: ["ef".repeat(32)] }, "*"))).toMatchObject({ ok: false, code: "permission-denied" });
    // Reloaded from disk; an unreadable file raises the floor so an older order cannot come back.
    const reloaded = buildServerOrderHolder({ path, stkOf: () => null, now: () => now });
    await reloaded.load();
    expect(reloaded.issuedAt()).toBe(cmd.issuedAt);
    await writeFile(path, "{not json");
    const lost = buildServerOrderHolder({ path, stkOf: () => null, now: () => now + 1 });
    await lost.load();
    expect(lost.current()).toBeNull();
    expect(await lost.adoptVerified(cmd, "replay")).toBe(false);
    expect(JSON.parse(await readFile(path, "utf8")).floor).toBe(now + 1);
  });
});
