// `.com`'s command lane to the boxes (Q01 P29, pq-suites.md §29.5 window D): a deposit is checked on `.com`'s head
// (signer, permission, target, window; never the receipt rule or the replay store, which are the box's), kept until it
// expires, served to the target server and, for an account-target op, to every server; a `server.order` also becomes
// the account's order.
import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { commandOpId, signCommand, type Command } from "@flagship/protocol";
import { InMemoryBoxCommandStorage, InMemoryServerOrderStorage } from "@flagship/storage";
import { handleGetBoxCommands, handlePostBoxCommand, newestServerOrderCommand, type BoxCommandLaneDeps } from "../src/boxCommandLane.js";
import { readServerOrder, recordServerOrderCommand } from "../src/serverOrder.js";
import type { ComAccountCommandState } from "../src/commandGate.js";

const V = JSON.parse(readFileSync(resolve(__dirname, "../../protocol/test-vectors/command-v1/vectors.json"), "utf8"));
const head = V.fixtures.head;
const records = Object.fromEntries(Object.values(V.fixtures.credentials).map((c: any) => [c.recordHash, c.record]));
const ACCOUNT: string = V.fixtures.accountId;
const [S1, S2] = head.body.servers.map((s: { serverId: string }) => s.serverId) as [string, string];
const unhex = (h: string) => new Uint8Array(Buffer.from(h, "hex"));

function cmd(who: string, op: string, serverId: string, payload: Record<string, unknown>, at = V.now): Command {
  const c = V.fixtures.credentials[who];
  return signCommand(
    { v: 1, op, accountId: ACCOUNT, serverId, signer: c.id, authVersion: head.body.version, stateHash: head.stateHash, payload: { ...payload, opId: commandOpId(at) }, nonce: Math.random().toString(16).slice(2).padEnd(32, "0").slice(0, 32), issuedAt: at, expiresAt: at + 60_000 },
    unhex(c.edSeed),
    unhex(c.mldsaXi),
  );
}

function deps(over: Partial<BoxCommandLaneDeps> = {}): BoxCommandLaneDeps & { commands: InMemoryBoxCommandStorage } {
  const state: ComAccountCommandState = { head, records, freshness: () => "stale" };
  return { commands: new InMemoryBoxCommandStorage(), accountState: async (a) => (a === ACCOUNT ? state : null), now: () => V.now, ...over } as BoxCommandLaneDeps & { commands: InMemoryBoxCommandStorage };
}

const update = { release: "a".repeat(40), from: "b".repeat(40), endorsementDigest: "cd".repeat(32) };

describe(".com's box command lane", () => {
  it("keeps a signed box order for its server, serves it there only, and never runs the receipt rule", async () => {
    const d = deps();
    const c = cmd("admin-phone", "server.update", S1, update);
    expect(await handlePostBoxCommand(d, ACCOUNT, { command: c })).toMatchObject({ status: 200 });
    expect((await handleGetBoxCommands(d, ACCOUNT, S1)).body).toEqual({ commands: [{ command: c }] });
    expect((await handleGetBoxCommands(d, ACCOUNT, S2)).body).toEqual({ commands: [] });
    // A repeat is one row.
    await handlePostBoxCommand(d, ACCOUNT, { command: c });
    expect(d.commands.rows.size).toBe(1);
  });

  it("refuses a signer without the permission, a foreign server, a .com op and a bad attachment", async () => {
    const d = deps();
    expect(await handlePostBoxCommand(d, ACCOUNT, { command: cmd("member-phone", "server.update", S1, update) })).toMatchObject({ status: 403, body: { code: "permission-denied" } });
    expect(await handlePostBoxCommand(d, ACCOUNT, { command: cmd("admin-phone", "server.update", "ef".repeat(32), update) })).toMatchObject({ status: 403, body: { code: "wrong-server" } });
    expect(await handlePostBoxCommand(d, ACCOUNT, { command: cmd("admin-phone", "com.lock-clear", "*", { reason: "x" }) })).toMatchObject({ status: 400, body: { code: "wrong-server" } });
    expect(await handlePostBoxCommand(d, ACCOUNT, { command: cmd("admin-phone", "server.update", S1, update), attachment: "zz" })).toMatchObject({ status: 400, body: { code: "bad-encoding" } });
    expect(await handlePostBoxCommand(d, "00".repeat(16), { command: cmd("admin-phone", "server.update", S1, update) })).toMatchObject({ status: 404 });
    expect(d.commands.rows.size).toBe(0);
  });

  it("serves an account-wide order to every server and keeps the newest server order as the account's", async () => {
    const orders = new InMemoryServerOrderStorage();
    const d = deps({ onServerOrder: async (_a, c) => recordServerOrderCommand(orders, "alice", c) });
    const first = cmd("admin-phone", "server.order", "*", { order: [S2, S1] }, V.now - 10);
    const second = cmd("admin-phone", "server.order", "*", { order: [S1, S2] });
    await handlePostBoxCommand(d, ACCOUNT, { command: second });
    await handlePostBoxCommand(d, ACCOUNT, { command: first });
    expect((await handleGetBoxCommands(d, ACCOUNT, S2)).body).toEqual({ commands: [{ command: first }, { command: second }] });
    expect((await newestServerOrderCommand(d.commands, ACCOUNT, V.now))?.nonce).toBe(second.nonce);
    expect((await readServerOrder(orders, "alice"))?.command.nonce).toBe(second.nonce);
    // A foreign server in the order is refused on .com's head (§29.3 step 6).
    expect(await handlePostBoxCommand(d, ACCOUNT, { command: cmd("admin-phone", "server.order", "*", { order: ["ef".repeat(32)] }) })).toMatchObject({ status: 403, body: { code: "permission-denied" } });
  });

  it("drops a command once it expired", async () => {
    let now = V.now;
    const d = deps({ now: () => now });
    await handlePostBoxCommand(d, ACCOUNT, { command: cmd("admin-phone", "server.update", S1, update) });
    now += 61_000;
    expect((await handleGetBoxCommands(d, ACCOUNT, S1)).body).toEqual({ commands: [] });
  });
});
