// The eviction chain (docs/server-replacement-graceful-decommission.md; Q01 P29): a kept `server.decommission`
// command records the retiring instance (recordDecommissionCommand); the chain read, the §9 epoch-complete barrier
// and the advisory acks work on those rows.
import { describe, expect, it } from "vitest";
import type { Command } from "@flagship/protocol";
import { InMemoryStorage } from "@flagship/storage";
import {
  handleGetEvictionChain,
  handlePostAckNew,
  handlePostAckOld,
  handlePostEpochComplete,
  recordDecommissionCommand,
  type ServerDecommissionDeps,
} from "../src/serverDecommission.js";

const HOST = "home.alice.flagship.services";
const A = "aa".repeat(32);
const B = "bb".repeat(32);

const deps = (storage: InMemoryStorage, now?: () => number): ServerDecommissionDeps => ({
  servers: storage.servers,
  usernames: storage.usernames,
  serverEvictions: storage.serverEvictions,
  ...(now ? { now } : {}),
});
const cmd = (issuedAt: number) => ({ op: "server.decommission", issuedAt, payload: { mode: "after-migrate", opId: "00".repeat(16) } }) as unknown as Command;

describe("the eviction chain", () => {
  it("records each kept command for its instance and serves the chain ordered by issuedAt", async () => {
    const storage = new InMemoryStorage();
    await recordDecommissionCommand(storage.serverEvictions, cmd(2000), { domain: HOST, stkEd: B });
    await recordDecommissionCommand(storage.serverEvictions, cmd(1000), { domain: HOST, stkEd: A });
    const res = await handleGetEvictionChain(deps(storage), HOST);
    const ev = (res.body as { evictions: { orderJson: string; epochCompleteAt: number | null }[] }).evictions;
    expect(ev.map((e) => JSON.parse(e.orderJson).retiredStkPubHex)).toEqual([A, B]);
    expect(JSON.parse(ev[0]!.orderJson).issuedAt).toBe(1000);
    expect(ev[0]!.epochCompleteAt).toBeNull();
    expect(((await handleGetEvictionChain(deps(storage), "nope.alice.flagship.services")).body as { evictions: unknown[] }).evictions).toEqual([]);
  });

  it("epoch-complete and the acks stamp the row; unknown or malformed instances are refused", async () => {
    const storage = new InMemoryStorage();
    await recordDecommissionCommand(storage.serverEvictions, cmd(1000), { domain: HOST, stkEd: A });
    expect((await handlePostEpochComplete(deps(storage, () => 9999), HOST, { stk: A })).status).toBe(200);
    expect((await handlePostAckOld(deps(storage, () => 5555), HOST, { stk: A })).status).toBe(200);
    expect(((await handlePostAckNew(deps(storage, () => 7777), HOST)).body as { marked: number }).marked).toBe(1);
    const row = await storage.serverEvictions.getEviction(HOST, A);
    expect(row).toMatchObject({ epochCompleteAt: 9999, oldAckedAt: 5555, newAckedAt: 7777 });
    expect((await handlePostEpochComplete(deps(storage), HOST, { stk: "cc".repeat(32) })).status).toBe(404);
    expect((await handlePostAckOld(deps(storage), HOST, { stk: "xyz" })).status).toBe(400);
    expect((await handlePostEpochComplete(deps(storage), HOST, {})).status).toBe(400);
  });
});
