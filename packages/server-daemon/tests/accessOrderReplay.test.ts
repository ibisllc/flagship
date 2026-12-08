import {mkdtempSync, rmSync} from "node:fs";
import {join} from "node:path";
import {tmpdir} from "node:os";
import {afterEach, describe, expect, it} from "vitest";
import type {AccessExecutionReceipt} from "@flagship/protocol";
import {AccessJournal, entryHash, type AccessOrderEntry} from "../src/accessJournal.js";
import {ServiceAccessStore} from "../src/serviceAccess.js";
import {buildAccessSync} from "../src/accessSync.js";
import {modeCommand, removeCommand} from "./helpers/accessCommands.js";

const receipt = {v: 1, executedAt: 1, headReceipt: {}, receiptKey: {}, signature: "opaque-fixture"} as unknown as AccessExecutionReceipt;
const cleanups: Array<() => void> = [];
afterEach(() => cleanups.splice(0).forEach(fn => fn()));
function entry(at = 1): AccessOrderEntry {return {kind: "mode", command: modeCommand("app", at % 2 ? "members" : "open", at), receipt};}
async function setup() {
  const dir = mkdtempSync(join(tmpdir(), "access-order-replay-")); cleanups.push(() => rmSync(dir, {recursive: true, force: true}));
  const state = join(dir, "state.json"), journalPath = join(dir, "journal.json");
  let store = new ServiceAccessStore(state), journal = new AccessJournal(journalPath), installed = true, valid = true;
  await store.load(); await journal.load();
  const make = () => {
    const sync = buildAccessSync({selfFqdn: "home.synthetic.flagship.services", store, journal, installed: () => installed, apps: () => installed ? ["app"] : [],
      key: null, peers: () => null, apply: async () => {throw new Error("recovery must not re-execute");},
      verifyRecordedOrder: (ref, e) => valid && ref === "app" && e.receipt?.signature === "opaque-fixture"});
    cleanups.push(() => sync.stop()); return sync;
  };
  return {get store() {return store;}, get journal() {return journal;}, make,
    setInstalled: (value: boolean) => {installed = value;}, setValid: (value: boolean) => {valid = value;},
    reopen: async () => {store = new ServiceAccessStore(state); journal = new AccessJournal(journalPath); await store.load(); await journal.load();},
    accept: async (e = entry()) => {await store.applyModeOrder("app", e.command.payload.mode === "members" ? "restricted" : "open", e.command.issuedAt, e); return e;},
  };
}

describe("verified recovery between local effect and access journal", () => {
  it("reoffers the original committed proof after restart without re-executing an expired or stale command", async () => {
    const x = await setup(), e = await x.accept();
    expect(x.journal.entries("app")).toEqual([]);
    await x.reopen(); const sync = x.make();
    expect(await sync.recoverRecordedOrders()).toEqual({offered: 1, held: 0});
    expect(x.journal.entries("app")).toEqual([e]); expect(x.store.recordedAccessOrders()).toEqual([]);
    await x.reopen(); expect(x.journal.entries("app")).toEqual([e]); expect(x.store.mode("app")).toBe("restricted");
  });
  it("keeps a marker when the journal write fails, then retries the identical proof", async () => {
    const x = await setup(), e = await x.accept(), sync = x.make(), add = x.journal.add.bind(x.journal);
    x.journal.add = async () => {throw new Error("disk failed");};
    expect(await sync.recoverRecordedOrders()).toEqual({offered: 0, held: 1});
    expect(x.store.recordedAccessOrders().map(x => x.entry)).toEqual([e]);
    x.journal.add = add; expect(await sync.recoverRecordedOrders()).toEqual({offered: 1, held: 0});
  });
  it("never mistakes a capacity refusal for a durable acknowledgement", async () => {
    const x = await setup(), e = await x.accept(), sync = x.make(), add = x.journal.add.bind(x.journal);
    x.journal.add = async () => false;
    expect(await sync.recoverRecordedOrders()).toEqual({offered: 0, held: 1});
    expect(x.store.recordedAccessOrders().map(x => x.entry)).toEqual([e]);
    x.journal.add = add; expect(await sync.recoverRecordedOrders()).toEqual({offered: 1, held: 0});
  });
  it("prunes after a previously durable exact or newer entry, including an interrupted cleanup", async () => {
    const x = await setup(), e = await x.accept(); await x.journal.add("app", e); await x.reopen();
    expect(await x.make().recoverRecordedOrders()).toEqual({offered: 1, held: 0}); expect(x.store.recordedAccessOrders()).toEqual([]);
    const newer = entry(4), older = await x.accept(entry(3)); await x.journal.add("app", newer);
    expect(x.journal.containsOrSupersedes("app", older)).toBe(true);
    expect(await x.make().recoverRecordedOrders()).toEqual({offered: 1, held: 0});
    expect(x.journal.entries("app")).toEqual([newer]);
  });
  it("holds unverified receipts and uninstalled apps without publishing or pruning", async () => {
    const x = await setup(), e = await x.accept(), sync = x.make(); x.setValid(false);
    expect(await sync.recoverRecordedOrders()).toEqual({offered: 0, held: 1}); expect(x.journal.entries("app")).toEqual([]);
    x.setValid(true); x.setInstalled(false);
    expect(await sync.recoverRecordedOrders()).toEqual({offered: 0, held: 1}); expect(x.store.recordedAccessOrders().map(x => x.entry)).toEqual([e]);
  });
  it("bounds recovery batches and eventually reaches valid entries behind held ones", async () => {
    const x = await setup();
    for (let i = 0; i < 40; i++) {
      const aid = i.toString(16).padStart(64, "0");
      const e: AccessOrderEntry = {kind: "remove", command: removeCommand("app", aid, i + 1), receipt: {...receipt, signature: i < 32 ? "invalid" : "opaque-fixture"}};
      await x.store.applyRemoveOrder("app", aid, i + 1, e);
    }
    const sync = x.make();
    expect(await sync.recoverRecordedOrders()).toEqual({offered: 0, held: 32});
    expect(await sync.recoverRecordedOrders()).toEqual({offered: 8, held: 24});
    expect(x.journal.entries("app")).toHaveLength(8);
    expect(x.store.recordedAccessOrders()).toHaveLength(32);
  });
  it("serializes simultaneous recovery requests and retries interrupted cleanup", async () => {
    const x = await setup(), e = await x.accept(), sync = x.make();
    const add = x.journal.add.bind(x.journal); let release!: () => void, calls = 0;
    x.journal.add = async (ref, value) => {calls++; await new Promise<void>(resolve => {release = resolve;}); return add(ref, value);};
    const first = sync.recoverRecordedOrders(), second = sync.recoverRecordedOrders();
    expect(first).toBe(second); release();
    expect(await first).toEqual({offered: 1, held: 0}); expect(calls).toBe(1);
    const next = await x.accept(entry(2)); x.journal.add = add;
    const cleanup = x.store.acknowledgeRecordedOrder.bind(x.store);
    x.store.acknowledgeRecordedOrder = async () => {throw new Error("cleanup interrupted");};
    expect(await sync.recoverRecordedOrders()).toEqual({offered: 0, held: 1});
    expect(x.journal.containsOrSupersedes("app", next)).toBe(true);
    expect(x.store.recordedAccessOrders()).toHaveLength(1);
    x.store.acknowledgeRecordedOrder = cleanup;
    expect(await sync.recoverRecordedOrders()).toEqual({offered: 1, held: 0});
    expect(x.store.recordedAccessOrders()).toEqual([]); expect(e.command.issuedAt).toBe(1);
  });
  it("keeps journal identity tied to committed bytes when callers mutate their objects", async () => {
    const x = await setup(), e = entry(), original = structuredClone(e);
    await x.journal.add("app", e); e.command.payload.mode = "open";
    const returned = x.journal.entries("app"); (returned[0] as AccessOrderEntry).command.payload.mode = "open";
    expect(x.journal.containsOrSupersedes("app", original)).toBe(true);
    expect(entryHash(x.journal.entries("app")[0]!)).toBe(entryHash(original));
  });
});
