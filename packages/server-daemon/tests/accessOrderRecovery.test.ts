import {afterEach, describe, expect, it} from "vitest";
import {mkdtempSync, mkdirSync, readFileSync, rmSync} from "node:fs";
import {join} from "node:path";
import {tmpdir} from "node:os";
import type {AccessExecutionReceipt} from "@flagship/protocol";
import {entryKey, type AccessOrderEntry} from "../src/accessJournal.js";
import {readRecordedOrders, recordedOrdersJson, replicationOrderForMutation, retainRecordedOrder} from "../src/accessOrderRecovery.js";
import {ServiceAccessStore} from "../src/serviceAccess.js";
import {ACCESS_ORDERS_ROW} from "../src/accessOrderRecovery.js";
import {serialFileWriter} from "../src/serialFileWriter.js";
import {modeCommand, rankCommand, removeCommand} from "./helpers/accessCommands.js";

// Opaque stand-ins test retention/binding only; the journal must verify real command/receipt signatures separately.
const receipt = {v: 1, executedAt: 1, headReceipt: {}, receiptKey: {}, signature: "aa"} as unknown as AccessExecutionReceipt;
const mode = (): AccessOrderEntry => ({kind: "mode", command: modeCommand("app", "members", 1), receipt});
const directories: string[] = [];
afterEach(() => directories.splice(0).forEach(dir => rmSync(dir, {recursive: true, force: true})));
const temp = () => {const dir = mkdtempSync(join(tmpdir(), "access-order-commit-")); directories.push(dir); return dir;};

describe("access order recovery binding", () => {
  it("retains only a proof for the exact changed field, target, time and app", () => {
    const cases: Array<[string, Record<string, unknown>, AccessOrderEntry]> = [
      ["applyModeOrder", {serviceRef: "app", mode: "restricted", issuedAt: 1}, mode()],
      ["applyRemoveOrder", {serviceRef: "app", aid: "ab".repeat(32), issuedAt: 1}, {kind: "remove", command: removeCommand("app", "ab".repeat(32), 1), receipt}],
      ["setRole", {serviceRef: "app", targetKey: "aid:" + "ab".repeat(32), role: "master", issuedAt: 1}, {kind: "rank", command: rankCommand("app", "aid:" + "ab".repeat(32), "master", 1), receipt}],
      ["setAccountRank", {serviceRef: "app", targetKey: "device:" + "ab".repeat(32), rank: "refused", issuedAt: 1}, {kind: "rank", command: rankCommand("app", "device:" + "ab".repeat(32), "refused", 1), receipt}],
    ];
    for (const [method, args, replication] of cases) {
      expect(replicationOrderForMutation(method, {...args, replication})).toEqual(replication);
      for (const [key, value] of Object.entries(args)) {
        expect(() => replicationOrderForMutation(method, {...args, [key]: typeof value === "number" ? value + 1 : "other", replication})).toThrow();
      }
      expect(() => replicationOrderForMutation("setMode", {...args, replication})).toThrow("binding");
    }
  });
  it("holds malformed, oversized, receipt-less or conflicting evidence without converting it into authority", () => {
    const entry = mode(), args = {serviceRef: "app", mode: "restricted", issuedAt: 1};
    for (const replication of [{...entry, receipt: undefined}, {...entry, kind: "join"}, {...entry, receipt: {...receipt, extra: "x".repeat(256 * 1024)}}]) {
      expect(() => replicationOrderForMutation("applyModeOrder", {...args, replication})).toThrow();
    }
    expect(() => readRecordedOrders({app: [entry, entry]})).toThrow("duplicate");
    expect(() => readRecordedOrders({other: [entry]})).toThrow("malformed");
    expect(replicationOrderForMutation("setMode", args)).toBeNull();
  });
  it("keeps one latest applied proof per key and takes independent copies", () => {
    const entry = mode(), held = readRecordedOrders({app: [entry]});
    const next = {...mode(), command: modeCommand("app", "open", 2)};
    retainRecordedOrder(held, "app", next);
    next.command.payload.mode = "members";
    const wire = recordedOrdersJson(held);
    expect(wire.app).toHaveLength(1);
    expect(wire.app![0]!.command.payload.mode).toBe("open");
    expect(recordedOrdersJson(readRecordedOrders(wire))).toEqual(wire);
    expect(() => retainRecordedOrder(held, "app", entry)).toThrow("stale");
    expect(recordedOrdersJson(held)).toEqual(wire);
  });
});

describe("durable snapshot notification", () => {
  it("notifies under the file lock with the bytes actually committed, in write order", async () => {
    const path = join(temp(), "state.json"), committed: string[] = []; let version = 0;
    const write = serialFileWriter(path, () => JSON.stringify({version: ++version}), 0o600, text => {
      expect(readFileSync(path, "utf8")).toBe(text); committed.push(text);
    });
    await Promise.all(Array.from({length: 20}, () => write()));
    expect(committed.map(text => JSON.parse(text).version)).toEqual(Array.from({length: 20}, (_, i) => i + 1));
  });
  it("never reports a failed replace as committed and lets the next retry succeed", async () => {
    const path = join(temp(), "state.json"), committed: string[] = []; mkdirSync(path);
    const write = serialFileWriter(path, () => "exact-snapshot", 0o600, text => committed.push(text));
    await expect(write()).rejects.toThrow(); expect(committed).toEqual([]);
    rmSync(path, {recursive: true}); await write();
    expect(committed).toEqual(["exact-snapshot"]);
  });
});


describe("access effects and recovery markers in one durable snapshot", () => {
  it("restores the exact mode/removal/rank markers and keeps them out of member and app-copy views", async () => {
    const path = join(temp(), "state.json"), store = new ServiceAccessStore(path);
    await store.load();
    const m = mode(); await store.applyModeOrder("app", "restricted", 1, m);
    const aid = "ab".repeat(32); await store.addAllowed("app", aid);
    const rank: AccessOrderEntry = {kind: "rank", command: rankCommand("app", "aid:" + aid, "master", 2), receipt};
    await store.setRole("app", {kind: "aid", aid}, "aid:" + aid, "master", 2, undefined, rank);
    const remove: AccessOrderEntry = {kind: "remove", command: removeCommand("app", aid, 3), receipt};
    await store.applyRemoveOrder("app", aid, 3, remove);
    const account: AccessOrderEntry = {kind: "rank", command: rankCommand("app", "device:" + aid, "refused", 4), receipt};
    await store.setAccountRank("app", "device:" + aid, "refused", 4, undefined, account);
    const disk = JSON.parse(readFileSync(path, "utf8"));
    expect(disk.app.mode).toBe("restricted"); expect(disk.app.allow).not.toContain(aid);
    const expected = [m, rank, remove, account].sort((a, b) => entryKey(a) < entryKey(b) ? -1 : 1);
    expect(disk[ACCESS_ORDERS_ROW].orders.app).toEqual(expected);
    const restarted = new ServiceAccessStore(path); await restarted.load();
    expect(restarted.recordedAccessOrders().map(x => x.entry)).toEqual(expected);
    expect(restarted.exportEntry("app")).not.toHaveProperty("orders");
    expect(restarted.roles("app")).not.toHaveProperty("orders");
    await restarted.forget("app");
    const afterUninstall = new ServiceAccessStore(path); await afterUninstall.load();
    expect(afterUninstall.exportEntry("app")).toBeNull();
    expect(afterUninstall.recordedAccessOrders()).toHaveLength(4);
  });
  it("exposes no uncommitted proof after a failed write, then tracks a later actual snapshot exactly", async () => {
    const path = join(temp(), "state.json"), store = new ServiceAccessStore(path); await store.load();
    mkdirSync(path); const m = mode();
    await expect(store.applyModeOrder("app", "restricted", 1, m)).rejects.toThrow();
    expect(store.recordedAccessOrders()).toEqual([]);
    rmSync(path, {recursive: true});
    await store.setMode("other", "open");
    expect(JSON.parse(readFileSync(path, "utf8")).app.mode).toBe("restricted");
    expect(store.recordedAccessOrders()).toEqual([{serviceRef: "app", entry: m}]);
  });
  it("prunes only an exactly acknowledged proof and keeps a newer pending operation", async () => {
    const path = join(temp(), "state.json"), store = new ServiceAccessStore(path); await store.load();
    const first = mode(); await store.applyModeOrder("app", "restricted", 1, first);
    const next = {...mode(), command: modeCommand("app", "open", 2)};
    await store.applyModeOrder("app", "open", 2, next);
    expect(await store.acknowledgeRecordedOrder("app", first)).toBe(false);
    const restarted = new ServiceAccessStore(path); await restarted.load();
    expect(restarted.recordedAccessOrders()).toEqual([{serviceRef: "app", entry: next}]);
    expect(await restarted.acknowledgeRecordedOrder("app", next)).toBe(true);
    expect(restarted.recordedAccessOrders()).toEqual([]);
    expect(JSON.parse(readFileSync(path, "utf8"))).not.toHaveProperty(ACCESS_ORDERS_ROW);
    expect(restarted.mode("app")).toBe("open");
  });
  it("refuses mismatched evidence before changing the local state or its recorded operation", async () => {
    const path = join(temp(), "state.json"), store = new ServiceAccessStore(path); await store.load();
    const first = mode(); await store.applyModeOrder("app", "restricted", 1, first);
    const conflict = {...mode(), command: modeCommand("app", "open", 1)};
    expect(await store.applyModeOrder("app", "open", 1, conflict)).toBe("stale");
    const wrongApp = {...mode(), command: modeCommand("other", "open", 2)};
    await expect(store.applyModeOrder("app", "open", 2, wrongApp)).rejects.toThrow();
    expect(store.mode("app")).toBe("restricted");
    expect(store.recordedAccessOrders()).toEqual([{serviceRef: "app", entry: first}]);
  });
});
