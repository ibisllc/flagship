import {afterEach, describe, expect, it} from "vitest";
import {mkdtempSync, mkdirSync, readFileSync, rmSync} from "node:fs";
import {join} from "node:path";
import {tmpdir} from "node:os";
import type {AccessExecutionReceipt} from "@flagship/protocol";
import type {AccessOrderEntry} from "../src/accessJournal.js";
import {readRecordedOrders, recordedOrdersJson, replicationOrderForMutation, retainRecordedOrder} from "../src/accessOrderRecovery.js";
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
