import {spawn, type ChildProcess} from "node:child_process";
import {existsSync, mkdtempSync, readFileSync, rmSync} from "node:fs";
import {join} from "node:path";
import {describe, expect, it} from "vitest";
import type {AccessExecutionReceipt} from "@flagship/protocol";
import type {AccessOrderEntry} from "../src/accessJournal.js";
import {ServiceAccessStore} from "../src/serviceAccess.js";
import {AccessWrites} from "../src/accessWrites.js";
import {brokerCall} from "../src/rustStack/brokerClient.js";
import {modeCommand, rankCommand, removeCommand} from "./helpers/accessCommands.js";

const binary = process.env.FLAGSHIP_ACCESS_RUST_BIN;
const receipt = {v: 1, executedAt: 1, headReceipt: {}, receiptKey: {}, signature: "opaque-fixture"} as unknown as AccessExecutionReceipt;
const anchors = () => ({username: "synthetic", ownerIrkHex: "11".repeat(32), serverDomain: "home.synthetic.flagship.services"});
async function stop(child: ChildProcess) {
  if (!child.pid || child.exitCode !== null || child.signalCode !== null) return;
  await new Promise<void>(resolve => {child.once("exit", () => resolve()); child.kill("SIGTERM");});
}

describe.skipIf(!binary)("access recovery markers through the actual Rust socket", () => {
  it("matches TypeScript across effect, restart, uninstall and exact cleanup", async () => {
    // Opaque receipt stand-ins test storage parity only; cryptographic journal admission is a separate gate.
    const dir = mkdtempSync("/private/tmp/a05-"), socket = join(dir, "a.sock"), rustPath = join(dir, "rust.json");
    let child: ChildProcess | undefined;
    const launch = async (allowedUid = process.getuid!()) => {
      rmSync(socket, {force: true});
      child = spawn(binary!, ["serve"], {stdio: ["ignore", "pipe", "pipe"], env: {...process.env,
        FLAGSHIP_ACCESS_SOCKET: socket, FLAGSHIP_ACCESS_STATE: rustPath, FLAGSHIP_ACCESS_SESSIONS: join(dir, "sessions.json"),
        FLAGSHIP_ACCESS_JOURNAL: join(dir, "journal.json"), FLAGSHIP_ACCESS_BOOK: join(dir, "book.json"),
        FLAGSHIP_ACCESS_REVOCATIONS: join(dir, "revocations.json"), FLAGSHIP_ACCESS_SHARES: join(dir, "shares.json"),
        FLAGSHIP_ACCESS_ALLOW_UIDS: String(allowedUid),
      }});
      let spawnFailed = false; child.once("error", () => {spawnFailed = true;});
      for (let i = 0; i < 500 && !existsSync(socket); i++) {
        if (spawnFailed) throw new Error("synthetic access authority could not start");
        if (child.exitCode !== null) throw new Error("synthetic access authority exited");
        await new Promise(resolve => setTimeout(resolve, 10));
      }
      if (!existsSync(socket)) throw new Error("synthetic access authority did not bind");
    };
    try {
      await launch();
      const ts = new ServiceAccessStore(join(dir, "ts.json")); let rust = new ServiceAccessStore(rustPath);
      await ts.load(); await rust.load(); rust.setWrites(new AccessWrites("rust", anchors, {socketPath: socket}));
      const equal = () => expect(JSON.parse(rust.snapshotText())).toEqual(JSON.parse(ts.snapshotText()));
      const m: AccessOrderEntry = {kind: "mode", command: modeCommand("app", "members", 1), receipt};
      const aid = "ab".repeat(32);
      const rank: AccessOrderEntry = {kind: "rank", command: rankCommand("app", "aid:" + aid, "master", 2), receipt};
      const removal: AccessOrderEntry = {kind: "remove", command: removeCommand("app", aid, 3), receipt};
      const account: AccessOrderEntry = {kind: "rank", command: rankCommand("app", "device:" + aid, "refused", 4), receipt};
      const both = async (apply: (store: ServiceAccessStore) => Promise<unknown>) => {
        const a = await apply(ts), b = await apply(rust); expect(b).toEqual(a); equal();
      };
      await both(store => store.applyModeOrder("app", "restricted", 1, m));
      await both(store => store.addAllowed("app", aid));
      await both(store => store.setRole("app", {kind: "aid", aid}, "aid:" + aid, "master", 2, undefined, rank));
      await both(store => store.applyRemoveOrder("app", aid, 3, removal));
      await both(store => store.setAccountRank("app", "device:" + aid, "refused", 4, undefined, account));
      await both(store => store.forget("app"));
      expect(rust.recordedAccessOrders()).toHaveLength(4);
      await stop(child!); await launch();
      rust = new ServiceAccessStore(rustPath); await rust.load(); rust.setWrites(new AccessWrites("rust", anchors, {socketPath: socket})); equal();
      const next: AccessOrderEntry = {kind: "mode", command: modeCommand("app", "open", 5), receipt};
      await both(store => store.applyModeOrder("app", "open", 5, next));
      await both(store => store.acknowledgeRecordedOrder("app", m));
      expect(rust.recordedAccessOrders().some(x => x.entry.command.payload.opId === next.command.payload.opId)).toBe(true);
      const before = readFileSync(rustPath, "utf8");
      await expect(brokerCall("store-mutate", {anchors: anchors(), method: "applyModeOrder", args: {serviceRef: "app", mode: "restricted", issuedAt: 5, replication: next}}, socket)).rejects.toThrow();
      expect(readFileSync(rustPath, "utf8")).toBe(before);
      for (const entry of [next, rank, removal, account]) await both(store => store.acknowledgeRecordedOrder("app", entry));
      expect(rust.recordedAccessOrders()).toEqual([]);
      const protectedState = readFileSync(rustPath, "utf8");
      await stop(child!); await launch(process.getuid!() + 1);
      await expect(brokerCall("store-mutate", {anchors: anchors(), method: "setMode", args: {serviceRef: "app", mode: "restricted"}}, socket)).rejects.toThrow();
      expect(readFileSync(rustPath, "utf8")).toBe(protectedState);
    } finally {
      if (child) await stop(child);
      rmSync(dir, {recursive: true, force: true});
    }
  }, 30_000);
});
