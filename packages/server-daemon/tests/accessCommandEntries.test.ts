/**
 * The access journal's command entries (Q01 P30): an admin's `members.rank`, `members.access-mode` and `members.remove`
 * command the lead server ran and handed over. The journal shapes, keys and orders them (newest command wins per
 * target); the applier on another box accepts one only when its own check of the account history verifies the command
 * (`verifyCommand`, the holder's `verifyRelayedBoxCommand`) and the command names this app.
 */
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { AccessJournal, entryKey, parseEntry, type AccessEntry } from "../src/accessJournal.js";
import { buildRankEntryApplier } from "../src/memberRoles.js";
import { buildServiceAccessHttp, ServiceAccessStore } from "../src/serviceAccess.js";
import { ADMIN, fakeCommand, modeCommand, rankCommand, removeCommand, withdrawCommand } from "./helpers/accessCommands.js";

const APP = "alice--club";
const FRIEND = "f1".repeat(32);
const NOW = 1_800_000_000_000;

const rankEntry = (target: string, rank: string, at: number): AccessEntry => ({ kind: "rank", command: rankCommand(APP, target, rank, at) });
const modeEntry = (mode: "open" | "members", at: number): AccessEntry => ({ kind: "mode", command: modeCommand(APP, mode, at) });
const removeEntry = (target: string, at: number): AccessEntry => ({ kind: "remove", command: removeCommand(APP, target, at) });

describe("command entries in the journal", () => {
  it("parse only for the matching op and a well-formed command; a legacy signed order is refused", () => {
    expect(parseEntry(rankEntry("aid:x", "member", 1))).not.toBeNull();
    expect(parseEntry(modeEntry("members", 1))).not.toBeNull();
    expect(parseEntry(removeEntry(FRIEND, 1))).not.toBeNull();
    expect(parseEntry({ kind: "rank", command: modeCommand(APP, "open", 1) })).toBeNull();
    expect(parseEntry({ kind: "remove", command: fakeCommand("members.remove", { ref: APP }, 1) })).toBeNull();
    expect(parseEntry({ kind: "mode", command: { ...modeCommand(APP, "open", 1), sig: undefined } })).toBeNull();
    expect(parseEntry({ kind: "mode", order: { serviceRef: APP, mode: "open", issuedAt: 1 }, signature: "a".repeat(128) })).toBeNull();
  });

  it("key on the target and keep the newest command per key", async () => {
    expect(entryKey(rankEntry("aid:x", "member", 1))).toBe("rank:aid:x");
    expect(entryKey(modeEntry("open", 1))).toBe("mode");
    expect(entryKey(removeEntry(FRIEND, 1))).toBe(`remove:${FRIEND}`);
    const j = new AccessJournal(join(mkdtempSync(join(tmpdir(), "cmd-journal-")), "j.json"));
    expect(await j.add(APP, modeEntry("members", 10))).toBe(true);
    expect(await j.add(APP, modeEntry("open", 5))).toBe(false);
    expect(await j.add(APP, modeEntry("open", 20))).toBe(true);
    expect([...j.keys(APP)]).toEqual(["mode"]);
  });
});

describe("another box applies a relayed command only when its own history check verifies it", () => {
  async function box(trusted: (c: unknown) => boolean) {
    const store = new ServiceAccessStore(join(mkdtempSync(join(tmpdir(), "cmd-entries-")), "s.json"), { ownerAidHex: "0a".repeat(32) });
    await store.load();
    await store.addAllowed(APP, FRIEND);
    const verify = (c: unknown) => (trusted(c) ? (c as never) : null);
    const access = buildServiceAccessHttp({
      serverId: "home2.alice.flagship.services",
      ownerIrkPub: new Uint8Array(32),
      store,
      serviceInstalled: (r) => r === APP,
      controlPlaneBaseUrl: "https://flagshipserver.com",
      verifyCommand: verify,
      now: () => NOW,
    });
    const rank = buildRankEntryApplier({ store, app: (id) => (id === APP ? { manifest: {} as never } : null), verify });
    return { store, access, rank };
  }
  const admin = (c: unknown) => (c as { signer?: string }).signer === ADMIN;

  it("a verified mode command applies; a stale one does not; an unverified one is refused", async () => {
    const t = await box(admin);
    expect(await t.access.applyEntry(APP, modeEntry("members", NOW))).toBe("applied");
    expect(t.store.mode(APP)).toBe("restricted");
    expect(await t.access.applyEntry(APP, modeEntry("open", NOW - 1))).toBe("stale");
    const forged: AccessEntry = { kind: "mode", command: fakeCommand("members.access-mode", { ref: APP, mode: "open" }, NOW + 5, { signer: "9".repeat(64) }) };
    expect(await t.access.applyEntry(APP, forged)).toBe("refused");
    expect(t.store.mode(APP)).toBe("restricted");
  });

  it("a command for another app, or for the wrong op, is refused", async () => {
    const t = await box(admin);
    expect(await t.access.applyEntry(APP, { kind: "mode", command: modeCommand("alice--other", "members", NOW) })).toBe("refused");
    expect(await t.access.applyEntry(APP, { kind: "remove", command: removeCommand("alice--other", FRIEND, NOW) })).toBe("refused");
    expect(t.store.isAllowed(APP, FRIEND)).toBe(true);
  });

  it("a verified remove command removes the person here too", async () => {
    const t = await box(admin);
    expect(await t.access.applyEntry(APP, removeEntry(FRIEND, NOW))).toBe("applied");
    expect(t.store.isAllowed(APP, FRIEND)).toBe(false);
  });

  it("a verified withdraw removes who joined through the invite and keeps a tombstone", async () => {
    const t = await box(admin);
    const invite = "c3".repeat(32);
    await t.store.addAllowed(APP, "f2".repeat(32), invite);
    await t.store.noteWithdrawn(APP, invite, NOW - 1, "a".repeat(128)); // only reported, never checked
    const entry: AccessEntry = { kind: "withdraw-order", command: withdrawCommand(APP, invite, NOW) };
    expect(parseEntry(entry)).not.toBeNull();
    expect(entryKey(entry)).toBe(`withdraw:${invite}`);
    expect(await t.access.applyEntry(APP, entry)).toBe("applied");
    expect(t.store.isAllowed(APP, "f2".repeat(32))).toBe(false);
    expect(t.store.withdrawn(APP, invite)).toEqual({ issuedAt: NOW, signature: "cmd" });
    const forged: AccessEntry = { kind: "withdraw-order", command: fakeCommand("members.invite-withdraw", { ref: APP, inviteId: invite }, NOW + 1, { signer: "9".repeat(64) }) };
    expect(await t.access.applyEntry(APP, forged)).toBe("refused");
  });

  it("the box that runs a withdraw prunes, hands it on and tells the relay", async () => {
    const store = new ServiceAccessStore(join(mkdtempSync(join(tmpdir(), "cmd-withdraw-")), "s.json"), { ownerAidHex: "0a".repeat(32) });
    await store.load();
    const invite = "c3".repeat(32);
    await store.addAllowed(APP, FRIEND, invite);
    const handed: unknown[] = [];
    const relayed: string[] = [];
    const access = buildServiceAccessHttp({
      serverId: "home.alice.flagship.services",
      ownerIrkPub: new Uint8Array(32),
      store,
      serviceInstalled: (r) => r === APP,
      controlPlaneBaseUrl: "https://flagshipserver.com",
      onOrderEntry: async (_r, e) => void handed.push(e.kind),
      onWithdrawn: (_r, id) => void relayed.push(id),
      now: () => NOW,
    });
    const done = await access.executeWithdraw(withdrawCommand(APP, invite, NOW));
    expect(done.outcome).toEqual({ ref: APP, pruned: 1 });
    expect(store.isAllowed(APP, FRIEND)).toBe(false);
    expect(handed).toEqual(["withdraw-order"]);
    expect(relayed).toEqual([invite]);
  });

  it("a verified rank command applies through the rank applier; an unverified one does not", async () => {
    const t = await box(admin);
    expect(await t.rank(APP, rankEntry(`aid:${FRIEND}`, "master", NOW))).toBe("applied");
    expect(t.store.roleOf(APP, FRIEND, "member")).toBe("master");
    const forged: AccessEntry = { kind: "rank", command: fakeCommand("members.rank", { ref: APP, target: `aid:${FRIEND}`, rank: "member" }, NOW + 9, { signer: "9".repeat(64) }) };
    expect(await t.rank(APP, forged)).toBe("refused");
    expect(t.store.roleOf(APP, FRIEND, "member")).toBe("master");
  });

  it("without a way to check the history, nothing is applied", async () => {
    const t = await box(() => false);
    expect(await t.access.applyEntry(APP, modeEntry("members", NOW))).toBe("refused");
  });
});

// Q01 P33: a box that dies after changing its list but before journaling keeps the command's proof with the change.
describe("an access command whose journal write never happens", () => {
  it("leaves the proof on disk for mode and removal, and none when there is no keyd receipt", async () => {
    const path = join(mkdtempSync(join(tmpdir(), "cmd-crash-")), "s.json");
    const box = async (receipt: boolean) => {
      const store = new ServiceAccessStore(path, { ownerAidHex: "0a".repeat(32) });
      await store.load();
      const access = buildServiceAccessHttp({
        serverId: "home.alice.flagship.services",
        ownerIrkPub: new Uint8Array(32),
        store,
        serviceInstalled: (r) => r === APP,
        controlPlaneBaseUrl: "https://flagshipserver.com",
        ...(receipt ? { recordExecution: () => ({ v: 1, executedAt: 1, headReceipt: {}, receiptKey: {}, signature: "s" }) as never } : {}),
        onOrderEntry: async () => { throw new Error("died before the journal"); },
        now: () => NOW,
      });
      return { store, access };
    };
    const kinds = async () => {
      const again = new ServiceAccessStore(path, { ownerAidHex: "0a".repeat(32) });
      await again.load();
      return again.recordedAccessOrders().map((o) => o.entry.kind).sort();
    };

    await expect((await box(false)).access.executeMode(modeCommand(APP, "members", NOW))).rejects.toThrow("died");
    expect(await kinds()).toEqual([]);

    const b = await box(true);
    await expect(b.access.executeMode(modeCommand(APP, "open", NOW + 1))).rejects.toThrow("died");
    await expect(b.access.executeRemove(removeCommand(APP, FRIEND, NOW + 2))).rejects.toThrow("died");
    expect(await kinds()).toEqual(["mode", "remove"]);
  });
});

