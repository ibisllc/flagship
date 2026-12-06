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
import { ADMIN, fakeCommand, modeCommand, rankCommand, removeCommand } from "./helpers/accessCommands.js";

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
