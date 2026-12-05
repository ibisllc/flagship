import { mkdtempSync, existsSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { ed, verifyBoxReadTokenRequest, type NameChange } from "@flagship/protocol";
import { buildRenameWatcher, checkAndRecordRename, type CheckRenameOptions } from "../src/accountRenameRehome.js";
import { readRehomeMarker, rehomeAdminRootOverride } from "../src/transferRehomeConsumer.js";
import { AccountGoneGate } from "../src/accountGone.js";

// A box follows its account to a new name only on the account's own `com.account-rename` commands, verified against
// the authorization state it holds (docs/naming-recovery-and-name-change.md §5; Q01 P05R): online, and offline then
// back. The command check itself is the holder's (`verifyRelayedComCommand`, tests/authState/holder.test.ts); here a
// stand-in accepts commands signed by `irk` only.

const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const kp = (n: number) => {
  const privateKey = new Uint8Array(32).fill(n);
  return { privateKey, publicKey: ed.getPublicKey(privateKey) };
};
const irk = kp(1);
const stranger = kp(3);
const stk = kp(9);
const AID = "ad".repeat(32);
const HOST = "home.brave-otter.flagship.services";
const dirs: string[] = [];
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

const sigOf = (signer: { privateKey: Uint8Array }, from: string, to: string, at: number) => hex(ed.sign(new TextEncoder().encode(`${from}|${to}|${at}`), signer.privateKey));
function hop(oldUsername: string, newUsername: string, signer = irk, issuedAt = 1_790_000_000_000) {
  const request: NameChange = { aidPubHex: AID, oldUsername, newUsername, issuedAt };
  const ed = sigOf(signer, oldUsername, newUsername, issuedAt);
  return { request, signatureHex: ed, command: { op: "com.account-rename", issuedAt, payload: { from: oldUsername, to: newUsername }, sig: { ed, mldsa: "00" } } };
}
/** The holder's stand-in: the command's signature is `irk`'s over its own fields. */
const verifyByIrk = (c: unknown): string => {
  const x = c as { issuedAt: number; payload: { from: string; to: string }; sig: { ed: string } };
  return x.sig.ed === sigOf(irk, x.payload.from, x.payload.to, x.issuedAt) ? "ok" : "signer-unknown";
};

function opts(answer: () => Response | Promise<Response>, over: Partial<CheckRenameOptions> = {}): CheckRenameOptions & { seen: unknown[] } {
  const dir = mkdtempSync(join(tmpdir(), "rename-"));
  dirs.push(dir);
  const seen: unknown[] = [];
  return {
    seen,
    serverDomain: HOST,
    dataApex: "flagship.services",
    controlPlaneBaseUrl: "https://flagshipserver.com",
    markerPath: join(dir, "transfer-rehome.json"),
    boxPublicKey: () => stk.publicKey,
    signAsBox: (m) => ed.sign(m, stk.privateKey),
    ownerIrkPub: irk.publicKey,
    verifyCommand: () => verifyByIrk,
    fetchImpl: (async (url: string, init?: RequestInit) => {
      seen.push({ url, body: JSON.parse(String(init?.body)) });
      return answer();
    }) as typeof fetch,
    ...over,
  };
}

const renamed = (serverDomain: string, hops: unknown[]) =>
  new Response(JSON.stringify({ renamed: true, serverDomain, username: serverDomain.split(".")[1], hops }), { status: 200 });

describe("a box follows its account's rename", () => {
  it("asks with its box key for its own name, then writes the re-home marker under the same owner key", async () => {
    const o = opts(() => renamed("home.alice.flagship.services", [hop("brave-otter", "alice")]));
    const out = await checkAndRecordRename(o);
    expect(out).toMatchObject({ moved: true });
    const sent = o.seen[0] as { url: string; body: { box: { username: string; serverDomain: string; stkPubHex: string }; signature: string } };
    expect(sent.url).toBe(`https://flagshipserver.com/api/server/${HOST}/rename`);
    expect(sent.body.box).toMatchObject({ username: "brave-otter", serverDomain: HOST, stkPubHex: hex(stk.publicKey) });
    expect(verifyBoxReadTokenRequest(sent.body.box as never, sent.body.signature, stk.publicKey)).toBe(true);
    const marker = await readRehomeMarker(o.markerPath);
    expect(marker).toMatchObject({
      newServerDomain: "home.alice.flagship.services",
      acquirerUsername: "alice",
      acquirerIrkPubHex: hex(irk.publicKey),
      oldServerDomain: HOST,
    });
    // A rename never touches who the admins are.
    expect(rehomeAdminRootOverride(marker!)).toEqual({ kind: "none" });
  });

  it("follows two renames made while it was off", async () => {
    const o = opts(() => renamed("home.alice-home.flagship.services", [hop("brave-otter", "alice"), hop("alice", "alice-home")]));
    expect(await checkAndRecordRename(o)).toMatchObject({ moved: true, marker: { newServerDomain: "home.alice-home.flagship.services" } });
  });

  it("follows no rename while it holds no authorization state, and only a command for exactly that hop", async () => {
    const none = opts(() => renamed("home.alice.flagship.services", [hop("brave-otter", "alice")]), { verifyCommand: () => null });
    expect(await checkAndRecordRename(none)).toEqual({ moved: false, reason: "refused" });
    expect(existsSync(none.markerPath)).toBe(false);
    const h = hop("brave-otter", "alice");
    for (const bad of [
      { ...h, command: undefined },
      { ...h, command: { ...h.command, op: "com.account-delete" } },
      { ...h, command: { ...h.command, payload: { from: "brave-otter", to: "mallory" } } },
      { ...h, command: { ...h.command, issuedAt: h.command.issuedAt + 1 } },
      { ...h, signatureHex: "11".repeat(64) },
    ]) {
      const o = opts(() => renamed("home.alice.flagship.services", [bad]));
      expect(await checkAndRecordRename(o)).toEqual({ moved: false, reason: "refused" });
    }
  });

  it("refuses .com's word alone: a command the state refuses, another account's rename, or a name the orders don't give", async () => {
    for (const answer of [
      () => renamed("home.alice.flagship.services", [hop("brave-otter", "alice", stranger)]),
      () => renamed("home.alice.flagship.services", [hop("carol", "alice")]),
      () => renamed("home.mallory.flagship.services", [hop("brave-otter", "alice")]),
      () => renamed("home.alice.flagship.services", []),
    ]) {
      const o = opts(answer);
      expect(await checkAndRecordRename(o)).toEqual({ moved: false, reason: "refused" });
      expect(existsSync(o.markerPath)).toBe(false);
    }
  });

  it("a box whose account was not renamed (or was deleted) does nothing", async () => {
    const o = opts(() => new Response(JSON.stringify({ code: "account-not-found" }), { status: 404 }));
    expect(await checkAndRecordRename(o)).toEqual({ moved: false, reason: "not-renamed" });
    expect(existsSync(o.markerPath)).toBe(false);
  });

  it("offline, then back: the check fails quietly, and the next one (start-up or the gate) moves the box", async () => {
    let up = false;
    let restarts = 0;
    const o = opts(() => {
      if (!up) throw new Error("network down");
      return renamed("home.alice.flagship.services", [hop("brave-otter", "alice")]);
    });
    const watcher = buildRenameWatcher({ ...o, onMoved: () => restarts++ });
    expect(await watcher.check()).toEqual({ moved: false, reason: "error" });
    expect(restarts).toBe(0);
    up = true;
    expect(await watcher.check()).toMatchObject({ moved: true });
    expect(restarts).toBe(1);
    // Once moved it asks no more: the restart serves under the new name.
    expect(await watcher.check()).toEqual({ moved: false, reason: "already-current" });
    expect((await readRehomeMarker(o.markerPath))?.newServerDomain).toBe("home.alice.flagship.services");
  });
});

describe("the account-gone gate", () => {
  it("tells the rename watcher once per hold, not on every held call", () => {
    let now = 1_900_000_000_000;
    const gate = new AccountGoneGate(() => now);
    const heard: string[] = [];
    gate.onGone((u) => heard.push(u));
    gate.noteGone("Brave-Otter");
    gate.noteGone("brave-otter");
    expect(heard).toEqual(["brave-otter"]);
    now += 31 * 60_000;
    gate.noteGone("brave-otter");
    expect(heard).toEqual(["brave-otter", "brave-otter"]);
  });
});
