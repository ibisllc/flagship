import { mkdtempSync, existsSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { ed, signNameChange, verifyBoxReadTokenRequest, type NameChange } from "@flagship/protocol";
import { buildRenameWatcher, checkAndRecordRename, type CheckRenameOptions } from "../src/accountRenameRehome.js";
import { readRehomeMarker, rehomeAdminRootOverride } from "../src/transferRehomeConsumer.js";
import { AccountGoneGate } from "../src/accountGone.js";

// A box follows its account to a new name only on the owner's own rename orders, verified under the authority it
// pins (docs/naming-recovery-and-name-change.md §5, "Re-home as built"): online, and offline then back.

const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const kp = (n: number) => {
  const privateKey = new Uint8Array(32).fill(n);
  return { privateKey, publicKey: ed.getPublicKey(privateKey) };
};
const irk = kp(1);
const adminRoot = kp(2);
const stranger = kp(3);
const stk = kp(9);
const AID = "ad".repeat(32);
const HOST = "home.brave-otter.flagship.services";
const dirs: string[] = [];
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

function hop(oldUsername: string, newUsername: string, signer = irk, issuedAt = 1_790_000_000_000) {
  const request: NameChange = { aidPubHex: AID, oldUsername, newUsername, issuedAt };
  return { request, signatureHex: hex(signNameChange(request, signer)) };
}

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

  it("an admin-pinned box takes only the admin root's order, never the IRK's", async () => {
    const byIrk = opts(() => renamed("home.alice.flagship.services", [hop("brave-otter", "alice")]), { adminRootPub: adminRoot.publicKey });
    expect(await checkAndRecordRename(byIrk)).toEqual({ moved: false, reason: "refused" });
    expect(existsSync(byIrk.markerPath)).toBe(false);
    const byRoot = opts(() => renamed("home.alice.flagship.services", [hop("brave-otter", "alice", adminRoot)]), { adminRootPub: adminRoot.publicKey });
    expect(await checkAndRecordRename(byRoot)).toMatchObject({ moved: true });
  });

  it("refuses .com's word alone: a forged order, another account's order, or a name the orders don't give", async () => {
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
