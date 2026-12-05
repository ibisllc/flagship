// `.com`'s command gate (pq-suites.md §29.2-§29.4 R2) over the shared command-v1 vectors, against the in-memory store
// and the D1 `command_nonces` + `command_ops` adapter on a fully migrated node:sqlite.
import { afterAll, describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { InMemoryCommandReplayStore, commandOpId, opBinding, reserveRow, OPS, signCommand, type Command, type CommandReplayStore } from "@flagship/protocol";
import { D1CommandReplayStore } from "@flagship/storage";
import { submitComCommand, type ComAccountCommandState } from "../src/commandGate.js";
import { createSqliteD1, type SqliteD1 } from "../../storage/tests/support/sqliteD1.js";

const V = JSON.parse(readFileSync(resolve(__dirname, "../../protocol/test-vectors/command-v1/vectors.json"), "utf8"));
const head = V.fixtures.head;
const records = Object.fromEntries(Object.values(V.fixtures.credentials).map((c: any) => [c.recordHash, c.record]));
const byName = (n: string) => V.cases.find((c: any) => c.name === n);

/** `.com` judges on its own current head: §29.3 step 8 never runs here, so the freshness hook must never be called. */
function account(): ComAccountCommandState {
  return {
    head,
    records,
    freshness: () => {
      throw new Error(".com never runs the receipt rule on itself (§26.7.3)");
    },
  };
}

const unhex = (h: string) => new Uint8Array(Buffer.from(h, "hex"));
/** A command re-signed under a fresh nonce (a retry of the same intent), or with another payload. */
function resigned(cmd: Command, over: Partial<Command> = {}): Command {
  const signer = Object.values(V.fixtures.credentials as Record<string, any>).find((c) => c.id === cmd.signer);
  const { sig: _s, ...unsigned } = cmd;
  return signCommand({ ...unsigned, nonce: "cd".repeat(16), ...over }, unhex(signer.edSeed), unhex(signer.mldsaXi));
}

const handles: SqliteD1[] = [];
afterAll(() => {
  for (const h of handles) h.close();
});

const stores: Array<[string, (lease?: number) => (accountId: string) => CommandReplayStore]> = [
  ["InMemory", () => {
    const s = new InMemoryCommandReplayStore();
    return () => s;
  }],
  ["D1", (lease) => {
    const db = createSqliteD1();
    handles.push(db);
    return (accountId) => new D1CommandReplayStore(db, accountId, lease);
  }],
];

describe.each(stores)(".com command gate (%s)", (_name, makeStore) => {
  it("answers every .com vector with its code", async () => {
    for (const c of V.cases.filter((x: any) => x.kind === "verify" && x.input.verifier === "com")) {
      const r = await submitComCommand({ store: makeStore(), now: () => V.now }, account(), c.input.command, async () => "ran");
      expect(r.ok ? "ok" : r.code, c.name).toBe(c.expect);
    }
  });

  it("refuses box ops at .com and every command without an account state", async () => {
    const cmd = byName("ok-app-install-member").input.command;
    const deps = { store: makeStore(), now: () => V.now };
    expect(await submitComCommand(deps, account(), cmd, async () => "ran")).toEqual({ ok: false, code: "wrong-server" });
    expect(await submitComCommand(deps, null, byName("ok-com-read-token-browser").input.command, async () => "ran")).toEqual({ ok: false, code: "auth-state-unknown" });
  });

  it("runs once: concurrent identical, then the recorded outcome; a same-nonce rewrite is replayed", async () => {
    const deps = { store: makeStore(), now: () => V.now };
    const cmd = byName("ok-invite-member-rank").input.command;
    let runs = 0;
    let release!: () => void;
    const gate = new Promise<void>((r) => (release = r));
    const first = submitComCommand(deps, account(), cmd, async () => { runs++; await gate; return { invite: "made" }; });
    await new Promise((r) => setTimeout(r, 10));
    expect(await submitComCommand(deps, account(), cmd, async () => { runs++; return null; })).toEqual({ ok: false, code: "in-progress" });
    release();
    expect(await first).toMatchObject({ ok: true, alreadyDone: false, outcome: { invite: "made" } });
    expect(await submitComCommand(deps, account(), cmd, async () => { runs++; return null; })).toMatchObject({ ok: true, alreadyDone: true, outcome: { invite: "made" } });
    expect(runs).toBe(1);
  });

  it("runs one operation once across fresh nonces; another payload under its opId is op-conflict", async () => {
    const deps = { store: makeStore(), now: () => V.now };
    const cmd = byName("ok-invite-member-rank").input.command as Command;
    let runs = 0;
    let release!: () => void;
    const hold = new Promise<void>((r) => (release = r));
    const first = submitComCommand(deps, account(), cmd, async () => { runs++; await hold; return { invite: "made" }; });
    await new Promise((r) => setTimeout(r, 10));
    expect(await submitComCommand(deps, account(), resigned(cmd), async () => { runs++; return null; })).toEqual({ ok: false, code: "in-progress" });
    release();
    await first;
    expect(await submitComCommand(deps, account(), resigned(cmd, { nonce: "ef".repeat(16) }), async () => { runs++; return null; })).toMatchObject({ ok: true, alreadyDone: true, outcome: { invite: "made" } });
    const other = resigned(cmd, { nonce: "ab".repeat(16), payload: { ...cmd.payload, rank: "member", inviteId: "99".repeat(16) } });
    expect(await submitComCommand(deps, account(), other, async () => { runs++; return null; })).toEqual({ ok: false, code: "op-conflict" });
    expect(runs).toBe(1);
  });

  if (_name === "D1") {
    it("a reservation whose Worker died before dispatch reads as not-started after the lease, and can no longer run", async () => {
      const store = makeStore(1_000);
      const cmd = byName("ok-com-read-token-browser").input.command as Command;
      const spec = OPS[cmd.op]!;
      expect(await store(V.fixtures.accountId).reserve("com", reserveRow(cmd, spec), V.now)).toEqual({ kind: "reserved" });
      expect(await store(V.fixtures.accountId).markRunning("com", cmd.payload.opId as string, cmd.nonce, V.now + 1_001)).toBe(false);
      let runs = 0;
      const t = V.now + 1_002;
      expect(await submitComCommand({ store, now: () => t }, account(), resigned(cmd), async () => { runs++; return null; })).toMatchObject({
        ok: true, alreadyDone: true, state: "failed", reason: "not-started",
      });
      expect(runs).toBe(0);
    });

    it("answers outcome-unknown for an operation whose run outlived the lease (a Worker died mid-run), also to a fresh nonce", async () => {
      const store = makeStore(1_000);
      const cmd = byName("ok-com-read-token-browser").input.command;
      let t = V.now;
      void submitComCommand({ store, now: () => t }, account(), cmd, () => new Promise(() => {}));
      await new Promise((r) => setTimeout(r, 10));
      t = V.now + 1_001;
      let runs = 0;
      expect(await submitComCommand({ store, now: () => t }, account(), cmd, async () => { runs++; return null; })).toEqual({ ok: false, code: "outcome-unknown" });
      expect(await submitComCommand({ store, now: () => t }, account(), resigned(cmd), async () => { runs++; return null; })).toEqual({ ok: false, code: "outcome-unknown" });
      expect(runs).toBe(0);
      const s = store(V.fixtures.accountId);
      expect(await s.listUnknown("com", t)).toEqual([{ opId: cmd.payload.opId, opBinding: reserveRow(cmd, OPS[cmd.op]!).opBinding }]);
      expect(await s.settleUnknown("com", cmd.payload.opId as string, "failed", null, "acknowledged", t)).toBe(true);
      expect(await submitComCommand({ store, now: () => t }, account(), resigned(cmd), async () => { runs++; return null; })).toMatchObject({ ok: true, alreadyDone: true, state: "failed", reason: "acknowledged" });
    });
  }
});

describe(".com com.op-ack (§29.4 R2)", () => {
  it("an admin's signed com.op-ack settles a run left unknown past the lease; the route's effect never runs it", async () => {
    const db = createSqliteD1();
    handles.push(db);
    const store = (accountId: string) => new D1CommandReplayStore(db, accountId, 60_000);
    const invite = byName("ok-invite-member-rank").input.command as Command;
    void submitComCommand({ store, now: () => V.now }, account(), invite, () => new Promise(() => {}));
    await new Promise((r) => setTimeout(r, 10));
    const later = V.now + 61_000;
    expect(await submitComCommand({ store, now: () => later }, account(), invite, async () => "again")).toEqual({ ok: false, code: "outcome-unknown" });
    const ack = (signer: any, nonce: string) =>
      signCommand({
        v: 1, op: "com.op-ack", accountId: head.body.accountId, serverId: "*", signer: signer.id, authVersion: head.body.version, stateHash: head.stateHash,
        payload: { family: "members", ackOpId: invite.payload.opId, ackBinding: opBinding(invite), opId: commandOpId(later) },
        nonce, issuedAt: later, expiresAt: later + 60_000,
      }, unhex(signer.edSeed), unhex(signer.mldsaXi));
    let effects = 0;
    const creds = V.fixtures.credentials;
    expect(await submitComCommand({ store, now: () => later }, account(), ack(creds["member-phone"], "b1".repeat(16)), async () => void effects++)).toEqual({ ok: false, code: "permission-denied" });
    expect(await submitComCommand({ store, now: () => later }, account(), ack(creds["admin-phone"], "b2".repeat(16)), async () => void effects++)).toMatchObject({ ok: true, outcome: { acknowledged: true } });
    expect(effects).toBe(0);
    expect(await submitComCommand({ store, now: () => later }, account(), invite, async () => "again")).toMatchObject({ ok: true, alreadyDone: true, state: "failed", reason: "acknowledged" });
  });
});
