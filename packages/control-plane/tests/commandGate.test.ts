// `.com`'s command gate (pq-suites.md §29.2-§29.4) over the shared command-v1 vectors, against the in-memory store
// and the D1 `command_nonces` adapter on a fully migrated node:sqlite.
import { afterAll, describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { InMemoryCommandReplayStore, type Command, type CommandReplayStore } from "@flagship/protocol";
import { D1CommandReplayStore } from "@flagship/storage";
import { submitComCommand, type ComAccountCommandState } from "../src/commandGate.js";
import { createSqliteD1, type SqliteD1 } from "../../storage/tests/support/sqliteD1.js";

const V = JSON.parse(readFileSync(resolve(__dirname, "../../protocol/test-vectors/command-v1/vectors.json"), "utf8"));
const head = V.fixtures.head;
const records = Object.fromEntries(Object.values(V.fixtures.credentials).map((c: any) => [c.recordHash, c.record]));
const byName = (n: string) => V.cases.find((c: any) => c.name === n);

function account(checkpoints: { version: number; stateHash: string; issuedAt: number }[]): ComAccountCommandState {
  return {
    head,
    records,
    freshness: (cmd: Command) => {
      const live = checkpoints.filter((c) => c.version >= head.body.version && V.now - c.issuedAt <= 86_400_000 && c.issuedAt <= V.now + 300_000);
      if (live.some((c) => c.version > head.body.version)) return "needs-fetch";
      if (live.some((c) => c.stateHash === head.stateHash)) return "fresh";
      const admin = head.body.credentials.some((c: any) => c.id === cmd.signer && c.permissions.includes("admin"));
      return admin && V.now - cmd.issuedAt <= 86_400_000 ? "fresh" : "auth-state-stale";
    },
  };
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
      const r = await submitComCommand({ store: makeStore(), now: () => V.now }, account(c.input.checkpoints), c.input.command, async () => "ran");
      expect(r.ok ? "ok" : r.code, c.name).toBe(c.expect);
    }
  });

  it("refuses box ops at .com and every command without an account state", async () => {
    const cmd = byName("ok-app-install-member").input.command;
    const deps = { store: makeStore(), now: () => V.now };
    expect(await submitComCommand(deps, account([]), cmd, async () => "ran")).toEqual({ ok: false, code: "wrong-server" });
    expect(await submitComCommand(deps, null, byName("ok-com-read-token-browser").input.command, async () => "ran")).toEqual({ ok: false, code: "auth-state-unknown" });
  });

  it("runs once: concurrent identical, then the recorded outcome; a same-nonce rewrite is replayed", async () => {
    const deps = { store: makeStore(), now: () => V.now };
    const cmd = byName("ok-invite-member-rank").input.command;
    let runs = 0;
    let release!: () => void;
    const gate = new Promise<void>((r) => (release = r));
    const first = submitComCommand(deps, account([]), cmd, async () => { runs++; await gate; return { invite: "made" }; });
    await new Promise((r) => setTimeout(r, 10));
    expect(await submitComCommand(deps, account([]), cmd, async () => { runs++; return null; })).toEqual({ ok: false, code: "in-progress" });
    release();
    expect(await first).toMatchObject({ ok: true, alreadyDone: false, outcome: { invite: "made" } });
    expect(await submitComCommand(deps, account([]), cmd, async () => { runs++; return null; })).toMatchObject({ ok: true, alreadyDone: true, outcome: { invite: "made" } });
    expect(runs).toBe(1);
  });

  if (_name === "D1") {
    it("answers outcome-unknown for a burned command whose run outlived the lease (a Worker died mid-run)", async () => {
      const store = makeStore(1_000);
      const cmd = byName("ok-com-read-token-browser").input.command;
      let t = V.now;
      void submitComCommand({ store, now: () => t }, account([]), cmd, () => new Promise(() => {}));
      await new Promise((r) => setTimeout(r, 10));
      t = V.now + 1_001;
      let runs = 0;
      expect(await submitComCommand({ store, now: () => t }, account([]), cmd, async () => { runs++; return null; })).toEqual({ ok: false, code: "outcome-unknown" });
      expect(runs).toBe(0);
    });
  }
});
