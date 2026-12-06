// The box's command gate (pq-suites.md §29.2-§29.4 R2) over the shared command-v1 vectors, with the real per-family
// operation files: refusal order, operation-level execute-once (fresh nonces included), concurrency, crashes on both
// sides of dispatch, a failed write, a corrupt store, a refresh to a newer head, receipts beside a command, and
// reconciliation and acknowledgement of an unknown outcome.
import { describe, expect, it } from "vitest";
import { mkdtempSync, readFileSync, writeFileSync, mkdirSync, readdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { commandOpId, opBinding, receiptFreshness, signCommand, type Command, type CommandReplayStore, type VerifiedHeadReceipt } from "@flagship/protocol";
import { BoxCommandGate, FileCommandReplayStore, type BoxCommandState } from "../src/commandGate.js";

const V = JSON.parse(readFileSync(resolve(__dirname, "../../protocol/test-vectors/command-v1/vectors.json"), "utf8"));
const creds = V.fixtures.credentials;
const head = V.fixtures.head;
const records = Object.fromEntries(Object.values(creds).map((c: any) => [c.recordHash, c.record]));
const HOME = V.fixtures.servers.home.serverId;
const unhex = (h: string) => new Uint8Array(Buffer.from(h, "hex"));
const byName = (n: string) => V.cases.find((c: any) => c.name === n);
const FRESH: VerifiedHeadReceipt[] = byName("ok-app-install-member").input.receipts;

function state(receipts: VerifiedHeadReceipt[] = FRESH): BoxCommandState {
  return {
    head,
    records,
    freshness: () => receiptFreshness({ accountId: head.body.accountId, version: head.body.version, stateHash: head.stateHash }, receipts),
  };
}

function gate(dataDir: string, extra: Partial<ConstructorParameters<typeof BoxCommandGate>[0]> = {}) {
  return new BoxCommandGate({ dataDir, serverId: HOME, state: () => state(), now: () => V.now, ...extra });
}

const tmp = () => mkdtempSync(join(tmpdir(), "flagship-command-gate-"));
const install = () => byName("ok-app-install-member").input.command as Command;
const STORE = "command-ops";

/** The same install re-signed under a fresh nonce (a retry of the same intent). */
function resigned(cmd: Command, over: Partial<Command> = {}): Command {
  const c = creds["member-phone"];
  const { sig: _s, ...unsigned } = cmd;
  return signCommand({ ...unsigned, nonce: "cd".repeat(16), ...over }, unhex(c.edSeed), unhex(c.mldsaXi));
}

/** Submits `cmd` with an effect that never settles; resolves once the effect began (the operation is running). */
function startRun(g: BoxCommandGate, cmd: Command, onRun: () => void = () => {}): Promise<void> {
  return new Promise<void>((began) => {
    void g.submit(cmd, () => {
      onRun();
      began();
      return new Promise(() => {});
    });
  });
}

function deferred() {
  let resolve!: (v: unknown) => void;
  const promise = new Promise<unknown>((r) => (resolve = r));
  return { promise, resolve };
}

describe("box command gate", () => {
  it("refuses every vector refusal at the box with the vector's code and never runs it", async () => {
    let runs = 0;
    for (const c of V.cases.filter((x: any) => x.kind === "verify" && x.input.verifier === "home")) {
      const g = new BoxCommandGate({ dataDir: tmp(), serverId: HOME, state: () => state(c.input.receipts), now: () => V.now, acknowledgeEquivocation: async () => null });
      const r = await g.submit(c.input.command, async () => { runs++; return null; });
      expect(r.ok ? "ok" : r.code, c.name).toBe(c.expect);
      if (c.expect !== "ok") expect(r.ok).toBe(false);
    }
    // A server.op-ack's effect is the gate's own acknowledgement and a server.equivocation-ack's the holder's, never the
    // caller's executor.
    const own = new Set(["server.op-ack", "server.equivocation-ack"]);
    expect(runs).toBe(V.cases.filter((x: any) => x.kind === "verify" && x.input.verifier === "home" && x.expect === "ok" && !own.has(x.input.command.op)).length);
  });

  it("answers the vector replay cases from the operation files (restart = a new daemon process)", async () => {
    for (const c of V.cases.filter((x: any) => x.kind === "replay")) {
      const dir = tmp();
      let failNextWrite = false;
      let failNextRun = false;
      const fileStore = (): CommandReplayStore => {
        const inner = new FileCommandReplayStore(join(dir, STORE));
        return {
          reserve: (f, row, now) => {
            if (failNextWrite) {
              failNextWrite = false;
              return Promise.reject(new Error("reservation failed (test)"));
            }
            return inner.reserve(f, row, now);
          },
          markRunning: (f, opId, nonce, now) => {
            if (failNextRun) {
              failNextRun = false;
              return Promise.reject(new Error("running write failed (test)"));
            }
            return inner.markRunning(f, opId, nonce, now);
          },
          finish: (...a) => inner.finish(...a),
          settleUnknown: (...a) => inner.settleUnknown(...a),
          listUnknown: (...a) => inner.listUnknown(...a),
        };
      };
      let g = gate(dir, { store: fileStore() });
      let runs = 0;
      let last: any;
      for (const step of c.input.steps) {
        if (step.do === "restart") {
          g = gate(dir, { store: fileStore() });
          continue;
        }
        if (step.do === "fail-next-write") {
          failNextWrite = true;
          continue;
        }
        if (step.do === "start") {
          await startRun(g, step.command, () => runs++);
          continue;
        }
        if (step.do === "crash-before-dispatch") {
          failNextRun = true;
          expect(await g.submit(step.command, async () => void runs++), c.name).toEqual({ ok: false, code: "nonce-store-failed" });
          continue;
        }
        if (step.do === "run-fail") {
          await expect(g.submit(step.command, async () => { runs++; throw new Error("the effect failed"); })).rejects.toThrow("the effect failed");
          continue;
        }
        last = await g.submit(step.command, async () => { runs++; return { installed: true }; });
      }
      expect(last.ok ? (last.alreadyDone ? "already-done" : "ok") : last.code, c.name).toBe(c.expect);
      expect(runs, c.name).toBe(c.runs);
      if (last.ok) {
        const want = c.output.outcome !== undefined ? { outcome: last.outcome } : {};
        expect({ state: last.state, ...(last.reason !== undefined ? { reason: last.reason } : {}), ...want }, c.name).toEqual(c.output);
      }
    }
  });

  it("runs two identical concurrent submissions once and returns the recorded outcome afterwards", async () => {
    const g = gate(tmp());
    const d = deferred();
    let runs = 0;
    const first = g.submit(install(), () => { runs++; return d.promise; });
    const second = g.submit(install(), async () => { runs++; return "second"; });
    expect(await second).toEqual({ ok: false, code: "in-progress" });
    d.resolve({ installed: "notes" });
    expect(await first).toMatchObject({ ok: true, alreadyDone: false, outcome: { installed: "notes" } });
    expect(await g.submit(install(), async () => { runs++; return "third"; })).toMatchObject({ ok: true, alreadyDone: true, outcome: { installed: "notes" } });
    expect(runs).toBe(1);
  });

  it("runs one operation once when two retries under fresh nonces race (§29.4, finding 6)", async () => {
    const g = gate(tmp());
    let runs = 0;
    const d = deferred();
    const a = g.submit(install(), () => { runs++; return d.promise; });
    const b = g.submit(resigned(install()), async () => { runs++; return "b"; });
    expect(await b).toEqual({ ok: false, code: "in-progress" });
    d.resolve("a");
    expect(await a).toMatchObject({ ok: true, alreadyDone: false });
    expect(await g.submit(resigned(install(), { nonce: "ef".repeat(16) }), async () => { runs++; return "c"; })).toMatchObject({ ok: true, alreadyDone: true, outcome: "a" });
    expect(runs).toBe(1);
  });

  it("keeps the operation running across a crash after dispatch: the next process answers outcome-unknown, also to a fresh nonce", async () => {
    const dir = tmp();
    await startRun(gate(dir), install());
    const onDisk = JSON.parse(readFileSync(join(dir, STORE, "app.json"), "utf8"));
    expect(onDisk.ops[install().payload.opId as string].state).toBe("running");
    let runs = 0;
    const g = gate(dir);
    expect(await g.submit(install(), async () => { runs++; return null; })).toEqual({ ok: false, code: "outcome-unknown" });
    expect(await g.submit(resigned(install()), async () => { runs++; return null; })).toEqual({ ok: false, code: "outcome-unknown" });
    expect(runs).toBe(0);
  });

  it("reconciles an unknown outcome from the effect's own record, at start-up and on a retry", async () => {
    const dir = tmp();
    await startRun(gate(dir), install());
    const opId = install().payload.opId as string;
    const seen: string[] = [];
    const reconcile = async (q: { family: string; opId: string }) => {
      seen.push(`${q.family}:${q.opId}`);
      return q.opId === opId ? { state: "done" as const, outcome: { installed: "notes", revision: opId } } : null;
    };
    const g = gate(dir, { reconcile });
    expect(await g.reconcileUnknown(["app", "server"])).toBe(1);
    expect(seen).toEqual([`app:${opId}`]);
    expect(await g.submit(resigned(install()), async () => "again")).toMatchObject({ ok: true, alreadyDone: true, state: "done", outcome: { revision: opId } });

    const dir2 = tmp();
    await startRun(gate(dir2), install());
    expect(await gate(dir2, { reconcile }).submit(install(), async () => "again")).toMatchObject({ ok: true, alreadyDone: true, state: "done" });
  });

  it("an admin's signed server.op-ack settles an unknown outcome that cannot be reconciled; it is never re-run", async () => {
    const dir = tmp();
    const power = byName("ok-share-power-covered").input.command as Command;
    await startRun(gate(dir), power);
    const g = gate(dir);
    expect(await g.submit(power, async () => "again")).toEqual({ ok: false, code: "outcome-unknown" });
    const admin = creds["admin-phone"];
    const ackOf = (signer: { id: string; edSeed: string; mldsaXi: string }, nonce: string) =>
      signCommand({
        v: 1, op: "server.op-ack", accountId: head.body.accountId, serverId: HOME, signer: signer.id, authVersion: head.body.version, stateHash: head.stateHash,
        payload: { family: "server", ackOpId: power.payload.opId, ackBinding: opBinding(power), opId: commandOpId(V.now) },
        nonce, issuedAt: V.now, expiresAt: V.now + 60_000,
      }, unhex(signer.edSeed), unhex(signer.mldsaXi));
    let effects = 0;
    expect(await g.submit(ackOf(creds["member-phone"], "a1".repeat(16)), async () => void effects++)).toEqual({ ok: false, code: "permission-denied" });
    expect(await g.submit(ackOf(admin, "a2".repeat(16)), async () => void effects++)).toMatchObject({ ok: true, state: "done", outcome: { acknowledged: true } });
    expect(effects).toBe(0);
    expect(await g.submit(power, async () => "again")).toMatchObject({ ok: true, alreadyDone: true, state: "failed", reason: "acknowledged" });
  });

  it("a crash before dispatch leaves zero runs: not-started after the restart", async () => {
    const dir = tmp();
    const s = new FileCommandReplayStore(join(dir, STORE));
    const failing: CommandReplayStore = {
      reserve: (...a) => s.reserve(...a),
      markRunning: async () => { throw new Error("EIO"); },
      finish: (...a) => s.finish(...a),
      settleUnknown: (...a) => s.settleUnknown(...a),
      listUnknown: (...a) => s.listUnknown(...a),
    };
    let runs = 0;
    expect(await gate(dir, { store: failing }).submit(install(), async () => { runs++; return null; })).toEqual({ ok: false, code: "nonce-store-failed" });
    expect(await gate(dir).submit(resigned(install()), async () => { runs++; return null; })).toMatchObject({ ok: true, alreadyDone: true, state: "failed", reason: "not-started" });
    expect(runs).toBe(0);
  });

  it("records a failed run and returns it, without running again", async () => {
    const g = gate(tmp());
    await expect(g.submit(install(), async () => { throw new Error("disk full"); })).rejects.toThrow("disk full");
    expect(await g.submit(install(), async () => "again")).toMatchObject({ ok: true, alreadyDone: true, state: "failed", outcome: { error: "disk full" } });
  });

  it("fails closed when the reservation cannot be written: nothing runs", async () => {
    const failing: CommandReplayStore = {
      reserve: async () => { throw new Error("EROFS"); },
      markRunning: async () => true,
      finish: async () => {},
      settleUnknown: async () => false,
      listUnknown: async () => [],
    };
    let runs = 0;
    expect(await gate(tmp(), { store: failing }).submit(install(), async () => { runs++; return null; })).toMatchObject({ ok: false, code: "nonce-store-failed" });
    expect(runs).toBe(0);
  });

  it("refuses commands issued, and operations intended, before a corrupt file was found; accepts newer ones", async () => {
    const dir = tmp();
    mkdirSync(join(dir, STORE), { recursive: true });
    writeFileSync(join(dir, STORE, "app.json"), "{torn");
    let runs = 0;
    expect(await gate(dir).submit(install(), async () => { runs++; return null; })).toEqual({ ok: false, code: "replayed" });
    expect(readdirSync(join(dir, STORE)).some((f) => f.startsWith("app.json.corrupt-"))).toBe(true);
    // Re-signed after the floor, but for an operation intended before it: its outcome may have been lost.
    const g = gate(dir, { now: () => V.now + 300_002 });
    const retry = resigned(install(), { issuedAt: V.now + 300_001, expiresAt: V.now + 600_000 });
    expect(await g.submit(retry, async () => { runs++; return "ok"; })).toEqual({ ok: false, code: "outcome-unknown" });
    const fresh = resigned(install(), {
      issuedAt: V.now + 300_001,
      expiresAt: V.now + 600_000,
      nonce: "ab".repeat(16),
      payload: { ...install().payload, opId: commandOpId(V.now + 300_001) },
    });
    expect(await g.submit(fresh, async () => { runs++; return "ok"; })).toMatchObject({ ok: true, alreadyDone: false });
    expect(runs).toBe(1);
  });

  it("refuses an R1 table (v1) as unreadable", async () => {
    const dir = tmp();
    mkdirSync(join(dir, STORE), { recursive: true });
    writeFileSync(join(dir, STORE, "app.json"), JSON.stringify({ v: 1, nonces: {}, opIds: {} }));
    expect(await gate(dir).submit(install(), async () => null)).toEqual({ ok: false, code: "replayed" });
  });

  it("asks for a newer head once when a command names one", async () => {
    let current: BoxCommandState | null = null;
    const g = new BoxCommandGate({
      dataDir: tmp(),
      serverId: HOME,
      state: () => current,
      now: () => V.now,
      refresh: async () => { current = state(); return true; },
    });
    expect(await g.submit(install(), async () => "ran")).toMatchObject({ ok: true, outcome: "ran" });
  });

  it("hands a receipt riding beside the command to acceptReceipt before the verdict", async () => {
    let receipts: VerifiedHeadReceipt[] = [];
    const got: unknown[] = [];
    const g = new BoxCommandGate({
      dataDir: tmp(),
      serverId: HOME,
      state: () => state(receipts),
      now: () => V.now,
      acceptReceipt: async (r) => {
        got.push(r);
        receipts = FRESH;
      },
    });
    expect(await g.submit(install(), async () => "ran")).toEqual({ ok: false, code: "auth-state-stale" });
    expect(await g.submit(install(), async () => "ran", { receipt: { signed: "by .com" } })).toMatchObject({ ok: true, outcome: "ran" });
    expect(got).toEqual([{ signed: "by .com" }]);
  });

  it("keeps one store per family", async () => {
    const dir = tmp();
    const s = new FileCommandReplayStore(join(dir, STORE));
    await gate(dir, { store: s }).submit(install(), async () => null);
    await gate(dir, { store: s }).submit(byName("ok-server-update-admin").input.command, async () => null);
    expect(readdirSync(join(dir, STORE)).sort()).toEqual(["app.json", "server.json"]);
  });
});
