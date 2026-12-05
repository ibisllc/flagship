// The box's command gate (pq-suites.md §29.2-§29.4) over the shared command-v1 vectors, with the real per-family
// nonce files: refusal order, execute-once, concurrency, a crash between burn and execute, a failed burn, a corrupt
// store and a refresh to a newer head.
import { describe, expect, it } from "vitest";
import { mkdtempSync, readFileSync, writeFileSync, mkdirSync, readdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { signCommand, type Command, type CommandReplayStore } from "@flagship/protocol";
import { BoxCommandGate, FileCommandReplayStore, type BoxCommandState } from "../src/commandGate.js";

const V = JSON.parse(readFileSync(resolve(__dirname, "../../protocol/test-vectors/command-v1/vectors.json"), "utf8"));
const creds = V.fixtures.credentials;
const head = V.fixtures.head;
const records = Object.fromEntries(Object.values(creds).map((c: any) => [c.recordHash, c.record]));
const HOME = V.fixtures.servers.home.serverId;
const unhex = (h: string) => new Uint8Array(Buffer.from(h, "hex"));
const byName = (n: string) => V.cases.find((c: any) => c.name === n);

function state(checkpoints: { version: number; stateHash: string; issuedAt: number }[] = byName("ok-app-install-member").input.checkpoints): BoxCommandState {
  return {
    head,
    records,
    freshness: (cmd) => freshness(checkpoints, cmd),
  };
}

// §28.7 over checkpoints the holder already verified (P02 owns the real `freshness`).
function freshness(checkpoints: { version: number; stateHash: string; issuedAt: number }[], cmd: Command) {
  const live = checkpoints.filter((c) => c.version >= head.body.version && c.issuedAt <= V.now + 300_000 && V.now - c.issuedAt <= 86_400_000);
  if (live.some((c) => c.version > head.body.version)) return "needs-fetch" as const;
  if (live.some((c) => c.stateHash === head.stateHash)) return "fresh" as const;
  const admin = head.body.credentials.some((c: any) => c.id === cmd.signer && c.permissions.includes("admin"));
  return admin && V.now - cmd.issuedAt <= 86_400_000 && cmd.issuedAt <= V.now + 300_000 ? ("fresh" as const) : ("auth-state-stale" as const);
}

function gate(dataDir: string, extra: Partial<ConstructorParameters<typeof BoxCommandGate>[0]> = {}) {
  return new BoxCommandGate({ dataDir, serverId: HOME, state: () => state(), now: () => V.now, ...extra });
}

const tmp = () => mkdtempSync(join(tmpdir(), "flagship-command-gate-"));
const install = () => byName("ok-app-install-member").input.command as Command;

function deferred() {
  let resolve!: (v: unknown) => void;
  const promise = new Promise<unknown>((r) => (resolve = r));
  return { promise, resolve };
}

describe("box command gate", () => {
  it("refuses every vector refusal at the box with the vector's code and never runs it", async () => {
    let runs = 0;
    for (const c of V.cases.filter((x: any) => x.kind === "verify" && x.input.verifier === "home")) {
      const g = new BoxCommandGate({ dataDir: tmp(), serverId: HOME, state: () => state(c.input.checkpoints), now: () => V.now });
      const r = await g.submit(c.input.command, async () => { runs++; return null; });
      expect(r.ok ? "ok" : r.code, c.name).toBe(c.expect);
      if (c.expect !== "ok") expect(r.ok).toBe(false);
    }
    expect(runs).toBe(V.cases.filter((x: any) => x.kind === "verify" && x.input.verifier === "home" && x.expect === "ok").length);
  });

  it("answers the vector replay cases from the nonce files (restart = a new daemon process)", async () => {
    for (const c of V.cases.filter((x: any) => x.kind === "replay")) {
      const dir = tmp();
      let failNext = false;
      const fileStore = (): CommandReplayStore => {
        const inner = new FileCommandReplayStore(join(dir, "command-nonces"));
        return {
          begin: (f, row, now) => {
            if (failNext) {
              failNext = false;
              return Promise.reject(new Error("burn failed (test)"));
            }
            return inner.begin(f, row, now);
          },
          finish: (...a) => inner.finish(...a),
        };
      };
      let g = gate(dir, { store: fileStore() });
      let runs = 0;
      let last: string | undefined;
      for (const step of c.input.steps) {
        if (step.do === "restart") {
          g = gate(dir, { store: fileStore() });
          continue;
        }
        if (step.do === "fail-next-burn") {
          failNext = true;
          continue;
        }
        if (step.do === "start") {
          void g.submit(step.command, () => { runs++; return new Promise(() => {}); });
          await new Promise((r) => setTimeout(r, 20));
          continue;
        }
        const r = await g.submit(step.command, async () => { runs++; return { installed: true }; });
        last = r.ok ? (r.alreadyDone ? "already-done" : "ok") : r.code;
      }
      expect(last, c.name).toBe(c.expect);
      expect(runs, c.name).toBe(c.expect === "nonce-store-failed" ? 0 : 1);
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

  it("leaves the nonce burned after a crash between burn and execute, and the next process answers outcome-unknown", async () => {
    const dir = tmp();
    void gate(dir).submit(install(), () => new Promise(() => {}));
    await new Promise((r) => setTimeout(r, 20));
    const onDisk = JSON.parse(readFileSync(join(dir, "command-nonces", "app.json"), "utf8"));
    expect(onDisk.nonces[install().nonce].state).toBe("running");
    let runs = 0;
    expect(await gate(dir).submit(install(), async () => { runs++; return null; })).toEqual({ ok: false, code: "outcome-unknown" });
    expect(runs).toBe(0);
  });

  it("records a failed run and returns it, without running again", async () => {
    const g = gate(tmp());
    await expect(g.submit(install(), async () => { throw new Error("disk full"); })).rejects.toThrow("disk full");
    expect(await g.submit(install(), async () => "again")).toMatchObject({ ok: true, alreadyDone: true, state: "failed", outcome: { error: "disk full" } });
  });

  it("fails closed when the nonce cannot be burned: nothing runs", async () => {
    const failing: CommandReplayStore = {
      begin: async () => { throw new Error("EROFS"); },
      finish: async () => {},
    };
    let runs = 0;
    expect(await gate(tmp(), { store: failing }).submit(install(), async () => { runs++; return null; })).toMatchObject({ ok: false, code: "nonce-store-failed" });
    expect(runs).toBe(0);
  });

  it("refuses commands issued before a corrupt nonce file was found, and accepts newer ones", async () => {
    const dir = tmp();
    mkdirSync(join(dir, "command-nonces"), { recursive: true });
    writeFileSync(join(dir, "command-nonces", "app.json"), "{torn");
    let runs = 0;
    expect(await gate(dir).submit(install(), async () => { runs++; return null; })).toEqual({ ok: false, code: "replayed" });
    expect(readdirSync(join(dir, "command-nonces")).some((f) => f.startsWith("app.json.corrupt-"))).toBe(true);
    const c = creds["member-phone"];
    const later = signCommand(
      { ...install(), nonce: "ab".repeat(16), issuedAt: V.now + 300_001, expiresAt: V.now + 600_000 },
      unhex(c.edSeed),
      unhex(c.mldsaXi),
    );
    const g = gate(dir, { now: () => V.now + 300_002 });
    expect(await g.submit(later, async () => { runs++; return "ok"; })).toMatchObject({ ok: true, alreadyDone: false });
    expect(runs).toBe(1);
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

  it("keeps one store per family", async () => {
    const dir = tmp();
    const s = new FileCommandReplayStore(join(dir, "command-nonces"));
    await gate(dir, { store: s }).submit(install(), async () => null);
    await gate(dir, { store: s }).submit(byName("ok-admin-sensitive-no-checkpoint").input.command, async () => null);
    expect(readdirSync(join(dir, "command-nonces")).sort()).toEqual(["app.json", "server.json"]);
  });
});
