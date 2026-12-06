/**
 * `POST /api/journal` carries the owner's `server.journal-read` command (Q01 P30). The box command gate verifies the
 * credential and runs it once; here the gate is a stub that runs the executor, so the tests cover what the route and
 * the executor add: the unit allowlist, the line clamp, the lines reaching only the reply of the one run, never the
 * stored outcome, and a repeat not reading twice.
 */
import { describe, expect, it } from "vitest";
import type { Command } from "@flagship/protocol";
import { buildJournalHttp, journalReadExecutor, type JournalReader } from "../src/journalHttp.js";
import type { HttpRequest } from "../src/runtime.js";

const reader = (calls: Array<{ unit: string; lines: number }> = []): JournalReader => ({
  read: async (unit, lines) => {
    calls.push({ unit, lines });
    return Array.from({ length: lines }, (_, i) => `${unit} line ${i}`);
  },
});

function command(unit: string, lines: number, opId: string): Command {
  return { v: 1, op: "server.journal-read", payload: { unit, lines, opId } } as unknown as Command;
}

function rig(maxLines?: number) {
  const calls: Array<{ unit: string; lines: number }> = [];
  const r = reader(calls);
  const run = journalReadExecutor({ reader: r, ...(maxLines ? { maxLines } : {}) });
  const done = new Set<string>();
  const stored: unknown[] = [];
  const http = buildJournalHttp({
    reader: r,
    submit: async (c) => {
      const cmd = c as Command;
      const opId = (cmd.payload as { opId: string }).opId;
      if (done.has(opId)) return { ok: true as const, alreadyDone: true, state: "done" } as never;
      try {
        const x = await run(cmd);
        done.add(opId);
        stored.push(x.outcome);
        return { ok: true as const, alreadyDone: false, state: "done" } as never;
      } catch (e) {
        return { ok: false as const, code: (e as { code?: string }).code ?? "op-failed" };
      }
    },
  });
  const post = (body: unknown) =>
    http({ method: "POST", path: "/api/journal", headers: {}, body: Buffer.from(JSON.stringify(body)) } as HttpRequest);
  return { post, calls, stored };
}

describe("POST /api/journal with a server.journal-read command", () => {
  it("answers with the lines of an allowlisted unit, and stores only their count", async () => {
    const t = rig();
    const r = await t.post({ command: command("flagship-daemon", 3, "a".repeat(32)) });
    expect(r?.status).toBe(200);
    expect(JSON.parse(r!.body as string)).toEqual({ ok: true, lines: ["flagship-daemon line 0", "flagship-daemon line 1", "flagship-daemon line 2"] });
    expect(t.stored).toEqual([{ unit: "flagship-daemon", lines: 3 }]);
  });

  it("clamps the line count to the box's limit", async () => {
    const t = rig(5);
    const r = await t.post({ command: command("flagship-daemon", 5000, "b".repeat(32)) });
    expect(JSON.parse(r!.body as string).lines).toHaveLength(5);
    expect(t.calls).toEqual([{ unit: "flagship-daemon", lines: 5 }]);
  });

  it("refuses a unit that is not allowlisted and reads nothing", async () => {
    const t = rig();
    const r = await t.post({ command: command("ssh", 10, "c".repeat(32)) });
    expect(r?.status).toBe(400);
    expect(JSON.parse(r!.body as string).code).toBe("unit-not-allowed");
    expect(t.calls).toEqual([]);
  });

  it("does not read twice for one command: the repeat is told to sign a new one", async () => {
    const t = rig();
    const c = command("flagship-daemon", 2, "d".repeat(32));
    expect((await t.post({ command: c }))?.status).toBe(200);
    const again = await t.post({ command: c });
    expect(again?.status).toBe(409);
    expect(JSON.parse(again!.body as string).code).toBe("already-read");
    expect(t.calls).toHaveLength(1);
  });

  it("refuses a malformed body and any other method, and ignores other paths", async () => {
    const t = rig();
    expect((await t.post({}))?.status).toBe(400);
    const h = buildJournalHttp({ reader: reader(), submit: async () => ({ ok: false as const, code: "x" }) });
    expect((await h({ method: "GET", path: "/api/journal", headers: {}, body: Buffer.alloc(0) } as HttpRequest))?.status).toBe(405);
    expect(await h({ method: "POST", path: "/api/other", headers: {}, body: Buffer.alloc(0) } as HttpRequest)).toBeNull();
  });
});
