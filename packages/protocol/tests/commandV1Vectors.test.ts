// The TypeScript reader of test-vectors/command-v1 (pq-suites.md §29). The Rust verifier
// (rust/crates/flagship-crypto/tests/command_v1_vectors.rs) and the Swift, Kotlin and webapp signers read the same file.
import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import {
  InMemoryCommandReplayStore,
  commandCanonical,
  credentialId,
  recordHash,
  commandHash,
  commandVerdict,
  payloadHash,
  runCommandOnce,
  signCommand,
  verifyCommand,
  type Command,
  type CommandContext,
} from "../src/index.js";
import { freshness } from "../src/commandStandIn.js";
import { hexToBytes } from "../src/webEnvelope.js";

const V = JSON.parse(readFileSync(resolve(__dirname, "../test-vectors/command-v1/vectors.json"), "utf8"));
const creds = V.fixtures.credentials as Record<string, { id: string; edSeed: string; mldsaXi: string; recordHash: string; record: { edPub: string; mldsaPub: string } }>;
const head = V.fixtures.head;
const records = Object.fromEntries(Object.values(creds).map((c) => [c.recordHash, c.record]));
const adminIds = new Set<string>(head.body.credentials.filter((c: { permissions: string[] }) => c.permissions.includes("admin")).map((c: { id: string }) => c.id));

function ctx(verifier: string, checkpoints: { version: number; stateHash: string; issuedAt: number }[]): CommandContext {
  return {
    head,
    records,
    serverId: verifier === "com" ? null : V.fixtures.servers[verifier].serverId,
    now: V.now,
    freshness: (cmd) => freshness({ version: head.body.version, stateHash: head.stateHash, adminIds }, checkpoints, V.now, cmd),
  };
}

describe("command-v1 vectors", () => {
  it("fixture ids and record hashes match credential.ts (§26.2, §27.1)", () => {
    for (const c of Object.values(creds)) {
      expect(credentialId(hexToBytes(c.record.edPub), hexToBytes(c.record.mldsaPub))).toBe(c.id);
      expect(recordHash(c.record as unknown as Parameters<typeof recordHash>[0])).toBe(c.recordHash);
    }
  });

  for (const c of V.cases.filter((x: { kind: string }) => x.kind === "canonical")) {
    it(`canonical: ${c.name}`, () => {
      const cmd = c.input.command;
      expect(commandCanonical(cmd)).toBe(c.output.canonical);
      expect(payloadHash(cmd.payload)).toBe(c.output.payloadHash);
      const as = creds[c.input.signAs]!;
      const s = signCommand(cmd, hexToBytes(as.edSeed), hexToBytes(as.mldsaXi), { deterministic: true });
      expect(s.sig).toEqual(c.output.sig);
      expect(commandHash(s)).toBe(c.output.commandHash);
    });
  }

  for (const c of V.cases.filter((x: { kind: string }) => x.kind === "verify")) {
    it(`verify: ${c.name} → ${c.expect}`, () => {
      const x = ctx(c.input.verifier, c.input.checkpoints);
      expect(verifyCommand(c.input.command, x)).toBe(c.expect);
      if (c.expect === "ok") {
        const v = commandVerdict(c.input.command, x);
        if (!v.ok) throw new Error("not ok");
        expect({ family: v.family, sensitive: v.sensitive, target: v.spec.target }).toEqual(c.output);
      }
    });
  }

  for (const c of V.cases.filter((x: { kind: string }) => x.kind === "replay")) {
    it(`replay: ${c.name} → ${c.expect}`, async () => {
      const store = new InMemoryCommandReplayStore();
      const x = ctx(c.input.verifier, c.input.checkpoints);
      let last: string | undefined;
      let runs = 0;
      const pending: Promise<unknown>[] = [];
      for (const step of c.input.steps) {
        if (step.do === "restart") {
          store.restart();
          continue;
        }
        if (step.do === "fail-next-burn") {
          store.failNextBurn = true;
          continue;
        }
        const v = commandVerdict(step.command, x);
        if (!v.ok) throw new Error(`step command refused: ${v.code}`);
        if (step.do === "start") {
          // Burned and left running: the executor never settles in this test.
          pending.push(runCommandOnce(store, v.cmd as Command, v.spec, v.family, V.now, () => { runs++; return new Promise(() => {}); }));
          await new Promise((r) => setTimeout(r, 0));
          continue;
        }
        const r = await runCommandOnce(store, v.cmd as Command, v.spec, v.family, V.now, async () => { runs++; return { installed: true }; });
        last = r.ok ? (r.alreadyDone ? "already-done" : "ok") : r.code;
      }
      expect(last).toBe(c.expect);
      expect(runs).toBe(c.expect === "nonce-store-failed" ? 0 : 1);
    });
  }
});
