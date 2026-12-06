// The TypeScript reader of test-vectors/command-v1 (pq-suites.md §29 R2). The Rust verifier
// (rust/crates/flagship-crypto/tests/command_v1_vectors.rs) and the Swift, Kotlin and webapp signers read the same file.
import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import {
  InMemoryCommandReplayStore,
  accessExecutionBytes,
  accessExecutionVerdict,
  commandOpId,
  hybridSigKeygen,
  hybridSign,
  pqKeyId,
  SUITE_HYBRID_SIG_ED25519_MLDSA65_V1,
  receiptKeyCertStatement,
  signHeadReceipt,
  signReceiptKeyCert,
  verifyAccessExecutionReceipt,
  TAG_ACCESS_EXECUTION,
  acknowledgeUnknownOp,
  commandCanonical,
  credentialId,
  recordHash,
  commandHash,
  commandVerdict,
  opBinding,
  opIdIntentAt,
  payloadHash,
  receiptFreshness,
  runCommandOnce,
  signCommand,
  verifyCommand,
  type Command,
  type CommandContext,
  type CommandRunResult,
  type VerifiedHeadReceipt,
} from "../src/index.js";
import { hexToBytes } from "../src/webEnvelope.js";

const V = JSON.parse(readFileSync(resolve(__dirname, "../test-vectors/command-v1/vectors.json"), "utf8"));
const creds = V.fixtures.credentials as Record<string, { id: string; edSeed: string; mldsaXi: string; recordHash: string; record: { edPub: string; mldsaPub: string } }>;
const head = V.fixtures.head;
const records = Object.fromEntries(Object.values(creds).map((c) => [c.recordHash, c.record]));

function ctx(verifier: string, receipts: VerifiedHeadReceipt[]): CommandContext {
  return {
    head,
    records,
    serverId: verifier === "com" ? null : V.fixtures.servers[verifier].serverId,
    now: V.now,
    freshness: () => receiptFreshness({ accountId: head.body.accountId, version: head.body.version, stateHash: head.stateHash }, receipts),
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
      expect(opBinding(cmd)).toBe(c.output.opBinding);
      expect(opIdIntentAt(cmd.payload.opId)).toBe(c.output.intentAt);
      const as = creds[c.input.signAs]!;
      const s = signCommand(cmd, hexToBytes(as.edSeed), hexToBytes(as.mldsaXi), { deterministic: true });
      expect(s.sig).toEqual(c.output.sig);
      expect(commandHash(s)).toBe(c.output.commandHash);
    });
  }

  for (const c of V.cases.filter((x: { kind: string }) => x.kind === "verify")) {
    it(`verify: ${c.name} → ${c.expect}`, () => {
      const x = ctx(c.input.verifier, c.input.receipts);
      expect(verifyCommand(c.input.command, x)).toBe(c.expect);
      if (c.expect === "ok") {
        const v = commandVerdict(c.input.command, x);
        if (!v.ok) throw new Error("not ok");
        expect({ family: v.family, sensitive: v.sensitive, fresh: v.fresh, target: v.spec.target, opBinding: opBinding(v.cmd) }).toEqual(c.output);
      }
    });
  }

  for (const c of V.cases.filter((x: { kind: string }) => x.kind === "replay")) {
    it(`replay: ${c.name} → ${c.expect}`, async () => {
      const store = new InMemoryCommandReplayStore();
      const x = ctx(c.input.verifier, c.input.receipts);
      let last: CommandRunResult | undefined;
      let runs = 0;
      for (const step of c.input.steps) {
        if (step.do === "restart") {
          store.restart();
          continue;
        }
        if (step.do === "fail-next-write") {
          store.failNextBurn = true;
          continue;
        }
        const v = commandVerdict(step.command, x);
        if (!v.ok) throw new Error(`step command refused: ${v.code}`);
        const go = (execute: () => Promise<unknown>) => runCommandOnce(store, v.cmd as Command, v.spec, v.family, V.now, execute);
        if (step.do === "ack") {
          last = await go(() => acknowledgeUnknownOp(store, v.cmd as Command, V.now));
          continue;
        }
        if (step.do === "start") {
          // Reserved, marked running, and the effect never settles in this test.
          void go(() => {
            runs++;
            return new Promise(() => {});
          });
          await new Promise((r) => setTimeout(r, 0));
          continue;
        }
        if (step.do === "crash-before-dispatch") {
          store.failNextRun = true;
          expect(await go(async () => void runs++)).toEqual({ ok: false, code: "nonce-store-failed" });
          continue;
        }
        if (step.do === "run-fail") {
          await expect(go(async () => {
            runs++;
            throw new Error("the effect failed");
          })).rejects.toThrow("the effect failed");
          continue;
        }
        last = await go(async () => {
          runs++;
          return { installed: true };
        });
      }
      const got = last!.ok ? (last!.alreadyDone ? "already-done" : "ok") : last!.code;
      expect(got).toBe(c.expect);
      expect(runs).toBe(c.runs);
      if (last!.ok) {
        const want = c.output.outcome !== undefined ? { outcome: last!.outcome } : {};
        expect({ state: last!.state, ...(last!.reason !== undefined ? { reason: last!.reason } : {}), ...want }).toEqual(c.output);
      }
    });
  }
});


describe("receipt-backed access journal", () => {
  it("reads the shared hybrid execution receipt vector", () => {
    const vector = JSON.parse(readFileSync(resolve(__dirname, "../test-vectors/command-v1/access-execution.json"), "utf8"));
    const { command, receipt, stk, caPin, transcript } = vector;
    const { serverId } = command;
    const context = { head: { ...head, body: { ...head.body, servers: [{ serverId }] } }, records, serverId };
    expect(new TextDecoder().decode(accessExecutionBytes(command, receipt))).toBe(transcript);
    expect(verifyAccessExecutionReceipt(command, receipt, context, { ed: stk.slice(0, 64), mldsa: stk.slice(64) },
      { keyIds: caPin }, V.now + 86_400_000 * 100)).toEqual(command);
  });

  it("authenticates an accepted command after its window and refuses a changed command or missing head proof", () => {
    const credential = creds["admin-phone"]!;
    const ts = V.now as number;
    const key = (mark: number) => new Uint8Array(32).fill(mark);
    const ca = hybridSigKeygen(key(10), key(11));
    const receipt = hybridSigKeygen(key(12), key(13));
    const stk = hybridSigKeygen(key(14), key(15));
    const hex = (bytes: Uint8Array) => Buffer.from(bytes).toString("hex");
    const serverId = hex(pqKeyId(SUITE_HYBRID_SIG_ED25519_MLDSA65_V1, stk.publicKey));
    const context = { head: { ...head, body: { ...head.body, servers: [{ serverId }] } }, records, serverId };
    const cert = signReceiptKeyCert(receiptKeyCertStatement(receipt.publicKey, ts - 1000, ts + 60_000), key(10), key(11));
    const pin = { keyIds: [receiptKeyCertStatement(ca.publicKey, ts - 1000, ts + 60_000).keyId] };
    const proof = signHeadReceipt({
      accountId: head.body.accountId, version: head.body.version, stateHash: head.stateHash, pending: "none", issuedAt: ts,
    }, receipt.secretKey);
    const command = signCommand({
      v: 1, op: "members.access-mode", accountId: head.body.accountId, signer: credential.id,
      authVersion: head.body.version, stateHash: head.stateHash, serverId, issuedAt: ts, expiresAt: ts + 60_000,
      nonce: "ab".repeat(16), payload: { ref: "alice--notes", mode: "open", opId: commandOpId(ts) },
    }, hexToBytes(credential.edSeed), hexToBytes(credential.mldsaXi));
    const body = { v: 1 as const, executedAt: ts + 1, headReceipt: proof, receiptKey: cert };
    const signed = { ...body, signature: hex(hybridSign(stk.secretKey, TAG_ACCESS_EXECUTION, accessExecutionBytes(command, body))) };
    expect(accessExecutionVerdict(command, body, context, pin)).toEqual(command);
    const sk = { ed: hex(stk.publicKey.subarray(0, 32)), mldsa: hex(stk.publicKey.subarray(32)) };
    expect(verifyAccessExecutionReceipt(command, signed, context, sk, pin, ts + 86_400_000 * 100)).toEqual(command);
    expect(verifyAccessExecutionReceipt(command, undefined, context, sk, pin, ts + 2)).toBeNull();
    expect(verifyAccessExecutionReceipt(command, { ...signed, executedAt: ts + 2 }, context, sk, pin, ts + 3)).toBeNull();
    expect(verifyAccessExecutionReceipt(command, signed, context, { ...sk, ed: hex(ca.publicKey.subarray(0, 32)) }, pin, ts + 2)).toBeNull();
    expect(accessExecutionVerdict(command, { ...body, headReceipt: { ...proof, version: proof.version + 1 } }, context, pin)).toBeNull();
  });
});
