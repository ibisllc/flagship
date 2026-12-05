// The TypeScript reader of test-vectors/enrolment-v3 (pq-suites.md §34.4-§34.5, §31.5). The webapp, Swift and Kotlin read
// the same file.
import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import {
  EnrolError,
  acceptEnrolResult,
  acceptGrantDelivery,
  credentialFingerprint,
  enrolProve,
  enrolSecretsAllowed,
  openStoredEnrolSecrets,
  parseEnrolRequest,
  verifyEnrolProof,
  type EnrolChallengeSecret,
} from "../src/enrolmentV3.js";
import { hexToBytes } from "../src/webEnvelope.js";
import { verifyHop, type AuthState } from "../src/authState.js";

const ROOT = resolve(__dirname, "../../..");
const V = JSON.parse(readFileSync(resolve(ROOT, "packages/protocol/test-vectors/enrolment-v3/vectors.json"), "utf8"));
const CV = JSON.parse(readFileSync(resolve(ROOT, "packages/protocol/test-vectors/credential/vectors.json"), "utf8"));
const h = (b: Uint8Array) => Buffer.from(b).toString("hex");
const code = (f: () => unknown): string => {
  try {
    f();
    return "ok";
  } catch (e) {
    if (e instanceof EnrolError) return e.code;
    throw e;
  }
};
function secretsOf(name: string) {
  const f = CV.fixtures.credentials[name];
  return {
    edSeed: hexToBytes(f.edSeed),
    mldsaSeed: hexToBytes(f.mldsaXi),
    kemUnlockSeed: hexToBytes(f.kemUnlockSeed),
    ...(f.record.kemBackupPub ? { kemBackupSeed: hexToBytes(f.kemBackupSeed) } : {}),
  };
}

/** The stand-in for P46 the vectors name: a receipt under the fixture key is verified at `now`. */
function verifyReceipt(r: any) {
  return r && typeof r === "object" && r.sig?.key === V.fixtures.receiptKeyId && r.accountId === V.fixtures.accountId
    ? { accountId: r.accountId, version: r.version, stateHash: r.stateHash, pending: r.pending, issuedAt: r.issuedAt, firstVerifiedAt: V.now, elapsedSinceVerifyMs: 0, verifiedThisBoot: true }
    : ("receipt-bad" as const);
}
const credIdOf = (name: string): string => CV.fixtures.credentials[name].credId;
const hexAll = (o: Record<string, Uint8Array | undefined>) => Object.fromEntries(Object.entries(o).map(([k, v]) => [k, h(v!)]));

describe("enrolment-v3 vectors", () => {
  it("are what the generator writes", async () => {
    const reg = await import("../../../scripts/q01-vectors.mjs");
    const gen = await import("../../../scripts/q01-vectors/enrolment-v3.mjs");
    const fresh = reg.sortKeys(await gen.generate({ fixtures: reg.fixtures(), fx: reg.fx, now: reg.NOW, caseRandom: reg.caseRandom }));
    expect(JSON.stringify(fresh, null, 2) + "\n").toBe(readFileSync(resolve(ROOT, "packages/protocol/test-vectors/enrolment-v3/vectors.json"), "utf8"));
  }, 120_000);

  for (const c of V.cases) {
    it(`${c.kind}: ${c.name} → ${c.expect}`, () => {
      const i = c.input;
      if (c.kind === "request") {
        expect(code(() => parseEnrolRequest(i.message))).toBe(c.expect);
        if (c.expect === "ok") {
          const r = parseEnrolRequest(i.message);
          expect({ credId: r.credId, recordHash: r.recordHash, fingerprint: credentialFingerprint(r.credId) }).toEqual(c.output);
        }
      } else if (c.kind === "proof") {
        const secret: EnrolChallengeSecret = {
          accountId: i.accountId,
          challenge: i.secret.challenge,
          credId: CV.fixtures.credentials[i.credential].credId,
          ssU: hexToBytes(i.secret.ssU),
          ctU: hexToBytes(i.challenge.ctUnlock),
          ...(i.secret.ssB ? { ssB: hexToBytes(i.secret.ssB), ctB: hexToBytes(i.challenge.ctBackup) } : {}),
          used: false, verified: false, resultIssued: false,
        };
        const first = verifyEnrolProof(i.record, secret, i.transcript, i.proof);
        expect(i.twice ? verifyEnrolProof(i.record, secret, i.transcript, i.proof) : first).toBe(c.expect);
        if (c.expect === "ok") {
          const f = CV.fixtures.credentials[i.credential];
          const again = enrolProve(secretsOf(i.credential), { record: f.record, credId: f.credId, recordHash: f.recordHash }, i.challenge, i.transcript, { deterministic: true });
          expect(again).toEqual(i.proof);
        }
      } else if (c.kind === "matrix") {
        expect(enrolSecretsAllowed(i.kind, i.permissions)).toEqual(c.output.secrets);
      } else if (c.kind === "result") {
        const f = CV.fixtures.credentials[i.credential];
        const run = () =>
          acceptEnrolResult({
            message: i.message, credId: f.credId, recordHash: f.recordHash, requested: i.requested, channel: i.channel,
            kemBackupSeed: secretsOf(i.credential).kemBackupSeed, now: V.now, verifyReceipt,
          });
        expect(code(run)).toBe(c.expect);
        if (c.expect === "ok") {
          const r = run();
          expect({ version: r.state.body.version, stateHash: r.state.stateHash, permissions: r.permissions, secrets: hexAll(r.secrets), stored: r.stored }).toEqual(c.output);
        }
      } else if (c.kind === "stored") {
        const run = () => openStoredEnrolSecrets(i.stored, i.trusted, secretsOf(i.credential).kemBackupSeed!);
        expect(code(run)).toBe(c.expect);
        if (c.expect === "ok") expect({ secrets: hexAll(run()) }).toEqual(c.output);
      } else if (c.kind === "grant") {
        const states: AuthState[] = [];
        for (const hop of i.hops) {
          const r = verifyHop(states[states.length - 1] ?? null, hop, undefined, V.now);
          if (!r.ok) throw new Error(r.code);
          states.push(r.state);
        }
        const run = () =>
          acceptGrantDelivery({ message: i.message, states, entries: i.hops, head: states[states.length - 1]!, credId: credIdOf(i.credential), kemBackupSeed: secretsOf(i.credential).kemBackupSeed!, now: V.now });
        expect(code(run)).toBe(c.expect);
        if (c.expect === "ok") {
          const r = run();
          expect({ version: r.version, secrets: hexAll(r.secrets) }).toEqual(c.output);
        }
      } else {
        throw new Error(`unknown kind ${c.kind}`);
      }
    });
  }
});
