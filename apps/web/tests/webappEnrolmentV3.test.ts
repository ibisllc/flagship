// The webapp's enrolment v3 port (public/webapp/lib/enrolmentV3.js) against packages/protocol/test-vectors/enrolment-v3
// (pq-suites.md §34.4-§34.5, §31.5); credential seeds come from test-vectors/credential fixtures.
import { beforeAll, describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { setMldsaWasmBytesForTests } from "../public/webapp/lib/mldsaWasm.js";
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
} from "../public/webapp/lib/enrolmentV3.js";
import * as surfaceCopy from "../public/recovery/lib/enrolmentV3.js";
import { verifyHop } from "../public/webapp/lib/authState.js";

const ROOT = join(__dirname, "../../..");
const V = JSON.parse(readFileSync(join(ROOT, "packages/protocol/test-vectors/enrolment-v3/vectors.json"), "utf8"));
const CV = JSON.parse(readFileSync(join(ROOT, "packages/protocol/test-vectors/credential/vectors.json"), "utf8"));
const b = (x: string) => Uint8Array.from(Buffer.from(x, "hex"));
const h = (x: Uint8Array) => Buffer.from(x).toString("hex");
const code = (f: () => unknown): string => {
  try {
    f();
    return "ok";
  } catch (e) {
    if (e instanceof EnrolError || e instanceof surfaceCopy.EnrolError) return (e as EnrolError & { code: string }).code;
    throw e;
  }
};
function secretsOf(name: string) {
  const f = CV.fixtures.credentials[name];
  return {
    edSeed: b(f.edSeed),
    mldsaSeed: b(f.mldsaXi),
    kemUnlockSeed: b(f.kemUnlockSeed),
    ...(f.record.kemBackupPub ? { kemBackupSeed: b(f.kemBackupSeed) } : {}),
  };
}

/** The stand-in for P46 the vectors name: a receipt under the fixture key is verified at `now`. */
function verifyReceipt(r: any) {
  return r && typeof r === "object" && r.sig?.key === V.fixtures.receiptKeyId && r.accountId === V.fixtures.accountId
    ? { accountId: r.accountId, version: r.version, stateHash: r.stateHash, pending: r.pending, issuedAt: r.issuedAt, firstVerifiedAt: V.now, elapsedSinceVerifyMs: 0, verifiedThisBoot: true }
    : "receipt-bad";
}
const hexAll = (o: Record<string, Uint8Array>) => Object.fromEntries(Object.entries(o).map(([k, v]) => [k, h(v)]));

beforeAll(() => setMldsaWasmBytesForTests(new Uint8Array(readFileSync(join(ROOT, "apps/web/public/webapp/vendor/mldsa-wasm/mldsa65.wasm")))));

describe("enrolment-v3 vectors (webapp)", () => {
  for (const c of V.cases) {
    it(`${c.kind}: ${c.name} → ${c.expect}`, async () => {
      const i = c.input;
      if (c.kind === "request") {
        expect(code(() => parseEnrolRequest(i.message))).toBe(c.expect);
        if (c.expect === "ok") {
          const r = parseEnrolRequest(i.message);
          expect({ credId: r.credId, recordHash: r.recordHash, fingerprint: credentialFingerprint(r.credId) }).toEqual(c.output);
        }
      } else if (c.kind === "proof") {
        const secret = {
          accountId: i.accountId,
          challenge: i.secret.challenge,
          credId: CV.fixtures.credentials[i.credential].credId,
          ssU: b(i.secret.ssU),
          ctU: b(i.challenge.ctUnlock),
          ...(i.secret.ssB ? { ssB: b(i.secret.ssB), ctB: b(i.challenge.ctBackup) } : {}),
          used: false, verified: false, resultIssued: false,
        };
        const first = verifyEnrolProof(i.record, secret, i.transcript, i.proof);
        expect(i.twice ? verifyEnrolProof(i.record, secret, i.transcript, i.proof) : first).toBe(c.expect);
        if (c.expect === "ok") {
          const f = CV.fixtures.credentials[i.credential];
          const again = await enrolProve(secretsOf(i.credential), { record: f.record, credId: f.credId, recordHash: f.recordHash }, i.challenge, i.transcript, { deterministic: true });
          expect(again).toEqual(i.proof);
        }
      } else if (c.kind === "matrix") {
        expect(enrolSecretsAllowed(i.kind, i.permissions)).toEqual(c.output.secrets);
      } else if (c.kind === "result") {
        const f = CV.fixtures.credentials[i.credential];
        for (const lib of [{ acceptEnrolResult }, surfaceCopy]) {
          const run = () => lib.acceptEnrolResult({
            message: i.message, credId: f.credId, recordHash: f.recordHash, requested: i.requested, channel: i.channel,
            kemBackupSeed: secretsOf(i.credential).kemBackupSeed, now: V.now, verifyReceipt,
          });
          expect(code(run)).toBe(c.expect);
          if (c.expect === "ok") {
            const r = run();
            expect({ version: r.state.body.version, stateHash: r.state.stateHash, permissions: r.permissions, secrets: hexAll(r.secrets), stored: r.stored }).toEqual(c.output);
          }
        }
      } else if (c.kind === "stored") {
        const run = () => openStoredEnrolSecrets(i.stored, i.trusted, secretsOf(i.credential).kemBackupSeed);
        expect(code(run)).toBe(c.expect);
        if (c.expect === "ok") expect({ secrets: hexAll(run()) }).toEqual(c.output);
      } else if (c.kind === "grant") {
        const states: any[] = [];
        for (const hop of i.hops) {
          const r = verifyHop(states[states.length - 1] ?? null, hop, undefined, V.now);
          if (!r.ok) throw new Error(r.code);
          states.push(r.state);
        }
        const run = () =>
          acceptGrantDelivery({ message: i.message, states, entries: i.hops, head: states[states.length - 1], credId: CV.fixtures.credentials[i.credential].credId, kemBackupSeed: secretsOf(i.credential).kemBackupSeed, now: V.now });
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
