// The webapp's enrolment v3 port (public/webapp/lib/enrolmentV3.js) against packages/protocol/test-vectors/enrolment-v3
// (pq-suites.md §34.4); credential seeds come from test-vectors/credential fixtures.
import { beforeAll, describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { setMldsaWasmBytesForTests } from "../public/webapp/lib/mldsaWasm.js";
import { EnrolError, acceptEnrolResult, credentialFingerprint, enrolProve, parseEnrolRequest, verifyEnrolProof } from "../public/webapp/lib/enrolmentV3.js";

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
    if (e instanceof EnrolError) return (e as EnrolError & { code: string }).code;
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
          ssU: b(i.secret.ssU),
          ctU: b(i.challenge.ctUnlock),
          ...(i.secret.ssB ? { ssB: b(i.secret.ssB), ctB: b(i.challenge.ctBackup) } : {}),
        };
        expect(verifyEnrolProof(i.record, secret, i.transcript, i.proof)).toBe(c.expect);
        if (c.expect === "ok") {
          const f = CV.fixtures.credentials[i.credential];
          const again = await enrolProve(secretsOf(i.credential), { record: f.record, credId: f.credId, recordHash: f.recordHash }, i.challenge, i.transcript, { deterministic: true });
          expect(again).toEqual(i.proof);
        }
      } else if (c.kind === "result") {
        const f = CV.fixtures.credentials[i.credential];
        const run = () => acceptEnrolResult({ message: i.message, credId: f.credId, recordHash: f.recordHash, requested: i.requested, kemBackupSeed: secretsOf(i.credential).kemBackupSeed, now: V.now });
        expect(code(run)).toBe(c.expect);
        if (c.expect === "ok") {
          const r = run();
          expect({
            version: r.state.body.version,
            stateHash: r.state.stateHash,
            permissions: r.permissions,
            ...(r.subRoots ? { subRoots: r.subRoots } : {}),
            ...(r.walletKey ? { walletKey: h(r.walletKey) } : {}),
            ...(r.umk ? { umk: h(r.umk) } : {}),
          }).toEqual(c.output);
        }
      } else {
        throw new Error(`unknown kind ${c.kind}`);
      }
    });
  }
});
