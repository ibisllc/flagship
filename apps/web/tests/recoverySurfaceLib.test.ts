// The recovery surface's own code (public/recovery): its protocol ports are copies of public/webapp/lib (one tested
// implementation per protocol, served from each origin's own files: no script is shared at run time), and its record
// v4 escrow reads packages/protocol/test-vectors/recovery-record-v4 like the TypeScript, Swift and Kotlin ports.
import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import {
  SurfaceRefusal,
  compareRecoveryWithState,
  escrowDigest,
  openEscrowUmk,
  openEscrowUmks,
  openRecordV4,
  recoveryMaster,
  recoveryPrfSalt,
  recoveryRecipientKeyId,
  recoveryWrapKey,
  sealEscrowUmk,
  sealRecordV4,
} from "../public/recovery/rsSurface.js";
import { setMldsaWasmBytesForTests } from "../public/recovery/lib/mldsaWasm.js";

const PUB = join(__dirname, "../public");
const V = JSON.parse(readFileSync(join(__dirname, "../../../packages/protocol/test-vectors/recovery-record-v4/vectors.json"), "utf8"));
const unhex = (s: string) => Uint8Array.from(Buffer.from(s, "hex"));
const h = (b: Uint8Array) => Buffer.from(b).toString("hex");
const code = (f: () => unknown): string => {
  try {
    f();
    return "ok";
  } catch (e) {
    if (e instanceof SurfaceRefusal) return (e as SurfaceRefusal & { code: string }).code;
    throw e;
  }
};

describe("the surface's protocol ports are the webapp's, byte for byte", () => {
  for (const f of ["lib/authState.js", "lib/revocation.js", "lib/credential.js", "lib/edKey.js", "lib/enrolmentV3.js", "lib/mldsaWasm.js", "lib/voiciCore.js", "vendor/noble-post-quantum/pq-seal.js", "vendor/noble-post-quantum/pq-verify.js", "vendor/mldsa-wasm/mldsa65.wasm"]) {
    it(f, () => {
      expect(readFileSync(join(PUB, "recovery", f)).equals(readFileSync(join(PUB, "webapp", f)))).toBe(true);
    });
  }
});

describe("recovery-record-v4 vectors (the surface's port)", () => {
  for (const c of V.cases) {
    it(c.name, async () => {
      const i = c.input;
      if (c.kind === "derive") {
        let out: unknown;
        expect(code(() => {
          const m = recoveryMaster(i.passphrase, i.accountId, i.personId);
          out = { master: h(m), prfSalt: h(recoveryPrfSalt(m)) };
        })).toBe(c.expect);
        if (c.expect === "ok") expect(out).toEqual(c.output);
      } else if (c.kind === "recipient") {
        expect(recoveryRecipientKeyId(unhex(i.passkeyCredentialId))).toBe(c.output.recipientKeyId);
      } else if (c.kind === "seal") {
        let blob = "";
        expect(code(() => { blob = sealRecordV4(i.plaintext, unhex(i.prfOut), i.recipientKeyId, unhex(i.nonce)); })).toBe(c.expect);
        if (c.expect === "ok") {
          expect(blob).toBe(c.output.blob);
          expect(h(recoveryWrapKey(unhex(i.prfOut), i.plaintext.accountId, i.plaintext.personId, i.recipientKeyId))).toBe(c.output.wrapKey);
          expect(escrowDigest(blob)).toBe(c.output.escrowDigest);
        }
      } else if (c.kind === "open") {
        let p: unknown;
        expect(code(() => { p = openRecordV4(i.blob, unhex(i.prfOut), i.accountId, i.personId, i.recipientKeyId); })).toBe(c.expect);
        if (c.expect === "ok") expect(p).toEqual(c.output.plaintext);
      } else if (c.kind === "umk-seal") {
        expect(sealEscrowUmk({ escrowKemPub: unhex(c.output.escrowKemPub), accountId: i.accountId, personId: i.personId, umkEpoch: i.umkEpoch, umk: unhex(i.umk), srk: unhex(i.srk), issuedAt: i.issuedAt, eseed: unhex(i.eseed) })).toBe(c.output.seal);
      } else if (c.kind === "umk-open") {
        let out: unknown;
        expect(code(() => {
          const o = openEscrowUmk(unhex(i.escrowKemSeed), i.accountId, i.personId, i.umkEpoch, i.seal);
          out = { umk: h(o.umk), srk: h(o.srk) };
        })).toBe(c.expect);
        if (c.expect === "ok") expect(out).toEqual(c.output);
      } else if (c.kind === "umk-open-any") {
        let out: unknown;
        expect(code(() => {
          out = { opened: openEscrowUmks(unhex(i.escrowKemSeed), i.accountId, i.personId, i).map((o: { umkEpoch: number; umk: Uint8Array; srk: Uint8Array }) => ({ umkEpoch: o.umkEpoch, umk: h(o.umk), srk: h(o.srk) })) };
        })).toBe(c.expect);
        if (c.expect === "ok") expect(out).toEqual(c.output);
      } else if (c.kind === "compare") {
        setMldsaWasmBytesForTests(new Uint8Array(readFileSync(join(PUB, "recovery/vendor/mldsa-wasm/mldsa65.wasm"))));
        expect(await compareRecoveryWithState({ plaintext: i.plaintext, blobHex: i.blob, umk: i.umk ? unhex(i.umk) : null, state: i.state })).toBe(c.expect);
      } else {
        throw new Error(`unknown kind ${c.kind}`);
      }
    });
  }
});
