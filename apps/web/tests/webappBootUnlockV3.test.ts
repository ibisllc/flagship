// The webapp's boot unlock v3 client (pq-suites.md §30.4-§30.9): the request vectors verify in JS with the TS codes, and
// a reply or lease the browser builds opens in the TS box-side verifier (which the premount mirrors).
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { randomBytes } from "node:crypto";
import { beforeAll, describe, expect, it } from "vitest";
import { ed25519 } from "@noble/curves/ed25519.js";
import {
  TAG_UNLOCK_AUTHORITY, canonicalJsonBytes, credentialId, hybridSealKeygen, hybridSigKeygen, hybridSign, mldsa65PublicKey,
  openBootReplyV3, sealUnlockWrap, sigKeyId as tsSigKeyId, signSecretRequestV3, verifyAndOpenLeaseV4,
} from "@flagship/protocol";
import { openUnlockWrap, buildBootReplyV3, sealLeaseV4, verifySecretRequestV3, BootUnlockV3Error } from "../public/webapp/lib/bootUnlockV3.js";
import { signCredential } from "../public/webapp/lib/credential.js";
import { setMldsaWasmBytesForTests } from "../public/webapp/lib/mldsaWasm.js";

beforeAll(() => setMldsaWasmBytesForTests(new Uint8Array(readFileSync(join(__dirname, "../public/webapp/vendor/mldsa-wasm/mldsa65.wasm")))));

const V = JSON.parse(readFileSync(new URL("../../../packages/protocol/test-vectors/boot-unlock-v3/vectors.json", import.meta.url), "utf8"));
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const unhex = (h: string) => Uint8Array.from(Buffer.from(h, "hex"));
const rnd = (n: number) => new Uint8Array(randomBytes(n));

describe("webapp boot unlock v3: request vectors", () => {
  for (const c of V.cases.filter((x: { kind: string }) => x.kind === "request")) {
    it(c.name, () => {
      const run = () => verifySecretRequestV3(c.input.wire, unhex(c.input.bootHybridPub), c.input.now);
      if (c.expect === "ok") expect(run()).toBeTruthy();
      else expect(run).toThrowError(expect.objectContaining({ code: c.expect }));
    });
  }
  it("throws the typed error", () => {
    expect(() => verifySecretRequestV3(null, new Uint8Array(1984), 0)).toThrow(BootUnlockV3Error);
  });
});

function world(unlockMode: "approve" | "lease") {
  const stk = hybridSigKeygen(rnd(32), rnd(32));
  const boot = hybridSigKeygen(rnd(32), rnd(32));
  const edSeed = rnd(32);
  const mldsaSeed = rnd(32);
  const edPub = hex(ed25519.getPublicKey(edSeed));
  const mldsaPub = hex(mldsa65PublicKey(mldsaSeed));
  const credId = credentialId(unhex(edPub), unhex(mldsaPub));
  const body = {
    v: 1, accountId: hex(rnd(16)), serverId: tsSigKeyId(stk.publicKey), version: 4, stateHash: hex(rnd(32)), shareGen: 2, shareId: hex(rnd(16)),
    issuedAt: Date.now() - 1000, unlockMode,
    unlockers: [{ id: credId, edPub, mldsaPub, perm: "lease" }, { id: credId, edPub, mldsaPub, perm: "unlock" }],
    recoveryAuthorities: [],
  };
  const projection = { body, sig: hex(hybridSign(stk.secretKey, TAG_UNLOCK_AUTHORITY, canonicalJsonBytes(body))) };
  const sign = (purpose: string, payload: Uint8Array) => signCredential({ edSeed, mldsaSeed }, purpose, payload);
  return { stk, boot, body, projection, credId, sign, kBoot: rnd(64), share: rnd(64) };
}

describe("webapp boot unlock v3: what the browser builds opens on the box", () => {
  it("a reply to a request opens to P = S xor K_boot", async () => {
    const w = world("approve");
    const replySeed = rnd(32);
    const req = signSecretRequestV3(
      {
        serverDomain: "home.alice.flagship.services", bootPubHex: hex(w.boot.publicKey.subarray(0, 32)), bootKeyId: tsSigKeyId(w.boot.publicKey),
        nonce: hex(rnd(32)), replyKemPub: hex(hybridSealKeygen(replySeed).publicKey), issuedAt: Date.now(), expiresAt: Date.now() + 6 * 3_600_000,
        projVersion: w.body.version, projHash: w.body.stateHash, shareGen: w.body.shareGen,
      },
      w.boot.secretKey,
    );
    const checked = verifySecretRequestV3(req, w.boot.publicKey, Date.now());
    const reply = await buildBootReplyV3({ kind: "unlock", accountId: w.body.accountId, serverId: w.body.serverId, request: checked, signer: w.credId, secret: w.share, issuedAt: Date.now() }, w.sign);
    const opened = openBootReplyV3({
      reply, projectionFile: w.projection, stkPub: w.stk.publicKey, floor: 1, bootNow: Date.now(),
      request: { nonce: req.nonce, bootKeyId: req.bootKeyId, replyKemSeed: replySeed }, kBoot: w.kBoot,
    });
    expect(hex(opened.P)).toBe(hex(w.share.map((b, i) => b ^ w.kBoot[i]!)));
  });

  it("a lease opens once and counts its use", async () => {
    const w = world("lease");
    const leaseSeed = rnd(32);
    const now = Date.now();
    const lease = await sealLeaseV4(
      {
        accountId: w.body.accountId, serverId: w.body.serverId, leaseKemPub: hex(hybridSealKeygen(leaseSeed).publicKey), leaseId: hex(rnd(16)), shareGen: w.body.shareGen,
        credId: w.credId, authVersion: w.body.version, projHash: w.body.stateHash, share: w.share, issuedAt: now - 1000, expiresAt: now + 86_400_000, maxUses: 3,
      },
      w.sign,
    );
    const uses = new Map<string, number>();
    const opened = verifyAndOpenLeaseV4({
      lease, projectionFile: w.projection, stkPub: w.stk.publicKey, floor: 1, bootNow: now, leaseKemSeed: leaseSeed, kBoot: w.kBoot,
      store: { uses: (id: string) => uses.get(id) ?? 0, consume: (id: string) => void uses.set(id, (uses.get(id) ?? 0) + 1) },
    });
    expect(hex(opened.P)).toBe(hex(w.share.map((b, i) => b ^ w.kBoot[i]!)));
    expect(uses.get(lease.leaseId)).toBe(1);
  });
});

describe("webapp boot unlock v3: the credential's own wrap", () => {
  it("opens a wrap the box side sealed, and refuses another credential's or a changed one", () => {
    const seed = rnd(32);
    const wrapSeed = { accountId: hex(rnd(16)), serverId: hex(rnd(32)), holder: { id: hex(rnd(32)), kemUnlockPub: hex(hybridSealKeygen(seed).publicKey) }, shareGen: 3, shareId: hex(rnd(16)), authVersion: 5, share: rnd(64), issuedAt: Date.now() };
    const wire = sealUnlockWrap(wrapSeed);
    const expect_ = { accountId: wrapSeed.accountId, serverId: wrapSeed.serverId, credId: wrapSeed.holder.id };
    expect(hex(openUnlockWrap(seed, wire, expect_).share)).toBe(hex(wrapSeed.share));
    expect(() => openUnlockWrap(seed, wire, { ...expect_, credId: hex(rnd(32)) })).toThrowError(expect.objectContaining({ code: "wrong-server" }));
    expect(() => openUnlockWrap(seed, { ...wire, shareGen: 4 }, expect_)).toThrowError(expect.objectContaining({ code: "decrypt-failed" }));
    expect(() => openUnlockWrap(rnd(32), wire, expect_)).toThrowError(expect.objectContaining({ code: "decrypt-failed" }));
  });
});
