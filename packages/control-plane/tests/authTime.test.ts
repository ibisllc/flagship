import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { ed, parseAuthTime, verifyAuthTime, type CaTrustChain } from "@flagship/protocol";
import { handleAuthTime } from "../src/pubkeyCert.js";
import { handleSignedTime } from "../src/signedTime.js";
import { verifySignedTime } from "@flagship/protocol";

const K = JSON.parse(readFileSync(fileURLToPath(new URL("../../protocol/test-vectors/ca-key-pq/vectors.json", import.meta.url)), "utf8"));
const unhex = (s: string) => Uint8Array.from(Buffer.from(s, "hex"));
const priv = unhex(K.caEd25519SeedHex);
const caHybrid = { edSeed: priv, mldsaSeed: unhex(K.caMldsaSeedHex), caPq: K.caPq };
const trust = { holderBindings: [K.holderBinding], caLeasePqPin: K.pin, pinnedMandateHash: "ab".repeat(32) };
const NOW = 1_800_000_000_000;
const ca = { keypair: { privateKey: priv, publicKey: ed.getPublicKey(priv) }, issuer: "flagship-ca" };
const chain = { authorizedCaKeys: () => [Buffer.from(ca.keypair.publicKey).toString("hex")] } as unknown as CaTrustChain;
const NONCE = "00112233445566778899aabbccddeeff";

describe("GET /api/auth-time", () => {
  it("signs the caller's nonce with the current time, hybrid with the CA's PQ half, and says not to cache it", async () => {
    const r = await handleAuthTime({ ca, caHybrid, now: () => NOW }, NONCE);
    expect(r.status).toBe(200);
    expect(r.headers?.["cache-control"]).toBe("no-store");
    const stamp = parseAuthTime(JSON.parse(JSON.stringify((r.body as { stamp: unknown }).stamp)))!;
    expect(stamp.nowMs).toBe(NOW);
    expect(verifyAuthTime(stamp, NONCE, chain, trust)).toEqual({ ok: true });
  });

  it("without the CA's PQ half the stamp is classical only, which a 0.5 box refuses", async () => {
    const r = await handleAuthTime({ ca, now: () => NOW }, NONCE);
    const stamp = parseAuthTime((r.body as { stamp: unknown }).stamp)!;
    expect(stamp.pq).toBeUndefined();
    expect(verifyAuthTime(stamp, NONCE, chain, trust)).toEqual({ ok: false, reason: "pq-required" });
  });

  it("POST /api/time answers hybrid with the CA's PQ half, classical only without it", () => {
    const nonce = "cd".repeat(32);
    const withPq = handleSignedTime({ ca, caHybrid, now: () => NOW }, { nonce });
    expect(verifySignedTime(JSON.parse(JSON.stringify(withPq.body)), nonce, chain, trust)).toEqual({ ok: true, timeMs: NOW });
    const classical = handleSignedTime({ ca, now: () => NOW }, { nonce });
    expect(verifySignedTime(classical.body, nonce, chain, trust)).toEqual({ ok: false, code: "pq-required" });
  });

  it("refuses a missing or malformed nonce", async () => {
    expect((await handleAuthTime({ ca }, null)).status).toBe(400);
    expect((await handleAuthTime({ ca }, "short")).status).toBe(400);
    expect((await handleAuthTime({ ca }, NONCE.toUpperCase())).status).toBe(400);
  });

  it("refuses to sign when the CA gate is enforced and the key is not authorized", async () => {
    const r = await handleAuthTime({ ca, caGate: { caTrustChain: null, enforce: true, log: () => {} } }, NONCE);
    expect(r.status).toBe(403);
  });
});
