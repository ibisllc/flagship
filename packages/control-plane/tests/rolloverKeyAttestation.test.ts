/**
 * `.com`'s rollover-key attestation (rolloverKeyAttestation.ts): only a device current after an account-key change
 * gets one, for the key its signed request names.
 */
import { describe, expect, it } from "vitest";
import {
  ed,
  parseAccountKeyAttestation,
  signAccountDirectoryRequest,
  signRolloverKeyAttestationRequest,
  verifyCaSignedAccountKeyAttestation,
  type CaTrustChain,
} from "@flagship/protocol";
import { InMemoryStorage } from "@flagship/storage";
import { handleRolloverKeyAttestation, type RolloverKeyAttestationDeps } from "../src/rolloverKeyAttestation.js";

const NOW = 1_800_000_000_000;
const U = "bob";
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const rnd = (n: number) => crypto.getRandomValues(new Uint8Array(n));
const kp = (seed = rnd(32)) => ({ privateKey: seed, publicKey: ed.getPublicKey(seed) });

async function fixture(keyEpoch = 1) {
  const s = new InMemoryStorage();
  await s.usernames.put({ username: U, irkPubHex: hex(kp().publicKey), aidPubHex: hex(kp().publicKey), adminRootPubHex: hex(kp().publicKey), claimedAt: NOW - 1000, ...(keyEpoch ? { keyEpoch } : {}) });
  const kept = { id: hex(rnd(16)), key: kp() };
  const removed = { id: hex(rnd(16)), key: kp() };
  await s.deviceIdentities.put({ accountId: U, deviceId: kept.id, devicePubHex: hex(kept.key.publicKey), platformClass: "web", createdAt: NOW - 500, lastSeenAt: NOW, revokedAt: null });
  await s.deviceIdentities.put({ accountId: U, deviceId: removed.id, devicePubHex: hex(removed.key.publicKey), platformClass: "web", createdAt: NOW - 400, lastSeenAt: NOW, revokedAt: NOW - 10 });
  const seen = new Set<string>();
  const ca = kp();
  const deps: RolloverKeyAttestationDeps = {
    ca: { keypair: ca } as RolloverKeyAttestationDeps["ca"],
    usernames: s.usernames,
    identities: s.deviceIdentities,
    nonces: { claim: async (k: string) => (seen.has(k) ? false : (seen.add(k), true)) } as RolloverKeyAttestationDeps["nonces"],
    now: () => NOW,
  };
  return { deps, kept, removed, ca };
}

type Dev = { id: string; key: ReturnType<typeof kp> };
const path = (d: Dev) => `/api/accounts/${U}/devices/${d.id}/rollover-key-attestation`;
function call(fx: Awaited<ReturnType<typeof fixture>>, d: Dev, opts: { keyPubHex?: string; issuedAt?: number; deviceId?: string; signer?: ReturnType<typeof kp> } = {}) {
  const request = { username: U, deviceId: opts.deviceId ?? d.id, keyPubHex: opts.keyPubHex ?? hex(kp().publicKey), issuedAt: opts.issuedAt ?? NOW };
  const auth = { request: { accountId: U, deviceId: d.id, signerPubHex: hex(d.key.publicKey), method: "POST", path: path(d), requestId: hex(rnd(16)), issuedAt: NOW } };
  const signature = hex(signRolloverKeyAttestationRequest(request, opts.signer ?? d.key));
  return {
    request,
    run: () => handleRolloverKeyAttestation(fx.deps, U, d.id, { ...auth, signature: signAccountDirectoryRequest(auth.request, d.key) }, { request, signature }),
  };
}

describe(".com rollover-key attestation", () => {
  it("attests the named key, kind rollover, for a device current after a change", async () => {
    const fx = await fixture();
    const c = call(fx, fx.kept);
    const res = await c.run();
    expect(res.status).toBe(200);
    const a = parseAccountKeyAttestation((res.body as { attestation: unknown }).attestation)!;
    expect(a.keyKind).toBe("rollover");
    expect(a.keyPubHex).toBe(c.request.keyPubHex);
    const chain = { authorizedCaKeys: () => [hex(fx.ca.publicKey)] } as unknown as CaTrustChain;
    expect(verifyCaSignedAccountKeyAttestation(a, chain, NOW + 1000)).toEqual({ ok: true });
    // Names no account.
    expect(JSON.stringify(a)).not.toContain(U);
  });

  it("refuses a removed device", async () => {
    const fx = await fixture();
    const res = await call(fx, fx.removed).run();
    expect(res.status).toBe(403);
    expect((res.body as { code?: string }).code).toBe("device-removed");
  });

  it("refuses a request body signed by another key, naming another device, or stale", async () => {
    const fx = await fixture();
    expect((await call(fx, fx.kept, { signer: kp() }).run()).status).toBe(403);
    expect((await call(fx, fx.kept, { deviceId: fx.removed.id }).run()).status).toBe(400);
    expect((await call(fx, fx.kept, { issuedAt: NOW - 10 * 60_000 }).run()).status).toBe(403);
    expect((await call(fx, fx.kept, { keyPubHex: "00".repeat(32) }).run()).status).toBe(400);
  });

  it("refuses an account that never changed its key", async () => {
    const fx = await fixture(0);
    const res = await call(fx, fx.kept).run();
    expect(res.status).toBe(409);
    expect((res.body as { code?: string }).code).toBe("no-key-change");
  });
});
