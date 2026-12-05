import { describe, expect, it } from "vitest";
import { sha256 } from "@noble/hashes/sha256";
import {
  ed,
  signRecoveryRecord,
  type Keypair,
  type RecoveryRecordV2,
} from "@flagship/protocol";
import { InMemoryStorage } from "@flagship/storage";
import {
  handleDeleteWebauthnRecovery,
  handleFetchWebauthnRecovery,
  handleGatedRecoveryFetch,
  handleUploadWebauthnRecovery,
} from "@flagship/control-plane";
import {
  checkRateLimit,
  endpointFor,
  extractUsernameHash,
  LIMITS,
  type RateLimitEnv,
} from "../../../apps/com/src/rateLimit.js";
import { memoryRateLimits } from "../../../apps/com/test/rateLimitFakes.js";

import { softPasskey } from "../../../tools/live-e2e/lib/softPasskey.js";

/**
 * The cloud-recovery gate keeps nothing derived from the recovery passphrase (0.5, owner decision 2026-12-04):
 * the record v3 claim has no fetch-token or PRF-salt hash, the row stores none, the metadata says nothing about
 * one, and the fetch is gated by the recovery passkey alone. Rate-limit coverage uses the real rateLimit.ts module
 * against an in-process binding stub.
 */

const USERNAME = "alice";
const PK = softPasskey("recovery.flagshipserver.com");

function makeKey(): Keypair {
  const priv = new Uint8Array(32);
  crypto.getRandomValues(priv);
  return { privateKey: priv, publicKey: ed.getPublicKey(priv) };
}
function bytesToHex(b: Uint8Array): string {
  let s = "";
  for (const x of b) s += x.toString(16).padStart(2, "0");
  return s;
}
function bytesToB64(b: Uint8Array): string {
  let s = "";
  for (const x of b) s += String.fromCharCode(x);
  return btoa(s);
}
function sha256Hex(b: Uint8Array): string {
  return bytesToHex(sha256(b));
}

async function setup(irk: Keypair): Promise<InMemoryStorage> {
  const s = new InMemoryStorage();
  await s.usernames.put({ username: USERNAME, irkPubHex: bytesToHex(irk.publicKey), claimedAt: 1 });
  return s;
}

function claimFor(irk: Keypair, over: Partial<RecoveryRecordV2>): RecoveryRecordV2 {
  return {
    op: "put",
    username: USERNAME,
    irkPubHex: bytesToHex(irk.publicKey),
    adminRootPubHex: "none",
    credentialIdHex: PK.credentialIdHex,
    wrappedUmkDigestHex: "00".repeat(32),
    adminRoot: { change: "none" },
    acmeKey: { change: "none" },
    kdfVersion: 1,
    algVersion: 1,
    policy: "passkey-and-passphrase",
    generation: 1,
    nonceHex: bytesToHex(crypto.getRandomValues(new Uint8Array(16))),
    priorDigestHex: "genesis",
    issuedAt: Date.now(),
    ...over,
  };
}

describe("cloud recovery keeps nothing passphrase-derived", () => {
  it("the row, the metadata and the fetch name no fetch token or PRF salt; the fetch needs the passkey", async () => {
    const irk = makeKey();
    const storage = await setup(irk);
    const wrappedUmk = new Uint8Array([1, 2, 3, 4]);
    const claim = claimFor(irk, { wrappedUmkDigestHex: sha256Hex(wrappedUmk) });
    expect(Object.keys(claim)).not.toContain("fetchTokenHashHex");
    const up = await handleUploadWebauthnRecovery(
      { usernames: storage.usernames, webauthnRecovery: storage.webauthnRecovery },
      { claim, signature: bytesToHex(signRecoveryRecord(claim, irk)), wrappedUmk: bytesToB64(wrappedUmk), passkeyAttestationObject: PK.attestationObject },
    );
    expect(up.status).toBe(200);
    const row = await storage.webauthnRecovery.get(USERNAME);
    expect(JSON.stringify(row)).not.toMatch(/fetchToken|prfSalt/);
    const meta = await handleFetchWebauthnRecovery({ webauthnRecovery: storage.webauthnRecovery }, USERNAME);
    expect(JSON.stringify(meta.body)).not.toMatch(/fetchToken|prfSalt|wrappedUmk"/);
    const noPasskey = await handleGatedRecoveryFetch(
      { usernames: storage.usernames, webauthnRecovery: storage.webauthnRecovery, recoveryProofSecret: "s" },
      USERNAME,
      { fetchToken: "ab".repeat(32), issuedAt: Date.now() },
    );
    expect(noPasskey.status).toBe(403);
    expect(JSON.stringify(noPasskey.body)).not.toContain("wrappedUmk\":");
  });

  it("delete reads wrappedUmkHash from the metadata GET (no ciphertext round-trip)", async () => {
    const irk = makeKey();
    const storage = await setup(irk);
    const wrappedUmk = new Uint8Array([1, 2, 3, 4]);
    const put = claimFor(irk, { wrappedUmkDigestHex: sha256Hex(wrappedUmk) });
    await handleUploadWebauthnRecovery(
      { usernames: storage.usernames, webauthnRecovery: storage.webauthnRecovery },
      { claim: put, signature: bytesToHex(signRecoveryRecord(put, irk)), wrappedUmk: bytesToB64(wrappedUmk), passkeyAttestationObject: PK.attestationObject },
    );
    const metaRes = await handleFetchWebauthnRecovery({ webauthnRecovery: storage.webauthnRecovery }, USERNAME);
    const meta = metaRes.body as { credentialId: string; wrappedUmkHash: string; digestHex: string; generation: number };
    expect(meta.wrappedUmkHash).toBe(sha256Hex(wrappedUmk));
    const claim = claimFor(irk, {
      op: "delete", credentialIdHex: meta.credentialId, wrappedUmkDigestHex: meta.wrappedUmkHash,
      generation: meta.generation + 1, priorDigestHex: meta.digestHex,
    });
    const del = await handleDeleteWebauthnRecovery(
      { usernames: storage.usernames, webauthnRecovery: storage.webauthnRecovery },
      USERNAME,
      { claim, signature: bytesToHex(signRecoveryRecord(claim, irk)) },
    );
    expect(del.status).toBe(200);
    expect(await storage.webauthnRecovery.get(USERNAME)).toBeUndefined();
  });
});

describe("rate-limit on the gated fetch", () => {
  /** Real rate-limit counters, held in memory. */
  function counters() {
    return memoryRateLimits().ns;
  }

  it("endpoint matcher classifies POST .../fetch as recovery-by-username", () => {
    expect(endpointFor("POST", "/api/recovery/by-username/abc/fetch")).toBe(
      "recovery-by-username",
    );
    // The metadata GET is metered on its own budget, so the apps' Home reads never spend the 3 attempts.
    expect(endpointFor("GET", "/api/recovery/by-username/abc")).toBe("recovery-meta");
    expect(endpointFor("DELETE", "/api/recovery/by-username/abc")).toBe("recovery-by-username");
    // The bare /api/recovery upload POST is NOT under this endpoint.
    expect(endpointFor("POST", "/api/recovery")).toBeNull();
  });

  it("the admin's code check spends the code budget (5 per 15 min per account); a begin rides the challenge budget", () => {
    expect(endpointFor("POST", "/api/users/Alice/recovery-totp")).toBe("totp-verify");
    expect(endpointFor("POST", "/api/users/Alice/recovery-totp/begin")).toBe("recovery-challenge");
    expect(extractUsernameHash("/api/users/Alice/recovery-totp")).toBe("alice");
    expect(LIMITS["totp-verify"].find((l) => l.axis === "usernameHash")).toMatchObject({ limit: 5, windowSec: 900 });
  });

  it("extractUsernameHash works for both `/fetch` and the bare path", () => {
    expect(extractUsernameHash("/api/recovery/by-username/abc123")).toBe("abc123");
    expect(extractUsernameHash("/api/recovery/by-username/abc123/fetch")).toBe("abc123");
  });

  it("matches OWASP guidance: 3-per-15min per usernameHash", () => {
    const axes = LIMITS["recovery-by-username"];
    const usernameAxis = axes.find((a) => a.axis === "usernameHash");
    expect(usernameAxis).toBeDefined();
    expect(usernameAxis!.limit).toBe(3);
    expect(usernameAxis!.windowSec).toBe(900); // 15 min
  });

  it("4th attempt within the window trips the username-hash axis", async () => {
    const env: RateLimitEnv = { RATE_LIMITS: counters() };
    const input = {
      endpoint: "recovery-by-username" as const,
      ip: "1.2.3.4",
      usernameHash: "abc123",
    };
    for (let i = 0; i < 3; i++) {
      const r = await checkRateLimit(env, input);
      expect(r.limited).toBe(false);
    }
    const fourth = await checkRateLimit(env, input);
    expect(fourth.limited).toBe(true);
    if (fourth.limited) {
      // The per-IP axis (10/h) still has room; the per-usernameHash
      // axis (3 per 15 min) is what refuses the 4th.
      expect(fourth.axis).toBe("usernameHash");
    }
  });

  it("a different usernameHash gets its own budget (axes are per-key)", async () => {
    const env: RateLimitEnv = { RATE_LIMITS: counters() };
    // Burn alice's budget.
    for (let i = 0; i < 3; i++) {
      await checkRateLimit(env, {
        endpoint: "recovery-by-username",
        ip: "1.2.3.4",
        usernameHash: "alice",
      });
    }
    const aliceFourth = await checkRateLimit(env, {
      endpoint: "recovery-by-username",
      ip: "1.2.3.4",
      usernameHash: "alice",
    });
    expect(aliceFourth.limited).toBe(true);
    // Bob is unaffected — different usernameHash, fresh budget.
    const bobFirst = await checkRateLimit(env, {
      endpoint: "recovery-by-username",
      ip: "5.6.7.8",
      usernameHash: "bob",
    });
    expect(bobFirst.limited).toBe(false);
  });
});
