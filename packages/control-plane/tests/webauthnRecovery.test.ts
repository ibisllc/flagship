import { describe, expect, it } from "vitest";
import {
  ed,
  signAdminRootRotation,
  signDeviceCapabilityGrant,
  type DeviceScope,
  signRecoveryRecord,
  type Keypair,
  type RecoveryEscrowChange,
  type RecoveryRecordV2,
} from "@flagship/protocol";
import { InMemoryStorage } from "@flagship/storage";
import { handleApplyAdminRootRotation } from "../src/adminRootRotation.js";
import {
  handleDeleteWebauthnRecovery,
  handleFetchWebauthnRecovery,
  handleGatedRecoveryFetch,
  handleUploadWebauthnRecovery,
} from "../src/webauthnRecovery.js";
import { issueRecoveryChallenge } from "../src/passkeyAssertion.js";
import { recoveryRecordBinding, verifyRecoveryProof } from "../src/recoveryProof.js";
import { softPasskey, type SoftPasskey } from "../../../tools/live-e2e/lib/softPasskey.js";

const USERNAME = "alice";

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
async function sha256Hex(b: Uint8Array): Promise<string> {
  const h = new Uint8Array(await crypto.subtle.digest("SHA-256", b));
  return bytesToHex(h);
}

async function setup(irk: Keypair): Promise<InMemoryStorage> {
  const s = new InMemoryStorage();
  await s.usernames.put({
    username: USERNAME,
    irkPubHex: bytesToHex(irk.publicKey),
    claimedAt: 1,
  });
  return s;
}

const SECRET = "recovery-proof-secret-for-tests";
const RP = "recovery.flagshipserver.com";
const ORIGIN = `https://${RP}`;
const PK = softPasskey(RP);
const PK2 = softPasskey(RP);

/** The passkey-gated fetch, as a recovering device makes it: a fresh challenge, one assertion. */
async function gated(
  storage: InMemoryStorage,
  opts: { passkey?: SoftPasskey; body?: Record<string, unknown>; secret?: string | null; issuedAt?: number } = {},
) {
  const now = Date.now();
  const { challenge } = await issueRecoveryChallenge(SECRET, USERNAME, now);
  const assertion = (opts.passkey ?? PK).assert(challenge, ORIGIN);
  return handleGatedRecoveryFetch(
    {
      usernames: storage.usernames,
      webauthnRecovery: storage.webauthnRecovery,
      ...(opts.secret === null ? {} : { recoveryProofSecret: opts.secret ?? SECRET }),
    },
    USERNAME,
    { issuedAt: opts.issuedAt ?? now, passkey: { challenge, assertion }, ...(opts.body ?? {}) },
  );
}

/**
 * A v2 client: reads the stored record to chain onto it (prior digest, next generation) and says
 * keep / replace / none for each escrow explicitly, as a real client must.
 */
async function buildEnvelope(opts: {
  storage: InMemoryStorage;
  irk: Keypair;
  username?: string;
  credentialId?: string;
  wrappedUmk?: Uint8Array;
  issuedAt?: number;
  /** The recovery passkey the record names (its attestation rides along); null sends none. */
  passkey?: SoftPasskey | null;
  wrappedAcmeAccountKeyB64?: string;
  wrappedAdminRootB64?: string;
  op?: "put" | "delete";
  prior?: string;
  generation?: number;
  adminRoot?: RecoveryEscrowChange;
  acmeKey?: RecoveryEscrowChange;
  /** An admin's signature over the same claim (required on an account that pins an admin root). */
  adminSigner?: Keypair;
}) {
  const username = opts.username ?? USERNAME;
  const existing = await opts.storage.webauthnRecovery.get(username);
  const userRec = await opts.storage.usernames.get(username);
  const wrappedUmk = opts.wrappedUmk ?? new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8]);
  const digestOf = async (b64: string) => sha256Hex(Uint8Array.from(atob(b64), (c) => c.charCodeAt(0)));
  const heldAdmin = existing?.wrappedAdminRootB64;
  const heldAcme = existing?.wrappedAcmeAccountKeyB64;
  const escrow = async (given: string | undefined, held: string | undefined): Promise<RecoveryEscrowChange> =>
    given ? { change: "replace", digestHex: await digestOf(given) }
      : held ? { change: "keep", digestHex: await digestOf(held) }
      : { change: "none" };
  const claim: RecoveryRecordV2 = {
    op: opts.op ?? "put",
    username,
    irkPubHex: bytesToHex(opts.irk.publicKey),
    adminRootPubHex: userRec?.adminRootPubHex ?? "none",
    credentialIdHex: opts.credentialId ?? (opts.passkey === null ? "deadbeef".repeat(4) : (opts.passkey ?? PK).credentialIdHex),
    wrappedUmkDigestHex: await sha256Hex(wrappedUmk),
    adminRoot: opts.adminRoot ?? (await escrow(opts.wrappedAdminRootB64, heldAdmin)),
    acmeKey: opts.acmeKey ?? (await escrow(opts.wrappedAcmeAccountKeyB64, heldAcme)),
    kdfVersion: 1,
    algVersion: 1,
    policy: "passkey-and-passphrase",
    generation: opts.generation ?? (existing ? (existing.signed?.generation ?? 0) + 1 : 1),
    nonceHex: bytesToHex(crypto.getRandomValues(new Uint8Array(16))),
    priorDigestHex: opts.prior ?? (existing ? (existing.signed?.digestHex ?? "legacy") : "genesis"),
    issuedAt: opts.issuedAt ?? Date.now(),
  };
  const signature = bytesToHex(signRecoveryRecord(claim, opts.irk));
  const pk = opts.passkey === null ? null : (opts.passkey ?? PK);
  return {
    claim,
    signature,
    ...(pk && claim.op === "put" && claim.credentialIdHex === pk.credentialIdHex ? { passkeyAttestationObject: pk.attestationObject } : {}),
    ...(opts.adminSigner ? { adminSignature: bytesToHex(signRecoveryRecord(claim, opts.adminSigner)) } : {}),
    wrappedUmk: bytesToB64(wrappedUmk),
    ...(opts.wrappedAdminRootB64 ? { wrappedAdminRoot: opts.wrappedAdminRootB64 } : {}),
    ...(opts.wrappedAcmeAccountKeyB64 ? { wrappedAcmeAccountKey: opts.wrappedAcmeAccountKeyB64 } : {}),
  };
}

async function upload(opts: Parameters<typeof buildEnvelope>[0]) {
  return handleUploadWebauthnRecovery(
    { usernames: opts.storage.usernames, webauthnRecovery: opts.storage.webauthnRecovery },
    await buildEnvelope(opts),
  );
}

describe("webauthn recovery — an admin signs it on an account that pins an admin root", () => {
  async function pinnedSetup(irk: Keypair, adminRoot: Keypair, adminDevice?: Keypair) {
    const s = new InMemoryStorage();
    await s.usernames.put({ username: USERNAME, irkPubHex: bytesToHex(irk.publicKey), claimedAt: 1, adminRootPubHex: bytesToHex(adminRoot.publicKey) });
    if (adminDevice) {
      const grant = { grantId: "admin-grant", username: USERNAME, deviceId: "ab".repeat(16), devicePubKey: adminDevice.publicKey, scopes: ["admin"] as DeviceScope[], issuedAt: 1, expiresAt: Date.now() + 86_400_000 };
      await s.deviceCapabilityGrants.put({
        grantId: grant.grantId, username: USERNAME, deviceId: grant.deviceId, devicePubHex: bytesToHex(adminDevice.publicKey),
        scopesJson: JSON.stringify(grant.scopes), issuedAt: grant.issuedAt, expiresAt: grant.expiresAt,
        signatureHex: bytesToHex(signDeviceCapabilityGrant(grant, adminRoot)), revokedAt: null, signerRoot: "admin-root",
      });
    }
    return s;
  }
  const put = async (storage: InMemoryStorage, irk: Keypair, adminSigner?: Keypair) =>
    handleUploadWebauthnRecovery(
      { usernames: storage.usernames, webauthnRecovery: storage.webauthnRecovery, grants: storage.deviceCapabilityGrants },
      await buildEnvelope({ storage, irk, ...(adminSigner ? { adminSigner } : {}) }),
    );

  it("refuses the account key alone, and another device's key", async () => {
    const irk = makeKey();
    const storage = await pinnedSetup(irk, makeKey());
    const alone = await put(storage, irk);
    expect(alone.status).toBe(403);
    expect((alone.body as { code?: string }).code).toBe("admin-key-required");
    expect((await put(storage, irk, makeKey())).status).toBe(403);
    expect(await storage.webauthnRecovery.get(USERNAME)).toBeUndefined();
  });

  it("takes the admin root's signature, and an admin by grant's own key", async () => {
    const irk = makeKey();
    const adminRoot = makeKey();
    const adminDevice = makeKey();
    const storage = await pinnedSetup(irk, adminRoot, adminDevice);
    expect((await put(storage, irk, adminRoot)).status).toBe(200);
    expect((await put(storage, irk, adminDevice)).status).toBe(200);
  });
});

describe("webauthn recovery — upload", () => {
  it("accepts a valid IRK-signed upload and stores ciphertext", async () => {
    const irk = makeKey();
    const storage = await setup(irk);
    const res = await upload({ storage, irk });
    expect(res.status).toBe(200);
    expect((res.body as { ok: boolean; updated: boolean }).ok).toBe(true);
    expect((res.body as { updated: boolean }).updated).toBe(false);
    const stored = await storage.webauthnRecovery.get(USERNAME);
    expect(stored?.credentialIdHex).toBe(PK.credentialIdHex);
  });

  it("#28 — escrows the ACME account key alongside the UMK; preserves it on a UMK-only re-upload", async () => {
    const irk = makeKey();
    const storage = await setup(irk);
    await upload({ storage, irk, wrappedAcmeAccountKeyB64: "QUNNVC1LRVktQ0lQSEVS" });
    const stored = await storage.webauthnRecovery.get(USERNAME);
    expect(stored?.wrappedAcmeAccountKeyB64).toBe("QUNNVC1LRVktQ0lQSEVS");
    // A later UMK-only refresh (no account-key field) must NOT drop the escrow.
    await upload({ storage, irk, wrappedUmk: new Uint8Array([0xbb]) });
    const after = await storage.webauthnRecovery.get(USERNAME);
    expect(after?.wrappedAcmeAccountKeyB64).toBe("QUNNVC1LRVktQ0lQSEVS");
  });

  it("upsert replaces wrappedUmk + credentialId, preserves createdAt", async () => {
    const irk = makeKey();
    const storage = await setup(irk);
    await upload({ storage, irk, wrappedUmk: new Uint8Array([0xaa]) });
    const first = await storage.webauthnRecovery.get(USERNAME);
    await new Promise((r) => setTimeout(r, 5));
    const res = await upload({
      storage, irk,
      passkey: PK2,
      wrappedUmk: new Uint8Array([0xbb]),
    });
    expect(res.status).toBe(200);
    expect((res.body as { updated: boolean }).updated).toBe(true);
    const second = await storage.webauthnRecovery.get(USERNAME);
    expect(second?.credentialIdHex).toBe(PK2.credentialIdHex);
    expect(second?.createdAt).toBe(first?.createdAt);
    expect(second?.updatedAt).toBeGreaterThan(first!.updatedAt);
  });

  it("rejects malformed body (400)", async () => {
    const irk = makeKey();
    const storage = await setup(irk);
    const res = await handleUploadWebauthnRecovery(
      { usernames: storage.usernames, webauthnRecovery: storage.webauthnRecovery },
      { request: { username: USERNAME }, signature: "00" },
    );
    expect(res.status).toBe(400);
  });

  it("rejects an invalid username shape (400)", async () => {
    const irk = makeKey();
    const storage = await setup(irk);
    const res = await upload({ storage, irk, username: "has spaces" });
    expect(res.status).toBe(400);
  });

  it("rejects a credentialId with bad hex shape (400)", async () => {
    const irk = makeKey();
    const storage = await setup(irk);
    // The protocol refuses to sign a non-canonical claim at all, so no valid envelope exists.
    await expect(upload({ storage, irk, credentialId: "zz" })).rejects.toThrow(/credentialIdHex/);
  });

  it("rejects when the username doesn't exist (404)", async () => {
    const irk = makeKey();
    const storage = await setup(irk);
    const res = await upload({ storage, irk, username: "ghost" });
    expect(res.status).toBe(404);
  });

  it("rejects under a different IRK (403) — squat defense", async () => {
    const irk = makeKey();
    const storage = await setup(irk);
    const otherIrk = makeKey();
    const res = await upload({ storage, irk: otherIrk });
    expect(res.status).toBe(403);
  });

  it("rejects a stale issuedAt (403)", async () => {
    const irk = makeKey();
    const storage = await setup(irk);
    const res = await upload({ storage, irk, issuedAt: Date.now() - 10 * 60_000 });
    expect(res.status).toBe(403);
  });

  it("refuses a record that names no recovery passkey (every record needs one)", async () => {
    const irk = makeKey();
    const storage = await setup(irk);
    const res = await upload({ storage, irk, passkey: null });
    expect(res.status).toBe(400);
    expect((res.body as { code?: string }).code).toBe("passkey-attestation-required");
    expect(await storage.webauthnRecovery.get(USERNAME)).toBeUndefined();
  });

  it("refuses a v2 claim from an older app, which still signs the passphrase-derived hashes", async () => {
    const irk = makeKey();
    const storage = await setup(irk);
    const env = await buildEnvelope({ storage, irk });
    const res = await handleUploadWebauthnRecovery(
      { usernames: storage.usernames, webauthnRecovery: storage.webauthnRecovery },
      { ...env, claim: { ...env.claim, fetchTokenHashHex: "ab".repeat(32), prfSaltHashHex: "cd".repeat(32) } },
    );
    expect(res.status).toBe(400);
    expect((res.body as { code?: string }).code).toBe("app-update-required");
    expect(await storage.webauthnRecovery.get(USERNAME)).toBeUndefined();
  });

  it("rejects an empty wrappedUmk (400)", async () => {
    const irk = makeKey();
    const storage = await setup(irk);
    const res = await upload({ storage, irk, wrappedUmk: new Uint8Array(0) });
    expect(res.status).toBe(400);
  });
});

describe("webauthn recovery — metadata fetch", () => {
  it("returns presence + credentialId + wrappedUmkHash WITHOUT the ciphertext", async () => {
    const irk = makeKey();
    const storage = await setup(irk);
    await upload({ storage, irk });
    const res = await handleFetchWebauthnRecovery(
      { webauthnRecovery: storage.webauthnRecovery },
      USERNAME,
    );
    expect(res.status).toBe(200);
    const body = res.body as Record<string, unknown>;
    expect(body.credentialId).toBe(PK.credentialIdHex);
    // The ciphertext is never surfaced through the unauthenticated GET: fetching it needs the passkey.
    expect(body.wrappedUmk).toBeUndefined();
    expect(String(body.wrappedUmkHash).length).toBe(64);
    expect(body.passkeyRequired).toBe(true);
    expect(body.passkeyMissing).toBeUndefined();
    expect(body.totpRequired).toBeUndefined();
    // Nothing passphrase-derived is kept, so nothing about it is said.
    expect(body.hasFetchTokenGate).toBeUndefined();
    expect(body.legacy).toBe(false);
    expect(body.generation).toBe(1);
  });

  it("says passkeyMissing for a record from before the passkey check, and totpRequired while the code check is on", async () => {
    const irk = makeKey();
    const storage = await setup(irk);
    await storage.webauthnRecovery.upsert({ username: USERNAME, credentialIdHex: "aa".repeat(16), wrappedUmkB64: "AQID", irkPubHex: bytesToHex(irk.publicKey), createdAt: 1, updatedAt: 1 });
    await storage.recoveryTotp.put({ username: USERNAME, secretEncrypted: "x", changedAt: 1, orderJson: "{}" }, null);
    const body = (await handleFetchWebauthnRecovery({ webauthnRecovery: storage.webauthnRecovery, recoveryTotp: storage.recoveryTotp }, USERNAME)).body as Record<string, unknown>;
    expect(body).toMatchObject({ passkeyRequired: true, passkeyMissing: true, totpRequired: true, legacy: true });
  });

  it("404s when no record exists for the username", async () => {
    const irk = makeKey();
    const storage = await setup(irk);
    const res = await handleFetchWebauthnRecovery(
      { webauthnRecovery: storage.webauthnRecovery },
      "ghost",
    );
    expect(res.status).toBe(404);
  });
});

describe("webauthn recovery — delete (kill switch)", () => {
  const del = async (storage: InMemoryStorage, urlUser: string, env: unknown) =>
    handleDeleteWebauthnRecovery(
      { usernames: storage.usernames, webauthnRecovery: storage.webauthnRecovery },
      urlUser,
      env,
    );

  it("removes the record when given a signed delete naming the current record's digest", async () => {
    const irk = makeKey();
    const storage = await setup(irk);
    await upload({ storage, irk, wrappedUmk: new Uint8Array([1, 2, 3, 4]) });
    const res = await del(storage, USERNAME, await buildEnvelope({ storage, irk, op: "delete" }));
    expect(res.status).toBe(200);
    expect(await storage.webauthnRecovery.get(USERNAME)).toBeUndefined();
  });

  it("409s when the record changed since the signature was made (stale-replay defense)", async () => {
    const irk = makeKey();
    const storage = await setup(irk);
    await upload({ storage, irk, wrappedUmk: new Uint8Array([0xaa]) });
    const staleDelete = await buildEnvelope({ storage, irk, op: "delete" });
    // The owner wrote a fresh record AFTER signing the delete: a leaked old delete must not nuke it.
    await upload({ storage, irk, wrappedUmk: new Uint8Array([0xbb]) });
    const res = await del(storage, USERNAME, staleDelete);
    expect(res.status).toBe(409);
    expect(await storage.webauthnRecovery.get(USERNAME)).toBeDefined();
  });

  it("403s when the URL username doesn't match the body", async () => {
    const irk = makeKey();
    const storage = await setup(irk);
    await upload({ storage, irk });
    const res = await del(storage, "different", await buildEnvelope({ storage, irk, op: "delete" }));
    expect(res.status).toBe(403);
  });

  it("403s under a different IRK", async () => {
    const irk = makeKey();
    const storage = await setup(irk);
    await upload({ storage, irk });
    const res = await del(storage, USERNAME, await buildEnvelope({ storage, irk: makeKey(), op: "delete" }));
    expect(res.status).toBe(403);
  });

  it("refuses a put envelope on the delete route and a delete envelope on the upload route", async () => {
    const irk = makeKey();
    const storage = await setup(irk);
    await upload({ storage, irk });
    expect((await del(storage, USERNAME, await buildEnvelope({ storage, irk }))).status).toBe(400);
    const res = await handleUploadWebauthnRecovery(
      { usernames: storage.usernames, webauthnRecovery: storage.webauthnRecovery },
      await buildEnvelope({ storage, irk, op: "delete" }),
    );
    expect(res.status).toBe(400);
    expect(await storage.webauthnRecovery.get(USERNAME)).toBeDefined();
  });
});

describe("webauthn recovery — passkey-gated fetch", () => {
  it("releases the wrappedUmk for the recovery passkey's assertion alone, with no passphrase-derived value", async () => {
    const irk = makeKey();
    const storage = await setup(irk);
    const wrapped = new Uint8Array([0xa1, 0xb2, 0xc3]);
    await upload({ storage, irk, wrappedUmk: wrapped });
    const res = await gated(storage);
    expect(res.status).toBe(200);
    const body = res.body as Record<string, unknown>;
    expect(body.credentialId).toBe(PK.credentialIdHex);
    expect(body.wrappedUmk).toBe(bytesToB64(wrapped));
    expect(body.passkeyChecked).toBe(true);
    expect(body.prfSaltHash).toBeUndefined();
    expect(body.passkeyLegacy).toBeUndefined();
  });

  it("surfaces the CURRENT registered IRK (Phase B rotation detection)", async () => {
    const irk = makeKey();
    const storage = await setup(irk);
    await upload({ storage, irk });
    const rotated = makeKey();
    expect(await storage.usernames.swapIrkPub(USERNAME, bytesToHex(irk.publicKey), bytesToHex(rotated.publicKey), Date.now())).toBe(true);
    const res = await gated(storage);
    expect(res.status).toBe(200);
    expect((res.body as { registeredIrkPubHex?: string }).registeredIrkPubHex).toBe(bytesToHex(rotated.publicKey));
  });

  it("refuses another passkey, a missing passkey answer, and the same answer twice", async () => {
    const irk = makeKey();
    const storage = await setup(irk);
    await upload({ storage, irk });
    expect((await gated(storage, { passkey: PK2 })).body).toMatchObject({ code: "passkey-invalid" });
    const noPasskey = await handleGatedRecoveryFetch(
      { usernames: storage.usernames, webauthnRecovery: storage.webauthnRecovery, recoveryProofSecret: SECRET },
      USERNAME,
      { issuedAt: Date.now() },
    );
    expect(noPasskey.body).toMatchObject({ code: "passkey-required" });
    const { challenge } = await issueRecoveryChallenge(SECRET, USERNAME, Date.now());
    const body = { issuedAt: Date.now(), passkey: { challenge, assertion: PK.assert(challenge, ORIGIN) } };
    const deps = { usernames: storage.usernames, webauthnRecovery: storage.webauthnRecovery, recoveryProofSecret: SECRET };
    expect((await handleGatedRecoveryFetch(deps, USERNAME, body)).status).toBe(200);
    expect((await handleGatedRecoveryFetch(deps, USERNAME, body)).body).toMatchObject({ code: "passkey-challenge" });
  });

  it("never releases a record that holds no passkey key: set up again", async () => {
    const irk = makeKey();
    const storage = await setup(irk);
    await storage.webauthnRecovery.upsert({ username: USERNAME, credentialIdHex: PK.credentialIdHex, wrappedUmkB64: "AQID", irkPubHex: bytesToHex(irk.publicKey), createdAt: 1, updatedAt: 1 });
    const res = await gated(storage);
    expect(res.status).toBe(409);
    expect((res.body as { code?: string }).code).toBe("recovery-set-up-again");
  });

  it("fails closed without the challenge secret", async () => {
    const irk = makeKey();
    const storage = await setup(irk);
    await upload({ storage, irk });
    const res = await handleGatedRecoveryFetch(
      { usernames: storage.usernames, webauthnRecovery: storage.webauthnRecovery },
      USERNAME,
      { issuedAt: Date.now(), passkey: { challenge: "x", assertion: {} } },
    );
    expect(res.status).toBe(503);
  });

  it("returns 404 when no record exists", async () => {
    const irk = makeKey();
    const storage = await setup(irk);
    expect((await gated(storage)).status).toBe(404);
  });

  it("rejects malformed bodies and a stale issuedAt", async () => {
    const irk = makeKey();
    const storage = await setup(irk);
    await upload({ storage, irk });
    const deps = { usernames: storage.usernames, webauthnRecovery: storage.webauthnRecovery, recoveryProofSecret: SECRET };
    expect((await handleGatedRecoveryFetch(deps, USERNAME, null)).status).toBe(400);
    expect((await handleGatedRecoveryFetch(deps, USERNAME, {})).status).toBe(403);
    expect((await gated(storage, { issuedAt: Date.now() - 10 * 60_000 })).status).toBe(403);
  });
});

describe("webauthn recovery — the admin's code check on the download", () => {
  const KEK = "11".repeat(32);
  async function withCode(storage: InMemoryStorage, secretBytes: Uint8Array) {
    const { encryptTotpSecret } = await import("../src/totp.js");
    await storage.recoveryTotp.put({ username: USERNAME, secretEncrypted: await encryptTotpSecret(secretBytes, KEK), changedAt: 1, orderJson: "{}" }, null);
  }
  async function codeFor(secretBytes: Uint8Array): Promise<string> {
    const OTPAuth = await import("otpauth");
    return new OTPAuth.TOTP({ algorithm: "SHA1", digits: 6, period: 30, secret: new OTPAuth.Secret({ buffer: secretBytes.slice().buffer }) }).generate();
  }
  async function fetchWith(storage: InMemoryStorage, body: Record<string, unknown>, kek: string | null = KEK) {
    const { challenge } = await issueRecoveryChallenge(SECRET, USERNAME, Date.now());
    return handleGatedRecoveryFetch(
      { usernames: storage.usernames, webauthnRecovery: storage.webauthnRecovery, recoveryProofSecret: SECRET, recoveryTotp: storage.recoveryTotp, ...(kek ? { totpKekHex: kek } : {}) },
      USERNAME,
      { issuedAt: Date.now(), passkey: { challenge, assertion: PK.assert(challenge, ORIGIN) }, ...body },
    );
  }

  it("needs the passkey AND a current code while it is on", async () => {
    const irk = makeKey();
    const storage = await setup(irk);
    await upload({ storage, irk });
    const secret = new Uint8Array(20).fill(7);
    await withCode(storage, secret);
    expect((await fetchWith(storage, {})).body).toMatchObject({ code: "recovery-totp-required" });
    const right = await codeFor(secret);
    const wrong = right === "000000" ? "111111" : "000000";
    expect((await fetchWith(storage, { totpCode: wrong })).body).toMatchObject({ code: "recovery-totp-invalid" });
    const ok = await fetchWith(storage, { totpCode: right });
    expect(ok.status).toBe(200);
    expect(ok.body).toMatchObject({ passkeyChecked: true, totpChecked: true });
  });

  it("refuses (never releases) while the key that opens the secret is missing", async () => {
    const irk = makeKey();
    const storage = await setup(irk);
    await upload({ storage, irk });
    const secret = new Uint8Array(20).fill(8);
    await withCode(storage, secret);
    const res = await fetchWith(storage, { totpCode: await codeFor(secret) }, null);
    expect(res.status).toBe(503);
    expect((res.body as { code?: string }).code).toBe("recovery-totp-unavailable");
  });

  it("asks nothing once it is off (a row with no secret)", async () => {
    const irk = makeKey();
    const storage = await setup(irk);
    await upload({ storage, irk });
    await storage.recoveryTotp.put({ username: USERNAME, changedAt: 1, orderJson: "{}" }, null);
    expect((await fetchWith(storage, {})).status).toBe(200);
  });
});

describe("webauthn recovery — admin-root escrow (Slice D D-3)", () => {
  async function gatedFetch(storage: InMemoryStorage, _unused?: unknown) {
    return gated(storage);
  }

  it("escrows wrappedAdminRoot on upload and releases it on the gated fetch", async () => {
    const irk = makeKey();
    const storage = await setup(irk);
    const fetchToken = undefined;
    await upload({ storage, irk, wrappedAdminRootB64: "QURNSU4tUk9PVC1DVA==" });

    const res = await gatedFetch(storage, fetchToken);
    expect(res.status).toBe(200);
    expect((res.body as { wrappedAdminRoot?: string }).wrappedAdminRoot).toBe("QURNSU4tUk9PVC1DVA==");
  });

  it("preserves the escrowed admin root across a UMK-only re-upload that omits it", async () => {
    const irk = makeKey();
    const storage = await setup(irk);
    await upload({ storage, irk, wrappedAdminRootB64: "QURNSU4tUk9PVC1DVA==" });
    await upload({ storage, irk, wrappedUmk: new Uint8Array([0xcc]) });
    const after = await storage.webauthnRecovery.get(USERNAME);
    expect(after?.wrappedAdminRootB64).toBe("QURNSU4tUk9PVC1DVA==");
  });

  it("REPLACES the escrowed admin root on a re-upload carrying a new value (post-rotation re-escrow)", async () => {
    const irk = makeKey();
    const storage = await setup(irk);
    const fetchToken = undefined;
    await upload({ storage, irk, wrappedAdminRootB64: "T0xELVJPT1QtQ1Q=" });
    // Credential recovery rotated the admin root; the recovering device
    // re-escrows the NEW root under the same credential.
    await upload({ storage, irk, wrappedAdminRootB64: "TkVXLVJPT1QtQ1Q=" });

    const stored = await storage.webauthnRecovery.get(USERNAME);
    expect(stored?.wrappedAdminRootB64).toBe("TkVXLVJPT1QtQ1Q=");
    const res = await gatedFetch(storage, fetchToken);
    expect((res.body as { wrappedAdminRoot?: string }).wrappedAdminRoot).toBe("TkVXLVJPT1QtQ1Q=");
  });

  it("omits wrappedAdminRoot from the gated fetch for a legacy upload without it", async () => {
    const irk = makeKey();
    const storage = await setup(irk);
    const fetchToken = undefined;
    await upload({ storage, irk });

    const res = await gatedFetch(storage, fetchToken);
    expect(res.status).toBe(200);
    expect(res.body).not.toHaveProperty("wrappedAdminRoot");
  });

  it("does NOT surface the admin-root ciphertext on the public metadata GET", async () => {
    const irk = makeKey();
    const storage = await setup(irk);
    await upload({ storage, irk, wrappedAdminRootB64: "QURNSU4tUk9PVC1DVA==" });
    const res = await handleFetchWebauthnRecovery(
      { usernames: storage.usernames, webauthnRecovery: storage.webauthnRecovery },
      USERNAME,
    );
    expect(res.status).toBe(200);
    expect(res.body).not.toHaveProperty("wrappedAdminRoot");
  });
});

describe("webauthn recovery — adversarial rotate→recover chain (2026-07-03 invariant)", () => {
  // THE INVARIANT (docs device-admin-tier, 2026-07-03): after an admin-root
  // rotation a later recovery must restore the CURRENT root —
  //   unwrap(wrapped_admin_root_b64) == usernames.admin_root_pub_hex (post-swap)
  // — and that recovered root must be the terminus of the old→new proof chain,
  // so a recovered device can sign the NEXT rotation the boxes accept. This
  // drives the full offline loop against InMemory: upload → apply rotation →
  // re-escrow → gated-fetch, asserting the invariant every hop.

  const ADMIN_SALT = "flagship/recovery-admin-root-wrap/v1";
  const enc = new TextEncoder();

  function randSeed(fill: number): Uint8Array {
    return new Uint8Array(32).fill(fill);
  }
  function adminPubHex(seed: Uint8Array): string {
    return bytesToHex(ed.getPublicKey(seed));
  }
  async function adminWrapKey(prf: Uint8Array, usage: KeyUsage[]): Promise<CryptoKey> {
    const ikm = await crypto.subtle.importKey("raw", prf, "HKDF", false, ["deriveBits"]);
    const bits = await crypto.subtle.deriveBits(
      { name: "HKDF", hash: "SHA-256", salt: enc.encode(ADMIN_SALT), info: new Uint8Array() },
      ikm,
      256,
    );
    return crypto.subtle.importKey("raw", new Uint8Array(bits), { name: "AES-GCM" }, false, usage);
  }
  // Wrap/unwrap in the exact mobile escrow format (HKDF admin-root salt +
  // AES-256-GCM, nonce‖ct‖tag base64) so the blob the test escrows is the same
  // shape a real client would upload.
  async function wrapAdminSeed(seed: Uint8Array, prf: Uint8Array): Promise<string> {
    const key = await adminWrapKey(prf, ["encrypt"]);
    const nonce = crypto.getRandomValues(new Uint8Array(12));
    const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce }, key, seed));
    const out = new Uint8Array(12 + ct.length);
    out.set(nonce, 0);
    out.set(ct, 12);
    return bytesToB64(out);
  }
  async function unwrapAdminSeed(b64: string, prf: Uint8Array): Promise<Uint8Array> {
    const bin = atob(b64);
    const blob = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) blob[i] = bin.charCodeAt(i);
    const key = await adminWrapKey(prf, ["decrypt"]);
    const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv: blob.slice(0, 12) }, key, blob.slice(12));
    return new Uint8Array(pt);
  }

  async function setupWithAdminRoot(irk: Keypair, adminRootSeed: Uint8Array): Promise<InMemoryStorage> {
    const s = new InMemoryStorage();
    await s.usernames.put({
      username: USERNAME,
      irkPubHex: bytesToHex(irk.publicKey),
      claimedAt: 1,
      adminRootPubHex: adminPubHex(adminRootSeed),
    });
    return s;
  }

  async function applyRotation(
    storage: InMemoryStorage,
    oldSeed: Uint8Array,
    newSeed: Uint8Array,
  ) {
    const oldPub = ed.getPublicKey(oldSeed);
    const newPub = ed.getPublicKey(newSeed);
    const issuedAt = Date.now();
    const sig = signAdminRootRotation(
      { username: USERNAME, oldAdminRootPub: oldPub, newAdminRootPub: newPub, issuedAt },
      { privateKey: oldSeed, publicKey: oldPub },
    );
    return handleApplyAdminRootRotation(
      { usernames: storage.usernames, rotations: storage.adminRootRotations },
      USERNAME,
      {
        rotation: {
          username: USERNAME,
          oldAdminRootPub: bytesToHex(oldPub),
          newAdminRootPub: bytesToHex(newPub),
          issuedAt,
        },
        signatureHex: bytesToHex(sig),
      },
    );
  }

  async function reEscrow(
    storage: InMemoryStorage,
    irk: Keypair,
    _unused: unknown,
    adminRootSeed: Uint8Array,
    prf: Uint8Array,
  ) {
    await upload({
      storage,
      irk,
      wrappedAdminRootB64: await wrapAdminSeed(adminRootSeed, prf),
      adminSigner: { privateKey: adminRootSeed, publicKey: ed.getPublicKey(adminRootSeed) },
    });
  }

  async function gatedFetch(storage: InMemoryStorage, _unused?: unknown) {
    return gated(storage);
  }

  /**
   * What a recovery releases: the fetch holds the admin root back on an account that pins one, and the admin-key
   * recovery (adminRootRecovery.ts) releases the escrowed copy after its wait.
   */
  async function releasedEscrow(storage: InMemoryStorage, fetchToken?: unknown): Promise<string | undefined> {
    const res = await gatedFetch(storage, fetchToken);
    expect(res.status).toBe(200);
    expect((res.body as { adminRootHeldBack?: boolean }).adminRootHeldBack).toBe(true);
    expect((res.body as { wrappedAdminRoot?: string }).wrappedAdminRoot).toBeUndefined();
    return (await storage.webauthnRecovery.get(USERNAME))?.wrappedAdminRootB64;
  }

  /** unwrap(released wrappedAdminRoot) pub == stored admin_root_pub_hex. */
  async function assertInvariant(storage: InMemoryStorage, fetchToken: unknown, prf: Uint8Array) {
    const released = await releasedEscrow(storage, fetchToken);
    expect(typeof released).toBe("string");
    const recoveredSeed = await unwrapAdminSeed(released!, prf);
    const recoveredPub = adminPubHex(recoveredSeed);
    const stored = (await storage.usernames.get(USERNAME))?.adminRootPubHex;
    expect(recoveredPub).toBe(stored);
    return recoveredSeed;
  }

  it("two-hop chain r0→r1→r2: recovery restores the CURRENT root every hop, and it chains", async () => {
    const irk = makeKey();
    const prf = new Uint8Array(32).fill(0x5a);
    const root0 = randSeed(0x10);
    const root1 = randSeed(0x11);
    const root2 = randSeed(0x12);
    const fetchToken = undefined;

    const storage = await setupWithAdminRoot(irk, root0);
    // Initial escrow carries root0 (the current root at enrolment).
    await reEscrow(storage, irk, undefined, root0, prf);
    const recovered0 = await assertInvariant(storage, fetchToken, prf);
    expect(adminPubHex(recovered0)).toBe(adminPubHex(root0));

    // Hop 1: r0→r1. The recovered root0 is the terminus that SIGNS the rotation
    // (proving a recovered device can drive the next rotation the box accepts).
    const r1 = await applyRotation(storage, recovered0, root1);
    expect(r1.status).toBe(200);
    expect((r1.body as { applied: boolean }).applied).toBe(true);
    expect((await storage.usernames.get(USERNAME))?.adminRootPubHex).toBe(adminPubHex(root1));
    // Re-escrow the NEW root, then recovery must restore root1 (not root0).
    await reEscrow(storage, irk, undefined, root1, prf);
    const recovered1 = await assertInvariant(storage, fetchToken, prf);
    expect(adminPubHex(recovered1)).toBe(adminPubHex(root1));
    expect(adminPubHex(recovered1)).not.toBe(adminPubHex(root0));

    // Hop 2: r1→r2, signed by the recovered root1 → chains to the terminus.
    const r2 = await applyRotation(storage, recovered1, root2);
    expect(r2.status).toBe(200);
    await reEscrow(storage, irk, undefined, root2, prf);
    const recovered2 = await assertInvariant(storage, fetchToken, prf);
    expect(adminPubHex(recovered2)).toBe(adminPubHex(root2));

    // The served rotation lane holds the full replayable chain root0→root1→root2.
    const lane = await storage.adminRootRotations.list(USERNAME);
    expect(lane.map((r) => [r.oldAdminRootPubHex, r.newAdminRootPubHex])).toEqual([
      [adminPubHex(root0), adminPubHex(root1)],
      [adminPubHex(root1), adminPubHex(root2)],
    ]);
  });

  it("HAZARD (skipRecoveryUpdate): rotate but SKIP re-escrow → recovery restores the DEAD root", async () => {
    const irk = makeKey();
    const prf = new Uint8Array(32).fill(0x5a);
    const root0 = randSeed(0x20);
    const root1 = randSeed(0x21);
    const fetchToken = undefined;

    const storage = await setupWithAdminRoot(irk, root0);
    await reEscrow(storage, irk, undefined, root0, prf);

    // Rotate the pinned root r0→r1 but DO NOT re-escrow (the skipRecoveryUpdate
    // path). The stored authority is now root1…
    const rot = await applyRotation(storage, root0, root1);
    expect(rot.status).toBe(200);
    expect((await storage.usernames.get(USERNAME))?.adminRootPubHex).toBe(adminPubHex(root1));

    // …but the escrow still wraps root0. Recovery therefore restores a DEAD root
    // whose pub NO LONGER equals the stored anchor — the documented hazard. We
    // PIN it so a future "auto re-escrow on rotation" change flips this test.
    const released = await releasedEscrow(storage, fetchToken);
    const recoveredSeed = await unwrapAdminSeed(released!, prf);
    expect(adminPubHex(recoveredSeed)).toBe(adminPubHex(root0)); // the stale/dead root
    expect(adminPubHex(recoveredSeed)).not.toBe(
      (await storage.usernames.get(USERNAME))?.adminRootPubHex,
    );
    // And crucially the dead root can't sign a rotation the box accepts: a proof
    // signed by root0 no longer chains to the current anchor (root1) → 409.
    const deadRotate = await applyRotation(storage, recoveredSeed, randSeed(0x22));
    expect(deadRotate.status).toBe(409);
  });
});

describe("webauthn recovery — recovery-session proof minted by the gated fetch", () => {
  it("returns a proof bound to this record that the re-pair initiate will accept", async () => {
    const irk = makeKey();
    const storage = await setup(irk);
    await upload({ storage, irk });
    const res = await gated(storage);
    expect(res.status).toBe(200);
    const proof = (res.body as { recoveryProof?: { token: string; expiresAt: number } }).recoveryProof;
    expect(proof?.token).toMatch(/^rp2\./);
    const rec = await storage.webauthnRecovery.get(USERNAME);
    const binding = await recoveryRecordBinding(rec!.wrappedUmkB64);
    expect((await verifyRecoveryProof(proof!.token, { username: USERNAME, recordBindingHex: binding }, SECRET)).ok).toBe(true);
    // A later setup wraps afresh: the old proof no longer names the record.
    await upload({ storage, irk, wrappedUmk: new Uint8Array([9, 9, 9]) });
    const after = await recoveryRecordBinding((await storage.webauthnRecovery.get(USERNAME))!.wrappedUmkB64);
    expect((await verifyRecoveryProof(proof!.token, { username: USERNAME, recordBindingHex: after }, SECRET)).ok).toBe(false);
  });

  it("mints NO proof when the passkey check fails — the gate must be passed first", async () => {
    const irk = makeKey();
    const storage = await setup(irk);
    await upload({ storage, irk });
    const res = await gated(storage, { passkey: PK2 });
    expect(res.status).toBe(403);
    expect((res.body as { recoveryProof?: unknown }).recoveryProof).toBeUndefined();
  });
});

describe("webauthn recovery — every change lands in the account's Activity", () => {
  it("records set-up, change and turn-off", async () => {
    const irk = makeKey();
    const storage = await setup(irk);
    const deps = { usernames: storage.usernames, webauthnRecovery: storage.webauthnRecovery, auditEvents: storage.auditEvents };
    expect((await handleUploadWebauthnRecovery(deps, await buildEnvelope({ storage, irk }))).status).toBe(200);
    expect((await handleUploadWebauthnRecovery(deps, await buildEnvelope({ storage, irk, passkey: PK2 }))).status).toBe(200);
    expect((await handleDeleteWebauthnRecovery(deps, USERNAME, await buildEnvelope({ storage, irk, op: "delete", passkey: PK2 }))).status).toBe(200);
    const rows = await storage.auditEvents.list(USERNAME, 0, 10);
    expect(rows.map((e) => `${e.eventKind}: ${e.detail}`).sort()).toEqual([
      "recovery-rotated: Cloud recovery was changed",
      "recovery-rotated: Cloud recovery was turned off",
      "recovery-set-up: Cloud recovery was set up",
    ]);
  });

  it("a refused write records nothing", async () => {
    const irk = makeKey();
    const storage = await setup(irk);
    const deps = { usernames: storage.usernames, webauthnRecovery: storage.webauthnRecovery, auditEvents: storage.auditEvents };
    const env = await buildEnvelope({ storage, irk: makeKey() });
    expect((await handleUploadWebauthnRecovery(deps, env)).status).toBe(403);
    expect(await storage.auditEvents.list(USERNAME, 0, 10)).toHaveLength(0);
  });
});
