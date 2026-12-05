/**
 * SEC-REPAIR-001 through the Worker's routes and the real D1 schema (migration 0112): enrolment
 * keeps the passkey's key, `/challenge` issues what the passkey signs, and `/fetch` releases the
 * wrapped key only with that signature.
 */
import { readFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import { tryControlPlane, type ControlPlaneEnv } from "../src/controlPlaneRoutes.js";
import { D1Storage, type D1Database } from "@flagship/storage";
import { createSqliteD1 } from "../../../packages/storage/tests/support/sqliteD1.js";
import { handleUploadWebauthnRecovery, recoveryPasskeyPolicy } from "@flagship/control-plane";
import * as OTPAuth from "otpauth";
import { canonicalRecoveryRecord, canonicalRecoveryTotpChange, ed, recoveryTotpSecretDigestHex, signDeviceCapabilityGrant, signRecoveryRecord, type DeviceScope, type RecoveryRecordV2 } from "@flagship/protocol";

const v = JSON.parse(readFileSync(new URL("../../../packages/protocol/test-vectors/recovery-passkey/vectors.json", import.meta.url), "utf8"));
const ED = v.entries[1];
const SEED = new Uint8Array(32).fill(0x22); // the vector's Ed25519 passkey
const ORIGIN = "https://flagshipserver.com";
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const sha = (b: Uint8Array | string) => createHash("sha256").update(b).digest();

async function setup() {
  const sqlite = createSqliteD1();
  const storage = new D1Storage(sqlite as unknown as D1Database);
  const irkSeed = new Uint8Array(32).fill(9);
  await storage.usernames.put({ username: "alice", irkPubHex: hex(ed.getPublicKey(irkSeed)), claimedAt: 1 });
  const env: ControlPlaneEnv = { DB: sqlite as unknown as D1Database, FLAGSHIP_RECOVERY_PROOF_SECRET: "route-secret" };
  return { env, storage, irkSeed, close: () => sqlite.close() };
}

const call = async (env: ControlPlaneEnv, method: string, path: string, body?: unknown) => {
  const r = await tryControlPlane(new Request(`${ORIGIN}${path}`, { method, headers: { "content-type": "application/json" }, ...(body !== undefined ? { body: JSON.stringify(body) } : {}) }), env);
  return { status: r!.status, body: (await r!.json()) as Record<string, unknown> };
};

/**
 * Record v3 takes no new writes through the routes (Q01 P12: account creation writes record v4 at
 * `/api/recovery/signup`); these suites seed a v3 row through the unrouted handler to keep covering the v3 download
 * until P25 replaces it.
 */
async function seedV3(w: { storage: D1Storage }, body: unknown) {
  const r = await handleUploadWebauthnRecovery(
    { usernames: w.storage.usernames, webauthnRecovery: w.storage.webauthnRecovery, grants: w.storage.deviceCapabilityGrants, passkeyPolicy: recoveryPasskeyPolicy(), auditEvents: w.storage.auditEvents },
    body,
  );
  return { status: r.status, body: r.body as Record<string, unknown> };
}

const ANDROID_ORIGIN = recoveryPasskeyPolicy().origins.find((o) => o.startsWith("android:"))!;

function assertion(challenge: string, rpId = "recovery.flagshipserver.com", origin = ANDROID_ORIGIN) {
  const authenticatorData = Buffer.concat([sha(rpId), Buffer.from([0x05, 0, 0, 0, 9])]);
  const clientDataJSON = Buffer.from(JSON.stringify({ type: "webauthn.get", challenge, origin }));
  const signature = ed.sign(Buffer.concat([authenticatorData, sha(clientDataJSON)]), SEED);
  return { credentialId: Buffer.from(ED.credentialIdHex, "hex").toString("base64url"), authenticatorData: authenticatorData.toString("base64url"), clientDataJSON: clientDataJSON.toString("base64url"), signature: Buffer.from(signature).toString("base64url") };
}

describe("recovery passkey through the routes and D1", () => {
  it("takes no record v3 write through the routes", async () => {
    const w = await setup();
    try {
      const r = await tryControlPlane(new Request(`${ORIGIN}/api/recovery`, { method: "POST", headers: { "content-type": "application/json" }, body: "{}" }), w.env);
      expect(r?.status ?? 404).toBe(404);
    } finally {
      w.close();
    }
  });

  it("enrols with the key, issues a challenge, and fetches only with the passkey's signature over it", async () => {
    const w = await setup();
    try {
      const wrapped = new Uint8Array([1, 2, 3]);
      const claim: RecoveryRecordV2 = {
        op: "put", username: "alice", irkPubHex: hex(ed.getPublicKey(w.irkSeed)), adminRootPubHex: "none", credentialIdHex: ED.credentialIdHex,
        wrappedUmkDigestHex: hex(sha(wrapped)), adminRoot: { change: "none" }, acmeKey: { change: "none" },
        kdfVersion: 1, algVersion: 1, policy: "passkey-and-passphrase", generation: 1,
        nonceHex: "ab".repeat(16), priorDigestHex: "genesis", issuedAt: Date.now(),
      };
      const up = await seedV3(w, {
        claim, signature: hex(signRecoveryRecord(claim, { privateKey: w.irkSeed, publicKey: ed.getPublicKey(w.irkSeed) })),
        wrappedUmk: Buffer.from(wrapped).toString("base64"), passkeyAttestationObject: ED.attestationObject,
      });
      expect(up).toMatchObject({ status: 200, body: { passkeyChecked: true } });
      expect((await w.storage.webauthnRecovery.get("alice"))?.passkey).toEqual({ coseHex: ED.coseHex, alg: -8 });
      expect((await call(w.env, "GET", "/api/recovery/by-username/alice")).body).toMatchObject({ passkeyRequired: true });

      const ch = await call(w.env, "POST", "/api/recovery/by-username/alice/challenge");
      expect(ch.status).toBe(200);
      const challenge = ch.body.challenge as string;
      const fetchBody = { issuedAt: Date.now() };
      expect((await call(w.env, "POST", "/api/recovery/by-username/alice/fetch", fetchBody)).body).toMatchObject({ code: "passkey-required" });
      // P11: the apex is no relying party or origin of a recovery passkey: a script on the marketing
      // site (or the old apex-scoped phone passkeys) gets nothing.
      for (const [rp, origin] of [
        ["recovery.flagshipserver.com", "https://flagshipserver.com"],
        ["flagshipserver.com", "https://flagshipserver.com"],
        ["flagshipserver.com", ANDROID_ORIGIN],
        ["recovery.flagshipserver.com", "https://webapp.flagshipserver.com"],
      ] as const) {
        const refused = await call(w.env, "POST", "/api/recovery/by-username/alice/fetch", { ...fetchBody, passkey: { challenge, assertion: assertion(challenge, rp, origin) } });
        expect(refused.status, `${rp} ${origin}`).not.toBe(200);
        expect(refused.body.wrappedUmk, `${rp} ${origin}`).toBeUndefined();
      }
      const ok = await call(w.env, "POST", "/api/recovery/by-username/alice/fetch", { ...fetchBody, passkey: { challenge, assertion: assertion(challenge) } });
      expect(ok).toMatchObject({ status: 200, body: { passkeyChecked: true, wrappedUmk: Buffer.from(wrapped).toString("base64") } });
    } finally {
      w.close();
    }
  });
});

describe("an account that pins an admin root: an admin signs the recovery record (routes, D1)", () => {
  it("refuses the account key alone and takes an admin by grant's own key", async () => {
    const w = await setup();
    try {
      const rootSeed = new Uint8Array(32).fill(0x31);
      const deviceSeed = new Uint8Array(32).fill(0x32);
      const rootPub = ed.getPublicKey(rootSeed);
      const devicePub = ed.getPublicKey(deviceSeed);
      await w.storage.usernames.put({ username: "bob", irkPubHex: hex(ed.getPublicKey(w.irkSeed)), adminRootPubHex: hex(rootPub), claimedAt: 1 });
      const deviceId = "ab".repeat(16);
      const grant = { grantId: "admin-grant", username: "bob", deviceId, devicePubKey: devicePub, scopes: ["admin"] as DeviceScope[], issuedAt: 1, expiresAt: Date.now() + 86_400_000 };
      await w.storage.deviceIdentities.put({ accountId: "bob", deviceId, devicePubHex: hex(devicePub), platformClass: "ios", createdAt: 1, lastSeenAt: 1, revokedAt: null });
      await w.storage.deviceCapabilityGrants.put({
        grantId: grant.grantId, username: "bob", deviceId, devicePubHex: hex(devicePub), scopesJson: JSON.stringify(grant.scopes),
        issuedAt: grant.issuedAt, expiresAt: grant.expiresAt, signatureHex: hex(signDeviceCapabilityGrant(grant, { privateKey: rootSeed, publicKey: rootPub })),
        revokedAt: null, signerRoot: "admin-root",
      });
      const wrapped = new Uint8Array([1, 2, 3]);
      const claim: RecoveryRecordV2 = {
        op: "put", username: "bob", irkPubHex: hex(ed.getPublicKey(w.irkSeed)), adminRootPubHex: hex(rootPub), credentialIdHex: ED.credentialIdHex,
        wrappedUmkDigestHex: hex(sha(wrapped)), adminRoot: { change: "none" }, acmeKey: { change: "none" },
        kdfVersion: 1, algVersion: 1, policy: "passkey-and-passphrase", generation: 1,
        nonceHex: "ab".repeat(16), priorDigestHex: "genesis", issuedAt: Date.now(),
      };
      const body = {
        claim, signature: hex(signRecoveryRecord(claim, { privateKey: w.irkSeed, publicKey: ed.getPublicKey(w.irkSeed) })),
        wrappedUmk: Buffer.from(wrapped).toString("base64"), passkeyAttestationObject: ED.attestationObject,
      };
      expect(await seedV3(w, body)).toMatchObject({ status: 403, body: { code: "admin-key-required" } });
      const adminSignature = hex(ed.sign(canonicalRecoveryRecord(claim), deviceSeed));
      expect(await seedV3(w, { ...body, adminSignature })).toMatchObject({ status: 200 });
    } finally {
      w.close();
    }
  });
});

describe("the admin's code check on the recovery download (routes, D1, migration 0183)", () => {
  it("an admin turns it on; the metadata says so; the fetch then needs passkey AND code; off again", async () => {
    const w = await setup();
    const KEK = "33".repeat(32);
    const env = { ...w.env, FLAGSHIP_TOTP_KEK: KEK } as ControlPlaneEnv;
    try {
      const wrapped = new Uint8Array([4, 5, 6]);
      const claim: RecoveryRecordV2 = {
        op: "put", username: "alice", irkPubHex: hex(ed.getPublicKey(w.irkSeed)), adminRootPubHex: "none", credentialIdHex: ED.credentialIdHex,
        wrappedUmkDigestHex: hex(sha(wrapped)), adminRoot: { change: "none" }, acmeKey: { change: "none" },
        kdfVersion: 1, algVersion: 1, policy: "passkey-and-passphrase", generation: 1,
        nonceHex: "ab".repeat(16), priorDigestHex: "genesis", issuedAt: Date.now(),
      };
      expect((await seedV3(w, {
        claim, signature: hex(signRecoveryRecord(claim, { privateKey: w.irkSeed, publicKey: ed.getPublicKey(w.irkSeed) })),
        wrappedUmk: Buffer.from(wrapped).toString("base64"), passkeyAttestationObject: ED.attestationObject,
      })).status).toBe(200);

      // An account without an admin root: its account key is the authority (legacy/demo path).
      const begin = await call(env, "POST", "/api/users/alice/recovery-totp/begin");
      expect(begin.status).toBe(200);
      const secret = begin.body.secret as string;
      const on = { username: "alice", enabled: true, secretDigestHex: recoveryTotpSecretDigestHex(secret), issuedAt: Date.now(), nonceHex: "0c".repeat(16) };
      const code = () => new OTPAuth.TOTP({ algorithm: "SHA1", digits: 6, period: 30, secret: OTPAuth.Secret.fromBase32(secret) }).generate();
      const turned = await call(env, "POST", "/api/users/alice/recovery-totp", {
        change: on, signature: hex(ed.sign(canonicalRecoveryTotpChange(on), w.irkSeed)), pending: begin.body.pending, code: code(),
      });
      expect(turned).toMatchObject({ status: 200, body: { totpRequired: true } });
      expect((await call(env, "GET", "/api/recovery/by-username/alice")).body).toMatchObject({ totpRequired: true, passkeyRequired: true });

      const fetchOnce = async (extra: Record<string, unknown>) => {
        const challenge = (await call(env, "POST", "/api/recovery/by-username/alice/challenge")).body.challenge as string;
        return call(env, "POST", "/api/recovery/by-username/alice/fetch", { issuedAt: Date.now(), passkey: { challenge, assertion: assertion(challenge) }, ...extra });
      };
      expect((await fetchOnce({})).body).toMatchObject({ code: "recovery-totp-required" });
      const ok = await fetchOnce({ totpCode: code() });
      expect(ok).toMatchObject({ status: 200, body: { passkeyChecked: true, totpChecked: true } });

      const off = { username: "alice", enabled: false, secretDigestHex: "none", issuedAt: Date.now() + 1, nonceHex: "0d".repeat(16) };
      expect((await call(env, "POST", "/api/users/alice/recovery-totp", { change: off, signature: hex(ed.sign(canonicalRecoveryTotpChange(off), w.irkSeed)) })).status).toBe(200);
      expect((await call(env, "GET", "/api/recovery/by-username/alice")).body.totpRequired).toBeUndefined();
      expect((await fetchOnce({})).status).toBe(200);
    } finally {
      w.close();
    }
  });
});
