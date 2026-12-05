/**
 * Recovering the admin key after its device is lost (docs/account-key-rotation.md "Lost the device that held the
 * admin key"): `.com` holds the escrowed root back from the recovery fetch, starts a wait on a passkey-checked
 * request, lets the admin root or an admin device veto it, and releases the ciphertext only to the request key, only
 * after the wait, only while the admin root is still the one recovered.
 */
import { describe, expect, it } from "vitest";
import {
  ADMIN_ROOT_RECOVERY_RELEASE_WINDOW_MS,
  ADMIN_ROOT_RECOVERY_VETO_BLOCK_MS,
  ADMIN_ROOT_RECOVERY_WAIT_MS,
  ed,
  signAdminRootRecoveryCancel,
  signAdminRootRecoveryRelease,
  signAdminRootRecoveryRequest,
  signAdminRootRecoveryVeto,
  signDeviceCapabilityGrant,
  type DeviceScope,
  type Keypair,
} from "@flagship/protocol";
import { InMemoryStorage } from "@flagship/storage";
import {
  handleCancelAdminRootRecovery,
  handleGatedRecoveryFetch,
  handleGetAdminRootRecovery,
  handleReleaseAdminRootRecovery,
  handleStartAdminRootRecovery,
  handleVetoAdminRootRecovery,
  type AdminRootRecoveryDeps,
} from "../src/index.js";
import { mintRecoveryProof, recoveryRecordBinding } from "../src/recoveryProof.js";
import { issueRecoveryChallenge, readAttestationObject } from "../src/passkeyAssertion.js";
import { softPasskey } from "../../../tools/live-e2e/lib/softPasskey.js";

const SECRET = "s".repeat(64);
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const kp = (n: number): Keypair => {
  const privateKey = new Uint8Array(32).fill(n);
  return { privateKey, publicKey: ed.getPublicKey(privateKey) };
};
const root = kp(1);
const asker = kp(2);
const thief = kp(3);
const adminDevice = kp(4);
const irk = kp(5);
const PK = softPasskey("recovery.flagshipserver.com");
const WRAPPED_UMK = Buffer.from("umk").toString("base64");
const BINDING = await recoveryRecordBinding(WRAPPED_UMK);
const WRAPPED = Buffer.from("the-wrapped-admin-root").toString("base64");
const COSE_HEX = hex(readAttestationObject(Buffer.from(PK.attestationObject, "base64url")).cose);

async function world() {
  let clock = 1_800_000_000_000;
  const storage = new InMemoryStorage();
  await storage.usernames.put({ username: "alice", irkPubHex: hex(irk.publicKey), claimedAt: 1, adminRootPubHex: hex(root.publicKey) });
  await storage.webauthnRecovery.upsert({
    username: "alice",
    credentialIdHex: PK.credentialIdHex,
    wrappedUmkB64: WRAPPED_UMK,
    wrappedAdminRootB64: WRAPPED,
    irkPubHex: hex(irk.publicKey),
    passkey: { coseHex: COSE_HEX, alg: -8 },
    createdAt: 1,
    updatedAt: 1,
  });
  // An admin by grant: a device the admin root granted the admin scope.
  const pushes: string[] = [];
  const deps: AdminRootRecoveryDeps = {
    usernames: storage.usernames,
    recoveries: storage.adminRootRecoveries,
    webauthnRecovery: storage.webauthnRecovery,
    recoveryProofSecret: SECRET,
    grants: storage.deviceCapabilityGrants,
    auditEvents: storage.auditEvents,
    pushTokens: { listByUser: async () => [{ tokenId: "t", platform: "apns", providerToken: "p" }] } as never,
    pushFanout: async (x) => {
      pushes.push(String((x.payload.meta as { eventKind: string }).eventKind));
    },
    now: () => clock,
  };
  const proof = async () => (await mintRecoveryProof({ username: "alice", recordBindingHex: BINDING }, SECRET, { now: clock })).token;
  const start = async (k: Keypair = asker, over: Record<string, unknown> = {}, withProof = true) => {
    const request = { username: "alice", requestPubHex: hex(k.publicKey), adminRootPubHex: hex(root.publicKey), issuedAt: clock, ...over };
    return handleStartAdminRootRecovery(deps, "alice", {
      request,
      signature: signAdminRootRecoveryRequest(request as never, k),
      ...(withProof ? { recoveryProof: { token: await proof() } } : {}),
    });
  };
  const status = async () => ((await handleGetAdminRootRecovery(deps, "alice")).body as { recovery: Record<string, any> | null }).recovery;
  const release = async (k: Keypair = asker) => {
    const r = await status();
    const rel = { username: "alice", requestPubHex: hex(k.publicKey), initiatedAt: r!.initiatedAt, issuedAt: clock };
    return handleReleaseAdminRootRecovery(deps, "alice", { release: rel, signature: signAdminRootRecoveryRelease(rel, k) });
  };
  const veto = async (k: Keypair) => {
    const r = (await status())!;
    const v = { username: "alice", requestPubHex: r.requestPubHex, initiatedAt: r.initiatedAt, completesAt: r.completesAt, vetoerPubHex: hex(k.publicKey), issuedAt: clock };
    return handleVetoAdminRootRecovery(deps, "alice", { veto: v, signature: signAdminRootRecoveryVeto(v, k) });
  };
  return { storage, deps, pushes, start, status, release, veto, tick: (ms: number) => (clock += ms), now: () => clock };
}

describe("the recovery fetch holds the escrowed admin root back", () => {
  it("on an account that pins an admin root it says so instead of handing the ciphertext out", async () => {
    const w = await world();
    const { challenge } = await issueRecoveryChallenge(SECRET, "alice", w.now());
    const r = await handleGatedRecoveryFetch(
      { usernames: w.storage.usernames, webauthnRecovery: w.storage.webauthnRecovery, recoveryProofSecret: SECRET, now: w.now },
      "alice",
      { issuedAt: w.now(), passkey: { challenge, assertion: PK.assert(challenge, "https://recovery.flagshipserver.com") } },
    );
    expect(r.status).toBe(200);
    expect(r.body).toMatchObject({ adminRootHeldBack: true });
    expect((r.body as Record<string, unknown>).wrappedAdminRoot).toBeUndefined();
    expect((r.body as Record<string, unknown>).wrappedUmk).toBeDefined();
  });
});

describe("admin key recovery", () => {
  it("waits, then releases the escrowed root to the request key only", async () => {
    const w = await world();
    const started = await w.start();
    expect(started.status).toBe(200);
    expect(started.body).toMatchObject({ started: true, recovery: { state: "waiting", completesAt: w.now() + ADMIN_ROOT_RECOVERY_WAIT_MS } });
    expect(w.pushes).toEqual(["admin-key-recovery-started"]);
    // The same request again is the same recovery; another key is refused while it waits.
    expect((await w.start()).body).toMatchObject({ started: false });
    expect(((await w.start(thief)).body as { code: string }).code).toBe("admin-key-recovery-pending");

    expect(((await w.release()).body as { code: string }).code).toBe("admin-key-recovery-waiting");
    w.tick(ADMIN_ROOT_RECOVERY_WAIT_MS);
    expect((await w.release(thief)).status).toBe(404);
    const out = await w.release();
    expect(out.status).toBe(200);
    expect(out.body).toMatchObject({ wrappedAdminRoot: WRAPPED, adminRootPubHex: hex(root.publicKey) });
    expect((await w.status())!.state).toBe("released");
    // Taken once, a veto can no longer take it back; a retry inside the window gets it again.
    expect(((await w.veto(root)).body as { code: string }).code).toBe("admin-key-recovery-released");
    expect((await w.release()).status).toBe(200);
    w.tick(ADMIN_ROOT_RECOVERY_RELEASE_WINDOW_MS);
    expect(((await w.release()).body as { code: string }).code).toBe("admin-key-recovery-expired");
  });

  it("needs the passkey-checked recovery proof and the root the account pins", async () => {
    const w = await world();
    expect(((await w.start(asker, {}, false)).body as { code: string }).code).toBe("recovery-proof-required");
    expect(((await w.start(asker, { adminRootPubHex: hex(thief.publicKey) })).body as { code: string }).code).toBe("admin-root-changed");
    expect((await w.start(asker, { issuedAt: w.now() - 10 * 60_000 })).status).toBe(403);
    const request = { username: "alice", requestPubHex: hex(asker.publicKey), adminRootPubHex: hex(root.publicKey), issuedAt: w.now() };
    const forged = await handleStartAdminRootRecovery(w.deps, "alice", { request, signature: signAdminRootRecoveryRequest(request, thief) });
    expect(forged.status).toBe(403);
    expect(await w.status()).toBeNull();
  });

  it("the admin root or an admin device vetoes; anyone else can't, and the vetoed key waits a day", async () => {
    const w = await world();
    await w.start();
    expect(((await w.veto(thief)).body as { code: string }).code).toBe("admin-only");
    expect((await w.veto(asker)).status).toBe(403);
    const v = await w.veto(root);
    expect(v.body).toMatchObject({ vetoed: true });
    expect(w.pushes).toEqual(["admin-key-recovery-started", "admin-key-recovery-vetoed"]);
    expect(((await w.start()).body as { code: string }).code).toBe("admin-key-recovery-vetoed-recently");
    w.tick(ADMIN_ROOT_RECOVERY_WAIT_MS);
    expect(((await w.release()).body as { code: string }).code).toBe("admin-key-recovery-vetoed");
    // Past the block the same key may ask again, and starts a full wait.
    expect(ADMIN_ROOT_RECOVERY_WAIT_MS).toBeGreaterThan(ADMIN_ROOT_RECOVERY_VETO_BLOCK_MS);
    expect((await w.start()).body).toMatchObject({ started: true, recovery: { state: "waiting" } });
  });

  it("a device with an admin grant vetoes too; a revoked one can't", async () => {
    const w = await world();
    const grant = { grantId: "admin-grant", username: "alice", deviceId: "dd".repeat(16), devicePubKey: adminDevice.publicKey, scopes: ["admin"] as DeviceScope[], issuedAt: 1, expiresAt: w.now() + 86_400_000 };
    const row = {
      grantId: grant.grantId, username: "alice", deviceId: grant.deviceId, devicePubHex: hex(adminDevice.publicKey),
      scopesJson: JSON.stringify(grant.scopes), issuedAt: grant.issuedAt, expiresAt: grant.expiresAt,
      signatureHex: hex(signDeviceCapabilityGrant(grant, root)), revokedAt: null as number | null, signerRoot: "admin-root",
    };
    await w.storage.deviceCapabilityGrants.put({ ...row, revokedAt: 5 } as never);
    await w.start();
    expect(((await w.veto(adminDevice)).body as { code: string }).code).toBe("admin-only");
    await w.storage.deviceCapabilityGrants.put(row as never);
    expect((await w.veto(adminDevice)).body).toMatchObject({ vetoed: true });
  });

  it("the asker cancels; a release after it is over", async () => {
    const w = await world();
    await w.start();
    const r = (await w.status())!;
    const c = { username: "alice", requestPubHex: hex(asker.publicKey), issuedAt: w.now() };
    expect((await handleCancelAdminRootRecovery(w.deps, "alice", { cancel: c, signature: signAdminRootRecoveryCancel(c, thief) })).status).toBe(403);
    expect((await handleCancelAdminRootRecovery(w.deps, "alice", { cancel: c, signature: signAdminRootRecoveryCancel(c, asker) })).body).toMatchObject({ cancelled: true });
    w.tick(ADMIN_ROOT_RECOVERY_WAIT_MS);
    expect(r.state).toBe("waiting");
    expect(((await w.release()).body as { code: string }).code).toBe("admin-key-recovery-cancelled");
    // Not a veto: the same key may ask again at once.
    expect((await w.start()).body).toMatchObject({ started: true });
  });

  it("releases nothing once the admin root rotated, and is not needed on an account without one", async () => {
    const w = await world();
    await w.start();
    w.tick(ADMIN_ROOT_RECOVERY_WAIT_MS);
    await w.storage.usernames.put({ username: "alice", irkPubHex: hex(irk.publicKey), claimedAt: 1, adminRootPubHex: hex(kp(9).publicKey) });
    expect(((await w.release()).body as { code: string }).code).toBe("admin-root-changed");
    await w.storage.usernames.put({ username: "bob", irkPubHex: hex(irk.publicKey), claimedAt: 1 });
    const request = { username: "bob", requestPubHex: hex(asker.publicKey), adminRootPubHex: hex(root.publicKey), issuedAt: w.now() };
    const r = await handleStartAdminRootRecovery(w.deps, "bob", { request, signature: signAdminRootRecoveryRequest(request, asker) });
    expect((r.body as { code: string }).code).toBe("admin-key-recovery-not-needed");
  });
});
