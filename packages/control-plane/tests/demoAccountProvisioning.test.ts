import { describe, expect, it, vi } from "vitest";
import { deriveJoinKey, verifyRecipeAuthPin, decryptAccountProfile, deriveAccountProfileKey, legacyPolicyState, verifyDeviceGrantPq, verifyPqKeyBinding, type DeviceScope } from "@flagship/protocol";
import { InMemoryStorage, InMemoryAuthStateStorage } from "@flagship/storage";
import { handleAccountResolve } from "../src/accountResolve.js";
import { handleGetDemoUser, runDemoProvisioningPoller } from "../src/demoUsers.js";
import {
  handleCreateDemoAccount,
  handleCleanupDemoAccount,
  type DemoAccountProvisioningDeps,
} from "../src/demoAccountProvisioning.js";
import { deriveDemoEnrolmentSecret, deriveDemoUmk } from "../src/demoIdentity.js";
import { loadAuthHead } from "../src/authStateService.js";

const now = 1_900_000_000_000;
const kek = Uint8Array.from({ length: 32 }, (_, i) => i + 1);
const body = {
  username: "openai-build",
  accountName: "OpenAI Build Week",
  idempotencyKey: "reviewer-demo-2026-07-20",
};

function harness(createImpl?: () => Promise<{ serverId: string; ipv4: string | null }>) {
  const storage = new InMemoryStorage();
  let randomByte = 0xa0;
  const createServerWithUserData = vi.fn(createImpl ?? (async () => ({ serverId: "server-1", ipv4: "192.0.2.8" })));
  const findServerByName = vi.fn(async () => null);
  const getServerStatus = vi.fn(async () => ({ status: "running", ipv4: "192.0.2.8" }));
  const deps: DemoAccountProvisioningDeps = {
    provisioning: storage.demoAccountProvisioning,
    demos: storage.demoUsers,
    authCodes: storage.authCodes,
    hetzner: { createServerWithUserData, findServerByName },
    demoIrkKek: kek,
    authState: { store: new InMemoryAuthStateStorage(), replay: () => { throw new Error("no commands"); } },
    defaultRegion: "fsn1",
    defaultSize: "cpx11",
    now: () => now,
    random: (length) => new Uint8Array(length).fill(randomByte++),
  };
  return { storage, deps, createServerWithUserData, findServerByName, getServerStatus };
}

describe("atomic demo account provisioning", () => {
  it("commits identity, encrypted profiles, and bootstrap state before requesting a provider", async () => {
    const { storage, deps, createServerWithUserData } = harness();
    createServerWithUserData.mockImplementationOnce(async () => {
      expect(await storage.usernames.get(body.username)).toBeDefined();
      expect(await storage.deviceIdentities.listForAccount(body.username)).toHaveLength(1);
      expect(await storage.accountProfiles.get(body.username)).toBeDefined();
      expect((await storage.demoUsers.get(body.username))?.state).toBe("provisioning");
      return { serverId: "server-1", ipv4: "192.0.2.8" };
    });
    const response = await handleCreateDemoAccount(deps, body);
    expect(response.status).toBe(202);
    expect(createServerWithUserData).toHaveBeenCalledTimes(1);
    const profile = await storage.accountProfiles.get(body.username);
    expect(profile).toBeDefined();
    expect(JSON.stringify(profile)).not.toContain(body.accountName);
    expect(decryptAccountProfile(profile!, deriveAccountProfileKey(deriveDemoUmk(kek, body.username))).displayName)
      .toBe(body.accountName);
  });

  it("founds the account history and reserves the box's slot, with the recipe pinned to it (pq-suites §28.12)", async () => {
    const { deps, createServerWithUserData } = harness();
    expect((await handleCreateDemoAccount(deps, body)).status).toBe(202);
    const userData = (createServerWithUserData.mock.calls[0] as unknown as [{ userData: string }])[0].userData;
    const blob = JSON.parse(Buffer.from(userData.split("install-blob.json")[1]!.match(/content: (\S+)/)![1]!, "base64").toString()) as Record<string, any>;
    const accountId = (await deps.authState.store.accountIdFor(body.username))!;
    const head = (await loadAuthHead(deps.authState.store, accountId))!;
    const secret = deriveDemoEnrolmentSecret(kek, body.username, blob.authCode.serial);
    expect(blob.enrollmentKeyHex).toBe(Buffer.from(secret).toString("hex"));
    expect(blob.accountId).toBe(accountId);
    expect(blob.headHash).toBe(head.stateHash);
    expect(head.body.slots).toEqual([expect.objectContaining({ domain: blob.serverDomain, enrolKey: deriveJoinKey(secret).pub, unlockMode: "approve" })]);
    expect(verifyRecipeAuthPin(blob.authPin, { serverDomain: blob.serverDomain, serial: blob.authCode.serial }, head, now)).toBe("ok");
  });

  it("signs the primary grant's hybrid companion and stores the admin root's binding (pq-suites.md §20)", async () => {
    const { storage, deps } = harness();
    deps.pqTrust = storage.pqTrust;
    expect((await handleCreateDemoAccount(deps, body)).status).toBe(202);
    const user = await storage.usernames.get(body.username);
    const rec = await storage.pqTrust.getBinding("admin-root", body.username);
    const b = verifyPqKeyBinding({ v: 1, role: rec!.role, subjectId: rec!.subjectId, ed25519PubHex: rec!.ed25519PubHex, mldsaPubHex: rec!.mldsaPubHex, issuedAt: rec!.issuedAt, signature: rec!.signatureHex },
      { role: "admin-root", subjectId: body.username, ed25519PubHex: user!.adminRootPubHex!, now });
    const [g] = await storage.deviceCapabilityGrants.listForUser(body.username);
    const grant = { grantId: g!.grantId, username: body.username, deviceId: g!.deviceId, devicePubKey: Uint8Array.from(Buffer.from(g!.devicePubHex, "hex")),
      scopes: JSON.parse(g!.scopesJson) as DeviceScope[], issuedAt: g!.issuedAt, expiresAt: g!.expiresAt };
    expect(() => verifyDeviceGrantPq({ grant, pq: JSON.parse(g!.pqSignatureJson!), signerPubHex: user!.adminRootPubHex!, signerBinding: b,
      policy: legacyPolicyState({ kind: "installation", id: "x" }) })).not.toThrow();
    // Strict from genesis (B-1): the provisioner device is bound too, so a demo box counts it from its first boot.
    const d = await storage.pqTrust.getBinding("device", g!.deviceId);
    expect(() => verifyPqKeyBinding({ v: 1, role: d!.role, subjectId: d!.subjectId, ed25519PubHex: d!.ed25519PubHex, mldsaPubHex: d!.mldsaPubHex, issuedAt: d!.issuedAt, signature: d!.signatureHex },
      { role: "device", subjectId: g!.deviceId, ed25519PubHex: g!.devicePubHex, now })).not.toThrow();
    // The account key is left to the first device that holds it (a reviewer's phone binds it).
    expect(await storage.pqTrust.getBinding("account-irk", body.username)).toBeNull();
  });

  it("builds the box on the container stack the request names (the release gym runs both)", async () => {
    const userDataOf = async (extra: Record<string, unknown>) => {
      const { deps, createServerWithUserData } = harness();
      const response = await handleCreateDemoAccount(deps, { ...body, username: `s${Math.random().toString(36).slice(2, 8)}`, idempotencyKey: `stack-test-${Math.random()}-0123456789`, ...extra });
      expect(response.status).toBe(202);
      return String((createServerWithUserData.mock.calls[0]![0] as { userData: string }).userData);
    };
    const bootstrapOf = (ud: string) => Buffer.from([...ud.matchAll(/content:\s*([A-Za-z0-9+/=]+)/g)][1]![1]!, "base64").toString("utf8");
    const classic = bootstrapOf(await userDataOf({ stack: "classic" }));
    const archV2 = bootstrapOf(await userDataOf({ stack: "arch-v2" }));
    expect(archV2).toContain("/var/lib/flagship/arch-v2.json");
    expect(classic).not.toContain("/var/lib/flagship/arch-v2.json");
    expect(classic).toContain("docker.io");
  });

  it("keeps provider failure retryable and never creates a second identity or provider server", async () => {
    let attempts = 0;
    const { storage, deps, createServerWithUserData } = harness(async () => {
      attempts += 1;
      if (attempts === 1) throw new Error("provider unavailable");
      return { serverId: "server-1", ipv4: null };
    });
    expect((await handleCreateDemoAccount(deps, body)).status).toBe(502);
    expect((await storage.demoUsers.get(body.username))?.state).toBe("failed");
    expect((await handleCreateDemoAccount(deps, body)).status).toBe(202);
    expect((await handleCreateDemoAccount(deps, body)).status).toBe(202);
    expect(createServerWithUserData).toHaveBeenCalledTimes(2);
    expect(await storage.deviceIdentities.listForAccount(body.username)).toHaveLength(1);
    expect(await storage.deviceCapabilityGrants.listForUser(body.username)).toHaveLength(1);
  });

  it("does not publicly resolve initializing or cleanup-only demos", async () => {
    const { storage, deps } = harness();
    await handleCreateDemoAccount(deps, body);
    const resolve = () => handleAccountResolve({
      usernames: storage.usernames,
      webauthnRecovery: storage.webauthnRecovery,
      demoUsers: storage.demoUsers,
    }, body.username);
    await storage.demoUsers.update(body.username, { state: "initializing" });
    expect((await resolve()).body).toMatchObject({ exists: false, kind: "unknown" });
    await storage.demoUsers.update(body.username, { state: "cleanup-only" });
    expect((await resolve()).body).toMatchObject({ exists: false, kind: "unknown" });
  });

  it("becomes ready only after the provider is running and the daemon registered", async () => {
    const { storage, deps, getServerStatus } = harness();
    await handleCreateDemoAccount(deps, body);
    const lifecycleDeps = {
      storage: storage.demoUsers,
      hetzner: { getServerStatus },
      now: () => now + 1,
    };
    expect((await runDemoProvisioningPoller(lifecycleDeps, async () => false)).promoted).toBe(0);
    expect((await storage.demoUsers.get(body.username))?.state).toBe("provisioning");
    expect((await runDemoProvisioningPoller(lifecycleDeps, async () => true)).promoted).toBe(1);
    expect((await storage.demoUsers.get(body.username))?.state).toBe("ready");
    const status = await handleGetDemoUser(lifecycleDeps, body.username);
    expect(status.body).not.toHaveProperty("accountName");
    expect(JSON.stringify(status.body)).not.toContain(body.accountName);
  });

  it("rejects invalid input before creating public state", async () => {
    const { storage, deps, createServerWithUserData } = harness();
    expect((await handleCreateDemoAccount(deps, { ...body, username: "bad--name" })).status).toBe(400);
    expect((await handleCreateDemoAccount(deps, { ...body, accountName: "bad\nname" })).status).toBe(400);
    expect(await storage.usernames.list()).toHaveLength(0);
    expect(createServerWithUserData).not.toHaveBeenCalled();
  });

  it("cleanup resolves exact provider and idempotency identifiers before deletion", async () => {
    const { storage, deps } = harness();
    await handleCreateDemoAccount(deps, body);
    const destroyServer = vi.fn(async () => undefined);
    expect((await handleCleanupDemoAccount({
      provisioning: storage.demoAccountProvisioning,
      demos: storage.demoUsers,
      destroyServer,
    }, { username: body.username, idempotencyKey: "wrong-idempotency-key" })).status).toBe(409);
    expect(destroyServer).not.toHaveBeenCalled();
    expect((await handleCleanupDemoAccount({
      provisioning: storage.demoAccountProvisioning,
      demos: storage.demoUsers,
      destroyServer,
    }, { username: body.username, idempotencyKey: body.idempotencyKey })).status).toBe(200);
    expect(destroyServer).toHaveBeenCalledWith("server-1");
    expect(await storage.demoUsers.get(body.username)).toBeUndefined();
    expect(await storage.usernames.get(body.username)).toBeUndefined();
  });
});

describe("demo cleanup --force", () => {
  it("fails closed without force when the provider destroy fails", async () => {
    const { storage, deps } = harness();
    await handleCreateDemoAccount(deps, body);
    const destroyServer = vi.fn(async () => { throw new Error("account suspended"); });
    const res = await handleCleanupDemoAccount({
      provisioning: storage.demoAccountProvisioning,
      demos: storage.demoUsers,
      destroyServer,
    }, { username: body.username, idempotencyKey: body.idempotencyKey });
    expect(res.status).toBe(502);
    expect(await storage.demoUsers.get(body.username)).toBeDefined();
  });

  it("with force, still clears DNS and the demo row and reports the orphaned server", async () => {
    const { storage, deps } = harness();
    await handleCreateDemoAccount(deps, body);
    const destroyServer = vi.fn(async () => { throw new Error("account suspended"); });
    const cleanupDns = vi.fn(async () => undefined);
    const res = await handleCleanupDemoAccount({
      provisioning: storage.demoAccountProvisioning,
      demos: storage.demoUsers,
      destroyServer,
      cleanupDns,
    }, { username: body.username, idempotencyKey: body.idempotencyKey, force: true });
    expect(res.status).toBe(200);
    expect(res.body).toMatchObject({
      deleted: true, providerDestroy: "failed", dnsCleanup: "ok", orphanedServerId: "server-1",
    });
    expect(cleanupDns).toHaveBeenCalledWith(body.username);
    expect(await storage.demoUsers.get(body.username)).toBeUndefined();
    expect(await storage.usernames.get(body.username)).toBeUndefined();
  });

  it("with force, a DNS failure is reported rather than blocking", async () => {
    const { storage, deps } = harness();
    await handleCreateDemoAccount(deps, body);
    const res = await handleCleanupDemoAccount({
      provisioning: storage.demoAccountProvisioning,
      demos: storage.demoUsers,
      destroyServer: async () => undefined,
      cleanupDns: async () => { throw new Error("cf down"); },
    }, { username: body.username, idempotencyKey: body.idempotencyKey, force: true });
    expect(res.status).toBe(200);
    expect(res.body).toMatchObject({ providerDestroy: "ok", dnsCleanup: "failed" });
    expect(res.body).not.toHaveProperty("orphanedServerId");
  });

  it("only boolean true enables force", async () => {
    const { storage, deps } = harness();
    await handleCreateDemoAccount(deps, body);
    const res = await handleCleanupDemoAccount({
      provisioning: storage.demoAccountProvisioning,
      demos: storage.demoUsers,
      destroyServer: async () => { throw new Error("x"); },
    }, { username: body.username, idempotencyKey: body.idempotencyKey, force: "true" });
    expect(res.status).toBe(502);
  });
});
