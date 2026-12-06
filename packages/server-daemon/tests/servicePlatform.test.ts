import { describe, expect, it, vi } from "vitest";
import { swkOps } from "./helpers/keyCustody.js";
import type { SwkOps } from "../src/keyCustodian.js";
import {
  ed,
  signInstallService,
  verifyInstallService,
  signUninstallService,
  type Keypair,
} from "@flagship/protocol";
import {
  ServicePlatform,
  buildServiceHttpHandlers,
} from "../src/servicePlatform.js";
import { AppRunner, type CommandRunner } from "../src/serviceRunner.js";
import {
  DataProvisioner,
  InMemoryFilesAdmin,
  InMemoryPostgresAdmin,
  pgDatabase,
} from "../src/dataLayer/index.js";
import { InMemoryAppAuthTokens } from "../src/serviceAuthToken.js";
import { DomainGate } from "../src/browser/domainGate.js";

const HOST_USERNAME = "alice";
const HOST_FQDN = `home.${HOST_USERNAME}.flagship.services`;

function makeKey(): Keypair {
  const priv = new Uint8Array(32);
  crypto.getRandomValues(priv);
  return { privateKey: priv, publicKey: ed.getPublicKey(priv) };
}

function fakeSwk(): SwkOps {
  const swk = new Uint8Array(32);
  crypto.getRandomValues(swk);
  return swkOps(swk);
}

function bytesToHex(b: Uint8Array): string {
  let s = "";
  for (const x of b) s += x.toString(16).padStart(2, "0");
  return s;
}

function fakeRunner(): { runner: AppRunner; cmd: CommandRunner; calls: string[] } {
  const calls: string[] = [];
  const cmd: CommandRunner = {
    run: async (c, args) => {
      calls.push(`${c} ${args.join(" ")}`);
    },
    capture: async () => ({ stdout: "", stderr: "" }),
  };
  return { runner: new AppRunner(cmd), cmd, calls };
}

function makeProvisioner(): DataProvisioner {
  return new DataProvisioner({
    postgres: new InMemoryPostgresAdmin(),
    files: new InMemoryFilesAdmin(),
    nameKey: "n".repeat(40),
  });
}

const SELF_MANIFEST = JSON.stringify({
  schema_version: 1,
  name: "game1",
  version: "0.1.0",
  runtime: { image: "ghcr.io/alice/game1:0.1.0", port: 8080 },
  data: { stores: { postgres: true } },
  network: { subdomain: "game1" },
  access: { enabled: true, default_role: "viewer" },
  migration: { portable: true, verification: "standard" },
});

const NO_DATA_MANIFEST = JSON.stringify({
  schema_version: 1,
  name: "static",
  version: "0.1.0",
  runtime: { image: "nginx:1.27", port: 80 },
  data: {},
  network: { subdomain: "static" },
  access: { enabled: true, default_role: "viewer" },
  migration: { portable: true, verification: "standard" },
});

describe("ServicePlatform — URL collapse", () => {
  it("self-authored: creator===host renders the URL label as just the slug", () => {
    expect(ServicePlatform.urlLabel("alice", "alice", "game1")).toBe("game1");
  });
  it("cross-creator: creator!==host renders <slug>--<creator>", () => {
    expect(ServicePlatform.urlLabel("bob", "alice", "game1")).toBe("game1--alice");
  });
  it("serviceId composes (creator, slug) host-independently — double dash", () => {
    expect(ServicePlatform.serviceId("alice", "game1")).toBe("alice--game1");
    // Slug with hyphens still composes; the FIRST dash is the
    // creator/slug boundary (usernames are hyphen-free).
    expect(ServicePlatform.serviceId("alice", "habit-tracker")).toBe("alice--habit-tracker");
  });

  it("parseServiceId is the exact inverse of serviceId, even for hyphenated slugs", () => {
    expect(ServicePlatform.parseServiceId("alice--game1")).toEqual({ creator: "alice", slug: "game1" });
    expect(ServicePlatform.parseServiceId("alice--habit-tracker")).toEqual({
      creator: "alice",
      slug: "habit-tracker",
    });
    // No hyphen → not a valid composite.
    expect(ServicePlatform.parseServiceId("nodash")).toBeNull();
    // Round-trip property over a hyphenated slug.
    const id = ServicePlatform.serviceId("bob", "multi-word-slug");
    expect(ServicePlatform.parseServiceId(id)).toEqual({ creator: "bob", slug: "multi-word-slug" });
  });
});

describe("ServicePlatform.install", () => {
  it("installs a self-authored app, deploys the container, provisions the data store, and registers an InstalledService", async () => {
    const irk = makeKey();
    const { runner, calls } = fakeRunner();
    const platform = new ServicePlatform({
      host: { username: HOST_USERNAME, irkPub: irk.publicKey },
      hostIdentityPub: irk.publicKey,
      swk: fakeSwk(),
      appRunner: runner,
      dataProvisioner: makeProvisioner(),
    });
    const req = {
      serverId: HOST_FQDN,
      creator: HOST_USERNAME,
      slug: "game1",
      manifestJson: SELF_MANIFEST,
      addOwnerToMembership: true,
      issuedAt: Date.now(),
    };
    const sig = signInstallService(req, irk);
    const r = await platform.install({
      request: req,
      signature: sig,
      verify: () => true, // we'll exercise verification separately below
    });
    expect(r.ok).toBe(true);
    if (!r.ok) throw new Error(r.reason);
    expect(r.app.urlLabel).toBe("game1"); // collapsed because alice authored on alice's box
    expect(r.app.containerPort).toBeGreaterThan(0);
    expect(calls.some((c) => c.startsWith("docker run -d --name flagship-alice--game1"))).toBe(true);
    expect(calls.some((c) => c.includes("FLAGSHIP_PG_URL"))).toBe(true);
    expect(calls.some((c) => c.includes("ghcr.io/alice/game1:0.1.0"))).toBe(true);

    // Lookup paths the reverse proxy will use
    expect(platform.byLabel("game1")?.serviceId).toBe("alice--game1");
    expect(platform.byServiceId("alice--game1")?.urlLabel).toBe("game1");
  });

  it("cross-creator install renders <slug>--<creator> as the URL label and namespaces data under the creator", async () => {
    const irk = makeKey();
    const { runner, calls } = fakeRunner();
    const platform = new ServicePlatform({
      host: { username: "bob", irkPub: irk.publicKey },
      hostIdentityPub: irk.publicKey,
      swk: fakeSwk(),
      appRunner: runner,
      dataProvisioner: makeProvisioner(),
    });
    const req = {
      serverId: "home.bob.flagship.services",
      creator: "alice", // alice authored, bob hosts
      slug: "game1",
      manifestJson: SELF_MANIFEST,
      addOwnerToMembership: true,
      issuedAt: Date.now(),
    };
    const sig = signInstallService(req, irk);
    const r = await platform.install({
      request: req,
      signature: sig,
      verify: () => true,
    });
    expect(r.ok).toBe(true);
    if (!r.ok) throw new Error(r.reason);
    expect(r.app.urlLabel).toBe("game1--alice");
    // Data stays under (creator=alice, slug=game1) regardless of host
    const aliceDb = pgDatabase({ creator: "alice", slug: "game1" }, "n".repeat(40));
    expect(calls.some((c) => c.includes(`FLAGSHIP_PG_DATABASE=${aliceDb}`))).toBe(true);
  });

  it("rejects invalid signature (must be host's IRK)", async () => {
    const real = makeKey();
    const attacker = makeKey();
    const { runner } = fakeRunner();
    const platform = new ServicePlatform({
      host: { username: HOST_USERNAME, irkPub: real.publicKey },
      hostIdentityPub: real.publicKey,
      swk: fakeSwk(),
      appRunner: runner,
      dataProvisioner: makeProvisioner(),
    });
    const req = {
      serverId: HOST_FQDN,
      creator: HOST_USERNAME,
      slug: "game1",
      manifestJson: SELF_MANIFEST,
      addOwnerToMembership: true,
      issuedAt: Date.now(),
    };
    const sig = signInstallService(req, attacker); // wrong signer
    const r = await platform.install({
      request: req,
      signature: sig,
      verify: (req, sig, pub) => ed.verify(sig, new TextEncoder().encode(""), pub) || false,
    });
    expect(r.ok).toBe(false);
  });

  it("accepts the box's own daemon identity key (a box-originated deploy) or a verified command; nothing else", async () => {
    const ownerIrk = makeKey();
    const daemonIdentity = makeKey();
    const { runner } = fakeRunner();
    const platform = new ServicePlatform({
      host: { username: HOST_USERNAME, irkPub: ownerIrk.publicKey },
      hostIdentityPub: daemonIdentity.publicKey,
      swk: fakeSwk(),
      appRunner: runner,
      dataProvisioner: null,
    });
    const baseReq = { serverId: HOST_FQDN, creator: HOST_USERNAME, slug: "static", manifestJson: NO_DATA_MANIFEST, addOwnerToMembership: true, issuedAt: Date.now() };
    expect((await platform.install({ request: baseReq, signature: signInstallService(baseReq, daemonIdentity), verify: verifyInstallService })).ok).toBe(true);
    // A verified `app.install` command authorises with no signature at all.
    const viaCommand = { ...baseReq, slug: "static2" };
    expect((await platform.install({ request: viaCommand, command: { opId: "00".repeat(16) } })).ok).toBe(true);
    // The owner's account key no longer authorises an install, nor does a foreign key, nor no authority at all.
    const ownerReq = { ...baseReq, slug: "static3" };
    expect((await platform.install({ request: ownerReq, signature: signInstallService(ownerReq, ownerIrk), verify: verifyInstallService })).ok).toBe(false);
    const badReq = { ...baseReq, slug: "static4" };
    expect((await platform.install({ request: badReq, signature: signInstallService(badReq, makeKey()), verify: verifyInstallService })).ok).toBe(false);
    expect((await platform.install({ request: badReq })).ok).toBe(false);
  });

  it("refuses to install when manifest declares stores but no DataProvisioner is configured", async () => {
    const irk = makeKey();
    const { runner } = fakeRunner();
    const platform = new ServicePlatform({
      host: { username: HOST_USERNAME, irkPub: irk.publicKey },
      hostIdentityPub: irk.publicKey,
      swk: fakeSwk(),
      appRunner: runner,
      dataProvisioner: null,
    });
    const req = {
      serverId: HOST_FQDN,
      creator: HOST_USERNAME,
      slug: "game1",
      manifestJson: SELF_MANIFEST, // declares postgres
      addOwnerToMembership: true,
      issuedAt: Date.now(),
    };
    const r = await platform.install({
      request: req,
      command: { opId: "00".repeat(16) },
    });
    expect(r.ok).toBe(false);
    if (r.ok) throw new Error("expected failure");
    expect(r.reason).toMatch(/DataProvisioner/);
  });

  it("apps with no stores can install on a daemon without a DataProvisioner", async () => {
    const irk = makeKey();
    const { runner } = fakeRunner();
    const platform = new ServicePlatform({
      host: { username: HOST_USERNAME, irkPub: irk.publicKey },
      hostIdentityPub: irk.publicKey,
      swk: fakeSwk(),
      appRunner: runner,
      dataProvisioner: null,
    });
    const req = {
      serverId: HOST_FQDN,
      creator: HOST_USERNAME,
      slug: "static",
      manifestJson: NO_DATA_MANIFEST,
      addOwnerToMembership: true,
      issuedAt: Date.now(),
    };
    const r = await platform.install({
      request: req,
      command: { opId: "00".repeat(16) },
    });
    expect(r.ok).toBe(true);
  });

  it("rejects double install of the same (creator, slug)", async () => {
    const irk = makeKey();
    const { runner } = fakeRunner();
    const platform = new ServicePlatform({
      host: { username: HOST_USERNAME, irkPub: irk.publicKey },
      hostIdentityPub: irk.publicKey,
      swk: fakeSwk(),
      appRunner: runner,
      dataProvisioner: makeProvisioner(),
    });
    const baseReq = {
      serverId: HOST_FQDN,
      creator: HOST_USERNAME,
      slug: "game1",
      manifestJson: SELF_MANIFEST,
      addOwnerToMembership: true,
      issuedAt: Date.now(),
    };
    const r1 = await platform.install({
      request: baseReq,
      command: { opId: "00".repeat(16) },
    });
    expect(r1.ok).toBe(true);
    const r2 = await platform.install({
      request: { ...baseReq, issuedAt: Date.now() },
      command: { opId: "00".repeat(16) },
    });
    expect(r2.ok).toBe(false);
  });
});

describe("ServicePlatform.uninstall is the owner's app.uninstall command (or the box itself)", () => {
  it("takes a verified command or the box's own identity; the owner's account key and no authority are refused", async () => {
    const irk = makeKey();
    const boxKey = makeKey();
    const { runner } = fakeRunner();
    const platform = new ServicePlatform({
      host: { username: HOST_USERNAME, irkPub: irk.publicKey },
      hostIdentityPub: boxKey.publicKey,
      swk: fakeSwk(),
      appRunner: runner,
      dataProvisioner: makeProvisioner(),
    });
    const install = (slug: string) =>
      platform.install({ request: { serverId: HOST_FQDN, creator: HOST_USERNAME, slug, manifestJson: SELF_MANIFEST, issuedAt: Date.now() }, command: { opId: "00".repeat(16) } });
    const { signUninstallService, verifyUninstallService } = await import("@flagship/protocol");
    const request = (slug: string) => ({ serverId: HOST_FQDN, creator: HOST_USERNAME, slug, issuedAt: Date.now() });
    await install("game1");
    await install("game2");
    await install("game3");
    expect((await platform.uninstall({ request: request("game1") })).ok).toBe(false);
    const byIrk = request("game1");
    expect((await platform.uninstall({ request: byIrk, signature: signUninstallService(byIrk, irk), verify: verifyUninstallService })).ok).toBe(false);
    expect(platform.byServiceId("alice--game1")).toBeDefined();
    expect((await platform.uninstall({ request: request("game1"), command: { opId: "00".repeat(16) } })).ok).toBe(true);
    const byBox = request("game2");
    expect((await platform.uninstall({ request: byBox, signature: signUninstallService(byBox, boxKey), verify: verifyUninstallService })).ok).toBe(true);
  });
});

describe("ServicePlatform.restartService (after an update moved the working tree)", () => {
  it("starts the installed app again, and says so for one that is not installed", async () => {
    const irk = makeKey();
    const { runner, calls } = fakeRunner();
    const platform = new ServicePlatform({ host: { username: HOST_USERNAME, irkPub: irk.publicKey }, swk: fakeSwk(), appRunner: runner, dataProvisioner: makeProvisioner() });
    await platform.install({
      request: { serverId: HOST_FQDN, creator: HOST_USERNAME, slug: "game1", manifestJson: SELF_MANIFEST, issuedAt: Date.now() },
      command: { opId: "00".repeat(16) },
    });
    const before = calls.length;
    expect(await platform.restartService("alice--game1")).toEqual({ ok: true });
    expect(calls.slice(before).some((c) => c.includes("docker") && c.includes("run"))).toBe(true);
    expect(await platform.restartService("alice--nothing")).toEqual({ ok: false, reason: "not installed" });
  });
});

describe("ServicePlatform.uninstall as a ledger operation", () => {
  async function world() {
    const { mkdtemp } = await import("node:fs/promises");
    const { tmpdir } = await import("node:os");
    const { join } = await import("node:path");
    const { AuthorityHub, GrantIndex, OperationLedger } = await import("../src/authority/index.js");
    const dir = await mkdtemp(join(tmpdir(), "uninstall-op-"));
    const idx = new GrantIndex(join(dir, "grants.json"));
    await idx.load();
    await idx.issue({ id: "root", kind: "owner-session", issuer: "account", subject: "account", accountGeneration: 1, audience: "box", capability: "owner", policyRevision: 1, issuedAt: Date.now() });
    const ledger = new OperationLedger(join(dir, "ops.json"), {
      grantsLive: (ids, at) => ids.every((i) => idx.isLive(i, at)),
      currentRevision: () => 0,
      verifyApproval: () => false,
    });
    await ledger.load();
    const hub = new AuthorityHub(idx, ledger);
    const irk = makeKey();
    const { runner } = fakeRunner();
    const platform = new ServicePlatform({
      host: { username: HOST_USERNAME, irkPub: irk.publicKey },
      hostIdentityPub: irk.publicKey,
      swk: fakeSwk(),
      appRunner: runner,
      dataProvisioner: makeProvisioner(),
      operations: { hub, grantDeps: ["root"] },
    });
    await platform.install({
      request: { serverId: HOST_FQDN, creator: HOST_USERNAME, slug: "game1", manifestJson: SELF_MANIFEST, issuedAt: Date.now() },
      command: { opId: "00".repeat(16) },
    });
    const request = { serverId: HOST_FQDN, creator: HOST_USERNAME, slug: "game1", issuedAt: Date.now() };
    const go = () => platform.uninstall({ request, signature: signUninstallService(request, irk), verify: () => true });
    return { hub, platform, go };
  }

  it("is recorded as applied, and a replay finds the app already gone", async () => {
    const { hub, platform, go } = await world();
    expect((await go()).ok).toBe(true);
    expect(platform.byServiceId("alice--game1")).toBeUndefined();
    expect(hub.ops.list({ kind: "app-uninstall" })[0]?.state).toBe("applied");
    expect(await go()).toEqual({ ok: true, alreadyGone: true });
  });

  it("removes nothing once the owner's grant is revoked", async () => {
    const { hub, platform, go } = await world();
    await hub.revoke("root", "signed out");
    expect((await go()).ok).toBe(false);
    expect(platform.byServiceId("alice--game1")).toBeDefined();
  });
});

describe("ServicePlatform.uninstall (idempotent)", () => {
  it("uninstalls + cleans up the URL/registry slot", async () => {
    const irk = makeKey();
    const { runner } = fakeRunner();
    const platform = new ServicePlatform({
      host: { username: HOST_USERNAME, irkPub: irk.publicKey },
      hostIdentityPub: irk.publicKey,
      swk: fakeSwk(),
      appRunner: runner,
      dataProvisioner: makeProvisioner(),
    });
    const installReq = {
      serverId: HOST_FQDN,
      creator: HOST_USERNAME,
      slug: "game1",
      manifestJson: SELF_MANIFEST,
      addOwnerToMembership: true,
      issuedAt: Date.now(),
    };
    await platform.install({ request: installReq, signature: new Uint8Array(64), verify: () => true });

    const uninstallReq = {
      serverId: HOST_FQDN,
      creator: HOST_USERNAME,
      slug: "game1",
      issuedAt: Date.now(),
    };
    const r1 = await platform.uninstall({
      request: uninstallReq,
      signature: signUninstallService(uninstallReq, irk),
      verify: () => true,
    });
    expect(r1.ok).toBe(true);
    expect(platform.byServiceId("alice--game1")).toBeUndefined();
    expect(platform.byLabel("game1")).toBeUndefined();

    // Idempotent retry returns ok with alreadyGone=true
    const r2 = await platform.uninstall({
      request: { ...uninstallReq, issuedAt: Date.now() },
      command: { opId: "00".repeat(16) },
    });
    expect(r2.ok).toBe(true);
    if (r2.ok) expect(r2.alreadyGone).toBe(true);
  });

  it("fires onServiceRemoved(slug) on a real uninstall — the per-service route teardown", async () => {
    const irk = makeKey();
    const { runner } = fakeRunner();
    const removed: string[] = [];
    const platform = new ServicePlatform({
      host: { username: HOST_USERNAME, irkPub: irk.publicKey },
      hostIdentityPub: irk.publicKey,
      swk: fakeSwk(),
      appRunner: runner,
      dataProvisioner: makeProvisioner(),
      onServiceRemoved: async (slug) => {
        removed.push(slug);
      },
    });
    const installReq = {
      serverId: HOST_FQDN,
      creator: HOST_USERNAME,
      slug: "game1",
      manifestJson: SELF_MANIFEST,
      addOwnerToMembership: true,
      issuedAt: Date.now(),
    };
    await platform.install({ request: installReq, signature: new Uint8Array(64), verify: () => true });

    const uninstallReq = { serverId: HOST_FQDN, creator: HOST_USERNAME, slug: "game1", issuedAt: Date.now() };
    await platform.uninstall({
      request: uninstallReq,
      signature: signUninstallService(uninstallReq, irk),
      verify: () => true,
    });
    expect(removed).toEqual(["game1"]);

    // The idempotent already-gone path does NOT re-fire the hook.
    await platform.uninstall({
      request: { ...uninstallReq, issuedAt: Date.now() },
      command: { opId: "00".repeat(16) },
    });
    expect(removed).toEqual(["game1"]);
  });

  it("a throwing onServiceRemoved never fails the uninstall (best-effort)", async () => {
    const irk = makeKey();
    const { runner } = fakeRunner();
    const platform = new ServicePlatform({
      host: { username: HOST_USERNAME, irkPub: irk.publicKey },
      hostIdentityPub: irk.publicKey,
      swk: fakeSwk(),
      appRunner: runner,
      dataProvisioner: makeProvisioner(),
      onServiceRemoved: async () => {
        throw new Error("gossip release exploded");
      },
    });
    const installReq = {
      serverId: HOST_FQDN,
      creator: HOST_USERNAME,
      slug: "game1",
      manifestJson: SELF_MANIFEST,
      addOwnerToMembership: true,
      issuedAt: Date.now(),
    };
    await platform.install({ request: installReq, signature: new Uint8Array(64), verify: () => true });
    const uninstallReq = { serverId: HOST_FQDN, creator: HOST_USERNAME, slug: "game1", issuedAt: Date.now() };
    const r = await platform.uninstall({
      request: uninstallReq,
      signature: signUninstallService(uninstallReq, irk),
      verify: () => true,
    });
    expect(r.ok).toBe(true);
    expect(platform.byServiceId("alice--game1")).toBeUndefined();
  });
});

describe("buildServiceHttpHandlers", () => {
  function setup() {
    const irk = makeKey();
    const { runner } = fakeRunner();
    const platform = new ServicePlatform({
      host: { username: HOST_USERNAME, irkPub: irk.publicKey },
      swk: fakeSwk(),
      appRunner: runner,
      dataProvisioner: makeProvisioner(),
    });
    const handle = buildServiceHttpHandlers({ platform, hostIrk: irk });
    return { platform, irk, handle };
  }
  const asReq = (method: string, path: string, body: unknown = {}) => ({ method, path, headers: { "content-type": "application/json" }, body: Buffer.from(JSON.stringify(body)) });

  it("GET /api/services lists the installed apps; the signed POST, PUT and DELETE routes are gone (405 / not served)", async () => {
    const { handle, platform } = setup();
    expect(JSON.parse(String((await handle(asReq("GET", "/api/services")))?.body)).apps).toEqual([]);
    await platform.install({
      request: { serverId: HOST_FQDN, creator: HOST_USERNAME, slug: "game1", manifestJson: SELF_MANIFEST, addOwnerToMembership: true, issuedAt: Date.now() },
      command: { opId: "00".repeat(16) },
    });
    const list = JSON.parse(String((await handle(asReq("GET", "/api/services")))?.body));
    expect(list.apps[0]).toMatchObject({ serviceId: "alice--game1", urlLabel: "game1" });
    expect((await handle(asReq("POST", "/api/services")))?.status).toBe(405);
    expect(await handle(asReq("DELETE", "/api/services/alice--game1"))).toBeNull();
    expect(await handle(asReq("PUT", "/api/services/alice--game1"))).toBeNull();
    expect(await handle(asReq("POST", "/api/services/alice--game1/env"))).toBeNull();
    expect(platform.byServiceId("alice--game1")).toBeDefined();
  });
});

describe("ServicePlatform — per-app daemon-API auth token", () => {
  it("install mints a token and injects FLAGSHIP_APP_TOKEN into the container env", async () => {
    const irk = makeKey();
    const { runner, calls } = fakeRunner();
    const tokens = new InMemoryAppAuthTokens();
    const platform = new ServicePlatform({
      host: { username: HOST_USERNAME, irkPub: irk.publicKey },
      hostIdentityPub: irk.publicKey,
      swk: fakeSwk(),
      appRunner: runner,
      dataProvisioner: makeProvisioner(),
      appAuthTokens: tokens,
    });
    await platform.install({
      request: {
        serverId: HOST_FQDN,
        creator: HOST_USERNAME,
        slug: "game1",
        manifestJson: SELF_MANIFEST,
        addOwnerToMembership: true,
        issuedAt: Date.now(),
      },
      command: { opId: "00".repeat(16) },
    });
    const stored = await tokens.tokenForApp("alice--game1");
    expect(stored).toBeTruthy();
    expect(await tokens.resolve(stored!)).toBe("alice--game1");
    // The docker run command line was built with `-e FLAGSHIP_APP_TOKEN=<token>`.
    const dockerLine = calls.find((c) => c.includes("docker run"));
    expect(dockerLine).toBeTruthy();
    expect(dockerLine).toContain(`FLAGSHIP_APP_TOKEN=${stored}`);
  });

  it("uninstall forgets the token (resolve returns null afterwards)", async () => {
    const irk = makeKey();
    const { runner } = fakeRunner();
    const tokens = new InMemoryAppAuthTokens();
    const platform = new ServicePlatform({
      host: { username: HOST_USERNAME, irkPub: irk.publicKey },
      hostIdentityPub: irk.publicKey,
      swk: fakeSwk(),
      appRunner: runner,
      dataProvisioner: makeProvisioner(),
      appAuthTokens: tokens,
    });
    await platform.install({
      request: {
        serverId: HOST_FQDN,
        creator: HOST_USERNAME,
        slug: "game1",
        manifestJson: SELF_MANIFEST,
        addOwnerToMembership: true,
        issuedAt: Date.now(),
      },
      command: { opId: "00".repeat(16) },
    });
    const t = await tokens.tokenForApp("alice--game1");
    expect(t).toBeTruthy();

    await platform.uninstall({
      request: {
        serverId: HOST_FQDN,
        creator: HOST_USERNAME,
        slug: "game1",
        issuedAt: Date.now(),
      },
      command: { opId: "00".repeat(16) },
    });
    expect(await tokens.resolve(t!)).toBeNull();
    expect(await tokens.tokenForApp("alice--game1")).toBeNull();
  });

  it("install without appAuthTokens dep simply skips the env var (browser API stays disabled)", async () => {
    const irk = makeKey();
    const { runner, calls } = fakeRunner();
    const platform = new ServicePlatform({
      host: { username: HOST_USERNAME, irkPub: irk.publicKey },
      hostIdentityPub: irk.publicKey,
      swk: fakeSwk(),
      appRunner: runner,
      dataProvisioner: makeProvisioner(),
      // appAuthTokens omitted
    });
    await platform.install({
      request: {
        serverId: HOST_FQDN,
        creator: HOST_USERNAME,
        slug: "game1",
        manifestJson: SELF_MANIFEST,
        addOwnerToMembership: true,
        issuedAt: Date.now(),
      },
      command: { opId: "00".repeat(16) },
    });
    const dockerLine = calls.find((c) => c.includes("docker run"));
    expect(dockerLine).toBeTruthy();
    expect(dockerLine).not.toContain("FLAGSHIP_APP_TOKEN");
  });
});

describe("ServicePlatform — browser-feature integration", () => {
  const SHOPPER_MANIFEST = JSON.stringify({
    schema_version: 1,
    name: "shopper",
    version: "0.1.0",
    runtime: { image: "ghcr.io/alice/shopper:0.1.0", port: 8080 },
    data: {},
    network: { subdomain: "shopper" },
    access: { enabled: true, default_role: "viewer" },
    migration: { verification: "standard" },
    browser: { domains: ["amazon.com", "*.amazon.com"], login_required: true },
  });

  function setup(options?: { withDomainGate?: boolean; withTabRegistry?: boolean }) {
    const irk = makeKey();
    const { runner } = fakeRunner();
    const gate = options?.withDomainGate !== false ? new DomainGate() : null;
    const closedTabs: { serviceId: string; count: number }[] = [];
    const fakeRegistry =
      options?.withTabRegistry !== false
        ? ({
            closeAllForApp: async (serviceId: string) => {
              closedTabs.push({ serviceId, count: 1 });
              return { closed: 1 };
            },
          } as unknown as Parameters<typeof ServicePlatform>[0]["tabRegistry"])
        : null;
    const platform = new ServicePlatform({
      host: { username: HOST_USERNAME, irkPub: irk.publicKey },
      hostIdentityPub: irk.publicKey,
      swk: fakeSwk(),
      appRunner: runner,
      dataProvisioner: makeProvisioner(),
      domainGate: gate ?? undefined,
      tabRegistry: fakeRegistry ?? undefined,
    });
    return { platform, irk, gate, closedTabs };
  }

  it("install with browser.domains in the manifest registers the DomainGate grant", async () => {
    const { platform, gate } = setup();
    await platform.install({
      request: {
        serverId: HOST_FQDN,
        creator: HOST_USERNAME,
        slug: "shopper",
        manifestJson: SHOPPER_MANIFEST,
        addOwnerToMembership: true,
        issuedAt: Date.now(),
      },
      command: { opId: "00".repeat(16) },
    });
    expect(gate?.hasGrant("alice--shopper")).toBe(true);
    expect(gate?.check("alice--shopper", "https://www.amazon.com/")).toBe("allow");
    expect(gate?.check("alice--shopper", "https://walmart.com/")).toBe("deny");
  });

  it("install of a manifest WITHOUT browser.domains does not touch the gate", async () => {
    const { platform, gate } = setup();
    const noBrowserManifest = JSON.stringify({
      ...JSON.parse(SHOPPER_MANIFEST),
      browser: undefined,
    });
    await platform.install({
      request: {
        serverId: HOST_FQDN,
        creator: HOST_USERNAME,
        slug: "shopper",
        manifestJson: noBrowserManifest,
        addOwnerToMembership: true,
        issuedAt: Date.now(),
      },
      command: { opId: "00".repeat(16) },
    });
    expect(gate?.hasGrant("alice--shopper")).toBe(false);
  });

  it("uninstall closes app's tabs and revokes the grant", async () => {
    const { platform, gate, closedTabs } = setup();
    await platform.install({
      request: {
        serverId: HOST_FQDN,
        creator: HOST_USERNAME,
        slug: "shopper",
        manifestJson: SHOPPER_MANIFEST,
        addOwnerToMembership: true,
        issuedAt: Date.now(),
      },
      command: { opId: "00".repeat(16) },
    });
    expect(gate?.hasGrant("alice--shopper")).toBe(true);

    await platform.uninstall({
      request: {
        serverId: HOST_FQDN,
        creator: HOST_USERNAME,
        slug: "shopper",
        issuedAt: Date.now(),
      },
      command: { opId: "00".repeat(16) },
    });
    expect(gate?.hasGrant("alice--shopper")).toBe(false);
    expect(closedTabs).toEqual([{ serviceId: "alice--shopper", count: 1 }]);
  });

  it("install with no domainGate dep doesn't blow up on browser-declaring manifests", async () => {
    const { platform } = setup({ withDomainGate: false });
    const r = await platform.install({
      request: {
        serverId: HOST_FQDN,
        creator: HOST_USERNAME,
        slug: "shopper",
        manifestJson: SHOPPER_MANIFEST,
        addOwnerToMembership: true,
        issuedAt: Date.now(),
      },
      command: { opId: "00".repeat(16) },
    });
    expect(r.ok).toBe(true);
    // App is installed but has no daemon-side gate, so its browser API
    // calls would 403 at the apiHandler layer.
  });
});
