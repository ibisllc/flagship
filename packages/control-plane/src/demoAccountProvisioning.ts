import { BOX_RELEASE } from "./boxReleaseConfig.js";
import { sha256 } from "@noble/hashes/sha256";
import {
  ed,
  deriveAccountProfileKey, deriveDeviceDirectoryKey, encryptAccountProfile, encryptDeviceProfile,
  canonicalPqKeyBinding, hybridSign, mldsa65PublicKey, signAccountProfile, signAuthCode, signDeviceCapabilityGrant,
  signDeviceGrantPq, signDeviceSelfProfile, signInstallBlob, TAG_PQ_KEY_BINDING,
  validateProfileDisplayName, type AuthCode, type DeviceCapabilityGrant, type DeviceScope, type InstallBlob,
  deriveJoinKey, founderGenesis, reserveJoinSlots, signRecipeAuthPin, slotsChange,
} from "@flagship/protocol";
import { handlePostAuthState, loadAuthHead, storeGenesis, type AuthStateServiceDeps } from "./authStateService.js";
import type { AuthCodeStorage, DemoAccountProvisioningStorage, DemoUsersStorage, PqTrustStorage } from "@flagship/storage";
import { bytesToHex } from "./hex.js";
import { validateUserLabel } from "./labels.js";
import {
  deriveDemoAdminRoot, deriveDemoAdminRootMldsaSeed, deriveDemoDelegatedKey, deriveDemoPrimaryDeviceMldsaSeed, deriveDemoPrimaryDeviceId, deriveDemoPrimaryDeviceKey,
  deriveDemoRckKey, deriveDemoUmk, deriveDemoUserAid, deriveDemoUserIrk,
  deriveDemoAdminCredential, deriveDemoEnrolmentSecret,
} from "./demoIdentity.js";
import { buildCloudConfigUserData, installBlobJsonShortString } from "./demoCloudConfig.js";
import type { ProvisioningHetznerClient } from "./demoProvisioningProvider.js";
import { conflict, malformed, ok, type HandlerResponseWithHeaders } from "./types.js";

const PRIMARY_SCOPES: readonly DeviceScope[] = [
  "admin", "view-directory", "browse", "install-service", "vibe-code", "add-device",
  "manage-services", "revoke-others", "demo-provision",
];

export interface CreateDemoAccountBody {
  username?: unknown;
  accountName?: unknown;
  idempotencyKey?: unknown;
  /** "arch-v2" or "classic": the container stack to build the box on (default: the release's). The release gym asks. */
  stack?: unknown;
  region?: unknown;
  size?: unknown;
}

export interface CleanupDemoAccountBody {
  username?: unknown;
  idempotencyKey?: unknown;
  /** Admin escape hatch: finish cleanup even when the provider or DNS call
   *  fails (e.g. a suspended provider account), reporting what failed. */
  force?: unknown;
}

export interface CleanupDemoAccountDeps {
  provisioning: DemoAccountProvisioningStorage;
  demos: DemoUsersStorage;
  destroyServer(serverId: string): Promise<void>;
  cleanupDns?: (username: string) => Promise<void>;
  /** The authorization state goes with the account, so the name can be founded again. */
  authStates?: AuthStateServiceDeps["store"];
  /** voi.ci pages and Messages: the page, its public index, mailbox, drafts and state go before the name is freed. */
  voiciPages?: { deleteAccount(username: string): Promise<unknown> };
}

export interface DemoAccountProvisioningDeps {
  provisioning: DemoAccountProvisioningStorage;
  demos: DemoUsersStorage;
  authCodes: AuthCodeStorage;
  hetzner: ProvisioningHetznerClient & {
    findServerByName(name: string): Promise<{ serverId: string; ipv4: string | null } | null>;
  };
  demoIrkKek: Uint8Array;
  /** The authorization-state service: the demo account's genesis and the box's reserved slot (pq-suites §28.12). */
  authState: AuthStateServiceDeps;
  /** Where the demo admin root's binding goes, so boxes can check its hybrid grant companions. */
  pqTrust?: PqTrustStorage;
  defaultRegion: string;
  defaultSize: string;
  fallbackServerTypes?: readonly string[];
  demoSshKeyId?: number;
  hetznerImage?: string;
  installerGitRef?: string;
  apex?: string;
  controlApex?: string;
  now?: () => number;
  random?: (length: number) => Uint8Array;
}

function randomBytes(length: number): Uint8Array {
  const out = new Uint8Array(length);
  crypto.getRandomValues(out);
  return out;
}

function stableHex(username: string, idempotencyKey: string, purpose: string, bytes: number): string {
  return bytesToHex(sha256(new TextEncoder().encode(
    `flagship/demo-provisioning-id/v1|${purpose}|${username}|${idempotencyKey}`,
  )).slice(0, bytes));
}

export async function handleCreateDemoAccount(
  deps: DemoAccountProvisioningDeps,
  body: CreateDemoAccountBody | undefined,
): Promise<HandlerResponseWithHeaders> {
  if (!body || typeof body.username !== "string" || typeof body.accountName !== "string") {
    return malformed("username and accountName are required");
  }
  const usernameResult = validateUserLabel(body.username);
  if (!usernameResult.ok) return malformed(usernameResult.reason);
  const username = usernameResult.label;
  let accountName: string;
  try {
    accountName = validateProfileDisplayName(body.accountName);
  } catch {
    return malformed("accountName must be a valid 1-64 grapheme display name");
  }
  if (typeof body.idempotencyKey !== "string" || body.idempotencyKey.length < 16 ||
      body.idempotencyKey.length > 128 || /[\u0000-\u001f\u007f]/u.test(body.idempotencyKey)) {
    return malformed("idempotencyKey must be a 16-128 character value");
  }
  const idempotencyKey = body.idempotencyKey;
  const now = (deps.now ?? (() => Date.now()))();
  const rand = deps.random ?? randomBytes;
  const umk = deriveDemoUmk(deps.demoIrkKek, username);
  const irk = deriveDemoUserIrk(deps.demoIrkKek, username);
  const aid = deriveDemoUserAid(deps.demoIrkKek, username);
  const admin = deriveDemoAdminRoot(deps.demoIrkKek, username);
  const primaryDevice = deriveDemoPrimaryDeviceKey(deps.demoIrkKek, username);
  const deviceId = deriveDemoPrimaryDeviceId(deps.demoIrkKek, username);
  const delegated = deriveDemoDelegatedKey(deps.demoIrkKek, username);
  const rck = deriveDemoRckKey(deps.demoIrkKek, username);
  const serverName = "home";
  const serverDomain = `${serverName}.${username}.${deps.apex ?? "flagship.services"}`;
  const serial = stableHex(username, idempotencyKey, "auth-code", 16);
  const grantId = stableHex(username, idempotencyKey, "primary-grant", 16);
  const issuedAt = now;
  const expiresAt = issuedAt + 24 * 3_600_000;
  const authCode: AuthCode = {
    version: 1, serial, username, serverName, serverDomain, delegatedPubKey: delegated.publicKey,
    userPubKey: irk.publicKey, issuedAt, expiresAt, adminRootPubKey: admin.publicKey,
  };
  const authCodeSignature = signAuthCode(authCode, irk);
  const grant: DeviceCapabilityGrant = {
    grantId, username, deviceId, devicePubKey: primaryDevice.publicKey, scopes: [...PRIMARY_SCOPES],
    issuedAt, expiresAt: issuedAt + 90 * 24 * 3_600_000,
  };
  const grantSignature = signDeviceCapabilityGrant(grant, admin);
  const adminHybrid = new Uint8Array([...admin.privateKey, ...deriveDemoAdminRootMldsaSeed(deps.demoIrkKek, username)]);
  const grantPq = signDeviceGrantPq(grant, adminHybrid);
  const accountEncrypted = encryptAccountProfile(accountName, deriveAccountProfileKey(umk), {
    accountId: username, revision: 1, keyVersion: 1, nonce: rand(12),
  });
  const accountUnsigned = { ...accountEncrypted, issuedAt, signerPubHex: bytesToHex(admin.publicKey) };
  const deviceEncrypted = encryptDeviceProfile("Demo provisioner", deriveDeviceDirectoryKey(umk), {
    accountId: username, deviceId, revision: 1, keyVersion: 1, nonce: rand(12),
  });
  const deviceUnsigned = {
    ...deviceEncrypted, deviceId, issuedAt, signerPubHex: bytesToHex(primaryDevice.publicKey),
  };
  const initialized = await deps.provisioning.initialize({
    username: {
      username, irkPubHex: bytesToHex(irk.publicKey), aidPubHex: bytesToHex(aid.publicKey),
      adminRootPubHex: bytesToHex(admin.publicKey), claimedAt: issuedAt, lastActive: issuedAt,
      isDemo: true, accountType: "demo", recoveryWipePolicy: "graceful",
    },
    primaryDevice: {
      accountId: username, deviceId, devicePubHex: bytesToHex(primaryDevice.publicKey),
      platformClass: "demo-provisioner", createdAt: issuedAt, lastSeenAt: issuedAt, revokedAt: null,
    },
    primaryGrant: {
      grantId, username, deviceId, devicePubHex: bytesToHex(primaryDevice.publicKey),
      scopesJson: JSON.stringify(grant.scopes), issuedAt: grant.issuedAt, expiresAt: grant.expiresAt,
      signatureHex: bytesToHex(grantSignature), revokedAt: null, signerRoot: "admin-root",
      pqSignatureJson: JSON.stringify(grantPq),
    },
    accountProfile: {
      ...accountUnsigned, signatureHex: signAccountProfile(accountUnsigned, admin), updatedAt: issuedAt,
    },
    primaryDeviceProfile: {
      ...deviceUnsigned, signatureHex: signDeviceSelfProfile(deviceUnsigned, primaryDevice), updatedAt: issuedAt,
    },
    authCode: {
      serial, username, serverName, serverDomain, delegatedPubKeyHex: bytesToHex(delegated.publicKey),
      userPubKeyHex: bytesToHex(irk.publicKey), userSignatureHex: bytesToHex(authCodeSignature),
      issuedAt, expiresAt, status: "active", recordedAt: issuedAt,
      adminRootPubKeyHex: bytesToHex(admin.publicKey),
    },
    demo: {
      username, idempotencyKey, snapshotId: null, isoR2Key: null, ttlIdleMinutes: 30,
      region: typeof body.region === "string" ? body.region : deps.defaultRegion,
      size: typeof body.size === "string" ? body.size : deps.defaultSize,
      activeServerId: null, activeServerIp: null, image: deps.hetznerImage ?? "debian-12",
      activeServerFqdn: serverDomain, lastActivityAt: issuedAt, state: "initializing",
      createdAt: issuedAt, provisionPhase: null, provisionPhaseAt: null, provisionLastError: null,
    },
  });
  if (!initialized.ok) {
    return conflict(initialized.reason === "username-unavailable" ? "username unavailable" : "idempotency conflict");
  }
  if (deps.pqTrust) {
    const st = {
      role: "admin-root" as const, subjectId: username, ed25519PubHex: bytesToHex(admin.publicKey),
      mldsaPubHex: bytesToHex(mldsa65PublicKey(adminHybrid.subarray(32))), issuedAt,
    };
    await deps.pqTrust.putBinding({
      ...st, signatureHex: bytesToHex(hybridSign(adminHybrid, TAG_PQ_KEY_BINDING, canonicalPqKeyBinding(st))), storedAt: issuedAt,
    });
    // Strict from genesis (0.5 PQ gate B-1): the primary (provisioner) device is bound too, under an ML-DSA key derived
    // from the demo KEK like the admin root's, so a demo box counts it from its first boot. The account key (IRK) is
    // left to the first device that holds it, as for any account: a device signing into the demo account (a store
    // reviewer's phone) binds it and then signs hybrid as the account key.
    {
      const mldsaSeed = deriveDemoPrimaryDeviceMldsaSeed(deps.demoIrkKek, username);
      const hybrid = new Uint8Array([...primaryDevice.privateKey, ...mldsaSeed]);
      const b = { role: "device" as const, subjectId: deviceId, ed25519PubHex: bytesToHex(primaryDevice.publicKey), mldsaPubHex: bytesToHex(mldsa65PublicKey(mldsaSeed)), issuedAt };
      await deps.pqTrust.putBinding({ ...b, signatureHex: bytesToHex(hybridSign(hybrid, TAG_PQ_KEY_BINDING, canonicalPqKeyBinding(b))), storedAt: issuedAt });
    }
  }
  let row = initialized.record;
  if (row.state === "ready") {
    return ok({ username, state: "ready", activeServerId: row.activeServerId, reused: true });
  }
  if (row.state === "cleanup-only") return conflict("demo account requires cleanup");
  if (row.state === "provisioning" && row.activeServerId) {
    return { status: 202, body: { username, state: "provisioning", activeServerId: row.activeServerId, reused: true } };
  }
  if (row.state === "initializing" || row.state === "failed") {
    const transitioned = await deps.demos.transition(username, row.state, "provisioning", {
      provisionLastError: null, lastActivityAt: now,
    });
    row = transitioned ?? (await deps.demos.get(username)) ?? row;
  }
  if (row.state !== "provisioning") return conflict("demo account cannot be provisioned from its current state");

  const persistedAuthCode = await deps.authCodes.get(serial);
  if (!persistedAuthCode) return conflict("demo bootstrap state is incomplete");
  const persistedAuth: AuthCode = {
    version: 1, serial, username, serverName, serverDomain, delegatedPubKey: delegated.publicKey,
    userPubKey: irk.publicKey, issuedAt: persistedAuthCode.issuedAt,
    expiresAt: persistedAuthCode.expiresAt, adminRootPubKey: admin.publicKey,
  };
  const persistedSignature = signAuthCode(persistedAuth, irk);
  const blob: InstallBlob = {
    version: 2, serverDomain, username, serverName, phoneDelegatedPubKey: delegated.publicKey,
    registrationUrl: `https://${deps.controlApex ?? "flagshipserver.com"}/api/server/register`,
    authCode: persistedAuth, authCodeUserSignature: persistedSignature,
    installerGitRef: deps.installerGitRef ?? BOX_RELEASE.commit, rckPubKey: rck.publicKey,
  };
  const blobSignature = signInstallBlob(blob, irk);
  const join = await reserveDemoSlot(deps, { username, serverDomain, serial, umk, expiresAt: persistedAuth.expiresAt });
  if (!join.ok) return { status: 502, body: { error: `demo account state: ${join.code}` } };
  const userData = buildCloudConfigUserData({
    installBlobJson: JSON.stringify({ ...(JSON.parse(installBlobJsonShortString(blob, blobSignature)) as object), ...join.recipe }),
    installerGitRef: blob.installerGitRef,
    demoUserIrkPrivHex: bytesToHex(irk.privateKey),
    ownerAidPubHex: bytesToHex(aid.publicKey),
    // Admin-pinned demo account: the box must present an admin-root-signed
    // RootEntitlement (the hub verifies pinned accounts against adminRootPub
    // only) AND pin adminRootPub in its config so its own self-check accepts it.
    adminRootPubHex: bytesToHex(admin.publicKey),
    adminRootPrivHex: bytesToHex(admin.privateKey),
    ...(body.stack === "classic" || body.stack === "arch-v2" ? { stack: body.stack } : {}),
  });
  const providerName = `flagship-demo-${username}-${stableHex(username, idempotencyKey, "provider", 4)}`;
  try {
    const existingProvider = await deps.hetzner.findServerByName(providerName);
    const provider = existingProvider ?? await deps.hetzner.createServerWithUserData({
      name: providerName, location: row.region, serverType: row.size,
      image: deps.hetznerImage ?? "debian-12", userData, username,
      ...(deps.demoSshKeyId !== undefined ? { sshKeyId: deps.demoSshKeyId } : {}),
      ...(deps.fallbackServerTypes ? { fallbackServerTypes: deps.fallbackServerTypes } : {}),
    });
    await deps.demos.update(username, {
      activeServerId: provider.serverId, activeServerIp: provider.ipv4,
      activeServerFqdn: serverDomain, state: "provisioning", lastActivityAt: now,
    });
    return {
      status: 202,
      body: { username, state: "provisioning", activeServerId: provider.serverId, reused: !!existingProvider },
      headers: { "cache-control": "private, no-store" },
    };
  } catch {
    await deps.demos.update(username, {
      state: "failed", provisionLastError: "provider provisioning failed", provisionPhaseAt: now,
    });
    return { status: 502, body: { error: "demo provisioning failed; retry with the same idempotency key" } };
  }
}

/**
 * What a phone does at create (pq-suites §28.12, §31.6), for the demo account: its genesis once (the admin credential
 * derived from the KEK), a slot reserved for this order, and the recipe's account pin and enrolment secret.
 */
async function reserveDemoSlot(
  deps: DemoAccountProvisioningDeps,
  a: { username: string; serverDomain: string; serial: string; umk: Uint8Array; expiresAt: number },
): Promise<{ ok: true; recipe: Record<string, unknown> } | { ok: false; code: string }> {
  const clock = deps.now ?? (() => Date.now());
  const founder = deriveDemoAdminCredential(deps.demoIrkKek, a.username);
  const secret = deriveDemoEnrolmentSecret(deps.demoIrkKek, a.username, a.serial);
  const auth = { ...deps.authState, now: clock };
  let accountId = await auth.store.accountIdFor(a.username);
  if (!accountId) {
    const rand = deps.random ?? randomBytes;
    const g = founderGenesis({ accountId: bytesToHex(rand(16)), personId: bytesToHex(rand(16)), umk: a.umk, founder, issuedAt: clock() });
    const stored = await storeGenesis(auth, a.username, g.hop);
    if (!stored.ok) return { ok: false, code: stored.code };
    accountId = stored.accountId;
  }
  const id = accountId;
  let head = await loadAuthHead(auth.store, id);
  const genesis = await auth.store.stateAt(id, 1);
  if (!head || !genesis) return { ok: false, code: "auth-state-unknown" };
  const credId = head.body.credentials[0]!.id;
  const key = deriveJoinKey(secret).pub;
  const held = head.body.slots?.find((s) => s.domain === a.serverDomain && s.enrolKey.id === key.id && s.expiresAt > clock());
  if (!held) {
    const now = clock();
    const slots = reserveJoinSlots(head.body, { domain: a.serverDomain, enrolKey: key, expiresAt: a.expiresAt, unlockMode: "approve", signer: credId }, now);
    const r = await handlePostAuthState(auth, id, { hops: [slotsChange(head, slots, { credId, secrets: founder }, now)] });
    if (r.status !== 200) return { ok: false, code: String((r.body as { code?: string }).code ?? r.status) };
    head = (await loadAuthHead(auth.store, id))!;
  }
  const pin = { accountId: id, genesisHash: genesis.stateHash, headVersion: head.body.version, headHash: head.stateHash };
  const authPin = signRecipeAuthPin({ v: 1, ...pin, serverDomain: a.serverDomain, serial: a.serial, joinKeyId: key.id, issuedAt: clock() }, founder);
  return { ok: true, recipe: { ...pin, authPin, enrollmentKeyHex: bytesToHex(secret) } };
}

export const _demoProvisioningInternals = { stableHex, PRIMARY_SCOPES };

export async function handleCleanupDemoAccount(
  deps: CleanupDemoAccountDeps,
  body: CleanupDemoAccountBody | undefined,
): Promise<HandlerResponseWithHeaders> {
  if (!body || typeof body.username !== "string" || typeof body.idempotencyKey !== "string") {
    return malformed("username and idempotencyKey are required");
  }
  const usernameResult = validateUserLabel(body.username);
  if (!usernameResult.ok) return malformed(usernameResult.reason);
  const username = usernameResult.label;
  const row = await deps.demos.get(username);
  if (!row || row.idempotencyKey !== body.idempotencyKey) return conflict("demo cleanup target does not match");
  const force = body.force === true;
  await deps.demos.update(username, { state: "cleanup-only" });
  let providerDestroy: "ok" | "failed" | "none" = "none";
  if (row.activeServerId) {
    try {
      await deps.destroyServer(row.activeServerId);
      providerDestroy = "ok";
    } catch {
      if (!force) {
        return { status: 502, body: { error: "provider cleanup failed; retry with the same identifiers" } };
      }
      providerDestroy = "failed";
    }
  }
  let dnsCleanup: "ok" | "failed" | "none" = deps.cleanupDns ? "ok" : "none";
  try {
    await deps.cleanupDns?.(username);
  } catch {
    if (!force) {
      return { status: 502, body: { error: "DNS cleanup failed; retry with the same identifiers" } };
    }
    dnsCleanup = "failed";
  }
  let voiciCleanup: "ok" | "failed" | "none" = deps.voiciPages ? "ok" : "none";
  try {
    await deps.voiciPages?.deleteAccount(username);
  } catch {
    if (!force) {
      return { status: 502, body: { error: "voi.ci cleanup failed; retry with the same identifiers" } };
    }
    voiciCleanup = "failed";
  }
  const accountId = await deps.authStates?.accountIdFor(username);
  if (accountId) await deps.authStates!.deleteAccount(accountId);
  if (!(await deps.provisioning.cleanup(username, body.idempotencyKey))) {
    return conflict("demo cleanup target changed");
  }
  return ok({
    username,
    deleted: true,
    providerDestroy,
    dnsCleanup,
    voiciCleanup,
    ...(providerDestroy === "failed" ? { orphanedServerId: row.activeServerId } : {}),
  });
}
