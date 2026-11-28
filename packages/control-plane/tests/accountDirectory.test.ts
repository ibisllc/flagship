import { describe, expect, it } from "vitest";
import {
  buildAccountDirectoryKeyGrant,
  decryptAccountProfile,
  deriveAccountProfileKey,
  deriveDeviceDirectoryKey,
  ed,
  encryptAccountProfile,
  encryptDeviceProfile,
  openAccountDirectoryKeyGrant,
  signAccountDirectoryRequest,
  signAccountDirectoryKeyGrant,
  signAccountProfile,
  signDeviceCapabilityGrant,
  signDeviceManagedProfile,
  signDeviceSelfProfile,
  type AccountDirectoryRequest,
  type DeviceCapabilityGrant,
  type Keypair,
} from "@flagship/protocol";
import {
  InMemoryAccountProfileStorage,
  InMemoryAccountDirectoryKeyGrantStorage,
  InMemoryDeviceCapabilityGrantStorage,
  InMemoryDeviceIdentityStorage,
  InMemoryDeviceManagedProfileStorage,
  InMemoryDeviceSelfProfileStorage,
  InMemoryUsernameStorage,
  InMemoryPushTokenStorage,
} from "@flagship/storage";
import {
  handleDeleteDeviceManagedProfile,
  handleGetAccountDirectory,
  handleGetAccountProfile,
  handlePutAccountProfile,
  handlePutAccountDirectoryKeyGrant,
  handlePutDeviceManagedProfile,
  handlePutDeviceSelfProfile,
  handleRevokeAccountDevice,
  type AccountDirectoryDeps,
  type DirectoryAuthorization,
} from "../src/accountDirectory.js";

const accountId = "jolly-ranger";
const deviceId = "00112233445566778899aabbccddeeff";
const otherDeviceId = "ffeeddccbbaa99887766554433221100";
const now = 1_900_000_000_000;
const umk = Uint8Array.from({ length: 32 }, (_, i) => i);
const nonce = Uint8Array.from({ length: 12 }, (_, i) => 0xa0 + i);

function key(seedByte: number): Keypair {
  const privateKey = Uint8Array.from({ length: 32 }, (_, i) => (seedByte + i) & 0xff);
  return { privateKey, publicKey: ed.getPublicKey(privateKey) };
}

function hex(bytes: Uint8Array): string {
  return [...bytes].map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

async function harness() {
  const irk = key(1);
  const admin = key(64);
  const device = key(96);
  const other = key(128);
  const usernames = new InMemoryUsernameStorage();
  const identities = new InMemoryDeviceIdentityStorage();
  const grants = new InMemoryDeviceCapabilityGrantStorage();
  await usernames.put({
    username: accountId,
    irkPubHex: hex(irk.publicKey),
    adminRootPubHex: hex(admin.publicKey),
    claimedAt: 1,
  });
  await identities.put({
    accountId,
    deviceId,
    devicePubHex: hex(device.publicKey),
    platformClass: "ios",
    createdAt: 10,
    lastSeenAt: 20,
    revokedAt: null,
  });
  await identities.put({
    accountId,
    deviceId: otherDeviceId,
    devicePubHex: hex(other.publicKey),
    platformClass: "web",
    createdAt: 11,
    lastSeenAt: 21,
    revokedAt: null,
  });
  const adminGrant: DeviceCapabilityGrant = {
    grantId: "admin-device",
    username: accountId,
    deviceId,
    devicePubKey: device.publicKey,
    scopes: ["admin", "view-directory"],
    issuedAt: now - 1_000,
    expiresAt: now + 100_000,
  };
  await grants.put({
    grantId: adminGrant.grantId,
    username: accountId,
    deviceId,
    devicePubHex: hex(device.publicKey),
    scopesJson: JSON.stringify(adminGrant.scopes),
    issuedAt: adminGrant.issuedAt,
    expiresAt: adminGrant.expiresAt,
    signatureHex: hex(signDeviceCapabilityGrant(adminGrant, admin)),
    revokedAt: null,
    signerRoot: "admin-root",
  });
  const viewGrant: DeviceCapabilityGrant = {
    grantId: "view-device",
    username: accountId,
    deviceId: otherDeviceId,
    devicePubKey: other.publicKey,
    scopes: ["view-directory"],
    issuedAt: now - 1_000,
    expiresAt: now + 100_000,
  };
  await grants.put({
    grantId: viewGrant.grantId,
    username: accountId,
    deviceId: otherDeviceId,
    devicePubHex: hex(other.publicKey),
    scopesJson: JSON.stringify(viewGrant.scopes),
    issuedAt: viewGrant.issuedAt,
    expiresAt: viewGrant.expiresAt,
    signatureHex: hex(signDeviceCapabilityGrant(viewGrant, irk)),
    revokedAt: null,
    signerRoot: "membership",
  });
  const claimed = new Set<string>();
  const deps: AccountDirectoryDeps = {
    usernames,
    identities,
    grants,
    accountProfiles: new InMemoryAccountProfileStorage(),
    selfProfiles: new InMemoryDeviceSelfProfileStorage(),
    managedProfiles: new InMemoryDeviceManagedProfileStorage(),
    keyGrants: new InMemoryAccountDirectoryKeyGrantStorage(),
    pushTokens: new InMemoryPushTokenStorage(),
    nonces: {
      async claim(value) {
        if (claimed.has(value)) return false;
        claimed.add(value);
        return true;
      },
    },
    now: () => now,
  };
  return { deps, irk, admin, device, other };
}

let requestSequence = 0;
function auth(path: string, method: string, id: string, signer: Keypair): DirectoryAuthorization {
  requestSequence += 1;
  const request: AccountDirectoryRequest = {
    accountId,
    deviceId: id,
    signerPubHex: hex(signer.publicKey),
    method,
    path,
    requestId: requestSequence.toString(16).padStart(32, "0"),
    issuedAt: now,
  };
  return { request, signature: signAccountDirectoryRequest(request, signer) };
}

describe("private account directory", () => {
  it("returns one generic denial and no account data to anonymous callers", async () => {
    const { deps } = await harness();
    const known = await handleGetAccountDirectory(deps, accountId, undefined);
    const unknown = await handleGetAccountDirectory(deps, "unknown-account", undefined);
    expect(known).toEqual({ status: 403, body: { error: "not authorized" } });
    expect(unknown).toEqual(known);
  });

  it("requires a fresh, single-use active-device signature and view-directory scope", async () => {
    const { deps, other } = await harness();
    const path = `/api/accounts/${accountId}/directory`;
    const signed = auth(path, "GET", otherDeviceId, other);
    const response = await handleGetAccountDirectory(deps, accountId, signed);
    expect(response.status).toBe(200);
    expect(response.headers?.["cache-control"]).toBe("private, no-store");
    const body = response.body as { devices: Array<{ deviceId: string; supportCode: string }>; grants: unknown[] };
    expect(body.devices).toHaveLength(2);
    expect(body.devices[0]?.supportCode).toMatch(/^[A-Z2-7]{4}-[A-Z2-7]{4}$/);
    expect(JSON.stringify(body)).not.toContain("Erica");
    expect((await handleGetAccountDirectory(deps, accountId, signed)).status).toBe(403);
    await deps.identities.revoke(accountId, otherDeviceId, now);
    expect((await handleGetAccountDirectory(deps, accountId, auth(path, "GET", otherDeviceId, other))).status).toBe(403);
  });

  it("allows only administrators to publish the encrypted account profile with CAS", async () => {
    const { deps, admin, device, other } = await harness();
    const encrypted = encryptAccountProfile("Johnson Family", deriveAccountProfileKey(umk), {
      accountId, revision: 1, keyVersion: 1, nonce,
    });
    const unsigned = { ...encrypted, issuedAt: now, signerPubHex: hex(admin.publicKey) };
    const profile = { ...unsigned, signatureHex: signAccountProfile(unsigned, admin) };
    const path = `/api/accounts/${accountId}/profile`;
    expect((await handlePutAccountProfile(
      deps, accountId, auth(path, "PUT", otherDeviceId, other), { profile, expectedRevision: 0 },
    )).status).toBe(403);
    expect((await handlePutAccountProfile(
      deps, accountId, auth(path, "PUT", deviceId, device), { profile, expectedRevision: 0 },
    )).status).toBe(200);
    expect((await handlePutAccountProfile(
      deps, accountId, auth(path, "PUT", deviceId, device), { profile, expectedRevision: 0 },
    )).status).toBe(409);
    expect((await handleGetAccountProfile(
      deps, accountId, auth(path, "GET", otherDeviceId, other),
    )).status).toBe(200);
  });

  it("keeps self suggestions separate from administrator-managed locked records", async () => {
    const { deps, admin, device, other } = await harness();
    const selfEncrypted = encryptDeviceProfile("Erica", deriveDeviceDirectoryKey(umk), {
      accountId, deviceId, revision: 1, keyVersion: 1, nonce,
    });
    const selfUnsigned = {
      ...selfEncrypted, deviceId, issuedAt: now, signerPubHex: hex(device.publicKey),
    };
    const selfProfile = { ...selfUnsigned, signatureHex: signDeviceSelfProfile(selfUnsigned, device) };
    const selfPath = `/api/accounts/${accountId}/devices/${deviceId}/profile`;
    expect((await handlePutDeviceSelfProfile(
      deps, accountId, deviceId, auth(selfPath, "PUT", otherDeviceId, other), { profile: selfProfile, expectedRevision: 0 },
    )).status).toBe(403);
    expect((await handlePutDeviceSelfProfile(
      deps, accountId, deviceId, auth(selfPath, "PUT", deviceId, device), { profile: selfProfile, expectedRevision: 0 },
    )).status).toBe(200);

    const managedEncrypted = encryptDeviceProfile("Marketing (Erica)", deriveDeviceDirectoryKey(umk), {
      accountId, deviceId, revision: 1, keyVersion: 1, managed: true, nonce,
    });
    const managedUnsigned = {
      ...managedEncrypted, deviceId, locked: true, issuedAt: now, signerPubHex: hex(admin.publicKey),
    };
    const managedProfile = {
      ...managedUnsigned,
      signatureHex: signDeviceManagedProfile(managedUnsigned, admin),
    };
    const managedPath = `/api/accounts/${accountId}/devices/${deviceId}/managed-profile`;
    expect((await handlePutDeviceManagedProfile(
      deps, accountId, deviceId, auth(managedPath, "PUT", deviceId, device), { profile: managedProfile, expectedRevision: 0 },
    )).status).toBe(200);

    const selfRevisionTwoUnsigned = { ...selfUnsigned, revision: 2 };
    const selfRevisionTwo = {
      ...selfRevisionTwoUnsigned,
      signatureHex: signDeviceSelfProfile(selfRevisionTwoUnsigned, device),
    };
    expect((await handlePutDeviceSelfProfile(
      deps, accountId, deviceId, auth(selfPath, "PUT", deviceId, device), { profile: selfRevisionTwo, expectedRevision: 1 },
    )).status).toBe(200);
    expect((await deps.managedProfiles.get(accountId, deviceId))?.locked).toBe(true);
    expect((await handleDeleteDeviceManagedProfile(
      deps, accountId, deviceId, auth(managedPath, "DELETE", otherDeviceId, other), { expectedRevision: 1 },
    )).status).toBe(403);
    expect((await handleDeleteDeviceManagedProfile(
      deps, accountId, deviceId, auth(managedPath, "DELETE", deviceId, device), { expectedRevision: 1 },
    )).status).toBe(200);
  });

  it("delivers a real sealed profile key: admin seals, restricted device unseals, .com stays blind", async () => {
    const { deps, admin, device, other } = await harness();
    // The admin (UMK holder) publishes the encrypted account profile first, so
    // there is a real ciphertext the restricted device can only read once it
    // holds the delivered profile key.
    const profileKey = deriveAccountProfileKey(umk);
    const displayName = "Johnson Family";
    const encrypted = encryptAccountProfile(displayName, profileKey, {
      accountId, revision: 1, keyVersion: 1, nonce,
    });
    const profileUnsigned = { ...encrypted, issuedAt: now, signerPubHex: hex(admin.publicKey) };
    const accountProfile = { ...profileUnsigned, signatureHex: signAccountProfile(profileUnsigned, admin) };
    await handlePutAccountProfile(
      deps, accountId, auth(`/api/accounts/${accountId}/profile`, "PUT", deviceId, device),
      { profile: accountProfile, expectedRevision: 0 },
    );

    // Admin SEALS the profile key to the restricted device's Ed25519 identity
    // pubkey and admin-root-signs the grant. Nothing plaintext leaves here.
    const { grant, signature } = buildAccountDirectoryKeyGrant({
      accountId,
      recipientDeviceId: otherDeviceId,
      keyKind: "account-profile",
      key: profileKey,
      recipientDevicePub: other.publicKey,
      adminRoot: admin,
      adminRootPubHex: hex(admin.publicKey),
      issuedAt: now,
      expiresAt: now + 60_000,
    });
    // The delivered ciphertext must NOT be the raw key (it is a real seal).
    expect(grant.sealedKeyHex).not.toContain(hex(profileKey));
    expect(grant.sealedKeyHex.length).toBe(92 * 2);

    const path = `/api/accounts/${accountId}/devices/${otherDeviceId}/directory-key-grant`;
    // A non-administrator cannot publish a grant, even a well-formed one.
    expect((await handlePutAccountDirectoryKeyGrant(
      deps, accountId, otherDeviceId, auth(path, "PUT", otherDeviceId, other), { grant, signature },
    )).status).toBe(403);
    expect((await handlePutAccountDirectoryKeyGrant(
      deps, accountId, otherDeviceId, auth(path, "PUT", deviceId, device), { grant, signature },
    )).status).toBe(200);

    // The restricted device reads the grant back off .com.
    const profilePath = `/api/accounts/${accountId}/profile`;
    const response = await handleGetAccountProfile(
      deps, accountId, auth(profilePath, "GET", otherDeviceId, other),
    );
    const body = response.body as {
      profile: { nonceHex: string; ciphertextHex: string } | null;
      keyGrants: Array<{ sealedKeyHex: string; signatureHex: string; keyKind: string }>;
    };
    expect(body.keyGrants).toHaveLength(1);
    expect(body.keyGrants[0]?.sealedKeyHex).toBe(grant.sealedKeyHex);

    // The restricted device verifies the admin-root signature + binding, then
    // UNSEALS with its own device identity seed → the exact profile key.
    const delivered = body.keyGrants[0]!;
    const unsealed = openAccountDirectoryKeyGrant({
      grant: {
        accountId,
        recipientDeviceId: otherDeviceId,
        keyKind: "account-profile",
        sealedKeyHex: delivered.sealedKeyHex,
        issuedAt: now,
        expiresAt: now + 60_000,
        signerPubHex: hex(admin.publicKey),
      },
      signature: delivered.signatureHex,
      adminRootPub: admin.publicKey,
      expectedAccountId: accountId,
      expectedRecipientDeviceId: otherDeviceId,
      recipientDeviceSeed: other.privateKey,
      now,
    });
    expect(unsealed).not.toBeNull();
    expect(hex(unsealed!)).toBe(hex(profileKey));

    // With the delivered key the restricted device decrypts the real name.
    const recovered = decryptAccountProfile(
      { accountId, revision: 1, keyVersion: 1, nonceHex: body.profile!.nonceHex, ciphertextHex: body.profile!.ciphertextHex },
      unsealed!,
    );
    expect(recovered.displayName).toBe(displayName);

    // CONTROL-PLANE BLINDNESS: nothing the server ever held contains the
    // plaintext key or the plaintext name.
    const storedGrant = (await deps.keyGrants.listActiveForDevice(accountId, otherDeviceId, now))[0]!;
    const serverState = JSON.stringify({ storedGrant, body });
    expect(serverState).not.toContain(hex(profileKey));
    expect(serverState).not.toContain(displayName);
  });

  it("revokes an opaque device identity, its grant, and its push transport", async () => {
    const { deps, device, other } = await harness();
    await deps.pushTokens.put({
      tokenId: "11".repeat(16), username: accountId, deviceId: otherDeviceId,
      platform: "webpush", providerToken: "opaque-provider-token",
      pushX25519PubHex: "22".repeat(32), registrationSignatureHex: "33".repeat(64),
      registeredAt: now, lastSeenAt: now,
    });
    const path = `/api/accounts/${accountId}/devices/${otherDeviceId}`;
    const response = await handleRevokeAccountDevice(
      deps, accountId, otherDeviceId, auth(path, "DELETE", deviceId, device),
    );
    expect(response.status).toBe(200);
    expect((await deps.identities.get(accountId, otherDeviceId))?.revokedAt).toBe(now);
    expect(await deps.grants.getActiveForUserDevice(accountId, otherDeviceId)).toBeUndefined();
    expect(await deps.pushTokens.listByUser(accountId)).toHaveLength(0);
  });
});

// =========================================================================
// Adversarial coverage: an authenticated device is not a trusted one. Each
// case below is a caller that HAS a valid signature but is reaching outside
// what its identity entitles it to.
// =========================================================================

describe("private account directory — authorization matrix", () => {
  it("rejects a signature made by a device key other than the claimed deviceId", async () => {
    const { deps, other } = await harness();
    const path = `/api/accounts/${accountId}/directory`;
    // `other` signs, but the request names the admin device. The stored
    // identity for that deviceId carries a different pub, so the binding
    // check must fail before any signature verification succeeds.
    const request: AccountDirectoryRequest = {
      accountId,
      deviceId,
      signerPubHex: hex(other.publicKey),
      method: "GET",
      path,
      requestId: "aa".repeat(16),
      issuedAt: now,
    };
    const forged = { request, signature: signAccountDirectoryRequest(request, other) };
    expect((await handleGetAccountDirectory(deps, accountId, forged)).status).toBe(403);
  });

  it("rejects a request replayed against a different account, method, or path", async () => {
    const { deps, other } = await harness();
    const path = `/api/accounts/${accountId}/directory`;
    // Correctly signed for THIS path — then aimed elsewhere.
    const signed = auth(path, "GET", otherDeviceId, other);
    expect((await handleGetAccountProfile(deps, accountId, signed)).status).toBe(403);
    expect((await handleGetAccountDirectory(deps, "someone-else", signed)).status).toBe(403);
  });

  it("rejects a stale signature outside the freshness window", async () => {
    const { deps, other } = await harness();
    const path = `/api/accounts/${accountId}/directory`;
    const request: AccountDirectoryRequest = {
      accountId,
      deviceId: otherDeviceId,
      signerPubHex: hex(other.publicKey),
      method: "GET",
      path,
      requestId: "bb".repeat(16),
      issuedAt: now - 6 * 60_000,
    };
    const stale = { request, signature: signAccountDirectoryRequest(request, other) };
    expect((await handleGetAccountDirectory(deps, accountId, stale)).status).toBe(403);
  });

  it("refuses a non-administrator writing another device's managed profile", async () => {
    const { deps, admin, other } = await harness();
    // `other` holds view-directory only. Even a correctly admin-root-SIGNED
    // record must not land, because the CALLER is not an administrator.
    const encrypted = encryptDeviceProfile("Renamed by a peer", deriveDeviceDirectoryKey(umk), {
      accountId, deviceId, revision: 1, keyVersion: 1, managed: true, nonce,
    });
    const unsigned = {
      ...encrypted, deviceId, locked: true, issuedAt: now, signerPubHex: hex(admin.publicKey),
    };
    const profile = { ...unsigned, signatureHex: signDeviceManagedProfile(unsigned, admin) };
    const path = `/api/accounts/${accountId}/devices/${deviceId}/managed-profile`;
    expect((await handlePutDeviceManagedProfile(
      deps, accountId, deviceId, auth(path, "PUT", otherDeviceId, other), { profile, expectedRevision: 0 },
    )).status).toBe(403);
    expect(await deps.managedProfiles.get(accountId, deviceId)).toBeUndefined();
  });

  it("takes a profile signed by the calling admin device's own key (admin by grant), not another device's", async () => {
    const { deps, device, other } = await harness();
    const path = `/api/accounts/${accountId}/profile`;
    const sign = (k: Keypair) => {
      const encrypted = encryptAccountProfile("Johnson Family", deriveAccountProfileKey(umk), { accountId, revision: 1, keyVersion: 1, nonce });
      const unsigned = { ...encrypted, issuedAt: now, signerPubHex: hex(k.publicKey) };
      return { ...unsigned, signatureHex: signAccountProfile(unsigned, k) };
    };
    expect((await handlePutAccountProfile(deps, accountId, auth(path, "PUT", deviceId, device), { profile: sign(other), expectedRevision: 0 })).status).toBe(403);
    expect((await handlePutAccountProfile(deps, accountId, auth(path, "PUT", otherDeviceId, other), { profile: sign(other), expectedRevision: 0 })).status).toBe(403);
    expect((await handlePutAccountProfile(deps, accountId, auth(path, "PUT", deviceId, device), { profile: sign(device), expectedRevision: 0 })).status).toBe(200);
    const mPath = `/api/accounts/${accountId}/devices/${otherDeviceId}/managed-profile`;
    const encrypted = encryptDeviceProfile("Kitchen tablet", deriveDeviceDirectoryKey(umk), { accountId, deviceId: otherDeviceId, revision: 1, keyVersion: 1, managed: true, nonce });
    const unsigned = { ...encrypted, deviceId: otherDeviceId, locked: true, issuedAt: now, signerPubHex: hex(device.publicKey) };
    const managed = { ...unsigned, signatureHex: signDeviceManagedProfile(unsigned, device) };
    expect((await handlePutDeviceManagedProfile(deps, accountId, otherDeviceId, auth(mPath, "PUT", deviceId, device), { profile: managed, expectedRevision: 0 })).status).toBe(200);
  });

  it("refuses a managed profile signed by anything but the account's admin root", async () => {
    const { deps, device, other } = await harness();
    // A real administrator CALLER, but the record is signed by a non-root key.
    const encrypted = encryptDeviceProfile("Forged authority", deriveDeviceDirectoryKey(umk), {
      accountId, deviceId, revision: 1, keyVersion: 1, managed: true, nonce,
    });
    const unsigned = {
      ...encrypted, deviceId, locked: true, issuedAt: now, signerPubHex: hex(other.publicKey),
    };
    const profile = { ...unsigned, signatureHex: signDeviceManagedProfile(unsigned, other) };
    const path = `/api/accounts/${accountId}/devices/${deviceId}/managed-profile`;
    expect((await handlePutDeviceManagedProfile(
      deps, accountId, deviceId, auth(path, "PUT", deviceId, device), { profile, expectedRevision: 0 },
    )).status).toBe(403);
  });

  it("refuses a device writing a self profile onto another device", async () => {
    const { deps, device, other } = await harness();
    const encrypted = encryptDeviceProfile("Impersonator", deriveDeviceDirectoryKey(umk), {
      accountId, deviceId: otherDeviceId, revision: 1, keyVersion: 1, nonce,
    });
    const unsigned = {
      ...encrypted, deviceId: otherDeviceId, issuedAt: now, signerPubHex: hex(device.publicKey),
    };
    const profile = { ...unsigned, signatureHex: signDeviceSelfProfile(unsigned, device) };
    const path = `/api/accounts/${accountId}/devices/${otherDeviceId}/profile`;
    expect((await handlePutDeviceSelfProfile(
      deps, accountId, otherDeviceId, auth(path, "PUT", deviceId, device), { profile, expectedRevision: 0 },
    )).status).toBe(403);
    expect(await deps.selfProfiles.get(accountId, otherDeviceId)).toBeUndefined();
  });

  it("keeps an administrator lock intact when the device writes its own suggestion", async () => {
    const { deps, admin, device } = await harness();
    // A lock does not silence the device — a self-profile is a SUGGESTION and
    // may still be written. What the lock guarantees is that the managed
    // record survives untouched, so clients (which prefer managed over self)
    // keep rendering the administrator's name. Pin both halves: the self
    // write is accepted, and it cannot displace or clear the locked record.
    const managedEnc = encryptDeviceProfile("Marketing (locked)", deriveDeviceDirectoryKey(umk), {
      accountId, deviceId, revision: 1, keyVersion: 1, managed: true, nonce,
    });
    const managedUnsigned = {
      ...managedEnc, deviceId, locked: true, issuedAt: now, signerPubHex: hex(admin.publicKey),
    };
    const managed = { ...managedUnsigned, signatureHex: signDeviceManagedProfile(managedUnsigned, admin) };
    const managedPath = `/api/accounts/${accountId}/devices/${deviceId}/managed-profile`;
    expect((await handlePutDeviceManagedProfile(
      deps, accountId, deviceId, auth(managedPath, "PUT", deviceId, device), { profile: managed, expectedRevision: 0 },
    )).status).toBe(200);

    const selfEnc = encryptDeviceProfile("My own name", deriveDeviceDirectoryKey(umk), {
      accountId, deviceId, revision: 1, keyVersion: 1, nonce,
    });
    const selfUnsigned = { ...selfEnc, deviceId, issuedAt: now, signerPubHex: hex(device.publicKey) };
    const self = { ...selfUnsigned, signatureHex: signDeviceSelfProfile(selfUnsigned, device) };
    const selfPath = `/api/accounts/${accountId}/devices/${deviceId}/profile`;
    expect((await handlePutDeviceSelfProfile(
      deps, accountId, deviceId, auth(selfPath, "PUT", deviceId, device), { profile: self, expectedRevision: 0 },
    )).status).toBe(200);

    const stillManaged = await deps.managedProfiles.get(accountId, deviceId);
    expect(stillManaged?.locked).toBe(true);
    expect(stillManaged?.ciphertextHex).toBe(managed.ciphertextHex);
  });

  it("scopes every record to its own account", async () => {
    const { deps, device } = await harness();
    // The SAME deviceId under a different account must not resolve. Storage
    // is keyed by (accountId, deviceId), so a cross-account read finds
    // nothing and the caller is refused rather than served another tenant.
    const path = `/api/accounts/other-account/directory`;
    const request: AccountDirectoryRequest = {
      accountId: "other-account",
      deviceId,
      signerPubHex: hex(device.publicKey),
      method: "GET",
      path,
      requestId: "cc".repeat(16),
      issuedAt: now,
    };
    const signed = { request, signature: signAccountDirectoryRequest(request, device) };
    expect((await handleGetAccountDirectory(deps, "other-account", signed)).status).toBe(403);
  });

  it("never lets a revoked device read or write the directory again", async () => {
    const { deps, admin, other } = await harness();
    await deps.identities.revoke(accountId, otherDeviceId, now);
    const dirPath = `/api/accounts/${accountId}/directory`;
    expect((await handleGetAccountDirectory(
      deps, accountId, auth(dirPath, "GET", otherDeviceId, other),
    )).status).toBe(403);
    const profilePath = `/api/accounts/${accountId}/profile`;
    expect((await handleGetAccountProfile(
      deps, accountId, auth(profilePath, "GET", otherDeviceId, other),
    )).status).toBe(403);
    const encrypted = encryptAccountProfile("After revocation", deriveAccountProfileKey(umk), {
      accountId, revision: 1, keyVersion: 1, nonce,
    });
    const unsigned = { ...encrypted, issuedAt: now, signerPubHex: hex(admin.publicKey) };
    const profile = { ...unsigned, signatureHex: signAccountProfile(unsigned, admin) };
    expect((await handlePutAccountProfile(
      deps, accountId, auth(profilePath, "PUT", otherDeviceId, other), { profile, expectedRevision: 0 },
    )).status).toBe(403);
  });

  it("tells a removed device, and only it, that it was removed", async () => {
    const { deps, device, other } = await harness();
    await deps.identities.revoke(accountId, otherDeviceId, now);
    const dirPath = `/api/accounts/${accountId}/directory`;
    const removed = await handleGetAccountDirectory(deps, accountId, auth(dirPath, "GET", otherDeviceId, other));
    expect(removed.status).toBe(403);
    expect(removed.body).toEqual({ error: "device-removed", code: "device-removed" });
    const profilePath = `/api/accounts/${accountId}/profile`;
    expect((await handleGetAccountProfile(deps, accountId, auth(profilePath, "GET", otherDeviceId, other))).body)
      .toMatchObject({ code: "device-removed" });

    // Someone else naming the removed device (another key, a stale or misdirected request) hears the generic refusal.
    const forged = auth(dirPath, "GET", otherDeviceId, device);
    expect((await handleGetAccountDirectory(deps, accountId, forged)).body).toEqual({ error: "not authorized" });
    const elsewhere = auth(profilePath, "GET", otherDeviceId, other);
    expect((await handleGetAccountDirectory(deps, accountId, elsewhere)).body).toEqual({ error: "not authorized" });
    const stale = { ...auth(dirPath, "GET", otherDeviceId, other) };
    const staleRequest = { ...stale.request!, issuedAt: now - 10 * 60_000 } as AccountDirectoryRequest;
    expect((await handleGetAccountDirectory(
      deps, accountId, { request: staleRequest, signature: signAccountDirectoryRequest(staleRequest, other) },
    )).body).toEqual({ error: "not authorized" });
    // A working device is unaffected.
    expect((await handleGetAccountDirectory(deps, accountId, auth(dirPath, "GET", deviceId, device))).status).toBe(200);
  });

  it("wakes the removed device on its own push tokens before dropping them; never on self-removal", async () => {
    const { deps, device, other } = await harness();
    const token = (tokenId: string, id: string) => ({
      tokenId, username: accountId, deviceId: id,
      platform: "apns" as const, providerToken: `provider-${tokenId}`,
      pushX25519PubHex: "22".repeat(32), registrationSignatureHex: "33".repeat(64),
      registeredAt: now, lastSeenAt: now,
    });
    await deps.pushTokens.put(token("11".repeat(16), otherDeviceId));
    await deps.pushTokens.put(token("44".repeat(16), deviceId));
    const woken: string[][] = [];
    const notifying: AccountDirectoryDeps = {
      ...deps,
      notifyDeviceRemoved: async (targets) => {
        // The tokens are still there while the push goes out.
        expect((await deps.pushTokens.listByUser(accountId)).map((t) => t.tokenId)).toContain(targets[0]!.tokenId);
        woken.push(targets.map((t) => t.providerToken));
      },
    };
    const path = `/api/accounts/${accountId}/devices/${otherDeviceId}`;
    expect((await handleRevokeAccountDevice(notifying, accountId, otherDeviceId, auth(path, "DELETE", deviceId, device))).status).toBe(200);
    expect(woken).toEqual([[`provider-${"11".repeat(16)}`]]);
    expect((await deps.pushTokens.listByUser(accountId)).map((t) => t.deviceId)).toEqual([deviceId]);

    // A push that fails does not stop the removal.
    const { deps: d2, device: dev2 } = await harness();
    await d2.pushTokens.put(token("55".repeat(16), otherDeviceId));
    const failing: AccountDirectoryDeps = { ...d2, notifyDeviceRemoved: async () => { throw new Error("apns down"); } };
    expect((await handleRevokeAccountDevice(failing, accountId, otherDeviceId, auth(path, "DELETE", deviceId, dev2))).status).toBe(200);
    expect(await d2.pushTokens.listByUser(accountId)).toHaveLength(0);

    // A device removing itself erases its own keys; it is not pushed.
    const { deps: d3 } = await harness();
    await d3.pushTokens.put(token("66".repeat(16), otherDeviceId));
    const self: string[] = [];
    const selfDeps: AccountDirectoryDeps = { ...d3, notifyDeviceRemoved: async (t) => void self.push(t[0]!.tokenId) };
    expect((await handleRevokeAccountDevice(selfDeps, accountId, otherDeviceId, auth(path, "DELETE", otherDeviceId, other))).status).toBe(200);
    expect(self).toEqual([]);
  });
});
