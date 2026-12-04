// Open-account — standalone account creation, decoupled from server
// provisioning.
//
// An account is an IDENTITY, not a server (docs/login-and-account-
// redesign.md, principle 1 + Phase 2). Opening an account =
//   1. reserve a username (the standalone, idempotent
//      `flagship/claim-username/v2` claim — no server needed), bound to
//   2. this device's IRK (the device key generated at bootstrap), then
//   3. land in the normal app shell with ZERO servers.
//
// A *server* (pod) is a separate, later, possibly-plural resource added
// from Home. So this module does the claim that used to live buried
// inside `views/create-server.js`'s `mintInstallBlobBundle` — pulled out
// so the username claim happens at "open account" time, not at
// "create server" time.
//
// The claim is idempotent: re-running it (or running it after the
// create-server path already claimed) is a 409 the Worker treats as
// success — so retries and the legacy create-path are both safe.
//
// All side-effecting collaborators are injected so this is unit-testable
// without IndexedDB / the DOM / the network.

import { isAdminRootKey, isLockedKey, withAdminRoot } from "./keyCustody.js";
import { hybridEnvelope } from "./pqSign.js";
import { publishAccountIrkBinding } from "./accountIrkPq.js";
import { nameChoicePendingFor } from "./chooseName.js";
import { controlApex } from "./apex.js";
import { ensureAdminRoot as defaultEnsureAdminRoot } from "./adminRoot.js";
import { throwIfRateLimited } from "./rateLimited.js";
import { askLocalPassphrase, isLocalPassphrase } from "./localPassphrase.js";
import {
  canonicalAccountProfile,
  canonicalDeviceSelfProfile,
  deriveAccountProfileKey,
  deriveDeviceDirectoryKey,
  encryptProfile,
  generateDeviceId,
  validateProfileDisplayName,
} from "./accountMetadata.js";
import {
  deriveAccountDeviceKeyFromSeed,
  deriveAccountIdFromSeed,
  deriveAdminRootFromSeed,
  persistAccountDeviceSeed,
  signWithAdminRoot,
} from "../keystore.js";

import { tr } from "./i18n.js";
import { isValidName, nameRefusalText } from "./nameRules.js";

/** Canonical-bytes tag for the standalone username claim. MUST match
 *  `views/create-server.js` (TAG_CLAIM) and the Worker. */
export const TAG_CLAIM = "flagship/claim-username/v2";

/** Encode canonical-bytes parts the same way every signed message does:
 *  `|`-joined, UTF-8. Mirror of create-server.js `canonical()`. */
function canonical(parts) {
  return new TextEncoder().encode(parts.join("|"));
}

/** True iff `username` is a syntactically valid bare account handle. */
export function isValidUsername(username) {
  // The voi.ci namespace format (docs/voici-namespace-spec.md D12), the same rule `.com` checks.
  return isValidName(username);
}

/** POST the standalone, idempotent username claim. A 409 means the name
 *  is already bound to this same IRK (re-run / legacy create-path
 *  already claimed it) — that's success, not failure. Any other non-2xx
 *  throws.
 *
 *  @param {string} username        bare handle
 *  @param {Uint8Array} irkPub      this device's IRK public key
 *  @param {(canonicalBytes: Uint8Array) => Promise<Uint8Array>} sign
 *         signs canonical-bytes with the session UMK→IRK
 *  @param {{ fetch?: typeof fetch, bytesToHex?: (b: Uint8Array) => string }} [deps]
 *  @returns {Promise<{ status: number, alreadyClaimed: boolean }>}
 */
export async function claimUsername(username, irkPub, sign, deps = {}) {
  const f = deps.fetch || fetch;
  const toHex = deps.bytesToHex || defaultBytesToHex;
  const irkPubHex = toHex(irkPub);
  const issuedAt = Date.now();
  // Slice D (docs/device-admin-tier-spec.md §8.1) — publish the account's pinned
  // admin master-root pubkey alongside the claim. `.com` stores it on the
  // usernames row (`admin_root_pub_hex`); the v2 claim signature covers it (an
  // absent root is signed as the empty field), so it can't be swapped in transit.
  const adminRootPubHex =
    typeof deps.adminRootPubHex === "string" && deps.adminRootPubHex
      ? deps.adminRootPubHex.toLowerCase()
      : null;
  const sig = await sign(canonical([TAG_CLAIM, username, irkPubHex, "", adminRootPubHex ?? "", issuedAt]));
  // ABSOLUTE control-plane URL (controlApex), not a relative path: the webapp is
  // served from web.<apex>, whose origin only serves GET/HEAD static assets — a
  // relative POST 405s there (and never reaches the control plane). Mirrors the
  // username CHECK (state.js) + the sibling calls in create-server.js. Surfaced
  // by the live web e2e (the claim was hitting webapp.gym.flagshipserver.com → 405).
  const resp = await f(`${controlApex()}/api/username/claim`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      request: { username, irkPub: irkPubHex, issuedAt },
      signature: toHex(sig),
      ...(adminRootPubHex ? { adminRootPub: adminRootPubHex } : {}),
    }),
  });
  // The names registry answers another holder (or a look-alike) as 409 {code:"taken"}; a re-claim by this IRK is a 200.
  if (resp.status === 409 || resp.status === 400) {
    const refused = nameRefusalText(await resp.clone().json().catch(() => null));
    if (refused) throw new Error(refused);
  }
  if (!resp.ok && resp.status !== 409) {
    await throwIfRateLimited(resp);
    const body = await safeText(resp);
    throw new Error(`claim failed (${resp.status}): ${body}`);
  }
  return { status: resp.status, alreadyClaimed: resp.status === 409 };
}

/** Open an account: claim the (already-picked) username against this
 *  device's IRK, persist the username + a server-less profile, and open
 *  the app shell. No server is created — the user lands on Home with an
 *  empty server list + an "add your first server" CTA.
 *
 *  Preconditions: the session is unlocked (device key generated at
 *  bootstrap) — `session.umk` + `session.irk` are present. The caller
 *  validates the username via {@link isValidUsername} first.
 *
 *  Multi-profile keying: `adoptProfileKeys` moves the device key (wrapped
 *  under the owner's passphrase) and the admin root onto the NEW profile's
 *  records; failing that, `persistSeedForProfile` re-wraps the session UMK
 *  under the NEW profile's keystore record
 *  (keyed by `username`) BEFORE the local profile is added — so a second
 *  account opened in the same browser gets its OWN device-key record and
 *  never clobbers the first profile's wrapped UMK. The first account
 *  opened simply re-keys the bootstrap (DEFAULT) record onto its handle.
 *
 *  @param {string} username
 *  @param {{
 *    session: { umk: Uint8Array, irk: { publicKey: Uint8Array } },
 *    signWithIrk: (umk: Uint8Array, canonicalBytes: Uint8Array) => Promise<Uint8Array>,
 *    bytesToHex?: (b: Uint8Array) => string,
 *    fetch?: typeof fetch,
 *    setUsername?: (username: string) => void,
 *    addProfile?: (profile: object, opts?: object) => unknown,
 *    adoptProfileKeys?: (cloudName: string) => Promise<string|null>,
 *    persistSeedForProfile?: (seed: Uint8Array, cloudName: string, passphrase: string) => Promise<unknown>,
 *    localPassphrase?: string,         this browser's passphrase, when the key must be re-wrapped
 *    prompt?: (opts: object) => Promise<string|null>,  asks for it otherwise (lib/modal.js inlinePrompt)
 *    dispatchInitialView?: () => Promise<void>|void,
 *  }} deps
 *  @returns {Promise<{ username: string, alreadyClaimed: boolean }>}
 */
export async function openAccount(username, deps) {
  if (!isValidUsername(username)) {
    throw new Error("username must be lowercase letters and digits only");
  }
  const session = deps?.session;
  if (!session || !session.umk || !session.irk) {
    throw new Error("generate a device key first");
  }

  const sign = (bytes) => deps.signWithIrk(session.umk, bytes);

  const accountDisplayName = validateProfileDisplayName(deps.accountDisplayName);
  const deviceDisplayName = validateProfileDisplayName(deps.deviceDisplayName);

  const ensureAdminRoot = deps.ensureAdminRoot || defaultEnsureAdminRoot;
  const adminRootPubHex = await ensureAdminRoot(session);
  if (!adminRootPubHex || !isAdminRootKey(session.adminRootSeed)) {
    throw new Error("administrator key unavailable");
  }
  const toHex = deps.bytesToHex || defaultBytesToHex;
  const identity = pendingIdentityFor(username, toHex(session.irk.publicKey), () => ({
    deviceId: (deps.generateDeviceId || generateDeviceId)(),
    grantId: (deps.randomUUID || crypto.randomUUID.bind(crypto))(),
    // The account device key is random (docs/account-key-rotation.md): one derived from the account key would
    // be known to every holder of that key, and an account key change could not keep this device.
    deviceSeed: crypto.getRandomValues(new Uint8Array(32)),
  }));
  const deviceId = identity.deviceId;
  const deriveAid = deps.deriveAccountIdFromSeed || deriveAccountIdFromSeed;
  const signAdmin = deps.signWithAdminRoot || signWithAdminRoot;
  let deviceKey;
  if (deps.deriveAccountDeviceKeyFromSeed) {
    deviceKey = await deps.deriveAccountDeviceKeyFromSeed(session.umk, username, deviceId);
  } else {
    // Kept (wrapped under the account key) before `.com` hears of it, so a retry or a reload signs with it.
    await (deps.persistAccountDeviceSeed || persistAccountDeviceSeed)(session.umk, username, deviceId, identity.deviceSeed);
    deviceKey = await deriveAdminRootFromSeed(identity.deviceSeed);
  }
  const aid = await deriveAid(session.umk);
  const issuedAt = Date.now();
  const grant = {
    grantId: identity.grantId,
    username,
    deviceId,
    devicePubHex: toHex(deviceKey.publicKey),
    scopes: [
      "browse", "install-service", "vibe-code", "add-device", "manage-services",
      "revoke-others", "admin", "view-directory",
    ],
    issuedAt,
    expiresAt: issuedAt + 90 * 24 * 3_600_000,
  };
  const claimSig = await sign(canonical([
    TAG_CLAIM, username, toHex(session.irk.publicKey), toHex(aid.publicKey).toLowerCase(), adminRootPubHex.toLowerCase(), issuedAt,
  ]));
  const accountEncrypted = await encryptProfile(accountDisplayName, await deriveAccountProfileKey(session.umk), {
    accountId: username,
    recordType: "account-profile",
    revision: 1,
    keyVersion: 1,
  });
  const accountUnsigned = {
    accountId: username,
    revision: 1,
    keyVersion: 1,
    ...accountEncrypted,
    issuedAt,
    signerPubHex: adminRootPubHex,
  };
  const accountProfile = {
    ...accountUnsigned,
    signatureHex: toHex(await signAdmin(session.adminRootSeed, canonicalAccountProfile(accountUnsigned))),
  };
  const deviceEncrypted = await encryptProfile(deviceDisplayName, await deriveDeviceDirectoryKey(session.umk), {
    accountId: username,
    deviceId,
    recordType: "device-self-profile",
    revision: 1,
    keyVersion: 1,
  });
  const deviceUnsigned = {
    accountId: username,
    deviceId,
    revision: 1,
    keyVersion: 1,
    ...deviceEncrypted,
    issuedAt,
    signerPubHex: toHex(deviceKey.publicKey),
  };
  const deviceProfile = {
    ...deviceUnsigned,
    signatureHex: toHex(await (deps.signWithDevice
      ? deps.signWithDevice(deviceKey, canonicalDeviceSelfProfile(deviceUnsigned))
      : new Uint8Array(await crypto.subtle.sign(
          { name: "Ed25519" },
          deviceKey.privateKey,
          canonicalDeviceSelfProfile(deviceUnsigned),
        )))),
  };
  // The founding grant and its hybrid companion (pq-suites.md §20.2) under one passkey prompt: a strict server takes
  // this device's grant only with the admin root's hybrid half.
  const { grantSignature, grantPq } = await (deps.signFoundingGrant || signFoundingGrant)(session.adminRootSeed, canonicalDeviceGrant(grant), signAdmin);
  const f = deps.fetch || fetch;
  const response = await f(`${controlApex()}/api/accounts`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      claim: {
        request: { username, irkPub: toHex(session.irk.publicKey), issuedAt },
        signature: toHex(claimSig),
      },
      aidPub: toHex(aid.publicKey),
      adminRootPub: adminRootPubHex,
      device: { deviceId, devicePubHex: grant.devicePubHex, platformClass: "web" },
      grant: { ...grant, signatureHex: toHex(grantSignature), ...(grantPq ? { pqSignature: grantPq } : {}) },
      accountProfile,
      deviceProfile,
    }),
  });
  if (!response.ok) {
    await throwIfRateLimited(response);
    // "Taken or too similar to an existing name", or the format problem, in the person's language.
    const refused = nameRefusalText(await response.clone().json().catch(() => null));
    if (refused) throw new Error(refused);
    throw new Error(`account bootstrap failed (${response.status}): ${await safeText(response)}`);
  }
  const created = await response.json().catch(() => ({}));

  // The account key's hybrid binding (its ML-DSA half derived, pq-suites.md §25), so a server installed from this
  // browser's recipe finds the owner's quantum-safe key before its first reboot (the installer waits 2 minutes for
  // it). Not while a suggested name waits for "Choose your own account name": the binding names the account, and
  // the rename binds it again under the chosen name. Best effort: the next unlock approval binds it too.
  if (!nameChoicePendingFor(username)) {
    await (deps.publishAccountIrkBinding || publishAccountIrkBinding)({ control: controlApex(), username, umkSeed: session.umk, fetchImpl: f }).catch(() => false);
  }

  // Bind the identity locally: username persisted + a server-less
  // profile (the device key IS the binding — the claim above tied the
  // username to session.irk).
  if (typeof deps.setUsername === "function") deps.setUsername(username);

  // Multi-profile keying: re-persist the session UMK under THIS profile's
  // keystore record (set active to the new cloudName first) so adding a
  // second account never clobbers the first profile's device key. Done
  // BEFORE addProfile so the keystore record exists before the profile is
  // listed/made active.
  // Carry the device key (under the owner's own passphrase) and the admin
  // root onto the account's profile. Only when there is nothing to carry is
  // the key re-wrapped, and then under a passphrase the owner chose (the
  // caller's, or asked for now): the lock screen asks for exactly that one
  // after a reload, so a generated one would lock them out.
  const adopted = typeof deps.adoptProfileKeys === "function" ? await deps.adoptProfileKeys(username) : null;
  if (!adopted && typeof deps.persistSeedForProfile === "function") {
    const passphrase = isLocalPassphrase(deps.localPassphrase)
      ? deps.localPassphrase
      : typeof deps.prompt === "function"
        ? await askLocalPassphrase(deps.prompt)
        : null;
    if (!passphrase) throw new Error("choose a passphrase of 8+ characters to lock this browser");
    await deps.persistSeedForProfile(session.umk, username, passphrase);
  }

  if (typeof deps.addProfile === "function") {
    deps.addProfile({
      cloudName: username,
      cloudRootPubHex: toHex(session.irk.publicKey),
      accountId: username,
      deviceId,
      // Deliberately NOT the chosen names: they were just encrypted above
      // and belong in the directory, not in localStorage.
      deviceCapability: null,
      demoServer: null,
    });
  }

  // Open the account into the normal app shell (Home → empty server
  // list → "add your first server").
  if (typeof deps.dispatchInitialView === "function") {
    await deps.dispatchInitialView();
  }

  return { username, alreadyClaimed: created.created === false, deviceId, grantId: identity.grantId };
}

// `.com` answers a bootstrap repeated under the same keys, device and grant as
// "already created", but a device id it hasn't seen becomes a second primary
// device for the account. So a retry (a transport blip, a 5xx) presents the
// ids the first attempt minted: kept per username + device key for the life
// of the page, like iOS's OpenAccountViewModel.pendingIdentity.
const pendingIdentities = new Map();

function pendingIdentityFor(username, irkPubHex, mint) {
  const key = `${username}|${irkPubHex}`;
  let identity = pendingIdentities.get(key);
  if (!identity) {
    identity = mint();
    pendingIdentities.set(key, identity);
  }
  return identity;
}

/** Forget every pending sign-up identity (tests). */
export function resetPendingOpenAccountIdentities() {
  pendingIdentities.clear();
}

/** The founding grant's Ed25519 signature and, from a passkey-held admin root, its hybrid companion (one prompt). */
async function signFoundingGrant(adminRoot, bytes, signAdmin) {
  if (!isLockedKey(adminRoot)) return { grantSignature: await signAdmin(adminRoot, bytes), grantPq: null };
  return withAdminRoot(adminRoot, async ({ edSeed, mldsaSeed }) => ({
    grantSignature: await signAdmin(edSeed, bytes),
    grantPq: mldsaSeed ? await hybridEnvelope(bytes, edSeed, mldsaSeed) : null,
  }));
}

function canonicalDeviceGrant(grant) {
  return canonical([
    "flagship/device-capability-grant/v2",
    grant.grantId,
    grant.username,
    grant.deviceId,
    grant.devicePubHex,
    grant.scopes.join(","),
    grant.issuedAt,
    grant.expiresAt,
  ]);
}

function defaultBytesToHex(b) {
  return Array.from(b).map((x) => x.toString(16).padStart(2, "0")).join("");
}

async function safeText(resp) {
  try {
    return await resp.text();
  } catch {
    return "";
  }
}
