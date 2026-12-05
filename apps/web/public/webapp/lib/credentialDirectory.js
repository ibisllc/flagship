// The account's display name, device names and this browser's push token as credential commands (pq-suites.md
// §28.1.1, §29.5 `com.profile-write`, `com.device-label`, `com.push-token`; Q01 P15). The name and labels are sealed
// here under keys from the directory key this credential was delivered (`use:directory`); `.com` keeps ciphertext.

import { controlApex } from "./apex.js";
import { decryptProfile, deriveAccountProfileKey, encryptProfile } from "./accountMetadata.js";
import { needsApprovalError, sessionReadToken, sessionSubRoot, signSessionCommand } from "./browserSession.js";
import { credentialIn } from "./authState.js";
import { labelDigest, openCredentialLabel, profileDigest, PROFILE_KEY_VERSION, pushTokenDigest, sealCredentialLabel } from "./subRoots.js";
import { userError } from "./humanError.js";
import { tr } from "./i18n.js";

const base = (session, apex) => `${apex ?? controlApex()}/api/accounts/${encodeURIComponent(session.accountId)}`;

async function refusal(r) {
  let body = null;
  try {
    body = await r.json();
  } catch {
    /* not JSON */
  }
  if (r.status === 403 && body?.code === "permission-denied") return needsApprovalError(body?.op ?? "com", []);
  return userError(tr("Couldn't save this ({0}). Try again.", r.status), { status: r.status, code: body?.code ?? null });
}

async function getJson(session, path, { fetchImpl = fetch, apex } = {}) {
  const token = await sessionReadToken(session, { fetchImpl, ...(apex ? { apex } : {}) });
  const r = await fetchImpl(`${base(session, apex)}${path}`, { cache: "no-store", headers: { authorization: `Bearer ${token}` } });
  if (!r.ok) throw await refusal(r);
  return r.json();
}

async function postCommand(session, path, op, payload, extra, { fetchImpl = fetch, apex } = {}) {
  const command = await signSessionCommand(session, { op, payload, fetchImpl, ...(apex ? { apex } : {}) });
  const r = await fetchImpl(`${base(session, apex)}${path}`, {
    method: "POST",
    cache: "no-store",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ command, ...extra }),
  });
  if (!r.ok) throw await refusal(r);
  return r.json();
}

/** `{ displayName, revision }` (displayName null when none is set or this credential holds no directory key). */
export async function readDisplayName(session, opts = {}) {
  const { profile } = await getJson(session, "/profile", opts);
  if (!profile) return { displayName: null, revision: 0 };
  let displayName = null;
  try {
    const key = await deriveAccountProfileKey(await sessionSubRoot(session, "directory-key", opts));
    displayName = await decryptProfile({ ...profile, recordType: "account-profile" }, key);
  } catch {
    displayName = null;
  }
  return { displayName, revision: profile.revision };
}

/** Seals and writes the display name (`com.profile-write`: needs `order:lifecycle` and `use:directory`). */
export async function writeDisplayName(session, displayName, revision, opts = {}) {
  const key = await deriveAccountProfileKey(await sessionSubRoot(session, "directory-key", opts));
  const next = (revision ?? 0) + 1;
  const e = await encryptProfile(displayName, key, { accountId: session.accountId, recordType: "account-profile", revision: next, keyVersion: PROFILE_KEY_VERSION });
  await postCommand(session, "/profile", "com.profile-write", { revision: next, keyVersion: PROFILE_KEY_VERSION, profileDigest: profileDigest(e.nonceHex, e.ciphertextHex) }, { profile: e }, opts);
  return { displayName, revision: next };
}

/** Seals and keeps this credential's own device name (`com.device-label`, `use:directory`). */
export async function writeOwnDeviceLabel(session, name, opts = {}) {
  const d = await sessionSubRoot(session, "directory-key", opts);
  const label = sealCredentialLabel(d, session.accountId, session.credId, name);
  await postCommand(session, "/device-label", "com.device-label", { labelDigest: labelDigest(label) }, { label }, opts);
}

/**
 * The account's credentials from the session's verified head, each with its name: the entry's own label (an admin
 * wrote it) first, else the label the credential keeps at `.com`; null without the directory key.
 */
export async function credentialDevices(session, opts = {}) {
  const now = (opts.now ?? Date.now)();
  const entries = session.authState.body.credentials.filter((c) => credentialIn(session.authState.body, c.id, now));
  let dir = null;
  try {
    dir = await sessionSubRoot(session, "directory-key", opts);
  } catch {
    dir = null;
  }
  let kept = {};
  if (dir) {
    try {
      kept = (await getJson(session, "/device-labels", opts)).labels ?? {};
    } catch {
      kept = {};
    }
  }
  const open = (credId, label) => {
    if (!dir || !label) return null;
    try {
      return openCredentialLabel(dir, session.accountId, credId, label);
    } catch {
      return null;
    }
  };
  return entries.map((c) => {
    const managedName = open(c.id, c.label);
    const ownName = open(c.id, kept[c.id]);
    return {
      credId: c.id,
      kind: c.kind,
      permissions: [...c.permissions],
      custody: c.custody,
      displayName: managedName ?? ownName ?? null,
      managedName,
      ownName,
      // An admin wrote the entry's label in a `change` (§28.1.1): it wins over the device's own name.
      managed: typeof c.label === "string",
      isCurrent: c.id === session.credId,
    };
  });
}

/** Registers (or drops) this browser's push token for its own credential (`com.push-token`). */
export async function setPushToken(session, { change = "register", platform, providerToken, pushKeyHex }, opts = {}) {
  const payload = { change, platform, tokenDigest: pushTokenDigest(providerToken), ...(change === "register" ? { pushKey: pushKeyHex } : {}) };
  return postCommand(session, "/push-token", "com.push-token", payload, { providerToken }, opts);
}
