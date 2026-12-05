// The recovery surface's two account flows (pq-suites.md §28.3, §32.1, §32.5, §34.4; owner decision D1; Q01 P12),
// with the browser, the network and the page injected so they run under test exactly as in a browser.
//
//   signup  the app origin hands over its browser credential's public record; this surface makes the account (UMK,
//           recovery authority, key-surface admin credential), checks the browser's proof of possession, shows the
//           user what is being enrolled, escrows the UMK in record v4 behind a new recovery passkey, and answers with
//           the public enrolment result (§34.4 step 5: the chain, the checkpoint, the sub-roots sealed to the browser).
//   enrol   an existing account's key-surface credential (opened with the recovery passkey, user verification on
//           every use) enrols another browser credential the same way, on the chain it verified from its own pin.
//
// The app origin is assumed hostile: it only ever receives public data and ciphertext sealed to its own key; what it
// asks for is shown here and confirmed by the user, who may narrow the permissions; a request for an admin-class
// credential is refused before anything is shown.
//
// deps = { api, webauthn, store, now }:
//   api.signup(body) / api.head(accountId) / api.readToken(accountId, command) / api.chain(accountId, token) /
//   api.postHops(accountId, hops) / api.postCheckpoint(accountId, checkpoint)   → { status, body }
//   webauthn.create({ accountId, username, first, second }) → { credentialId, attestationObject, prf?: { first, second } }
//   webauthn.get({ credentialId, first?, second }) → { first?, second }
//   store.get(key) / store.put(key, value)                  (IndexedDB on this origin)

import { credentialFingerprint, enrolChallenge, enrolResult, parseEnrolRequest, verifyEnrolProof } from "./lib/enrolmentV3.js";
import { hex, hexToBytes } from "./lib/voiciCore.js";
import {
  BROWSER_GRANTABLE,
  SurfaceRefusal,
  buildEnrolChange,
  buildGenesis,
  chainFrom,
  checkpointOf,
  grantedPermissions,
  keySurfacePrfSalt,
  newAccountSecrets,
  newKeySurfaceCredential,
  openKeySurface,
  pinHead,
  readTokenCommand,
  recoveryMaster,
  recoveryPrfSalt,
  recoveryRecipientKeyId,
  sealRecordV4,
  subRootsOf,
  unpinHead,
  walletKeyOf,
  wipeSecrets,
  wrapKeySurface,
} from "./rsSurface.js";
import { openBrowserCredential } from "./lib/credential.js";

const wipe = (...xs) => {
  for (const x of xs) if (x instanceof Uint8Array) x.fill(0);
};
const storeKey = (accountId) => `key-surface:${accountId}`;
const nameKey = (username) => `key-surface-name:${username}`;

/** The browser's request, checked before anything is shown: a browser credential asking only for what one may hold. */
function checkRequest(msg) {
  let parsed;
  try {
    parsed = parseEnrolRequest(msg);
  } catch (e) {
    throw new SurfaceRefusal(e.code ?? "bad-encoding");
  }
  const { record } = parsed.request;
  if (record.kind !== "browser" || record.custody !== "software") throw new SurfaceRefusal("enrol-mismatch");
  if (!parsed.request.requested.every((p) => BROWSER_GRANTABLE.includes(p))) throw new SurfaceRefusal("permission-denied");
  return parsed;
}

async function proofOf(parsed, accountId, proofFrom) {
  const ch = enrolChallenge(accountId, parsed.request.record);
  try {
    const proof = await proofFrom(ch.message);
    const v = verifyEnrolProof(parsed.request.record, ch.secret, null, proof);
    if (v !== "ok") throw new SurfaceRefusal(v);
  } finally {
    wipe(ch.secret.ssU, ch.secret.ssB);
  }
}

function okOrThrow(r) {
  if (r.status >= 200 && r.status < 300) return r.body;
  throw new SurfaceRefusal(r.body?.code ?? `http-${r.status}`);
}

/**
 * Signup. `confirm({ fingerprint, label, requested })` resolves `{ permissions, passphrase }` (the user's choice) or
 * null (cancelled). Resolves `{ result, accountId, username, version, stateHash }`; `result` is the message for the app.
 */
export async function runSignup({ username, request, proofFrom, confirm, deps }) {
  const parsed = checkRequest(request);
  const acct = newAccountSecrets();
  const { accountId, umk, ra } = acct;
  let ks = null;
  const tmp = [];
  try {
    await proofOf(parsed, accountId, proofFrom);
    const choice = await confirm({ fingerprint: credentialFingerprint(parsed.credId), label: parsed.request.label, requested: parsed.request.requested, username });
    if (!choice) throw new SurfaceRefusal("cancelled");
    const permissions = grantedPermissions(parsed.request.requested, choice.permissions);
    if (permissions.length === 0) throw new SurfaceRefusal("permission-denied");

    const master = recoveryMaster(choice.passphrase, accountId);
    const prfSalt = recoveryPrfSalt(master);
    tmp.push(master, prfSalt);
    const ksSalt = keySurfacePrfSalt(accountId);
    const passkey = await deps.webauthn.create({ accountId, username, first: prfSalt, second: ksSalt });
    let prf = passkey.prf;
    if (!prf?.first || !prf?.second) prf = await deps.webauthn.get({ credentialId: passkey.credentialId, first: prfSalt, second: ksSalt });
    if (!prf?.first || !prf?.second) throw new SurfaceRefusal("prf-unsupported");
    tmp.push(prf.first, prf.second);

    const now = deps.now();
    const fresh = await newKeySurfaceCredential(now - 1);
    ks = { ...fresh, secrets: await openBrowserCredential(fresh.stored) };
    const genesis = await buildGenesis({ accountId, umk, ra, ks, now });
    const g = chainFrom(null, [genesis], now);
    const added = { record: parsed.request.record, credId: parsed.credId, recordHash: parsed.recordHash };
    const change = await buildEnrolChange({ prev: g, ks, added, permissions, now });
    const head = chainFrom(g, [change], now);
    const checkpoint = await checkpointOf(head, ks, now);
    const passkeyIdHex = hex(passkey.credentialId);
    const blob = sealRecordV4(
      { v: 4, accountId, umk: hex(umk), umkEpoch: 1, raEdSeed: hex(ra.edSeed), raMldsaXi: hex(ra.mldsaXi), genesisHash: g.stateHash, head: { version: head.body.version, stateHash: head.stateHash } },
      prf.first,
      recoveryRecipientKeyId(passkey.credentialId),
    );
    const subRoots = subRootsOf(umk);
    const walletKey = walletKeyOf(umk);
    tmp.push(walletKey);
    // Kept before the account exists, so a lost answer can be retried with the same credential.
    await deps.store.put(storeKey(accountId), wrapKeySurface({ stored: fresh.stored, prfOut: prf.second, accountId, username, passkeyCredentialId: passkeyIdHex, subRoots, walletKey, head: pinHead(head) }));
    await deps.store.put(nameKey(username), accountId);
    okOrThrow(await deps.api.signup({
      username,
      hops: [genesis, change],
      checkpoint,
      recovery: { passkeyCredentialId: passkeyIdHex, passkeyAttestationObject: passkey.attestationObject, blob },
    }));
    const result = enrolResult({
      hops: [genesis, change],
      checkpoint,
      credId: parsed.credId,
      record: parsed.request.record,
      approverCredId: ks.credId,
      subRoots,
      ...(permissions.includes("wallet") ? { walletKey } : {}),
    });
    return { result, accountId, username, version: head.body.version, stateHash: head.stateHash, credId: parsed.credId };
  } finally {
    wipe(umk, ra.edSeed, ra.mldsaXi, ...tmp);
    if (ks) wipeSecrets(ks.secrets);
  }
}

/** The account this browser's key surface administers under `idOrName` (accountId or username), or null. */
export async function savedKeySurface(store, idOrName) {
  const id = /^[0-9a-f]{32}$/.test(idOrName) ? idOrName : await store.get(nameKey(idOrName));
  return id ? ((await store.get(storeKey(id))) ?? null) : null;
}

/**
 * The account's chain from genesis, verified, reaching at least this key surface's pin with the same state there:
 * `{ hops, head }`. A shorter chain is a rollback; another state at the pinned version, a fork.
 */
async function verifiedChain(deps, saved, ks, now) {
  const pinned = unpinHead(saved.head);
  const pub = okOrThrow(await deps.api.head(saved.accountId));
  const command = await readTokenCommand({ head: { body: { accountId: saved.accountId, version: pub.version }, stateHash: pub.stateHash }, ks, now });
  const { token } = okOrThrow(await deps.api.readToken(saved.accountId, command));
  const { hops } = okOrThrow(await deps.api.chain(saved.accountId, token));
  if (!Array.isArray(hops) || hops.length === 0) throw new SurfaceRefusal("auth-state-unknown");
  const head = chainFrom(null, hops, now);
  if (head.body.version < pinned.body.version) throw new SurfaceRefusal("auth-state-rollback");
  const atPin = chainFrom(null, hops.slice(0, pinned.body.version), now);
  if (atPin.stateHash !== pinned.stateHash) throw new SurfaceRefusal("auth-state-fork");
  if (!head.body.credentials.some((c) => c.id === ks.credId && c.permissions.includes("admin"))) throw new SurfaceRefusal("signer-unknown");
  return { hops, head };
}

/** Enrol another browser credential with the saved key surface. `confirm` as in `runSignup` (no passphrase asked). */
export async function runEnrol({ account, request, proofFrom, confirm, deps }) {
  const saved = await savedKeySurface(deps.store, account);
  if (!saved) throw new SurfaceRefusal("no-key-surface");
  const parsed = checkRequest(request);
  let ks = null;
  let prf = null;
  try {
    await proofOf(parsed, saved.accountId, proofFrom);
    const choice = await confirm({ fingerprint: credentialFingerprint(parsed.credId), label: parsed.request.label, requested: parsed.request.requested, username: saved.username });
    if (!choice) throw new SurfaceRefusal("cancelled");
    const permissions = grantedPermissions(parsed.request.requested, choice.permissions);
    if (permissions.length === 0) throw new SurfaceRefusal("permission-denied");
    prf = await deps.webauthn.get({ credentialId: hexToBytes(saved.passkeyCredentialId), second: keySurfacePrfSalt(saved.accountId) });
    if (!prf?.second) throw new SurfaceRefusal("prf-unsupported");
    ks = await openKeySurface(saved, prf.second);
    const now = deps.now();
    const { hops, head } = await verifiedChain(deps, saved, ks, now);
    const added = { record: parsed.request.record, credId: parsed.credId, recordHash: parsed.recordHash };
    const change = await buildEnrolChange({ prev: head, ks, added, permissions, now });
    const next = chainFrom(head, [change], now);
    const checkpoint = await checkpointOf(next, ks, now);
    okOrThrow(await deps.api.postHops(saved.accountId, [change]));
    okOrThrow(await deps.api.postCheckpoint(saved.accountId, checkpoint));
    await deps.store.put(storeKey(saved.accountId), { ...saved, head: pinHead(next) });
    const result = enrolResult({
      hops: [...hops, change],
      checkpoint,
      credId: parsed.credId,
      record: parsed.request.record,
      approverCredId: ks.credId,
      subRoots: ks.subRoots,
      ...(permissions.includes("wallet") ? { walletKey: ks.walletKey } : {}),
    });
    return { result, accountId: saved.accountId, username: saved.username, version: next.body.version, stateHash: next.stateHash, credId: parsed.credId };
  } finally {
    if (ks) {
      wipeSecrets(ks.secrets);
      wipe(ks.walletKey);
    }
    if (prf) wipe(prf.first, prf.second);
  }
}
