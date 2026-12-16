// The recovery surface's account flows (pq-suites.md §28.3, §32.1, §32.5, §34.4 R2; owner decision D1; Q01 P12, P12R),
// with the browser, the network and the page injected so they run under test exactly as in a browser.
//
//   signup  the app origin hands over its browser credential's public record; this surface makes the account (UMK,
//           SRK, the founder's person with its recovery authority and escrow KEM key, the key-surface admin
//           credential), checks the browser's proof of possession, shows the user what is being enrolled, writes the
//           founder's record v4 and UMK seal behind a new recovery passkey, reopens and derives-and-compares them, and
//           answers with the public enrolment result (§34.4 step 5: the chain and the allowed secrets sealed to the
//           browser).
//   enrol   an existing account's key-surface credential (opened with the recovery passkey) enrols another browser
//           credential the same way, on the chain it verified from its own pin.
//   add     "Add a device": the same enrolment for a browser elsewhere, over QR pipe v3 (§34): this surface is the
//           displayer D, makes the QR's key and decapsulates, shows the 6-digit code and the request, and seals every
//           frame itself; the app origin only carries the frames to the relay and shows the QR (a substituted QR or
//           relay gives a code that does not match the other screen).
//   check   "Check my recovery": the person's passkey + passphrase open their record and UMK seal from `.com`; the
//           surface verifies the chain, anchors the record and derives-and-compares every key with the head.
//   factors "Set my recovery": the person replaces their own factors at once (§32.1 R2): the current factors open the
//           UMK, a new passkey and passphrase get a new record and UMK seal, staged beside the `change` that names it.
//
// The app origin is assumed hostile (§32.5 R2): every request is held to the browser ceiling before anything is shown;
// the confirmation is a passkey ceremony bound to the transaction (`txId`); the app only ever receives public data and
// ciphertext sealed to its own key. The key-surface admin credential is device-local: never uploaded, never escrowed.
//
// deps = { api, webauthn, store, now }:
//   api.signup(body) / api.head(accountId) / api.readToken(accountId, command) / api.chain(accountId, token) /
//   api.postHops(accountId, hops, recovery?) / api.postDelivery(accountId, delivery) / api.escrowChallenge(accountId, personId) /
//   api.escrowFetch(accountId, personId, body)                                        → { status, body }
//   webauthn.create({ accountId, personId, username, first, second, challenge }) → { credentialId, attestationObject, prf? }
//   webauthn.get({ credentialId, first?, second?, challenge? }) → { first?, second?, assertion? }
//   store.get(key) / store.put(key, value)                  (IndexedDB on this origin)

import { credentialFingerprint, enrolChallenge, enrolResult, enrolSecretsAllowed, grantDelivery, parseEnrolRequest, verifyEnrolProof } from "./lib/enrolmentV3.js";
import { hex, hexToBytes } from "./lib/voiciCore.js";
import { QrDisplayer, QrPipeError, QrSecureChannel } from "./lib/qrPipeV3.js";
import {
  ANCHOR_EMPTY,
  authCodeCanonicalBytes,
  buildSlotsChange,
  noAccountKeyMarker,
  rckRegisterServerRef,
  reserveJoinSlots,
  installBlobDigest,
  signRecipeAuthPin,
  signRecipeDelegation,
  SurfaceRefusal,
  TX_WINDOW_MS,
  buildCredentialChange,
  buildEnrolChange,
  buildFactorChange,
  buildGenesis,
  ceilingRefusal,
  chainFrom,
  chainStates,
  closeKeySurface,
  compareRecoveryWithState,
  confirmChallenge,
  escrowAnchor,
  escrowDigest,
  grantedPermissions,
  keySurfacePrfSalt,
  newAccountSecrets,
  newKeySurfaceCredential,
  newRecoverySeeds,
  openEscrowUmk,
  openEscrowUmks,
  openKeySurface,
  openRecordV4,
  pinHead,
  readTokenCommand,
  recoveryMaster,
  recoveryPrfSalt,
  recoveryRecipientKeyId,
  recoverySetOf,
  recoveryTxId,
  sealAccountProfile,
  sealCredentialLabel,
  sealEscrowUmk,
  sealRecordV4,
  surfaceCommand,
  unpinHead,
  umkPublicKeys,
  unwrapKeySurfaceSeeds,
  wipeSecrets,
  wrapKeySurface,
} from "./rsSurface.js";
import { credentialId, openBrowserCredential } from "./lib/credential.js";
import { sha256 } from "./vendor/noble-post-quantum/pq-seal.js";
import { parsePermission } from "./lib/authState.js";
import { credentialEdit, permissionAllowed, revocationReport, widenedSecrets } from "./lib/revocation.js";

const wipe = (...xs) => {
  for (const x of xs) if (x instanceof Uint8Array) x.fill(0);
};
const storeKey = (accountId) => `key-surface:${accountId}`;
const nameKey = (username) => `key-surface-name:${username}`;

/** The app's request, held to the ceiling before anything is shown (§32.5 R2): a browser asking for what one may hold. */
function checkRequest(msg) {
  const ceiling = ceilingRefusal({ msg });
  if (ceiling) throw new SurfaceRefusal(ceiling);
  let parsed;
  try {
    parsed = parseEnrolRequest(msg);
  } catch (e) {
    throw new SurfaceRefusal(e.code ?? "bad-encoding");
  }
  const { record } = parsed.request;
  if (record.kind !== "browser" || record.custody !== "software") throw new SurfaceRefusal("enrol-mismatch");
  return parsed;
}

/** Kinds the recovery window adds over QR pipe v3 ("Add a device"): browsers, and phones (orchestrator decision
 * 2026-12-05: the recovery window may add phones, a browser-only owner's first admin phone included). The request
 * arrives sealed under the channel's keys, which the app origin never holds, so the browser ceiling (a guard against
 * the app origin) does not apply to it; each kind's own §28.4 limits do. */
const QR_KINDS = ["browser", "phone"];

/** A request read from the QR pipe v3 channel: a browser (software custody) or a phone. */
function checkQrRequest(msg) {
  let parsed;
  try {
    parsed = parseEnrolRequest(msg);
  } catch (e) {
    throw new SurfaceRefusal(e.code ?? "bad-encoding");
  }
  const { record } = parsed.request;
  if (!QR_KINDS.includes(record.kind) || (record.kind === "browser" && record.custody !== "software")) throw new SurfaceRefusal("enrol-mismatch");
  return parsed;
}

/** Narrows what a credential of `kind` asked for to what its kind may hold (§28.4) and the user kept ticked. */
function keptFor(kind, requested, kept) {
  if (kind !== "phone") return grantedPermissions(requested, kept);
  return [...new Set(requested.filter((p) => kept.includes(p)))].sort();
}

/** The transaction (§32.5 R2): the surface's nonce from `ready`, the app's exact origin and the 10-minute window. */
function transaction(tx, parsed, deps, channel = null) {
  if (!tx?.surfaceNonce || !tx.appOrigin || !Number.isSafeInteger(tx.readyAt)) throw new SurfaceRefusal("bad-encoding");
  // Over QR pipe v3 the transaction also names the channel's transcript, so the passkey confirms this session only.
  if (channel) tx = { ...tx, appOrigin: `${tx.appOrigin}|qr:${channel}` };
  const inWindow = () => {
    if (deps.now() - tx.readyAt > TX_WINDOW_MS) throw new SurfaceRefusal("expired");
  };
  inWindow();
  const txId = recoveryTxId({ surfaceNonce: tx.surfaceNonce, recordHash: parsed.recordHash, requested: parsed.request.requested, label: parsed.request.label, appOrigin: tx.appOrigin });
  return { txId, inWindow };
}

/** The browser's proof on a single-use challenge (§27.4, steps 4-5); resolves the verified challenge secret. */
async function proofOf(parsed, accountId, proofFrom, transcript = null) {
  const ch = enrolChallenge(accountId, parsed.request.record);
  try {
    const proof = await proofFrom(ch.message);
    const v = verifyEnrolProof(parsed.request.record, ch.secret, transcript, proof);
    if (v !== "ok") throw new SurfaceRefusal(v);
    return ch.secret;
  } finally {
    wipe(ch.secret.ssU, ch.secret.ssB);
  }
}

/**
 * The secrets by §34.4 name a credential of `kind` granted `permissions` receives: exactly what §34.5 allows. A browser
 * never gets the UMK or SRK; an admin phone gets both (`umkSrk` from the opened key surface).
 */
function enrolSecretsFor(subRoots, walletKey, permissions, kind = "browser", umkSrk = null) {
  const out = {};
  for (const name of enrolSecretsAllowed(kind, permissions)) {
    if (name === "wallet") out.wallet = walletKey;
    else if (name === "umk" || name === "srk") {
      if (!umkSrk?.[name]) throw new SurfaceRefusal("enrol-mismatch");
      out[name] = umkSrk[name].slice();
    } else if (subRoots[name]) out[name] = hexToBytes(subRoots[name]);
  }
  return out;
}

/**
 * INTERIM until P46: `.com` signs no head receipt yet. The surface itself just published the head, so it passes on
 * whatever receipt `.com` returned (null today) and judges its own head fresh.
 */
const surfaceReceipt = (body) => body?.receipt ?? null;

function okOrThrow(r) {
  if (r.status >= 200 && r.status < 300) return r.body;
  throw new SurfaceRefusal(r.body?.code ?? `http-${r.status}`);
}

/** The PRF outputs of a passkey: from `create` when the platform returns them, else from one assertion. */
async function prfAfterCreate(deps, passkey, first, second) {
  let prf = passkey.prf;
  let fromAssertion = false;
  if (!prf?.first || !prf?.second) {
    prf = await deps.webauthn.get({ credentialId: passkey.credentialId, first, second });
    fromAssertion = true;
  }
  if (!prf?.first || !prf?.second) throw new SurfaceRefusal("prf-unsupported");
  return { prf, fromAssertion };
}

/**
 * Reopen a just-written record with an assertion's PRF output (a fresh one when the seal used `create`'s output), open
 * the UMK seal, and derive-and-compare against `states` (the chain with the hop naming the record at its end). Throws
 * `recovery-mismatch` (or the open's code) before anything is reported ready (§32.1, finding 7).
 */
async function reopenAndCompare({ deps, passkey, prf, fromAssertion, prfSalt, plaintextFor, blob, umkSeal, umkEpoch, states }) {
  let first = prf.first;
  let fresh = null;
  if (!fromAssertion) {
    fresh = await deps.webauthn.get({ credentialId: passkey.credentialId, first: prfSalt });
    if (!fresh?.first) throw new SurfaceRefusal("prf-unsupported");
    first = fresh.first;
  }
  const { accountId, personId } = plaintextFor;
  const reopened = openRecordV4(blob, first, accountId, personId, recoveryRecipientKeyId(passkey.credentialId));
  const opened = openEscrowUmk(hexToBytes(reopened.escrowKemSeed), accountId, personId, umkEpoch, umkSeal);
  try {
    const head = states[states.length - 1];
    if ((await compareRecoveryWithState({ plaintext: reopened, blobHex: blob, umk: opened.umk, state: head.body })) !== "ok") throw new SurfaceRefusal("recovery-mismatch");
    if ((await escrowAnchor(states, reopened, blob)) !== "ok") throw new SurfaceRefusal("recovery-mismatch");
  } finally {
    wipe(opened.umk, opened.srk, fresh?.first, fresh?.second);
  }
}

/**
 * Signup. `confirm({ fingerprint, label, requested })` resolves `{ permissions, passphrase }` (the user's choice) or
 * null (cancelled). `tx` = { surfaceNonce, appOrigin, readyAt } from this page's `ready`. Resolves
 * `{ result, accountId, personId, username, version, stateHash }`; `result` is the message for the app.
 */
export async function runSignup({ username, request, proofFrom, confirm, deps, tx }) {
  const parsed = checkRequest(request);
  const t = transaction(tx, parsed, deps);
  const acct = newAccountSecrets();
  const { accountId, umk, srk, personId, ra } = acct;
  let ks = null;
  const tmp = [];
  try {
    const challenge = await proofOf(parsed, accountId, proofFrom);
    t.inWindow();
    const choice = await confirm({ fingerprint: credentialFingerprint(parsed.credId), label: parsed.request.label, requested: parsed.request.requested, username });
    if (!choice) throw new SurfaceRefusal("cancelled");
    const permissions = grantedPermissions(parsed.request.requested, choice.permissions);
    if (permissions.length === 0) throw new SurfaceRefusal("permission-denied");
    t.inWindow();

    const master = recoveryMaster(choice.passphrase, accountId, personId);
    const prfSalt = recoveryPrfSalt(master);
    tmp.push(master, prfSalt);
    const ksSalt = keySurfacePrfSalt(accountId);
    // Step 6: the passkey ceremony is the confirmation, bound to this transaction and the final permissions.
    const passkey = await deps.webauthn.create({ accountId, personId, username, first: prfSalt, second: ksSalt, challenge: confirmChallenge(t.txId, permissions) });
    const { prf, fromAssertion } = await prfAfterCreate(deps, passkey, prfSalt, ksSalt);
    tmp.push(prf.first, prf.second);

    // §32.1 anchor fix: the founder's record names the empty state; the genesis names the record's digest.
    const plaintext = { v: 4, accountId, personId, raEdSeed: hex(ra.edSeed), raMldsaXi: hex(ra.mldsaXi), escrowKemSeed: hex(ra.escrowKemSeed), ...structuredClone(ANCHOR_EMPTY) };
    const blob = sealRecordV4(plaintext, prf.first, recoveryRecipientKeyId(passkey.credentialId));
    const now = deps.now();
    const set = await recoverySetOf(ra.edSeed, ra.mldsaXi, ra.escrowKemSeed);
    const umkSeal = sealEscrowUmk({ escrowKemPub: hexToBytes(set.escrowKemPub), accountId, personId, umkEpoch: 1, umk, srk, issuedAt: now });

    const fresh = await newKeySurfaceCredential(now - 1);
    ks = { ...fresh, secrets: await openBrowserCredential(fresh.stored) };
    const genesis = await buildGenesis({ accountId, umk, personId, ra, ks, now, digest: escrowDigest(blob) });
    const g = chainFrom(null, [genesis], now);
    const added = { record: parsed.request.record, credId: parsed.credId, recordHash: parsed.recordHash };
    const change = await buildEnrolChange({ prev: g, ks, added, permissions, now });
    const head = chainFrom(g, [change], now);
    await reopenAndCompare({ deps, passkey, prf, fromAssertion, prfSalt, plaintextFor: plaintext, blob, umkSeal, umkEpoch: 1, states: [g, head] });
    t.inWindow();

    const passkeyIdHex = hex(passkey.credentialId);
    // Kept before the account exists, so a lost answer can be retried with the same credential. Device-local: this
    // wrapped admin credential (and the UMK ‖ SRK beside it) never leaves this browser profile (§32.5 R2).
    const saved = wrapKeySurface({ stored: fresh.stored, prfOut: prf.second, accountId, personId, username, passkeyCredentialId: passkeyIdHex, umk, srk, head: pinHead(head) });
    await deps.store.put(storeKey(accountId), saved);
    const opened = await openKeySurface(saved, prf.second);
    tmp.push(opened.umk, opened.srk, opened.walletKey);
    wipeSecrets(opened.secrets);
    await deps.store.put(nameKey(username), accountId);
    const signed = okOrThrow(await deps.api.signup({
      username,
      hops: [genesis, change],
      recovery: { passkeyCredentialId: passkeyIdHex, passkeyAttestationObject: passkey.attestationObject, blob, umkSeal },
    }));
    // The account's display name, asked here so the first admin need not set it later (Q01 P28): sealed under the
    // directory sub-root and written by the key surface (`com.profile-write`). The account exists either way.
    const displayNameSaved = choice.displayName ? await writeDisplayName({ deps, head, ks, directoryKey: hexToBytes(opened.subRoots["directory-key"]), name: choice.displayName, revision: 1 }) : false;
    const result = await enrolResult({
      hops: [genesis, change],
      challenge,
      approver: { credId: ks.credId, secrets: ks.secrets },
      credId: parsed.credId,
      record: parsed.request.record,
      secrets: enrolSecretsFor(opened.subRoots, opened.walletKey, permissions),
      receipt: surfaceReceipt(signed),
      freshness: "fresh",
      channel: "none",
    });
    return { result, accountId, personId, username, version: head.body.version, stateHash: head.stateHash, credId: parsed.credId, displayNameSaved };
  } finally {
    wipe(umk, srk, ra.edSeed, ra.mldsaXi, ra.escrowKemSeed, ...tmp);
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
 * `{ hops, states, head }`. A shorter chain is a rollback; another state at the pinned version, a fork.
 */
async function verifiedChain(deps, saved, ks, now) {
  const pinned = unpinHead(saved.head);
  const pub = okOrThrow(await deps.api.head(saved.accountId));
  const command = await readTokenCommand({ head: { body: { accountId: saved.accountId, version: pub.version }, stateHash: pub.stateHash }, ks, now });
  const { token } = okOrThrow(await deps.api.readToken(saved.accountId, command));
  const { hops } = okOrThrow(await deps.api.chain(saved.accountId, token));
  if (!Array.isArray(hops) || hops.length === 0) throw new SurfaceRefusal("auth-state-unknown");
  const states = chainStates(hops, now);
  const head = states[states.length - 1];
  if (head.body.version < pinned.body.version) throw new SurfaceRefusal("auth-state-rollback");
  if (states[pinned.body.version - 1].stateHash !== pinned.stateHash) throw new SurfaceRefusal("auth-state-fork");
  if (!head.body.credentials.some((c) => c.id === ks.credId && c.permissions.includes("admin"))) throw new SurfaceRefusal("signer-unknown");
  return { hops, states, head };
}

/**
 * The enrolment on the saved key surface (runEnrol, runAddDevice): proof, the user's choice, the passkey confirmation
 * bound to the transaction, the verified chain, the `change`, its publication, and the result. `channel`: "none" on the
 * postMessage path, else the QR transcript T (hex), which the proof and the delivery are bound to.
 */
async function enrolOnKeySurface({ saved, parsed, t, proofFrom, confirm, deps, channel, transcript = null, extra = {} }) {
  let ks = null;
  let prf = null;
  try {
    const challenge = await proofOf(parsed, saved.accountId, proofFrom, transcript);
    t.inWindow();
    const choice = await confirm({ fingerprint: credentialFingerprint(parsed.credId), label: parsed.request.label, requested: parsed.request.requested, username: saved.username, kind: parsed.request.record.kind, ...extra });
    if (!choice) throw new SurfaceRefusal("cancelled");
    const permissions = keptFor(parsed.request.record.kind, parsed.request.requested, choice.permissions);
    if (permissions.length === 0) throw new SurfaceRefusal("permission-denied");
    t.inWindow();
    prf = await deps.webauthn.get({ credentialId: hexToBytes(saved.passkeyCredentialId), second: keySurfacePrfSalt(saved.accountId), challenge: confirmChallenge(t.txId, permissions) });
    if (!prf?.second) throw new SurfaceRefusal("prf-unsupported");
    ks = await openKeySurface(saved, prf.second);
    const now = deps.now();
    const { hops, head } = await verifiedChain(deps, saved, ks, now);
    const added = { record: parsed.request.record, credId: parsed.credId, recordHash: parsed.recordHash };
    const change = await buildEnrolChange({ prev: head, ks, added, permissions, now });
    const next = chainFrom(head, [change], now);
    t.inWindow();
    const posted = okOrThrow(await deps.api.postHops(saved.accountId, [change]));
    await deps.store.put(storeKey(saved.accountId), { ...saved, head: pinHead(next) });
    const result = await enrolResult({
      hops: [...hops, change],
      challenge,
      approver: { credId: ks.credId, secrets: ks.secrets },
      credId: parsed.credId,
      record: parsed.request.record,
      secrets: enrolSecretsFor(ks.subRoots, ks.walletKey, permissions, parsed.request.record.kind, { umk: ks.umk, srk: ks.srk }),
      receipt: surfaceReceipt(posted),
      freshness: "fresh",
      channel,
    });
    return { result, accountId: saved.accountId, username: saved.username, version: next.body.version, stateHash: next.stateHash, credId: parsed.credId };
  } finally {
    closeKeySurface(ks);
    if (prf) wipe(prf.first, prf.second);
  }
}

/** Enrol another browser credential with the saved key surface. `confirm` as in `runSignup` (no passphrase asked). */
export async function runEnrol({ account, request, proofFrom, confirm, deps, tx }) {
  const saved = await savedKeySurface(deps.store, account);
  if (!saved) throw new SurfaceRefusal("no-key-surface");
  const parsed = checkRequest(request);
  const t = transaction(tx, parsed, deps);
  return enrolOnKeySurface({ saved, parsed, t, proofFrom, confirm, deps, channel: "none" });
}

/**
 * "Add a device" (§34.4 with this surface as D). `pipe` carries frames for the app origin: `showQr(url)` (the app shows
 * it and opens the relay), `peerJoined()`, `send(frame)`, `next()`; the app never holds a key of the channel.
 * `confirm(req)` also receives `sas`: the user confirms the code matches the other screen together with the request
 * (§34.3: the code is compared on both devices; nothing secret leaves before). Any failure sends `abort`.
 */
export async function runAddDevice({ account, pipe, confirm, deps, tx, apexHost }) {
  const saved = await savedKeySurface(deps.store, account);
  if (!saved) throw new SurfaceRefusal("no-key-surface");
  const d = new QrDisplayer("enrol", { now: deps.now() });
  let ch = null;
  try {
    await pipe.showQr(d.url(apexHost));
    await pipe.peerJoined();
    pipe.send(d.reveal());
    let keys;
    try {
      keys = d.acceptEncap(await pipe.next(), deps.now());
    } catch (e) {
      throw new SurfaceRefusal(e?.code ?? "decrypt-failed");
    }
    ch = new QrSecureChannel(keys, "displayer", { now: deps.now });
    const transcript = hex(ch.transcript);
    const parsed = checkQrRequest(ch.open(await pipe.next()));
    const t = transaction(tx, parsed, deps, transcript);
    const proofFrom = async (challengeMsg) => {
      pipe.send(ch.seal(challengeMsg));
      return ch.open(await pipe.next());
    };
    const out = await enrolOnKeySurface({ saved, parsed, t, proofFrom, confirm, deps, channel: transcript, transcript, extra: { sas: ch.sas } });
    ch.confirmSas();
    pipe.send(ch.seal(out.result, { afterSas: true }));
    ch.close();
    return { accountId: out.accountId, username: out.username, version: out.version, stateHash: out.stateHash, credId: out.credId };
  } catch (e) {
    ch?.close();
    try {
      pipe.send({ t: "abort" });
    } catch {
      /* the session is gone already */
    }
    if (e instanceof QrPipeError) throw new SurfaceRefusal(e.code);
    throw e;
  }
}

/** `com.profile-write` by the key surface on `head`; true once `.com` kept it. Never throws: the name is a nicety. */
async function writeDisplayName({ deps, head, ks, directoryKey, name, revision }) {
  try {
    const profile = sealAccountProfile(directoryKey, head.body.accountId, name, revision);
    const command = await surfaceCommand({ head, ks, now: deps.now(), op: "com.profile-write", payload: { revision, keyVersion: 1, profileDigest: profile.profileDigest } });
    const r = await deps.api.profileWrite(head.body.accountId, { command, profile: { nonceHex: profile.nonceHex, ciphertextHex: profile.ciphertextHex } });
    return r.status === 200;
  } catch {
    return false;
  } finally {
    wipe(directoryKey);
  }
}

const EDIT_OPS = ["revoke", "permissions", "label"];
const ID32 = /^[0-9a-f]{64}$/;

/**
 * The app origin's request to edit one credential (§33.1), held before anything is shown: `{ t: "credential-edit", op,
 * credId, claimed: { kind, custody, permissions }, keep?, name? }`. `claimed` is what the webapp displayed; the surface
 * checks it against the verified head before it publishes, so the screen the owner confirmed is the truth. `keep` may
 * narrow or widen (P28 follow-up): every permission it adds is shown on this surface, must be within the kind's limits
 * for the credential's person in the verified head (`permissionAllowed`), and is confirmed with the passkey over the
 * transaction, so the app origin never grants anything the owner did not see here.
 */
function checkEditRequest(msg) {
  const ok =
    msg && typeof msg === "object" && msg.t === "credential-edit" && EDIT_OPS.includes(msg.op) && ID32.test(msg.credId ?? "") &&
    msg.claimed && typeof msg.claimed.kind === "string" && typeof msg.claimed.custody === "string" &&
    Array.isArray(msg.claimed.permissions) && msg.claimed.permissions.every((p) => typeof p === "string") &&
    (msg.op !== "permissions" || (Array.isArray(msg.keep) && msg.keep.length > 0 && msg.keep.length <= 64 && msg.keep.every((p) => parsePermission(p)))) &&
    (msg.op !== "label" || msg.name === null || typeof msg.name === "string");
  if (!ok) throw new SurfaceRefusal("bad-encoding");
  const keep = msg.op === "permissions" ? [...new Set(msg.keep)].sort() : [];
  return { op: msg.op, credId: msg.credId, claimed: { kind: msg.claimed.kind, custody: msg.claimed.custody, permissions: [...msg.claimed.permissions].sort() }, keep, name: msg.op === "label" ? msg.name : undefined };
}

/**
 * "Remove from account", "Edit permissions" and "Managed name" for a browser-only owner (§33.1, P28): the key surface
 * signs the `change` (a browser never holds `admin`). `confirm(view)` shows `{ op, fingerprint, kind, permissions,
 * keep, name, report, self }` and resolves true or false; the passkey ceremony bound to the transaction is the
 * confirmation. Removing this key surface itself (another admin must remain) forgets it here. Resolves
 * `{ version, stateHash, revoked, report }`.
 */
export async function runCredentialEdit({ account, request, confirm, deps, tx }) {
  const saved = await savedKeySurface(deps.store, account);
  if (!saved) throw new SurfaceRefusal("no-key-surface");
  const req = checkEditRequest(request);
  if (!tx?.surfaceNonce || !tx.appOrigin || !Number.isSafeInteger(tx.readyAt)) throw new SurfaceRefusal("bad-encoding");
  const inWindow = () => {
    if (deps.now() - tx.readyAt > TX_WINDOW_MS) throw new SurfaceRefusal("expired");
  };
  inWindow();
  const report = revocationReport(req.claimed);
  const txId = recoveryTxId({ surfaceNonce: tx.surfaceNonce, recordHash: req.credId, requested: { op: req.op, keep: req.keep, claimed: req.claimed }, label: req.op === "label" ? `label:${req.name ?? ""}` : req.op, appOrigin: tx.appOrigin });
  const self = (await openKeySurfaceCredId(saved)) === req.credId;
  const added = req.op === "permissions" ? req.keep.filter((p) => !req.claimed.permissions.includes(p)) : [];
  if (!(await confirm({ op: req.op, fingerprint: credentialFingerprint(req.credId), kind: req.claimed.kind, permissions: req.claimed.permissions, keep: req.keep, added, name: req.name, report, self, username: saved.username }))) {
    throw new SurfaceRefusal("cancelled");
  }
  inWindow();
  let ks = null;
  let prf = null;
  try {
    prf = await deps.webauthn.get({ credentialId: hexToBytes(saved.passkeyCredentialId), second: keySurfacePrfSalt(saved.accountId), challenge: confirmChallenge(txId, req.keep) });
    if (!prf?.second) throw new SurfaceRefusal("prf-unsupported");
    ks = await openKeySurface(saved, prf.second);
    const now = deps.now();
    const { head } = await verifiedChain(deps, saved, ks, now);
    const entry = head.body.credentials.find((c) => c.id === req.credId);
    if (!entry) throw new SurfaceRefusal("signer-unknown");
    // The screen showed what the webapp claimed; the head must say the same, or nothing is published.
    if (entry.kind !== req.claimed.kind || entry.custody !== req.claimed.custody || [...entry.permissions].sort().join(" ") !== req.claimed.permissions.join(" ")) {
      throw new SurfaceRefusal("enrol-mismatch");
    }
    const level = head.body.people.find((p) => p.id === entry.person)?.level ?? null;
    if (added.some((p) => !permissionAllowed(entry.kind, level, p, entry.servers ?? []))) throw new SurfaceRefusal("permission-denied");
    let label = null;
    if (req.op === "label" && req.name !== null) {
      if (!ks.subRoots["directory-key"]) throw new SurfaceRefusal("permission-denied");
      label = sealCredentialLabel(hexToBytes(ks.subRoots["directory-key"]), saved.accountId, req.credId, req.name);
    }
    let credentials;
    try {
      credentials = credentialEdit(head.body.credentials, req.op === "revoke" ? { type: "revoke", credId: req.credId } : req.op === "permissions" ? { type: "permissions", credId: req.credId, permissions: req.keep } : { type: "label", credId: req.credId, label });
    } catch (e) {
      throw new SurfaceRefusal(e?.code ?? "bad-encoding");
    }
    const change = await buildCredentialChange({ prev: head, ks, credentials, now });
    const next = chainFrom(head, [change], now);
    inWindow();
    okOrThrow(await deps.api.postHops(saved.accountId, [change]));
    // A widening that newly allows secrets (§34.5): sealed to the credential's backup KEM key from what this surface
    // holds (UMK ‖ SRK, the sub-roots and the wallet key) and deposited for it to fetch (grant delivery, §33.1).
    const names = req.op === "permissions" ? widenedSecrets(entry.kind, entry.permissions, req.keep) : [];
    if (names.length > 0) {
      const record = head.records.get(entry.recordHash);
      const held = { umk: ks.umk, srk: ks.srk, wallet: ks.walletKey };
      for (const [n, v] of Object.entries(ks.subRoots)) held[n] = hexToBytes(v);
      const delivery = await grantDelivery({ state: next, approver: { credId: ks.credId, secrets: ks.secrets }, credId: req.credId, record, names, secrets: held });
      okOrThrow(await deps.api.postDelivery(saved.accountId, delivery));
    }
    if (self && req.op === "revoke") await deps.store.del?.(storeKey(saved.accountId));
    else await deps.store.put(storeKey(saved.accountId), { ...saved, head: pinHead(next) });
    return { version: next.body.version, stateHash: next.stateHash, revoked: req.op === "revoke" ? [req.credId] : [], report };
  } finally {
    closeKeySurface(ks);
    if (prf) wipe(prf.first, prf.second);
  }
}

const LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const HEXN = (n) => new RegExp(`^[0-9a-f]{${n * 2}}$`);
const CREATE_TTL_MAX_MS = 24 * 3_600_000;
const apexRe = /^(?:[a-z0-9-]+\.)*flagship\.services$/;

/**
 * The app origin's request to create a server (§28.12, §36): `{ t: "server-create", name, serial, delegatedPubKey,
 * userPubKey, issuedAt, expiresAt, unlockMode, joinKey: { edPub, mldsaPub }, rckPub }`, held before anything is shown.
 * The surface rebuilds the AuthCode itself from the account it holds (the name is the saved username's, the domain is
 * `<name>.<username>.<services apex>`, the account key field is the account's no-key marker), so the app origin can
 * choose a label, the keys the box will use and the unlock mode, and nothing about whose account it is.
 */
function checkCreateRequest(msg, saved, deps) {
  const ok =
    msg && typeof msg === "object" && msg.t === "server-create" && typeof msg.name === "string" && LABEL.test(msg.name) &&
    typeof msg.serial === "string" && /^[A-Za-z0-9_-]{8,64}$/.test(msg.serial) && HEXN(32).test(msg.delegatedPubKey ?? "") &&
    Number.isSafeInteger(msg.issuedAt) && Number.isSafeInteger(msg.expiresAt) && msg.expiresAt > msg.issuedAt &&
    msg.expiresAt - msg.issuedAt <= CREATE_TTL_MAX_MS && (msg.unlockMode === "approve" || msg.unlockMode === "lease") &&
    msg.joinKey && HEXN(32).test(msg.joinKey.edPub ?? "") && /^[0-9a-f]{3904}$/.test(msg.joinKey.mldsaPub ?? "") && HEXN(32).test(msg.rckPub ?? "") &&
    /^[0-9a-f]{40}$/.test(msg.installerGitRef ?? "") && (msg.diskEncryption === undefined || msg.diskEncryption === "none");
  if (!ok) throw new SurfaceRefusal("bad-encoding");
  const apex = deps.servicesApex;
  if (typeof apex !== "string" || !apexRe.test(apex) || !saved.username) throw new SurfaceRefusal("bad-encoding");
  const now = deps.now();
  if (Math.abs(now - msg.issuedAt) > 5 * 60_000 || msg.expiresAt <= now) throw new SurfaceRefusal("expired");
  const code = {
    version: 1, serial: msg.serial, username: saved.username, serverName: msg.name, serverDomain: `${msg.name}.${saved.username}.${apex}`,
    delegatedPubKey: msg.delegatedPubKey, userPubKey: noAccountKeyMarker(saved.accountId), issuedAt: msg.issuedAt, expiresAt: msg.expiresAt,
  };
  // The recipe's install blob is built here, so the pin signs exactly what is shown and confirmed.
  const blob = {
    version: 2, serverDomain: code.serverDomain, username: code.username, serverName: code.serverName, phoneDelegatedPubKey: code.delegatedPubKey,
    registrationUrl: `https://${apex.replace(/flagship\.services$/, "flagshipserver.com")}/api/server/register`,
    authCode: { ...code }, authCodeUserSignature: "00".repeat(64), installerGitRef: msg.installerGitRef, rckPubKey: msg.rckPub,
    ...(msg.unlockMode === "approve" ? { bootUnlockMode: "approve" } : {}),
    ...(msg.diskEncryption === "none" ? { diskEncryption: "none" } : {}),
  };
  return { code, blob, unlockMode: msg.unlockMode, joinKey: { edPub: msg.joinKey.edPub, mldsaPub: msg.joinKey.mldsaPub }, rckPub: msg.rckPub };
}

/**
 * "Create a server" for a browser-only owner (owner decision 2026-12-05; §28.12, §31.6, §36): ONE passkey confirmation
 * signs the slot change that reserves the server, the recipe's account pin, `com.server-create` and `com.rck-register`.
 * The browser holds no `admin`, so this surface signs them; the app origin gets only public results (the pin and the two
 * signed commands, valid for one exact code and one routing key, for four minutes). `confirm(view)` shows `{ domain,
 * unlockMode, expiresAt, fingerprint (of the slot key), username }` and resolves true or false. Resolves `{ authPin,
 * serverCreate, rckRegister, authCode, version, stateHash }`.
 */
export async function runServerCreate({ account, request, confirm, deps, tx }) {
  const saved = await savedKeySurface(deps.store, account);
  if (!saved) throw new SurfaceRefusal("no-key-surface");
  const ceiling = ceilingRefusal({ msg: request });
  if (ceiling) throw new SurfaceRefusal(ceiling);
  const req = checkCreateRequest(request, saved, deps);
  if (!tx?.surfaceNonce || !tx.appOrigin || !Number.isSafeInteger(tx.readyAt)) throw new SurfaceRefusal("bad-encoding");
  const inWindow = () => {
    if (deps.now() - tx.readyAt > TX_WINDOW_MS) throw new SurfaceRefusal("expired");
  };
  inWindow();
  const joinId = credentialId(hexToBytes(req.joinKey.edPub), hexToBytes(req.joinKey.mldsaPub));
  const digest = hex(sha256(authCodeCanonicalBytes(req.code)));
  const txId = recoveryTxId({
    surfaceNonce: tx.surfaceNonce, recordHash: digest,
    requested: { op: "server-create", domain: req.code.serverDomain, join: joinId, rck: req.rckPub, unlockMode: req.unlockMode, expiresAt: req.code.expiresAt },
    label: `server-create:${req.code.serverDomain}`, appOrigin: tx.appOrigin,
  });
  if (!(await confirm({ domain: req.code.serverDomain, unlockMode: req.unlockMode, expiresAt: req.code.expiresAt, fingerprint: credentialFingerprint(joinId), username: saved.username }))) {
    throw new SurfaceRefusal("cancelled");
  }
  inWindow();
  let ks = null;
  let prf = null;
  try {
    prf = await deps.webauthn.get({ credentialId: hexToBytes(saved.passkeyCredentialId), second: keySurfacePrfSalt(saved.accountId), challenge: confirmChallenge(txId, []) });
    if (!prf?.second) throw new SurfaceRefusal("prf-unsupported");
    ks = await openKeySurface(saved, prf.second);
    const now = deps.now();
    const { head, states } = await verifiedChain(deps, saved, ks, now);
    const slots = reserveJoinSlots(head.body, { domain: req.code.serverDomain, enrolKey: { id: joinId, ...req.joinKey }, expiresAt: req.code.expiresAt, unlockMode: req.unlockMode, signer: ks.credId }, now);
    const change = await buildSlotsChange({ prev: head, ks, slots, now });
    const next = chainFrom(head, [change], now);
    inWindow();
    okOrThrow(await deps.api.postHops(saved.accountId, [change]));
    const authPin = await signRecipeAuthPin({ head: next, genesisHash: states[0].stateHash, ks, serverDomain: req.code.serverDomain, serial: req.code.serial, joinKeyId: joinId, blobDigest: installBlobDigest(req.blob), now });
    const delegation = await signRecipeDelegation({ head: next, umk: ks.umk, ks, now });
    const serverCreate = await surfaceCommand({ head: next, ks, now, op: "com.server-create", payload: { name: req.code.serverName, authCodeDigest: digest } });
    const rckRegister = await surfaceCommand({ head: next, ks, now, op: "com.rck-register", payload: { server: rckRegisterServerRef(req.code.serverDomain), rckPub: req.rckPub } });
    await deps.store.put(storeKey(saved.accountId), { ...saved, head: pinHead(next) });
    return { authPin, delegation, credential: ks.record, blob: req.blob, serverCreate, rckRegister, authCode: req.code, version: next.body.version, stateHash: next.stateHash };
  } finally {
    closeKeySurface(ks);
    if (prf) wipe(prf.first, prf.second);
  }
}

/** The key-surface credential's id from its saved public record (no secret opened). */
async function openKeySurfaceCredId(saved) {
  return saved.credential?.credId ?? saved.credId ?? null;
}

/**
 * Open the person's current factors: `.com`'s challenge, one assertion of the saved recovery passkey (PRF first = the
 * passphrase's salt, second = the key-surface wrap), the gated download, the record and the UMK seal; the chain
 * verified from the pin; derive-and-compare and the anchor. The caller wipes `umk`, `srk` and closes `ks`.
 */
async function openFactors(deps, saved, passphrase) {
  if (!saved.personId) throw new SurfaceRefusal("unsupported-version");
  const master = recoveryMaster(passphrase, saved.accountId, saved.personId);
  const prfSalt = recoveryPrfSalt(master);
  wipe(master);
  const { challenge } = okOrThrow(await deps.api.escrowChallenge(saved.accountId, saved.personId));
  const got = await deps.webauthn.get({ credentialId: hexToBytes(saved.passkeyCredentialId), first: prfSalt, second: keySurfacePrfSalt(saved.accountId), challenge });
  wipe(prfSalt);
  if (!got?.first || !got?.second) throw new SurfaceRefusal("prf-unsupported");
  try {
    const rec = okOrThrow(await deps.api.escrowFetch(saved.accountId, saved.personId, { passkey: { challenge, assertion: got.assertion } }));
    const plaintext = openRecordV4(rec.blob, got.first, saved.accountId, saved.personId, rec.recipientKeyId);
    // §33.5: the current seal first; mid-migration the earlier epochs' UMKs come too, for backups not yet resealed.
    const opened = openEscrowUmks(hexToBytes(plaintext.escrowKemSeed), saved.accountId, saved.personId, rec);
    const current = opened[0].umkEpoch === rec.umkEpoch ? opened[0] : null;
    const previousUmks = opened.filter((o) => o !== current);
    if (!current) {
      for (const o of previousUmks) wipe(o.umk, o.srk);
      throw new SurfaceRefusal("decrypt-failed");
    }
    const { umk, srk } = current;
    const ks = await openKeySurface(saved, got.second);
    const now = deps.now();
    const chain = await verifiedChain(deps, saved, ks, now);
    const compared = await compareRecoveryWithState({ plaintext, blobHex: rec.blob, umk, state: chain.head.body });
    const anchored = await escrowAnchor(chain.states, plaintext, rec.blob);
    return { rec, plaintext, umk, srk, previousUmks, ks, chain, now, ok: compared === "ok" && anchored === "ok", prfSecond: got.second };
  } finally {
    wipe(got.first);
  }
}

function closeFactors(f) {
  wipe(f.umk, f.srk, f.prfSecond);
  for (const o of f.previousUmks ?? []) wipe(o.umk, o.srk);
  closeKeySurface(f.ks);
}

/**
 * Without the passphrase (orchestrator decision 2026-12-05, §32.5): one assertion of the saved recovery passkey (PRF
 * second only) opens the key surface and the UMK ‖ SRK it keeps; the chain is verified from the pin and the UMK must
 * derive the head's UMK proof key and account backup recipient. Same shape as `openFactors` (no record: `rec` null).
 */
async function openFromKeySurface(deps, saved) {
  if (!saved.personId) throw new SurfaceRefusal("unsupported-version");
  const got = await deps.webauthn.get({ credentialId: hexToBytes(saved.passkeyCredentialId), second: keySurfacePrfSalt(saved.accountId), challenge: crypto.getRandomValues(new Uint8Array(32)) });
  if (!got?.second) throw new SurfaceRefusal("prf-unsupported");
  let ks = null;
  try {
    ks = await openKeySurface(saved, got.second);
    const now = deps.now();
    const chain = await verifiedChain(deps, saved, ks, now);
    const u = await umkPublicKeys(ks.umk);
    const k = chain.head.body.umkProofKey;
    const b = chain.head.body.accountBackupRecipient;
    const person = chain.head.body.people.find((x) => x.id === saved.personId);
    const ok = !!person && person.level === "admin" && k.id === u.umkProofKey.id && k.edPub === u.umkProofKey.edPub && k.mldsaPub === u.umkProofKey.mldsaPub &&
      b.keyId === u.accountBackupRecipient.keyId && b.xwingPub === u.accountBackupRecipient.xwingPub;
    return { rec: null, plaintext: null, umk: ks.umk.slice(), srk: ks.srk.slice(), ks, chain, now, ok, prfSecond: got.second };
  } catch (e) {
    closeKeySurface(ks);
    wipe(got.second);
    throw e;
  } finally {
    wipe(got.first);
  }
}

/** "Check my recovery" (§32.1): resolves `{ ok, version, escrowDigest }`; `ok` only when every key derives and compares. */
export async function runCheckRecovery({ account, passphrase, deps }) {
  const saved = await savedKeySurface(deps.store, account);
  if (!saved) throw new SurfaceRefusal("no-key-surface");
  const f = await openFactors(deps, saved, passphrase);
  try {
    return { ok: f.ok, version: f.chain.head.body.version, escrowDigest: f.rec.escrowDigest };
  } finally {
    closeFactors(f);
  }
}

/**
 * "Set my recovery" (§32.1 R2: immediate, own person only, notices to every admin by `.com`): the current factors open
 * the UMK (or, with `oldPassphrase` null because the owner forgot it, the UMK ‖ SRK this key surface keeps, opened with
 * the saved passkey alone: §32.5); a new passkey and passphrase get a new record (written against the current head) and a new UMK seal, reopened
 * and compared against the `change` that names them, then staged beside it in one request. The key surface is rewrapped
 * under the new passkey. Resolves `{ version, escrowDigest }`.
 */
export async function runSetRecovery({ account, oldPassphrase, newPassphrase, deps }) {
  const saved = await savedKeySurface(deps.store, account);
  if (!saved) throw new SurfaceRefusal("no-key-surface");
  const f = oldPassphrase == null ? await openFromKeySurface(deps, saved) : await openFactors(deps, saved, oldPassphrase);
  const ra = newRecoverySeeds();
  const tmp = [];
  try {
    if (!f.ok) throw new SurfaceRefusal("recovery-mismatch");
    const { accountId, personId, username } = saved;
    const head = f.chain.head;
    const master = recoveryMaster(newPassphrase, accountId, personId);
    const prfSalt = recoveryPrfSalt(master);
    const ksSalt = keySurfacePrfSalt(accountId);
    tmp.push(master, prfSalt);
    const passkey = await deps.webauthn.create({ accountId, personId, username, first: prfSalt, second: ksSalt, challenge: crypto.getRandomValues(new Uint8Array(32)) });
    const { prf, fromAssertion } = await prfAfterCreate(deps, passkey, prfSalt, ksSalt);
    tmp.push(prf.first, prf.second);
    const plaintext = { v: 4, accountId, personId, raEdSeed: hex(ra.edSeed), raMldsaXi: hex(ra.mldsaXi), escrowKemSeed: hex(ra.escrowKemSeed), genesisHash: f.chain.states[0].stateHash, head: { version: head.body.version, stateHash: head.stateHash } };
    const blob = sealRecordV4(plaintext, prf.first, recoveryRecipientKeyId(passkey.credentialId));
    const set = { ...(await recoverySetOf(ra.edSeed, ra.mldsaXi, ra.escrowKemSeed)), escrowDigest: escrowDigest(blob) };
    const umkSeal = sealEscrowUmk({ escrowKemPub: hexToBytes(set.escrowKemPub), accountId, personId, umkEpoch: head.body.umkEpoch, umk: f.umk, srk: f.srk, issuedAt: f.now });
    const change = await buildFactorChange({ prev: head, ks: f.ks, ra, set, now: f.now });
    const next = chainFrom(head, [change], f.now);
    await reopenAndCompare({ deps, passkey, prf, fromAssertion, prfSalt, plaintextFor: plaintext, blob, umkSeal, umkEpoch: head.body.umkEpoch, states: [...f.chain.states, next] });
    const passkeyIdHex = hex(passkey.credentialId);
    okOrThrow(await deps.api.postHops(accountId, [change], [{ personId, passkeyCredentialId: passkeyIdHex, passkeyAttestationObject: passkey.attestationObject, blob, umkSeal }]));
    await deps.store.put(storeKey(accountId), wrapKeySurface({
      stored: { ...saved.credential, ...unwrapKeySurfaceSeeds(saved, f.prfSecond) },
      prfOut: prf.second,
      accountId,
      personId,
      username,
      passkeyCredentialId: passkeyIdHex,
      umk: f.umk,
      srk: f.srk,
      head: pinHead(next),
    }));
    return { version: next.body.version, escrowDigest: set.escrowDigest };
  } finally {
    wipe(ra.edSeed, ra.mldsaXi, ra.escrowKemSeed, ...tmp);
    closeFactors(f);
  }
}
