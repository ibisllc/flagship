// UMK rotation on the recovery surface (pq-suites.md §33.2-§33.4 R2, re-review finding 7; Q01 P27). Port of
// packages/protocol/src/umkRotation.ts; packages/protocol/test-vectors/umk-migration pins both
// (apps/web/tests/webappUmkMigrationVectors.test.ts).
//
//   stageUmkRotation    the initiator's staging: the umk-rotate hop, the UMK seals per admin person, the deliveries
//   openUmkDelivery     a UMK holder (this key surface) opens its delivery, with derive and compare
//   migrationPath / nextMigrationStep / diskExposure / advanceMigration / oldMaterialDestroyable   the box journal's rules
//   archiveRewrapStatement   the box's per-archive checkpoint statement

import { sha256 } from "./vendor/noble-post-quantum/pq-seal.js";
import { signCredential, verifyCredentialSignature } from "./lib/credential.js";
import { credentialIn, verifyHop } from "./lib/authState.js";
import { canonicalJson, hex, hexToBytes, hybridOpen, hybridSeal, hybridSealWithRandomness, isLowerHex } from "./lib/voiciCore.js";
import { sealEscrowUmk, umkDerive, umkPublicKeys } from "./rsSurface.js";

export const TAG_UMK_DELIVERY = "flagship/umk-delivery/v1";
export const TAG_ARCHIVE_REWRAP = "flagship/archive-rewrap/v1";
const TAG_AUTH_STATE = "flagship/auth-state/v1";

export class UmkRotationError extends Error {
  constructor(code) {
    super(`umk-rotation: ${code}`);
    this.name = "UmkRotationError";
    this.code = code;
  }
}

const te = new TextEncoder();
const isObj = (x) => typeof x === "object" && x !== null && !Array.isArray(x);
const u64be = (n) => {
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, BigInt(n));
  return b;
};
function exactKeys(o, required, optional = []) {
  for (const k of required) if (!(k in o)) throw new UmkRotationError("bad-encoding");
  for (const k of Object.keys(o)) if (!required.includes(k) && !optional.includes(k)) throw new UmkRotationError("bad-encoding");
}

/** Derive and compare (finding 7): the proof key and recipient `umk` derives are exactly what `body` names. */
export async function candidateMatches(umk, body) {
  try {
    const u = await umkPublicKeys(umk);
    const k = body.umkProofKey;
    const r = body.accountBackupRecipient;
    return k.id === u.umkProofKey.id && k.edPub === u.umkProofKey.edPub && k.mldsaPub === u.umkProofKey.mldsaPub &&
      r.keyId === u.accountBackupRecipient.keyId && r.xwingPub === u.accountBackupRecipient.xwingPub;
  } catch {
    return false;
  }
}

/** Every other admin phone or key surface of `body`, sorted: the UMK holders a rotation delivers to. */
export function umkHolders(body, exceptCredId) {
  return body.credentials
    .filter((c) => c.id !== exceptCredId && c.permissions.includes("admin") && (c.kind === "phone" || c.kind === "key-surface"))
    .filter((c) => c.expiresAt === undefined || c.expiresAt >= body.issuedAt)
    .map((c) => c.id)
    .sort();
}

const deliveryContext = (accountId, credId, toEpoch, migrationId) => [hexToBytes(accountId), hexToBytes(credId), u64be(toEpoch), hexToBytes(migrationId)];

/** `flagship/umk-delivery/v1|accountId|credId|fromEpoch|toEpoch|migrationId|SHA-256(seal)`. */
export function umkDeliveryStatement(d) {
  return [TAG_UMK_DELIVERY, d.accountId, d.credId, String(d.fromEpoch), String(d.toEpoch), d.migrationId, hex(sha256(hexToBytes(d.seal)))].join("|");
}

function parseUmkDelivery(x) {
  if (!isObj(x)) throw new UmkRotationError("bad-encoding");
  if (x.t !== "umk-delivery" || x.v !== 1) throw new UmkRotationError(typeof x.t === "string" ? "unsupported-version" : "bad-encoding");
  exactKeys(x, ["v", "t", "accountId", "credId", "migrationId", "fromEpoch", "toEpoch", "initiator", "seal", "sig"]);
  if (!isLowerHex(x.accountId, 16) || !isLowerHex(x.credId, 32) || !isLowerHex(x.migrationId, 16) || !isLowerHex(x.initiator, 32) || !isLowerHex(x.seal)) {
    throw new UmkRotationError("bad-encoding");
  }
  if (!Number.isSafeInteger(x.fromEpoch) || x.fromEpoch < 1 || x.toEpoch !== x.fromEpoch + 1 || !isObj(x.sig)) throw new UmkRotationError("bad-encoding");
  return x;
}

/** One holder's delivery (async: the initiator signs with its credential). `eseed`/`deterministic`: vectors only. */
export async function umkDelivery({ accountId, credId, record, fromEpoch, toEpoch, plain, initiator, issuedAt, eseed, deterministic = false }) {
  if (!record.kemBackupPub || !isLowerHex(plain.migrationId, 16) || toEpoch !== fromEpoch + 1) throw new UmkRotationError("bad-encoding");
  const pt = te.encode(canonicalJson({
    migrationId: plain.migrationId,
    newUmk: hex(plain.newUmk),
    oldUmk: hex(plain.oldUmk),
    newSrk: hex(plain.newSrk),
    ...(plain.oldSrk ? { oldSrk: hex(plain.oldSrk) } : {}),
  }));
  const opts = { purpose: TAG_UMK_DELIVERY, senderKeyId: hexToBytes(initiator.credId), issuedAt };
  const ctx = deliveryContext(accountId, credId, toEpoch, plain.migrationId);
  const pk = hexToBytes(record.kemBackupPub);
  let seal;
  try {
    seal = hex(eseed ? hybridSealWithRandomness(pk, opts, ctx, pt, eseed) : hybridSeal(pk, opts, ctx, pt));
  } finally {
    pt.fill(0);
  }
  const body = { v: 1, t: "umk-delivery", accountId, credId, migrationId: plain.migrationId, fromEpoch, toEpoch, initiator: initiator.credId, seal };
  const sig = await signCredential(initiator.secrets, TAG_UMK_DELIVERY, te.encode(umkDeliveryStatement(body)), { deterministic });
  return { ...body, sig };
}

/**
 * A UMK holder opens its delivery (as umkRotation.ts openUmkDelivery): `states[i]` the verified state of `entries[i]`
 * from genesis, `head` the effective head. Resolves `{ migrationId, toEpoch, newUmk, oldUmk, newSrk, oldSrk? }`.
 */
export async function openUmkDelivery({ delivery, states, entries, head, credId, kemBackupSeed, now }) {
  const d = parseUmkDelivery(delivery);
  if (d.credId !== credId || d.accountId !== head.body.accountId) throw new UmkRotationError("delivery-mismatch");
  if (states.length !== entries.length) throw new UmkRotationError("bad-encoding");
  const i = states.findIndex((s) => s.body.transition === "umk-rotate" && s.body.umkEpoch === d.toEpoch);
  if (i < 1) throw new UmkRotationError("auth-state-unknown");
  const hop = entries[i];
  if (!isObj(hop) || "effect" in hop || !Array.isArray(hop.sigs)) throw new UmkRotationError("delivery-mismatch");
  const signer = hop.sigs.find((s) => s.role === "credential")?.cred;
  const before = states[i - 1];
  const after = states[i];
  const se = signer === d.initiator ? before.body.credentials.find((c) => c.id === signer) : undefined;
  const rec = se ? before.records.get(se.recordHash) : undefined;
  if (!se || !rec || !se.permissions.includes("admin")) throw new UmkRotationError("delivery-mismatch");
  const me = credentialIn(head.body, credId, now);
  if (!me || !me.permissions.includes("admin") || (me.kind !== "phone" && me.kind !== "key-surface")) throw new UmkRotationError("not-a-holder");
  if (d.sig.cred !== signer || verifyCredentialSignature({ edPub: rec.edPub, mldsaPub: rec.mldsaPub }, TAG_UMK_DELIVERY, te.encode(umkDeliveryStatement(d)), d.sig) !== "ok") {
    throw new UmkRotationError("delivery-mismatch");
  }
  let plain;
  try {
    const r = hybridOpen(kemBackupSeed, TAG_UMK_DELIVERY, deliveryContext(d.accountId, d.credId, d.toEpoch, d.migrationId), hexToBytes(d.seal));
    if (hex(r.header.senderKeyId) !== d.initiator) throw new UmkRotationError("delivery-mismatch");
    plain = r.plaintext;
  } catch (e) {
    if (e instanceof UmkRotationError) throw e;
    throw new UmkRotationError("decrypt-failed");
  }
  let o;
  try {
    o = JSON.parse(new TextDecoder().decode(plain));
  } catch {
    throw new UmkRotationError("bad-encoding");
  } finally {
    plain.fill(0);
  }
  if (!isObj(o)) throw new UmkRotationError("bad-encoding");
  exactKeys(o, ["migrationId", "newUmk", "oldUmk", "newSrk"], ["oldSrk"]);
  if (o.migrationId !== d.migrationId || !isLowerHex(o.newUmk, 32) || !isLowerHex(o.oldUmk, 32) || !isLowerHex(o.newSrk, 32) || (o.oldSrk !== undefined && !isLowerHex(o.oldSrk, 32))) {
    throw new UmkRotationError("bad-encoding");
  }
  const out = { migrationId: d.migrationId, toEpoch: d.toEpoch, newUmk: hexToBytes(o.newUmk), oldUmk: hexToBytes(o.oldUmk), newSrk: hexToBytes(o.newSrk), ...(o.oldSrk ? { oldSrk: hexToBytes(o.oldSrk) } : {}) };
  if (!(await candidateMatches(out.newUmk, after.body)) || !(await candidateMatches(out.oldUmk, before.body))) {
    for (const v of [out.newUmk, out.oldUmk, out.newSrk, out.oldSrk]) v?.fill(0);
    throw new UmkRotationError("umk-mismatch");
  }
  return out;
}

/** The `umk-proof` signer seeds of a UMK, for `signCredential`-style role signatures. */
function umkProofSecrets(umk) {
  return { edSeed: umkDerive(umk, "flagship/umk-proof/ed25519/v1"), mldsaSeed: umkDerive(umk, "flagship/umk-proof/mldsa65/v1") };
}

async function roleSig(body, role, secrets, cred) {
  const s = await signCredential(secrets, TAG_AUTH_STATE, te.encode(canonicalJson(body)));
  return role === "credential" ? { role, cred, ed: s.ed, mldsa: s.mldsa } : { role, ed: s.ed, mldsa: s.mldsa };
}

const ROLE_ORDER = ["credential", "recovery-authority", "recovery-authority-new", "umk-proof", "umk-proof-new"];

/**
 * The initiator's staging (as umkRotation.ts stageUmkRotation): `head` the effective head held with a fresh receipt,
 * `initiator` { credId, secrets }, the UMK and SRK it holds (checked against the head), `records` (credId → record) of the
 * other holders. Resolves `{ migrationId, fromEpoch, toEpoch, compromise, newUmk, newSrk, hop, state, umkSeals,
 * deliveries }`; the caller wipes `newUmk` and `newSrk` once stored.
 */
export async function stageUmkRotation({ head, initiator, oldUmk, oldSrk, rotateSrk, compromise, records, issuedAt, credentials, newUmk, newSrk, migrationId }) {
  const prev = head.body;
  if (!(await candidateMatches(oldUmk, prev))) throw new UmkRotationError("umk-mismatch");
  const umk = newUmk ?? crypto.getRandomValues(new Uint8Array(32));
  const srk = rotateSrk ? (newSrk ?? crypto.getRandomValues(new Uint8Array(32))) : oldSrk.slice();
  const id = migrationId ?? hex(crypto.getRandomValues(new Uint8Array(16)));
  const u = await umkPublicKeys(umk);
  const body = {
    ...structuredClone(prev),
    version: prev.version + 1,
    prevHash: head.stateHash,
    transition: "umk-rotate",
    issuedAt: Math.max(issuedAt, prev.issuedAt + 1),
    umkEpoch: prev.umkEpoch + 1,
    umkProofKey: u.umkProofKey,
    accountBackupRecipient: u.accountBackupRecipient,
    ...(credentials ? { credentials: structuredClone(credentials) } : {}),
  };
  const oldProof = umkProofSecrets(oldUmk);
  const newProof = umkProofSecrets(umk);
  let sigs;
  try {
    sigs = [
      await roleSig(body, "credential", initiator.secrets, initiator.credId),
      await roleSig(body, "umk-proof", oldProof),
      await roleSig(body, "umk-proof-new", newProof),
    ].sort((a, b) => ROLE_ORDER.indexOf(a.role) - ROLE_ORDER.indexOf(b.role));
  } finally {
    for (const s of [oldProof, newProof]) for (const v of Object.values(s)) v.fill(0);
  }
  const hop = { body, sigs, records: [] };
  const v = verifyHop(head, hop, head.records, body.issuedAt);
  if (!v.ok) throw new UmkRotationError(v.code);
  const umkSeals = body.people
    .filter((p) => p.level === "admin" && p.recovery)
    .map((p) => ({
      personId: p.id,
      umkSeal: sealEscrowUmk({ escrowKemPub: hexToBytes(p.recovery.escrowKemPub), accountId: body.accountId, personId: p.id, umkEpoch: body.umkEpoch, umk, srk, issuedAt: body.issuedAt }),
    }));
  const deliveries = [];
  for (const credId of umkHolders(body, initiator.credId)) {
    const record = records.get(credId);
    if (!record) throw new UmkRotationError("not-a-holder");
    deliveries.push(await umkDelivery({
      accountId: body.accountId, credId, record, fromEpoch: prev.umkEpoch, toEpoch: body.umkEpoch,
      plain: { migrationId: id, newUmk: umk, oldUmk, newSrk: srk, ...(rotateSrk ? { oldSrk } : {}) }, initiator, issuedAt: body.issuedAt,
    }));
  }
  return { migrationId: id, fromEpoch: prev.umkEpoch, toEpoch: body.umkEpoch, compromise, newUmk: umk, newSrk: srk, hop, state: v.state, umkSeals, deliveries };
}

// ── the box journal's rules (§33.3) ─────────────────────────────────────────

export function migrationPath(r) {
  const slot = r.compromise ? ["slot-staged", "slot-verified"] : [];
  const retire = r.compromise ? ["old-slot-retired"] : [];
  const re = r.compromise && r.reencrypt === "requested" ? ["reencrypt-running"] : [];
  return ["state-advanced", ...slot, "backup-sealed", "backup-verified", "wraps-committed", ...retire, ...re, "done"];
}

export function nextMigrationStep(r) {
  const path = migrationPath(r);
  const i = path.indexOf(r.step);
  return i < 0 ? path[0] : path[Math.min(i + 1, path.length - 1)];
}

export function advanceMigration(r, to, at, keyslotGen) {
  if (to !== nextMigrationStep(r) || r.step === "done") throw new UmkRotationError("migration-step");
  return { ...r, step: to, updatedAt: at, ...(keyslotGen !== undefined ? { keyslotGen } : {}) };
}

export function diskExposure(r) {
  if (!r) return "clear";
  if (r.compromise) return r.step === "done" && r.reencrypt === "requested" ? "clear" : "exposed";
  return r.step === "done" ? "clear" : "rekeying";
}

export function oldMaterialDestroyable(records) {
  return records.every((r) => (r.step === "done" || r.step === "old-slot-retired" || r.step === "reencrypt-running") && Object.values(r.archives).every((a) => a === "rewrapped"));
}

export function archiveRewrapStatement(c) {
  for (const [v, n] of [[c.accountId, 16], [c.serverId, 32], [c.migrationId, 16], [c.archiveId, 16], [c.newRecipientKeyId, 32], [c.wrapDigest, 32]]) {
    if (!isLowerHex(v, n)) throw new UmkRotationError("bad-encoding");
  }
  return [TAG_ARCHIVE_REWRAP, c.accountId, c.serverId, c.migrationId, c.archiveId, c.newRecipientKeyId, c.wrapDigest].join("|");
}
