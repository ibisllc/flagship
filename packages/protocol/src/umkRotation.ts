/**
 * UMK rotation (pq-suites.md §33.2-§33.4 R2, re-review finding 7; Q01 P27).
 *
 * The order keeps at least one authorized recovery path working at every step:
 *
 *  1. **Stage** (an admin phone or the recovery surface, with a fresh receipt): a fresh random UMK (and a fresh SRK when
 *     a holder may have leaked it), the `umk-rotate` hop signed by the initiator credential and both UMK proof keys,
 *     the UMK seals for every admin person with factors (`umkSeal[P, toEpoch]`, §32.1; the records do not change, so no
 *     passphrase is needed) and one `flagship/umk-delivery/v1` per other UMK holder (admin phones and the key surface).
 *     `.com` keeps all of it staged (`POST …/umk-rotation`).
 *  2. **Deliver**: the deliveries are visible to their holders once the hop is committed.
 *  3. **Commit**: `.com` appends the hop and activates the seals in one transaction (compare-and-set).
 *  4. **Per server** (the box's journal, `flagship/umk-migration/v1`): slot staged → verified → backup sealed → backup
 *     verified by a UMK holder → wraps committed → old slot retired → optional re-encryption → done. Without a
 *     compromise the keyslot stays and only the backup is resealed to the new recipient.
 *  5. **Per archive**: each kept backup's `account` wrap is rewrapped by a holder of the old UMK; the box keeps a
 *     box-signed checkpoint per archive. Archive exposure is tracked apart from the disk (§33.4).
 *  6. **Re-deliver** the sub-roots and the wallet key (grant deliveries, `enrolmentV3.ts`).
 *  7. **Destroy** the old UMK once every server is done and every archive has its checkpoint.
 *
 * Derive and compare (finding 7): every holder checks `umkPublicKeys(candidate)` against the authenticated state
 * before it uses or declares a candidate UMK (`candidateMatches`).
 */
import { sha256 } from "@noble/hashes/sha256";
import { hkdf } from "@noble/hashes/hkdf";
import { randomBytes } from "@noble/hashes/utils";
import {
  credentialIn,
  isEffectEntry,
  signAuthStateBody,
  sortHopSigs,
  verifyHop,
  type AuthHop,
  type AuthState,
  type AuthStateBody,
} from "./authState.js";
import { signCredential, verifyCredentialSignature, type CredentialRecord, type CredentialSecrets, type CredentialSig } from "./credential.js";
import { hybridOpen, hybridSeal, hybridSealWithRandomness } from "./pqHybrid.js";
import { sealEscrowUmk, umkPublicKeys } from "./recoveryRecordV4.js";
import { PURPOSE_DISK_REKEY_SEAL, sealToBox } from "./boxKem.js";
import { diskRekeyKeyPlain } from "./serverRekey.js";
import type { Bytes } from "./types.js";
import { canonicalJson, canonicalJsonBytes, hexToBytes, isLowerHex } from "./webEnvelope.js";

export const TAG_UMK_DELIVERY = "flagship/umk-delivery/v1";
export const TAG_UMK_MIGRATION = "flagship/umk-migration/v1";
export const TAG_ARCHIVE_REWRAP = "flagship/archive-rewrap/v1";

export type UmkRotationCode =
  | "bad-encoding"
  | "unsupported-version"
  | "auth-state-unknown"
  | "umk-mismatch"
  | "delivery-mismatch"
  | "decrypt-failed"
  | "not-a-holder"
  | "migration-step"
  | string;

export class UmkRotationError extends Error {
  constructor(readonly code: UmkRotationCode) {
    super(`umk-rotation: ${code}`);
    this.name = "UmkRotationError";
  }
}

const enc = new TextEncoder();
const hex = (b: Bytes): string => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
const isObj = (x: unknown): x is Record<string, unknown> => typeof x === "object" && x !== null && !Array.isArray(x);
const u64be = (n: number): Bytes => {
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, BigInt(n));
  return b;
};
function exactKeys(o: Record<string, unknown>, required: string[], optional: string[] = []): void {
  for (const k of required) if (!(k in o)) throw new UmkRotationError("bad-encoding");
  for (const k of Object.keys(o)) if (!required.includes(k) && !optional.includes(k)) throw new UmkRotationError("bad-encoding");
}
const umkDerive = (umk: Bytes, info: string): Bytes => hkdf(sha256, umk, new Uint8Array(32), enc.encode(info), 32);

/** The `umk-proof` signer of a UMK: edSeed ‖ mldsaXi, for `signAuthStateBody` (§26.3). The caller wipes it. */
export function umkProofSecret(umk: Bytes): Bytes {
  if (umk.length !== 32) throw new UmkRotationError("bad-encoding");
  const out = new Uint8Array(64);
  out.set(umkDerive(umk, "flagship/umk-proof/ed25519/v1"), 0);
  out.set(umkDerive(umk, "flagship/umk-proof/mldsa65/v1"), 32);
  return out;
}

/**
 * Derive and compare (finding 7): the UMK proof key and the account backup recipient `umk` derives are exactly what
 * `body` names. Every holder runs it before it uses a candidate UMK (setup, restore, a delivery, the end of a rotation).
 */
export function candidateMatches(umk: Bytes, body: Pick<AuthStateBody, "umkProofKey" | "accountBackupRecipient">): boolean {
  try {
    const u = umkPublicKeys(umk);
    const k = body.umkProofKey;
    const r = body.accountBackupRecipient;
    return k.id === u.umkProofKey.id && k.edPub === u.umkProofKey.edPub && k.mldsaPub === u.umkProofKey.mldsaPub &&
      r.keyId === u.accountBackupRecipient.keyId && r.xwingPub === u.accountBackupRecipient.xwingPub;
  } catch {
    return false;
  }
}

/**
 * The UMK holders a rotation delivers to (§33.2 step 2, §34.5): every other credential with `admin` on a phone or the
 * key surface in `body`, sorted. Browsers, watches, members and shares never held the UMK.
 */
export function umkHolders(body: Pick<AuthStateBody, "credentials" | "issuedAt">, exceptCredId?: string): string[] {
  return body.credentials
    .filter((c) => c.id !== exceptCredId && c.permissions.includes("admin") && (c.kind === "phone" || c.kind === "key-surface"))
    .filter((c) => c.expiresAt === undefined || c.expiresAt >= body.issuedAt)
    .map((c) => c.id)
    .sort();
}

// ── step 2: the delivery to every other UMK holder ─────────────────────────

export interface UmkDelivery {
  v: 1;
  t: "umk-delivery";
  accountId: string;
  credId: string;
  migrationId: string;
  fromEpoch: number;
  toEpoch: number;
  initiator: string;
  seal: string;
  sig: CredentialSig;
}

/** The delivered plaintext: both UMKs (so any holder can resume), and both SRKs when the rotation replaced the SRK. */
export interface UmkDeliveryPlain {
  migrationId: string;
  newUmk: Bytes;
  oldUmk: Bytes;
  newSrk: Bytes;
  oldSrk?: Bytes;
}

function deliveryContext(accountId: string, credId: string, toEpoch: number, migrationId: string): Bytes[] {
  return [hexToBytes(accountId), hexToBytes(credId), u64be(toEpoch), hexToBytes(migrationId)];
}

/** `flagship/umk-delivery/v1|<accountId>|<credId>|<fromEpoch>|<toEpoch>|<migrationId>|SHA-256(seal)` (the initiator signs it). */
export function umkDeliveryStatement(d: Pick<UmkDelivery, "accountId" | "credId" | "fromEpoch" | "toEpoch" | "migrationId" | "seal">): string {
  return [TAG_UMK_DELIVERY, d.accountId, d.credId, String(d.fromEpoch), String(d.toEpoch), d.migrationId, hex(sha256(hexToBytes(d.seal)))].join("|");
}

/**
 * The initiator seals the new UMK, the old UMK and the SRKs to one holder's `kemBackupPub` (purpose
 * `flagship/umk-delivery/v1`, sender id = the initiator credId, context [accountId, credId, u64be(toEpoch), migrationId]),
 * and signs the statement with its credential.
 */
export function umkDelivery(p: {
  accountId: string;
  credId: string;
  record: CredentialRecord;
  fromEpoch: number;
  toEpoch: number;
  plain: UmkDeliveryPlain;
  initiator: { credId: string; secrets: Pick<CredentialSecrets, "edSeed" | "mldsaSeed"> };
  issuedAt: number;
  eseed?: Bytes;
  deterministic?: boolean;
}): UmkDelivery {
  if (!p.record.kemBackupPub || !isLowerHex(p.plain.migrationId, 16)) throw new UmkRotationError("bad-encoding");
  if (p.toEpoch !== p.fromEpoch + 1) throw new UmkRotationError("bad-encoding");
  const pt = enc.encode(canonicalJson({
    migrationId: p.plain.migrationId,
    newUmk: hex(p.plain.newUmk),
    oldUmk: hex(p.plain.oldUmk),
    newSrk: hex(p.plain.newSrk),
    ...(p.plain.oldSrk ? { oldSrk: hex(p.plain.oldSrk) } : {}),
  }));
  const opts = { purpose: TAG_UMK_DELIVERY, senderKeyId: hexToBytes(p.initiator.credId), issuedAt: p.issuedAt };
  const ctx = deliveryContext(p.accountId, p.credId, p.toEpoch, p.plain.migrationId);
  const recipient = hexToBytes(p.record.kemBackupPub);
  let seal: string;
  try {
    seal = hex(p.eseed ? hybridSealWithRandomness(recipient, opts, ctx, pt, p.eseed) : hybridSeal(recipient, opts, ctx, pt));
  } finally {
    pt.fill(0);
  }
  const body = { v: 1 as const, t: "umk-delivery" as const, accountId: p.accountId, credId: p.credId, migrationId: p.plain.migrationId, fromEpoch: p.fromEpoch, toEpoch: p.toEpoch, initiator: p.initiator.credId, seal };
  const sig = signCredential(p.initiator.secrets, TAG_UMK_DELIVERY, enc.encode(umkDeliveryStatement(body)), { deterministic: p.deterministic === true });
  return { ...body, sig };
}

/** Shape check (what `.com` stores): the parsed delivery, or a refusal. */
export function parseUmkDelivery(x: unknown): UmkDelivery {
  if (!isObj(x)) throw new UmkRotationError("bad-encoding");
  if (x.t !== "umk-delivery" || x.v !== 1) throw new UmkRotationError(typeof x.t === "string" ? "unsupported-version" : "bad-encoding");
  exactKeys(x, ["v", "t", "accountId", "credId", "migrationId", "fromEpoch", "toEpoch", "initiator", "seal", "sig"]);
  if (!isLowerHex(x.accountId, 16) || !isLowerHex(x.credId, 32) || !isLowerHex(x.migrationId, 16) || !isLowerHex(x.initiator, 32) || !isLowerHex(x.seal)) {
    throw new UmkRotationError("bad-encoding");
  }
  if (!Number.isSafeInteger(x.fromEpoch) || !Number.isSafeInteger(x.toEpoch) || (x.fromEpoch as number) < 1 || x.toEpoch !== (x.fromEpoch as number) + 1) {
    throw new UmkRotationError("bad-encoding");
  }
  if (!isObj(x.sig)) throw new UmkRotationError("bad-encoding");
  return x as unknown as UmkDelivery;
}

/**
 * A UMK holder opens its delivery. `states` is its verified chain from genesis (`states[i].body.version === i + 1`),
 * `entries` the chain entries aligned with it, `head` the effective head. Refuses `auth-state-unknown` while the chain
 * has no `umk-rotate` to `toEpoch` (the hop is not committed yet: fetch later), `delivery-mismatch` unless that hop's
 * credential signer is the initiator and held `admin` before it, this credential holds `admin` on a phone or the key
 * surface in the effective head, and the signature verifies; `umk-mismatch` when the UMKs it opens do not derive
 * exactly the proof keys and recipients of the states on either side of the hop (derive and compare).
 */
export function openUmkDelivery(p: {
  delivery: unknown;
  states: readonly AuthState[];
  entries: readonly unknown[];
  head: AuthState;
  credId: string;
  kemBackupSeed: Bytes;
  now: number;
}): UmkDeliveryPlain & { toEpoch: number } {
  const d = parseUmkDelivery(p.delivery);
  if (d.credId !== p.credId || d.accountId !== p.head.body.accountId) throw new UmkRotationError("delivery-mismatch");
  if (p.states.length !== p.entries.length) throw new UmkRotationError("bad-encoding");
  const i = p.states.findIndex((s) => s.body.transition === "umk-rotate" && s.body.umkEpoch === d.toEpoch);
  if (i < 1) throw new UmkRotationError("auth-state-unknown");
  const hop = p.entries[i];
  if (isEffectEntry(hop) || !isObj(hop) || !Array.isArray(hop.sigs)) throw new UmkRotationError("delivery-mismatch");
  const signer = (hop.sigs as { role?: string; cred?: string }[]).find((s) => s.role === "credential")?.cred;
  const before = p.states[i - 1]!;
  const after = p.states[i]!;
  const se = signer === d.initiator ? before.body.credentials.find((c) => c.id === signer) : undefined;
  const rec = se ? before.records.get(se.recordHash) : undefined;
  if (!se || !rec || !se.permissions.includes("admin")) throw new UmkRotationError("delivery-mismatch");
  const me = credentialIn(p.head.body, p.credId, p.now);
  if (!me || !me.permissions.includes("admin") || (me.kind !== "phone" && me.kind !== "key-surface")) throw new UmkRotationError("not-a-holder");
  if (verifyCredentialSignature({ edPub: rec.edPub, mldsaPub: rec.mldsaPub }, TAG_UMK_DELIVERY, enc.encode(umkDeliveryStatement(d)), d.sig) !== "ok" || d.sig.cred !== signer) {
    throw new UmkRotationError("delivery-mismatch");
  }
  let plain: Bytes;
  try {
    const r = hybridOpen(p.kemBackupSeed, TAG_UMK_DELIVERY, deliveryContext(d.accountId, d.credId, d.toEpoch, d.migrationId), hexToBytes(d.seal));
    if (hex(r.header.senderKeyId) !== d.initiator) throw new UmkRotationError("delivery-mismatch");
    plain = r.plaintext;
  } catch (e) {
    if (e instanceof UmkRotationError) throw e;
    throw new UmkRotationError("decrypt-failed");
  }
  let o: Record<string, unknown>;
  try {
    o = JSON.parse(new TextDecoder().decode(plain)) as Record<string, unknown>;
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
  const out: UmkDeliveryPlain & { toEpoch: number } = {
    migrationId: d.migrationId,
    toEpoch: d.toEpoch,
    newUmk: hexToBytes(o.newUmk as string),
    oldUmk: hexToBytes(o.oldUmk as string),
    newSrk: hexToBytes(o.newSrk as string),
    ...(o.oldSrk ? { oldSrk: hexToBytes(o.oldSrk as string) } : {}),
  };
  if (!candidateMatches(out.newUmk, after.body) || !candidateMatches(out.oldUmk, before.body)) {
    for (const v of [out.newUmk, out.oldUmk, out.newSrk, out.oldSrk]) v?.fill(0);
    throw new UmkRotationError("umk-mismatch");
  }
  return out;
}

// ── step 1: staging ────────────────────────────────────────────────────────

export interface StagedUmkRotation {
  migrationId: string;
  fromEpoch: number;
  toEpoch: number;
  compromise: boolean;
  newUmk: Bytes;
  newSrk: Bytes;
  /** The signed `umk-rotate` hop, verified on top of the head before it is returned. */
  hop: AuthHop;
  state: AuthState;
  /** One UMK seal per admin person with factors (§32.1), for `toEpoch`. */
  umkSeals: { personId: string; umkSeal: string }[];
  /** One delivery per other UMK holder. */
  deliveries: UmkDelivery[];
}

/**
 * The initiator (an admin phone or the recovery surface): `head` its effective head (held with a fresh receipt: the
 * caller's check), `oldUmk`/`oldSrk` what it holds (checked against the head: `umk-mismatch`), `records` the holders'
 * credential records by credId (each needs `kemBackupPub`). `rotateSrk` replaces the SRK too (a holder may have kept it:
 * any compromise, or removing a software-custody UMK holder). `credentials` optionally replaces the list in the same hop
 * (a compromised credential removed together with the rotation). `newUmk`, `newSrk`, `migrationId` and `eseeds` are for
 * vectors only.
 */
export function stageUmkRotation(p: {
  head: AuthState;
  initiator: { credId: string; secrets: Pick<CredentialSecrets, "edSeed" | "mldsaSeed"> };
  oldUmk: Bytes;
  oldSrk: Bytes;
  rotateSrk: boolean;
  compromise: boolean;
  records: ReadonlyMap<string, CredentialRecord>;
  issuedAt: number;
  credentials?: AuthStateBody["credentials"];
  newUmk?: Bytes;
  newSrk?: Bytes;
  migrationId?: string;
  eseeds?: { seals?: Record<string, Bytes>; deliveries?: Record<string, Bytes> };
  deterministic?: boolean;
}): StagedUmkRotation {
  const prev = p.head.body;
  if (!candidateMatches(p.oldUmk, prev)) throw new UmkRotationError("umk-mismatch");
  const newUmk = p.newUmk ?? randomBytes(32);
  const newSrk = p.rotateSrk ? (p.newSrk ?? randomBytes(32)) : p.oldSrk.slice();
  const migrationId = p.migrationId ?? hex(randomBytes(16));
  if (newUmk.length !== 32 || newSrk.length !== 32 || !isLowerHex(migrationId, 16)) throw new UmkRotationError("bad-encoding");
  const u = umkPublicKeys(newUmk);
  const body: AuthStateBody = {
    ...structuredClone(prev),
    version: prev.version + 1,
    prevHash: p.head.stateHash,
    transition: "umk-rotate",
    issuedAt: Math.max(p.issuedAt, prev.issuedAt + 1),
    umkEpoch: prev.umkEpoch + 1,
    umkProofKey: u.umkProofKey,
    accountBackupRecipient: u.accountBackupRecipient,
    ...(p.credentials ? { credentials: structuredClone(p.credentials) } : {}),
  };
  const oldProof = umkProofSecret(p.oldUmk);
  const newProof = umkProofSecret(newUmk);
  let hop: AuthHop;
  try {
    const credSig = signCredential(p.initiator.secrets, "flagship/auth-state/v1", canonicalJsonBytes(body), { deterministic: p.deterministic === true });
    if (credSig.cred !== p.initiator.credId) throw new UmkRotationError("not-a-holder");
    hop = {
      body,
      sigs: sortHopSigs([
        { role: "credential", cred: credSig.cred, ed: credSig.ed, mldsa: credSig.mldsa },
        signAuthStateBody(body, "umk-proof", oldProof, { deterministic: p.deterministic === true }),
        signAuthStateBody(body, "umk-proof-new", newProof, { deterministic: p.deterministic === true }),
      ]),
      records: [],
    };
  } finally {
    oldProof.fill(0);
    newProof.fill(0);
  }
  const v = verifyHop(p.head, hop, p.head.records, body.issuedAt);
  if (!v.ok) throw new UmkRotationError(v.code);
  const umkSeals = body.people
    .filter((x) => x.level === "admin" && x.recovery)
    .map((x) => ({
      personId: x.id,
      umkSeal: sealEscrowUmk({
        escrowKemPub: hexToBytes(x.recovery!.escrowKemPub),
        accountId: body.accountId,
        personId: x.id,
        umkEpoch: body.umkEpoch,
        umk: newUmk,
        srk: newSrk,
        issuedAt: body.issuedAt,
        ...(p.eseeds?.seals?.[x.id] ? { eseed: p.eseeds.seals[x.id] } : {}),
      }),
    }));
  const deliveries = umkHolders(body, p.initiator.credId).map((credId) => {
    const record = p.records.get(credId);
    if (!record) throw new UmkRotationError("not-a-holder");
    return umkDelivery({
      accountId: body.accountId,
      credId,
      record,
      fromEpoch: prev.umkEpoch,
      toEpoch: body.umkEpoch,
      plain: { migrationId, newUmk, oldUmk: p.oldUmk, newSrk, ...(p.rotateSrk ? { oldSrk: p.oldSrk } : {}) },
      initiator: p.initiator,
      issuedAt: body.issuedAt,
      ...(p.eseeds?.deliveries?.[credId] ? { eseed: p.eseeds.deliveries[credId] } : {}),
      deterministic: p.deterministic === true,
    });
  });
  return { migrationId, fromEpoch: prev.umkEpoch, toEpoch: body.umkEpoch, compromise: p.compromise, newUmk, newSrk, hop, state: v.state, umkSeals, deliveries };
}

// ── step 4: the per-server migration record ────────────────────────────────

export const MIGRATION_STEPS = [
  "staged",
  "delivered",
  "state-advanced",
  "slot-staged",
  "slot-verified",
  "backup-sealed",
  "backup-verified",
  "wraps-committed",
  "old-slot-retired",
  "reencrypt-running",
  "done",
] as const;
export type MigrationStep = (typeof MIGRATION_STEPS)[number];
export type ReencryptChoice = "requested" | "declined" | "not-needed";

export interface UmkMigrationRecord {
  v: 1;
  accountId: string;
  migrationId: string;
  serverId: string;
  fromEpoch: number;
  toEpoch: number;
  compromise: boolean;
  step: MigrationStep;
  keyslotGen: number;
  archives: Record<string, "pending" | "rewrapped">;
  reencrypt: ReencryptChoice;
  updatedAt: number;
}

export function parseMigrationRecord(x: unknown): UmkMigrationRecord {
  if (!isObj(x)) throw new UmkRotationError("bad-encoding");
  if (x.v !== 1) throw new UmkRotationError("unsupported-version");
  exactKeys(x, ["v", "accountId", "migrationId", "serverId", "fromEpoch", "toEpoch", "compromise", "step", "keyslotGen", "archives", "reencrypt", "updatedAt"]);
  if (!isLowerHex(x.accountId, 16) || !isLowerHex(x.migrationId, 16) || !isLowerHex(x.serverId, 32)) throw new UmkRotationError("bad-encoding");
  if (!Number.isSafeInteger(x.fromEpoch) || x.toEpoch !== (x.fromEpoch as number) + 1 || typeof x.compromise !== "boolean") throw new UmkRotationError("bad-encoding");
  if (!(MIGRATION_STEPS as readonly unknown[]).includes(x.step) || !Number.isSafeInteger(x.keyslotGen) || (x.keyslotGen as number) < 1) throw new UmkRotationError("bad-encoding");
  if (!["requested", "declined", "not-needed"].includes(x.reencrypt as string) || !Number.isSafeInteger(x.updatedAt) || !isObj(x.archives)) throw new UmkRotationError("bad-encoding");
  for (const [k, v] of Object.entries(x.archives)) if (!isLowerHex(k, 16) || (v !== "pending" && v !== "rewrapped")) throw new UmkRotationError("bad-encoding");
  if (!x.compromise && x.reencrypt !== "not-needed") throw new UmkRotationError("bad-encoding");
  return x as unknown as UmkMigrationRecord;
}

/** The box steps in order for a record (§33.2 step 4); a rotation that is not a compromise response skips the slot steps. */
export function migrationPath(r: Pick<UmkMigrationRecord, "compromise" | "reencrypt">): MigrationStep[] {
  const slot: MigrationStep[] = r.compromise ? ["slot-staged", "slot-verified"] : [];
  const retire: MigrationStep[] = r.compromise ? ["old-slot-retired"] : [];
  const re: MigrationStep[] = r.compromise && r.reencrypt === "requested" ? ["reencrypt-running"] : [];
  return ["state-advanced", ...slot, "backup-sealed", "backup-verified", "wraps-committed", ...retire, ...re, "done"];
}

/**
 * The step after `r.step` on its path, or `done`. `advance` refuses `migration-step` for any other target: a journal only
 * moves one step forward (a crashed step reruns from its own postcondition, never skips).
 */
export function nextMigrationStep(r: Pick<UmkMigrationRecord, "compromise" | "reencrypt" | "step">): MigrationStep {
  const path = migrationPath(r);
  const i = path.indexOf(r.step);
  if (i < 0) return path[0]!;
  return path[Math.min(i + 1, path.length - 1)]!;
}

export function advanceMigration(r: UmkMigrationRecord, to: MigrationStep, at: number, keyslotGen?: number): UmkMigrationRecord {
  if (to !== nextMigrationStep(r) || r.step === "done") throw new UmkRotationError("migration-step");
  return { ...r, step: to, updatedAt: at, ...(keyslotGen !== undefined ? { keyslotGen } : {}) };
}

/**
 * The owner's re-encryption choice on a compromise record (O-3: offered, optional). Before the re-encryption starts
 * either choice holds; once declined and `done`, a later "start" re-enters at `old-slot-retired`, so the next step is
 * the re-encryption. A running re-encryption is never declined.
 */
export function setReencrypt(r: UmkMigrationRecord, choice: "requested" | "declined", at: number): UmkMigrationRecord {
  if (!r.compromise || r.step === "reencrypt-running") throw new UmkRotationError("migration-step");
  if (r.step === "done") {
    if (choice !== "requested" || r.reencrypt !== "declined") throw new UmkRotationError("migration-step");
    return { ...r, reencrypt: "requested", step: "old-slot-retired", updatedAt: at };
  }
  return { ...r, reencrypt: choice, updatedAt: at };
}

/**
 * The disk's exposure for one server (§33.4, clarification 2, O-3): `exposed` from a compromise rotation until the old
 * keyslot is retired and a full re-encryption finished; after a declined re-encryption it stays `exposed` with
 * `reencrypt: "declined"` (the calm O-3 line); `rekeying` while a non-compromise rotation runs; else `clear`.
 */
export function diskExposure(r: Pick<UmkMigrationRecord, "compromise" | "step" | "reencrypt"> | null): "exposed" | "rekeying" | "clear" {
  if (!r) return "clear";
  if (r.compromise) return r.step === "done" && r.reencrypt === "requested" ? "clear" : "exposed";
  return r.step === "done" ? "clear" : "rekeying";
}

/** Old material may be destroyed (§33.2 step 7): every server's record `done` (or past its retired slot) and every archive rewrapped. */
export function oldMaterialDestroyable(records: readonly Pick<UmkMigrationRecord, "step" | "archives">[]): boolean {
  return records.every((r) => (r.step === "done" || r.step === "old-slot-retired" || r.step === "reencrypt-running") && Object.values(r.archives).every((a) => a === "rewrapped"));
}

// ── step 5: per-archive checkpoints ────────────────────────────────────────

/**
 * The box's checkpoint after an archive's `account` wrap was rewrapped to the new recipient:
 * `flagship/archive-rewrap/v1|<accountId>|<serverId>|<migrationId>|<archiveId>|<newRecipientKeyId>|<wrapDigest>`,
 * signed by the STK (hybrid). `contentKeyExposed` is not in the statement: a compromise rotation marks every archive
 * made before it (§33.4), whatever its wrap.
 */
export function archiveRewrapStatement(c: { accountId: string; serverId: string; migrationId: string; archiveId: string; newRecipientKeyId: string; wrapDigest: string }): string {
  for (const [v, n] of [[c.accountId, 16], [c.serverId, 32], [c.migrationId, 16], [c.archiveId, 16], [c.newRecipientKeyId, 32], [c.wrapDigest, 32]] as const) {
    if (!isLowerHex(v, n)) throw new UmkRotationError("bad-encoding");
  }
  return [TAG_ARCHIVE_REWRAP, c.accountId, c.serverId, c.migrationId, c.archiveId, c.newRecipientKeyId, c.wrapDigest].join("|");
}

/** §33.4: an archive made before a compromise rotation committed has a content key a copy of the old UMK could open. */
export function archiveContentKeyExposed(archiveMadeAt: number, compromiseCommittedAt: readonly number[]): boolean {
  return compromiseCommittedAt.some((t) => archiveMadeAt < t);
}

// ── the current disk passphrase for a server's part (§33.2 step 4) ─────────

/**
 * A UMK holder opens `.com`'s copy of a server's disk backup with the old UMK and seals the passphrase to the box's
 * receive key (purpose `flagship/disk-rekey-seal/v1`, plaintext `flagship/disk-rekey-key/v1|<serverDomain>|<toEpoch>|<P>`,
 * the one shape keyd opens), riding beside `server.umk-migrate`, whose `keyDigest` is `SHA-256(sealed)`.
 */
export function sealMigrationKey(p: { serverDomain: string; toEpoch: number; diskKey: Bytes; boxKemPub: Bytes; issuedAt: number }): { sealed: string; keyDigest: string } {
  const sealed = sealToBox({ boxKemPub: p.boxKemPub, purpose: PURPOSE_DISK_REKEY_SEAL, serverDomain: p.serverDomain.toLowerCase(), plaintext: diskRekeyKeyPlain(p.serverDomain, p.toEpoch, p.diskKey), issuedAt: p.issuedAt });
  return { sealed: hex(sealed), keyDigest: hex(sha256(sealed)) };
}
