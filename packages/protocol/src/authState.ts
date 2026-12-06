/**
 * `flagship/auth-state/v1`: the account's authorization state (people, credentials, servers), its hops, the
 * per-person `recovery-replace` delta and its effect entry, the effective head, the recovery machine
 * (pending / cancelled / effective), the receipt freshness hook, the stateful holder's rollback/fork rule and the
 * `/boot` unlock projection. Spec: docs/architecture-v2/pq-suites.md §28 (also §26.7.3, §30.3, §32.2-§32.6), R2.
 * Vectors: test-vectors/auth-state/ (scripts/q01-vectors/auth-state.mjs). Clean cutover (§26.1): one version only,
 * every other version is refused with `unsupported-version`.
 *
 * Pure functions only: no clock, no storage, no receipt-key verification. Holders (P04 `.com`, P05 the box) persist
 * what these return; P46 (`headReceipt.ts`) verifies head receipts and recovery decisions and hands the verified
 * fields to `receiptFreshness`, `effectiveHead` and `recoveryStep`.
 */
import { sha256 } from "@noble/hashes/sha256";
import {
  credentialId,
  CREDENTIAL_KINDS,
  CUSTODY_ORDER,
  ADMIN_KINDS,
  CREDENTIAL_ID_LEN,
  parseCredentialRecord,
  recordHash,
  verifyCredentialSignature,
  type CredentialKind,
  type CredentialRecord,
  type Custody,
} from "./credential.js";
import {
  hybridSign,
  hybridVerify,
  parseHybridSealPublicKey,
  parseHybridSigPublicKey,
  pqKeyId,
  SUITE_HYBRID_SEAL_V1,
  SUITE_HYBRID_SIG_ED25519_MLDSA65_V1,
} from "./pqHybrid.js";
import { OPS, commandIsSensitive } from "./commandOps.js";
import { parseJsonStrict } from "./strictJson.js";
import { canonicalJson, canonicalJsonBytes, hexToBytes, isLowerHex } from "./webEnvelope.js";
import type { Bytes } from "./types.js";

export const TAG_AUTH_STATE = "flagship/auth-state/v1";
export const TAG_SERVER_JOIN = "flagship/server-join/v1";
export const TAG_UNLOCK_AUTHORITY = "flagship/unlock-authority/v1";
export const TAG_RECOVERY_PROPOSAL = "flagship/recovery-proposal/v1";
export const TAG_RECOVERY_CANCEL = "flagship/recovery-cancel/v1";
/** §26.2: every freshness rule allows 5 minutes into the future. */
export const AUTH_SKEW_MS = 300_000;
/** §26.7.3: a head receipt counts for 24 hours of the holder's elapsed time. */
export const RECEIPT_MAX_AGE_MS = 86_400_000;
/** §28.1: exactly 72 h; only a gym build accepts another value. */
export const RECOVERY_DELAY_SEC = 259_200;
export const ZERO_HASH = "0".repeat(64);
/** §28.12: a join slot lives no longer than the longest recipe (24 h). */
export const JOIN_SLOT_MAX_MS = 86_400_000;

/** §26.8 caps (`bad-encoding` above them). */
export const AUTH_CAPS = {
  credentials: 128,
  people: 64,
  servers: 64,
  permissions: 64,
  records: 16,
  sigs: 3,
  slots: 16,
  bodyBytes: 256 * 1024,
} as const;

export const TRANSITIONS = ["genesis", "change", "recovery-replace", "umk-rotate", "recovery-retire", "server-join"] as const;
export type AuthTransition = (typeof TRANSITIONS)[number];
export const SIGNER_ROLES = ["credential", "recovery-authority", "recovery-authority-new", "umk-proof", "umk-proof-new", "join-slot", "server"] as const;
export type AuthSignerRole = (typeof SIGNER_ROLES)[number];
export const PERSON_LEVELS = ["admin", "member"] as const;
export type PersonLevel = (typeof PERSON_LEVELS)[number];

/** §28.4: the permission names; `unlock`, `backup-open`, `restore-to` take `:<serverId>` or `:*`, `lease` `:<serverId>`. */
export const PERMISSIONS = [
  "admin",
  "order:lifecycle",
  "order:apps",
  "order:members",
  "order:debug",
  "unlock",
  "lease",
  "backup-open",
  "restore-to",
  "restore-unlock",
  "wallet",
  "use:apps",
  "use:directory",
  "use:household",
  "use:calls",
  "use:vault",
] as const;

const PERM_FIXED = /^(admin|order:(lifecycle|apps|members|debug)|restore-unlock|wallet|use:(apps|directory|household|calls|vault))$/;
const PERM_SCOPED = /^(unlock|backup-open|restore-to):([0-9a-f]{64}|\*)$/;
const PERM_LEASE = /^lease:([0-9a-f]{64})$/;
const DNS_NAME = /^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;
/** `rp3` is `.com`'s own factor grant (§32.2); verifiers only bound its shape. */
const RP3 = /^rp3\.[0-9a-z.]{1,256}$/;

export type AuthStateCode =
  | "unsupported-version"
  | "bad-encoding"
  | "bad-public-key"
  | "signature-missing"
  | "bad-signature"
  | "mixed-credential"
  | "signer-unknown"
  | "permission-denied"
  | "custody-below-policy"
  | "auth-state-rollback"
  | "auth-state-fork"
  | "auth-state-chain"
  | "auth-state-signers"
  | "auth-state-scope"
  | "no-admin-left"
  | "auth-state-stale"
  | "authority-pending"
  | "equivocation"
  | "recovery-pending"
  | "recovery-not-pending"
  | "recovery-effective"
  | "recovery-retired"
  | "recovery-late"
  | "factors-required"
  | "expired"
  | "wrong-server"
  | "not-yet-valid"
  | "unlock-below-floor"
  | "slot-unavailable";

export interface AuthRefusal {
  ok: false;
  code: AuthStateCode;
  /** Present for `unsupported-version`: the value received (§26.1). */
  got?: string;
}

class Refused extends Error {
  constructor(
    readonly code: AuthStateCode,
    readonly got?: string,
  ) {
    super(code);
  }
}
const refuse = (code: AuthStateCode, got?: string): never => {
  throw new Refused(code, got);
};
function asRefusal(e: unknown): AuthRefusal {
  if (e instanceof Refused) return e.got === undefined ? { ok: false, code: e.code } : { ok: false, code: e.code, got: e.got };
  const c = (e as { code?: unknown })?.code;
  if (typeof c === "string") {
    const got = (e as { got?: unknown }).got;
    return typeof got === "string" ? { ok: false, code: c as AuthStateCode, got } : { ok: false, code: c as AuthStateCode };
  }
  throw e;
}

// ── body and hop types ────────────────────────────────────────────────────

export interface AuthSignerKey {
  id: string;
  edPub: string;
  mldsaPub: string;
}
/** §28.1 `people[].recovery`: one admin person's recovery factor set (its authority and escrow KEM key). */
export interface AuthRecoverySet extends AuthSignerKey {
  escrowKemPub: string;
  escrowKemKeyId: string;
  escrowDigest: string;
}
export interface AuthPerson {
  id: string;
  level: PersonLevel;
  label?: string;
  recovery?: AuthRecoverySet;
}
export interface AuthServerEntry {
  serverId: string;
  domain: string;
  stkEd: string;
  stkMldsa: string;
  bootKeyId: string;
  boxKemId: string;
  custody: "tpm" | "software";
  unlockMode: "approve" | "lease";
}
/**
 * §28.12: a reserved slot for one server that does not exist yet. An admin's `change` adds it; the box that holds the
 * recipe's enrolment key fills it once, with its own keys, by a `server-join` hop, which removes it.
 */
export interface AuthJoinSlot {
  domain: string;
  /** The one-time hybrid key derived from the recipe's enrolment secret (serverJoin.ts). */
  enrolKey: AuthSignerKey;
  expiresAt: number;
  unlockMode: "approve" | "lease";
  /** The admin credential that reserved it; the slot is void once it no longer holds `admin`. */
  by: string;
  /** The serverId this reservation replaces: required exactly when the domain already has a server. */
  replaces?: string;
}
export interface AuthCredentialEntry {
  id: string;
  kind: CredentialKind;
  recordHash: string;
  custody: Custody;
  permissions: string[];
  label?: string;
  expiresAt?: number;
  /** Kind `share` only: the servers the share covers (§28.1, §28.4). */
  servers?: string[];
  /** Every kind except `share`: the person the credential belongs to (§28.1 R2). */
  person?: string;
}
export interface AuthStateBody {
  v: 1;
  accountId: string;
  version: number;
  prevHash: string;
  transition: AuthTransition;
  issuedAt: number;
  umkEpoch: number;
  umkProofKey: AuthSignerKey;
  accountBackupRecipient: { keyId: string; xwingPub: string };
  people: AuthPerson[];
  recoveryDelaySec: number;
  servers: AuthServerEntry[];
  credentials: AuthCredentialEntry[];
  /** §28.12, sorted by domain; absent when nothing is reserved. */
  slots?: AuthJoinSlot[];
  policy?: { minCustody: Record<string, Custody> };
}
/** §28.3 R2: a `recovery-replace` hop's body, a delta for one person applied at effect onto the then-effective head. */
export interface RecoveryDelta {
  v: 1;
  accountId: string;
  transition: "recovery-replace";
  issuedAt: number;
  baseVersion: number;
  baseHash: string;
  person: string;
  add: AuthCredentialEntry[];
  remove: string[];
  recovery?: AuthRecoverySet;
}
export interface AuthHopSig {
  role: AuthSignerRole;
  /** Role `credential`: the signer's credId. */
  cred?: string;
  /** Roles `recovery-authority` and `recovery-authority-new`: the person whose authority signs. */
  person?: string;
  ed?: string;
  mldsa?: string;
}
export interface AuthHop {
  body: AuthStateBody;
  sigs: AuthHopSig[];
  records: CredentialRecord[];
  rp3?: string;
}
export interface RecoveryProposalHop {
  body: RecoveryDelta;
  sigs: AuthHopSig[];
  records: CredentialRecord[];
  rp3?: string;
}
/** §28.3 R2: the chain entry a `recovery-replace` becomes once `.com` decides it effective. */
export interface AuthEffectEntry {
  effect: string;
  delta: RecoveryProposalHop;
  decision: unknown;
}
/** Record store keyed by recordHash. */
export type AuthRecordStore = ReadonlyMap<string, CredentialRecord>;
/** An accepted state: its body, hash and every record its credentials name. */
export interface AuthState {
  body: AuthStateBody;
  stateHash: string;
  records: AuthRecordStore;
}
export interface AuthVerifyOptions {
  /** Gym builds only (FLAGSHIP_GYM=1): accept a recoveryDelaySec other than 259200. */
  gym?: boolean;
}

// ── helpers ───────────────────────────────────────────────────────────────

const enc = new TextEncoder();
const hex = (b: Bytes): string => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
const isObj = (x: unknown): x is Record<string, unknown> => !!x && typeof x === "object" && !Array.isArray(x);
const isTime = (x: unknown): x is number => typeof x === "number" && Number.isSafeInteger(x) && x >= 0;
const isPosInt = (x: unknown): x is number => typeof x === "number" && Number.isSafeInteger(x) && x >= 1;
/** Lowercase hex digits of any length: a malformed signature half is `bad-encoding`, a wrong length `bad-signature` (§26.2). */
const isHexDigits = (x: unknown): boolean => typeof x === "string" && /^[0-9a-f]*$/.test(x);

function exactKeys(o: Record<string, unknown>, required: readonly string[], optional: readonly string[] = []): void {
  for (const k of required) if (!(k in o)) refuse("bad-encoding");
  for (const k of Object.keys(o)) if (!required.includes(k) && !optional.includes(k)) refuse("bad-encoding");
}
function strictlySorted(keys: string[]): boolean {
  for (let i = 1; i < keys.length; i++) if (!(keys[i - 1]! < keys[i]!)) return false;
  return true;
}
const same = (a: unknown, b: unknown): boolean => canonicalJson(a ?? null) === canonicalJson(b ?? null);
const lp8 = (tag: string, payload: Bytes): Bytes => {
  const t = enc.encode(tag);
  const m = new Uint8Array(1 + t.length + payload.length);
  m[0] = t.length;
  m.set(t, 1);
  m.set(payload, 1 + t.length);
  return m;
};

/** stateHash = SHA-256(lp8("flagship/auth-state/v1") ‖ canonicalJson(body)) (§28.2). */
export function stateHash(body: AuthStateBody): string {
  return hex(sha256(lp8(TAG_AUTH_STATE, canonicalJsonBytes(body))));
}

/** proposalHash = SHA-256(lp8("flagship/recovery-proposal/v1") ‖ canonicalJson({ body, records, sigs })) (§32.2): the hop without `rp3`. */
export function proposalHash(hop: Pick<RecoveryProposalHop, "body" | "records" | "sigs">): string {
  return hex(sha256(lp8(TAG_RECOVERY_PROPOSAL, canonicalJsonBytes({ body: hop.body, records: hop.records, sigs: hop.sigs }))));
}

/** Parses one permission string (§28.4 grammar). */
export function parsePermission(p: unknown): { name: (typeof PERMISSIONS)[number]; server?: string } | null {
  if (typeof p !== "string") return null;
  if (PERM_FIXED.test(p)) return { name: p as (typeof PERMISSIONS)[number] };
  let m = PERM_SCOPED.exec(p);
  if (m) return { name: m[1] as (typeof PERMISSIONS)[number], server: m[2]! };
  m = PERM_LEASE.exec(p);
  if (m) return { name: "lease", server: m[1]! };
  return null;
}

/**
 * §28.4 "Sensitive" (R2). An op name (`server.update`, …) takes its truth from the §29.5 table (`commandOps.ts`, the
 * one source): column F, with its payload-conditional rows (chat and GPU approvals, so pass `{ op, payload }`), and
 * the `com` ops judged as sensitive on `.com`'s head (`members.invite` above Member, `com.account-rename`, …). A
 * permission string is sensitive when it is `admin`, `order:lifecycle`, `order:debug` or any `restore-to`.
 */
export function isSensitive(x: string | { op: string; payload?: Record<string, unknown> }): boolean {
  if (typeof x !== "string") {
    if (!Object.prototype.hasOwnProperty.call(OPS, x.op)) refuse("unsupported-version", x.op);
    return commandIsSensitive(x.op, x.payload ?? {});
  }
  if (Object.prototype.hasOwnProperty.call(OPS, x)) return commandIsSensitive(x, {});
  const p = parsePermission(x);
  if (!p) refuse("bad-encoding");
  return p!.name === "admin" || p!.name === "order:lifecycle" || p!.name === "order:debug" || p!.name === "restore-to";
}

const activeAt = (c: AuthCredentialEntry, now: number): boolean => c.expiresAt === undefined || now <= c.expiresAt;
/**
 * The entry for `credId` in `body` if it is unexpired at `at` (§28.1 R2): pass the hop's `issuedAt` for historical
 * validation, `trustedNow` for anything done now.
 */
export function credentialIn(body: AuthStateBody, credId: string, at: number): AuthCredentialEntry | undefined {
  const c = body.credentials.find((e) => e.id === credId);
  return c && activeAt(c, at) ? c : undefined;
}
/** The person entry `personId` in `body`, if any. */
export function personIn(body: Pick<AuthStateBody, "people">, personId: string): AuthPerson | undefined {
  return body.people.find((p) => p.id === personId);
}
/** Every admin person's recovery authority, sorted by person (the projection's `recoveryAuthorities`, §30.3). */
export function recoveryAuthorities(body: Pick<AuthStateBody, "people">): { person: string; id: string; edPub: string; mldsaPub: string }[] {
  return body.people
    .filter((p) => p.level === "admin" && p.recovery)
    .map((p) => ({ person: p.id, id: p.recovery!.id, edPub: p.recovery!.edPub, mldsaPub: p.recovery!.mldsaPub }));
}

// ── parsing (§28.1, §28.2) ────────────────────────────────────────────────

function parseSignerKey(x: unknown, extra: readonly string[] = []): Record<string, unknown> {
  if (!isObj(x)) refuse("bad-encoding");
  const o = x as Record<string, unknown>;
  exactKeys(o, ["id", "edPub", "mldsaPub", ...extra]);
  if (!isLowerHex(o.id, CREDENTIAL_ID_LEN) || !isLowerHex(o.edPub, 32) || !isLowerHex(o.mldsaPub, 1952)) refuse("bad-encoding");
  if (credentialId(hexToBytes(o.edPub as string), hexToBytes(o.mldsaPub as string)) !== o.id) refuse("bad-encoding");
  return o;
}

function parseRecoverySet(x: unknown): AuthRecoverySet {
  const o = parseSignerKey(x, ["escrowKemPub", "escrowKemKeyId", "escrowDigest"]);
  if (!isLowerHex(o.escrowKemPub, 1216) || !isLowerHex(o.escrowKemKeyId, 32) || !isLowerHex(o.escrowDigest, 32)) refuse("bad-encoding");
  if (hex(pqKeyId(SUITE_HYBRID_SEAL_V1, hexToBytes(o.escrowKemPub as string))) !== o.escrowKemKeyId) refuse("bad-encoding");
  return o as unknown as AuthRecoverySet;
}

function parsePeople(x: unknown): AuthPerson[] {
  if (!Array.isArray(x) || x.length > AUTH_CAPS.people) refuse("bad-encoding");
  const people = x as unknown[];
  for (const p of people) {
    if (!isObj(p)) refuse("bad-encoding");
    const e = p as Record<string, unknown>;
    exactKeys(e, ["id", "level"], ["label", "recovery"]);
    if (!isLowerHex(e.id, 16) || !PERSON_LEVELS.includes(e.level as PersonLevel)) refuse("bad-encoding");
    if (e.label !== undefined && !(isLowerHex(e.label) && (e.label as string).length >= 56)) refuse("bad-encoding");
    if (e.recovery !== undefined) parseRecoverySet(e.recovery);
  }
  if (!strictlySorted(people.map((p) => (p as AuthPerson).id))) refuse("bad-encoding");
  return people as AuthPerson[];
}

function parseCredentialEntries(x: unknown, cap: number): AuthCredentialEntry[] {
  if (!Array.isArray(x) || x.length > cap) refuse("bad-encoding");
  const creds = x as unknown[];
  for (const c of creds) {
    if (!isObj(c)) refuse("bad-encoding");
    const e = c as Record<string, unknown>;
    if (!CREDENTIAL_KINDS.includes(e.kind as CredentialKind)) refuse("unsupported-version", String(e.kind));
    const share = e.kind === "share";
    exactKeys(e, ["id", "kind", "recordHash", "custody", "permissions", ...(share ? ["servers"] : ["person"])], ["label", "expiresAt"]);
    if (share) {
      const sv = e.servers;
      if (!Array.isArray(sv) || sv.length === 0 || !sv.every((s) => isLowerHex(s, 32)) || !strictlySorted(sv as string[])) refuse("bad-encoding");
    } else if (!isLowerHex(e.person, 16)) refuse("bad-encoding");
    if (!isLowerHex(e.id, CREDENTIAL_ID_LEN) || !isLowerHex(e.recordHash, 32) || !CUSTODY_ORDER.includes(e.custody as Custody)) refuse("bad-encoding");
    if (!Array.isArray(e.permissions) || e.permissions.length === 0 || e.permissions.length > AUTH_CAPS.permissions) refuse("bad-encoding");
    const perms = e.permissions as unknown[];
    for (const p of perms) if (!parsePermission(p)) refuse("bad-encoding");
    if (!strictlySorted(perms as string[])) refuse("bad-encoding");
    if (e.label !== undefined && !(isLowerHex(e.label) && (e.label as string).length >= 56)) refuse("bad-encoding");
    if (e.expiresAt !== undefined && !isTime(e.expiresAt)) refuse("bad-encoding");
  }
  if (!strictlySorted(creds.map((c) => (c as AuthCredentialEntry).id))) refuse("bad-encoding");
  return creds as AuthCredentialEntry[];
}

function parseSlots(x: unknown): void {
  if (!Array.isArray(x) || x.length === 0 || x.length > AUTH_CAPS.slots) refuse("bad-encoding");
  const slots = x as unknown[];
  for (const s of slots) {
    if (!isObj(s)) refuse("bad-encoding");
    const e = s as Record<string, unknown>;
    exactKeys(e, ["domain", "enrolKey", "expiresAt", "unlockMode", "by"], ["replaces"]);
    if (typeof e.domain !== "string" || !DNS_NAME.test(e.domain) || !isTime(e.expiresAt) || (e.unlockMode !== "approve" && e.unlockMode !== "lease") ||
      !isLowerHex(e.by, CREDENTIAL_ID_LEN) || (e.replaces !== undefined && !isLowerHex(e.replaces, 32))) {
      refuse("bad-encoding");
    }
    parseSignerKey(e.enrolKey);
  }
  if (!strictlySorted(slots.map((s) => (s as AuthJoinSlot).domain))) refuse("bad-encoding");
}

function parseBody(x: unknown, opts: AuthVerifyOptions): AuthStateBody {
  if (!isObj(x)) refuse("bad-encoding");
  const b = x as Record<string, unknown>;
  if (b.v !== 1) refuse("unsupported-version", String(b.v));
  if (!TRANSITIONS.includes(b.transition as AuthTransition)) refuse("unsupported-version", String(b.transition));
  exactKeys(
    b,
    ["v", "accountId", "version", "prevHash", "transition", "issuedAt", "umkEpoch", "umkProofKey", "accountBackupRecipient",
      "people", "recoveryDelaySec", "servers", "credentials"],
    ["policy", "slots"],
  );
  if (!isLowerHex(b.accountId, 16) || !isPosInt(b.version) || !isLowerHex(b.prevHash, 32) || !isTime(b.issuedAt) || !isPosInt(b.umkEpoch)) {
    refuse("bad-encoding");
  }
  parseSignerKey(b.umkProofKey);
  if (!isObj(b.accountBackupRecipient)) refuse("bad-encoding");
  const r = b.accountBackupRecipient as Record<string, unknown>;
  exactKeys(r, ["keyId", "xwingPub"]);
  if (!isLowerHex(r.keyId, 32) || !isLowerHex(r.xwingPub, 1216)) refuse("bad-encoding");
  if (hex(pqKeyId(SUITE_HYBRID_SEAL_V1, hexToBytes(r.xwingPub as string))) !== r.keyId) refuse("bad-encoding");
  if (opts.gym ? !isPosInt(b.recoveryDelaySec) : b.recoveryDelaySec !== RECOVERY_DELAY_SEC) refuse("bad-encoding");
  parsePeople(b.people);

  if (!Array.isArray(b.servers) || b.servers.length > AUTH_CAPS.servers) refuse("bad-encoding");
  const servers = b.servers as unknown[];
  const domains = new Set<string>();
  for (const s of servers) {
    if (!isObj(s)) refuse("bad-encoding");
    const e = s as Record<string, unknown>;
    exactKeys(e, ["serverId", "domain", "stkEd", "stkMldsa", "bootKeyId", "boxKemId", "custody", "unlockMode"]);
    if (!isLowerHex(e.serverId, 32) || !isLowerHex(e.stkEd, 32) || !isLowerHex(e.stkMldsa, 1952) || !isLowerHex(e.bootKeyId, 32) ||
      !isLowerHex(e.boxKemId, 32) || typeof e.domain !== "string" || !DNS_NAME.test(e.domain) ||
      (e.custody !== "tpm" && e.custody !== "software") || (e.unlockMode !== "approve" && e.unlockMode !== "lease")) {
      refuse("bad-encoding");
    }
    if (hex(pqKeyId(SUITE_HYBRID_SIG_ED25519_MLDSA65_V1, hexToBytes((e.stkEd as string) + (e.stkMldsa as string)))) !== e.serverId) {
      refuse("bad-encoding");
    }
    if (domains.has(e.domain as string)) refuse("bad-encoding");
    domains.add(e.domain as string);
  }
  if (!strictlySorted(servers.map((s) => (s as AuthServerEntry).serverId))) refuse("bad-encoding");

  parseCredentialEntries(b.credentials, AUTH_CAPS.credentials);
  if (b.slots !== undefined) parseSlots(b.slots);
  if (canonicalJsonBytes(b).length > AUTH_CAPS.bodyBytes) refuse("bad-encoding");

  if (b.policy !== undefined) {
    if (!isObj(b.policy)) refuse("bad-encoding");
    const p = b.policy as Record<string, unknown>;
    exactKeys(p, ["minCustody"]);
    if (!isObj(p.minCustody)) refuse("bad-encoding");
    for (const [k, v] of Object.entries(p.minCustody as Record<string, unknown>)) {
      if (!parsePermission(k) || !CUSTODY_ORDER.includes(v as Custody)) refuse("bad-encoding");
    }
  }
  return b as unknown as AuthStateBody;
}

function parseDelta(x: unknown): RecoveryDelta {
  if (!isObj(x)) refuse("bad-encoding");
  const b = x as Record<string, unknown>;
  if (b.v !== 1) refuse("unsupported-version", String(b.v));
  if (b.transition !== "recovery-replace") refuse("unsupported-version", String(b.transition));
  exactKeys(b, ["v", "accountId", "transition", "issuedAt", "baseVersion", "baseHash", "person", "add", "remove"], ["recovery"]);
  if (!isLowerHex(b.accountId, 16) || !isTime(b.issuedAt) || !isPosInt(b.baseVersion) || !isLowerHex(b.baseHash, 32) || !isLowerHex(b.person, 16)) {
    refuse("bad-encoding");
  }
  const add = parseCredentialEntries(b.add, AUTH_CAPS.records);
  for (const a of add) if (a.kind === "share" || a.person !== b.person) refuse("bad-encoding");
  if (!Array.isArray(b.remove) || b.remove.length > AUTH_CAPS.credentials || !b.remove.every((r) => isLowerHex(r, CREDENTIAL_ID_LEN)) ||
    !strictlySorted(b.remove as string[])) {
    refuse("bad-encoding");
  }
  if (b.recovery !== undefined) parseRecoverySet(b.recovery);
  if (add.length === 0 && (b.remove as string[]).length === 0 && b.recovery === undefined) refuse("bad-encoding");
  if (canonicalJsonBytes(b).length > AUTH_CAPS.bodyBytes) refuse("bad-encoding");
  return b as unknown as RecoveryDelta;
}

function parseSig(x: unknown): AuthHopSig {
  if (!isObj(x)) refuse("bad-encoding");
  const s = x as Record<string, unknown>;
  if (!SIGNER_ROLES.includes(s.role as AuthSignerRole)) refuse("bad-encoding");
  if (s.role === "credential") {
    exactKeys(s, ["role", "cred"], ["ed", "mldsa"]);
    if (!isLowerHex(s.cred, CREDENTIAL_ID_LEN)) refuse("bad-encoding");
  } else if (s.role === "recovery-authority" || s.role === "recovery-authority-new") {
    exactKeys(s, ["role", "person"], ["ed", "mldsa"]);
    if (!isLowerHex(s.person, 16)) refuse("bad-encoding");
  } else exactKeys(s, ["role"], ["ed", "mldsa"]);
  for (const k of ["ed", "mldsa"] as const) if (s[k] !== undefined && !isHexDigits(s[k])) refuse("bad-encoding");
  return s as unknown as AuthHopSig;
}

const sigSortKey = (s: AuthHopSig): string => `${s.role}\u0000${s.cred ?? s.person ?? ""}`;

function parseSigsAndRecords(h: Record<string, unknown>): { sigs: AuthHopSig[]; records: CredentialRecord[] } {
  if (!Array.isArray(h.sigs) || !Array.isArray(h.records)) refuse("bad-encoding");
  if ((h.sigs as unknown[]).length > AUTH_CAPS.sigs || (h.records as unknown[]).length > AUTH_CAPS.records) refuse("bad-encoding");
  const sigs = (h.sigs as unknown[]).map(parseSig);
  if (!strictlySorted(sigs.map(sigSortKey))) refuse("bad-encoding");
  // A record whose only fault is a key is kept: §28.3 step 1 checks every encoding before any key.
  const records = (h.records as unknown[]).map((r) => {
    const p = parseCredentialRecord(r);
    if (!p.ok && p.code !== "bad-public-key") refuse(p.code as AuthStateCode, p.got);
    return r as CredentialRecord;
  });
  const ids = records.map((r) => credentialId(hexToBytes(r.edPub), hexToBytes(r.mldsaPub)));
  if (!strictlySorted(ids)) refuse("bad-encoding");
  return { sigs, records };
}

const withRp3 = (h: Record<string, unknown>): { rp3?: string } => (h.rp3 !== undefined ? { rp3: h.rp3 as string } : {});

/**
 * Parses a full-state hop's wire form (§28.2): the version and transition first (`unsupported-version`), then every
 * encoding rule (`bad-encoding`). A `recovery-replace` delta is parsed by `parseProposal`; here it is
 * `auth-state-chain` (it is never a chain hop, §28.10). Record presence and key validity need the verifier's record
 * store: `verifyHop`.
 */
export function parseHop(json: unknown, opts: AuthVerifyOptions = {}): { ok: true; hop: AuthHop } | AuthRefusal {
  try {
    return { ok: true, hop: parseHopOrThrow(json, opts) };
  } catch (e) {
    return asRefusal(e);
  }
}

function parseHopOrThrow(json: unknown, opts: AuthVerifyOptions): AuthHop {
  const x = typeof json === "string" ? safeJson(json) : json;
  if (!isObj(x)) refuse("bad-encoding");
  const h = x as Record<string, unknown>;
  if (isObj(h.body) && (h.body as Record<string, unknown>).v === 1 && (h.body as Record<string, unknown>).transition === "recovery-replace") {
    refuse("auth-state-chain");
  }
  const body = parseBody(h.body, opts);
  exactKeys(h, ["body", "sigs", "records"], ["rp3"]);
  if (h.rp3 !== undefined && (body.transition !== "recovery-retire" || typeof h.rp3 !== "string" || !RP3.test(h.rp3))) refuse("bad-encoding");
  return { body, ...parseSigsAndRecords(h), ...withRp3(h) };
}

/** Parses a `recovery-replace` hop (§28.3 R2 delta). */
export function parseProposal(json: unknown): { ok: true; hop: RecoveryProposalHop } | AuthRefusal {
  try {
    return { ok: true, hop: parseProposalOrThrow(json) };
  } catch (e) {
    return asRefusal(e);
  }
}

function parseProposalOrThrow(json: unknown): RecoveryProposalHop {
  const x = typeof json === "string" ? safeJson(json) : json;
  if (!isObj(x)) refuse("bad-encoding");
  const h = x as Record<string, unknown>;
  const body = parseDelta(h.body);
  exactKeys(h, ["body", "sigs", "records"], ["rp3"]);
  if (h.rp3 !== undefined && (typeof h.rp3 !== "string" || !RP3.test(h.rp3))) refuse("bad-encoding");
  return { body, ...parseSigsAndRecords(h), ...withRp3(h) };
}

function safeJson(s: string): unknown {
  try {
    return parseJsonStrict(s);
  } catch {
    return refuse("bad-encoding");
  }
}

// ── verifying a hop (§28.3) ───────────────────────────────────────────────

/** §27.2 through credential.ts: a hop's `role` signers (no `cred` on the wire) are checked under their own key id. */
function verifySig(k: { edPub: string; mldsaPub: string }, purpose: string, payload: Bytes, s: { ed?: string; mldsa?: string }) {
  return verifyCredentialSignature(k, purpose, payload, { cred: credentialId(k.edPub, k.mldsaPub), ed: s.ed, mldsa: s.mldsa });
}
function requireHalves(s: AuthHopSig): void {
  if (typeof s.ed !== "string" || s.ed === "" || typeof s.mldsa !== "string" || s.mldsa === "") refuse("signature-missing");
}

/**
 * The records a hop must carry and the merged store of the new state (§26.8 deterministic delivery): exactly the
 * records the entries name that no entry of `prevCreds` names (every record for a genesis), whatever the verifier
 * already holds; refuses a missing, mismatching or extra record (`bad-encoding`).
 */
function resolveRecords(
  entries: readonly AuthCredentialEntry[],
  prevCreds: readonly AuthCredentialEntry[],
  carried: CredentialRecord[],
  store: AuthRecordStore,
): { merged: Map<string, CredentialRecord>; fresh: Map<string, CredentialRecord> } {
  const fresh = new Map<string, CredentialRecord>();
  for (const r of carried) fresh.set(credentialId(hexToBytes(r.edPub), hexToBytes(r.mldsaPub)), r);
  const known = new Set(prevCreds.map((c) => c.recordHash));
  const used = new Set<string>();
  const merged = new Map<string, CredentialRecord>();
  for (const c of entries) {
    let rec: CredentialRecord | undefined;
    if (known.has(c.recordHash)) {
      rec = store.get(c.recordHash);
      if (!rec || credentialId(hexToBytes(rec.edPub), hexToBytes(rec.mldsaPub)) !== c.id) refuse("bad-encoding");
    } else {
      rec = fresh.get(c.id);
      if (!rec || recordHash(rec) !== c.recordHash) refuse("bad-encoding");
      used.add(c.id);
    }
    if (rec!.kind !== c.kind || rec!.custody !== c.custody) refuse("bad-encoding");
    merged.set(c.recordHash, rec!);
  }
  if (used.size !== fresh.size) refuse("bad-encoding");
  return { merged, fresh };
}

function checkKeys(body: AuthStateBody, fresh: Map<string, CredentialRecord>): void {
  try {
    parseHybridSigPublicKey(hexToBytes(body.umkProofKey.edPub + body.umkProofKey.mldsaPub));
    for (const p of body.people) {
      if (!p.recovery) continue;
      parseHybridSigPublicKey(hexToBytes(p.recovery.edPub + p.recovery.mldsaPub));
      parseHybridSealPublicKey(hexToBytes(p.recovery.escrowKemPub));
    }
    for (const s of body.servers) parseHybridSigPublicKey(hexToBytes(s.stkEd + s.stkMldsa));
    for (const s of body.slots ?? []) parseHybridSigPublicKey(hexToBytes(s.enrolKey.edPub + s.enrolKey.mldsaPub));
    parseHybridSealPublicKey(hexToBytes(body.accountBackupRecipient.xwingPub));
  } catch {
    refuse("bad-public-key");
  }
  for (const r of fresh.values()) if (!parseCredentialRecord(r).ok) refuse("bad-public-key");
}

/**
 * Verifies hop `hop` after the accepted state `prev` (null for a genesis), in the order of §28.3; the first failure
 * is the code. `records` is the verifier's record store (`prev.records` when omitted). Credential expiry is judged at
 * the hop's own `issuedAt` (historical validation, §28.11); `now` bounds `issuedAt` from above only. A
 * `recovery-replace` is never a chain hop (`auth-state-chain`): see `verifyProposal` and `verifyEffect`.
 */
export function verifyHop(
  prev: AuthState | null,
  hopJson: unknown,
  records: AuthRecordStore | undefined,
  now: number,
  opts: AuthVerifyOptions = {},
): { ok: true; state: AuthState } | AuthRefusal {
  try {
    return { ok: true, state: verifyHopOrThrow(prev, hopJson, records ?? prev?.records ?? new Map(), now, opts) };
  } catch (e) {
    return asRefusal(e);
  }
}

function verifyHopOrThrow(prev: AuthState | null, hopJson: unknown, store: AuthRecordStore, now: number, opts: AuthVerifyOptions): AuthState {
  // 1. versions, encoding, records, keys.
  const hop = parseHopOrThrow(hopJson, opts);
  const body = hop.body;
  const { merged, fresh } = resolveRecords(body.credentials, prev?.body.credentials ?? [], hop.records, store);
  checkKeys(body, fresh);

  // 2. chain.
  if (prev === null) {
    if (body.transition !== "genesis" || body.version !== 1 || body.prevHash !== ZERO_HASH) refuse("auth-state-chain");
  } else {
    const p = prev.body;
    if (body.transition === "genesis" || body.accountId !== p.accountId || body.version !== p.version + 1 ||
      body.prevHash !== prev.stateHash || !(body.issuedAt > p.issuedAt)) {
      refuse("auth-state-chain");
    }
  }
  // 3. time.
  if (body.issuedAt > now + AUTH_SKEW_MS) refuse("not-yet-valid");

  if (body.transition === "server-join") {
    checkServerJoin(prev!, body, hop.sigs);
    checkKindsAndPeople(body);
    checkStateInvariants(body);
    return { body, stateHash: stateHash(body), records: merged };
  }
  // 4. signatures: exactly the transition's set, each verifying.
  checkSigners(prev, body, hop.sigs, merged);

  // 5. scope, an admin left, custody policy.
  checkScope(prev?.body ?? null, body, hop.sigs);
  checkStateInvariants(body);
  return { body, stateHash: stateHash(body), records: merged };
}

/** The exact signature set of each full-state transition (§28.3), checked and verified. */
function checkSigners(prev: AuthState | null, body: AuthStateBody, sigs: AuthHopSig[], merged: AuthRecordStore): void {
  const payload = canonicalJsonBytes(body);
  const keyState = body.transition === "genesis" ? body : prev!.body;
  const keyRecords = body.transition === "genesis" ? merged : prev!.records;
  const roles = sigs.map((s) => s.role);
  const count = (r: AuthSignerRole) => roles.filter((x) => x === r).length;
  const only = (want: AuthSignerRole[]): boolean => roles.length === want.length && want.every((r) => count(r) === want.filter((x) => x === r).length);

  // The credential signer (genesis, change, umk-rotate): it decides which person's authority may co-sign.
  const credSig = sigs.find((s) => s.role === "credential");
  let signerEntry: AuthCredentialEntry | undefined;
  switch (body.transition) {
    case "genesis": {
      // The founder's person may start without recovery factors [P48]: then only its credential signs.
      const set = credSig ? recoverySetOfSigner(body, credSig.cred!, body.issuedAt) : undefined;
      if (!only(set ? ["credential", "recovery-authority"] : ["credential"])) refuse("auth-state-signers");
      break;
    }
    case "change": {
      const prevSet = credSig ? recoverySetOfSigner(prev!.body, credSig.cred!, body.issuedAt) : undefined;
      const newSet = credSig ? recoverySetOfSigner(body, credSig.cred!, body.issuedAt, prev!.body) : undefined;
      const setting = newSet !== undefined && !same(prevSet, newSet);
      if (!only(setting ? ["credential", "recovery-authority-new"] : ["credential"])) refuse("auth-state-signers");
      break;
    }
    case "umk-rotate":
      if (!only(["credential", "umk-proof", "umk-proof-new"])) refuse("auth-state-signers");
      break;
    case "recovery-retire":
      if (!only(["recovery-authority", "umk-proof"])) refuse("auth-state-signers");
      break;
    default:
      refuse("auth-state-chain");
  }

  for (const s of sigs) {
    requireHalves(s);
    let keys: { edPub: string; mldsaPub: string };
    if (s.role === "credential") {
      // §28.11 historical validation: the signer must be unexpired at the hop's own issuedAt.
      signerEntry = credentialIn(keyState, s.cred!, body.issuedAt);
      if (!signerEntry) refuse("signer-unknown");
      const rec = keyRecords.get(signerEntry!.recordHash);
      if (!rec) refuse("signer-unknown");
      keys = rec!;
    } else if (s.role === "recovery-authority") {
      const p = personIn(keyState, s.person!);
      if (!p || p.level !== "admin") refuse("auth-state-signers");
      if (!p!.recovery) refuse(body.transition === "recovery-retire" ? "recovery-retired" : "auth-state-signers");
      keys = p!.recovery!;
    } else if (s.role === "recovery-authority-new") {
      const p = personIn(body, s.person!);
      if (!p?.recovery) refuse("auth-state-signers");
      keys = p!.recovery!;
    } else if (s.role === "umk-proof") keys = prev!.body.umkProofKey;
    else keys = body.umkProofKey;
    const r = verifySig(keys, TAG_AUTH_STATE, payload, s);
    if (r !== "ok") refuse(r as AuthStateCode);
  }
  // §28.3 self-removal (P28 follow-up): a credential without `admin` may sign only the change that removes itself.
  if (signerEntry && !signerEntry.permissions.includes("admin") && !(body.transition === "change" && isSelfRemoval(prev!.body, body, signerEntry.id))) {
    refuse("auth-state-signers");
  }
  // The person rules: a factor-setting genesis or change binds the authority to the credential signer's person.
  const raSig = sigs.find((s) => s.role === "recovery-authority" || s.role === "recovery-authority-new");
  if (raSig && (body.transition === "genesis" || body.transition === "change")) {
    if (!signerEntry || raSig.person !== signerEntry.person) refuse("auth-state-signers");
  }
}

/**
 * §28.3 self-removal: `next` is `prev` with exactly the credential `credId` removed and nothing else changed (beyond
 * version, prevHash, transition and issuedAt). Any credential may sign this change for itself; the last admin still
 * cannot leave (`no-admin-left`).
 */
export function isSelfRemoval(prev: AuthStateBody, next: AuthStateBody, credId: string): boolean {
  if (!prev.credentials.some((c) => c.id === credId)) return false;
  const strip = (x: AuthStateBody) => ({ ...x, version: 0, prevHash: "", transition: "", issuedAt: 0 });
  return same(strip({ ...prev, credentials: prev.credentials.filter((c) => c.id !== credId) }), strip(next));
}

/** The recovery set of the person `credId` belongs to, in `body` (for a change: `credId`'s person from `prevBody`). */
function recoverySetOfSigner(body: AuthStateBody, credId: string, at: number, prevBody?: AuthStateBody): AuthRecoverySet | undefined {
  const e = credentialIn(prevBody ?? body, credId, at);
  if (!e?.person) return undefined;
  return personIn(body, e.person)?.recovery;
}

/**
 * The bytes the two signers of a `server-join` sign (purpose `flagship/server-join/v1`): the new state's hash, so the
 * entry's keys, the domain and everything else in it. The role keeps one signature from standing in for the other.
 */
export function serverJoinMessage(role: "slot" | "server", accountId: string, joinStateHash: string): Bytes {
  return enc.encode(`${TAG_SERVER_JOIN}|${role}|${accountId}|${joinStateHash}`);
}

const byServerId = (a: AuthServerEntry, b: AuthServerEntry): number => (a.serverId < b.serverId ? -1 : a.serverId > b.serverId ? 1 : 0);
const sortStrings = (a: string[]): string[] => [...a].sort((x, y) => (x < y ? -1 : x > y ? 1 : 0));

/**
 * The state a `server-join` makes from `prev` (§28.12), computed the same by every verifier: `entry` fills the slot of
 * its domain, the slot goes, a replaced server and every grant naming it go with it, and an unattended server gives the
 * reserving admin `lease:<serverId>`.
 */
export function applyServerJoin(prev: AuthStateBody, entry: AuthServerEntry, issuedAt: number): AuthStateBody {
  const slot = (prev.slots ?? []).find((s) => s.domain === entry.domain);
  if (!slot) refuse("slot-unavailable");
  const gone = slot!.replaces;
  const servers = [...prev.servers.filter((s) => s.domain !== entry.domain && s.serverId !== gone), { ...entry }].sort(byServerId);
  const lease = entry.unlockMode === "lease" ? `lease:${entry.serverId}` : null;
  const credentials: AuthCredentialEntry[] = [];
  for (const c of prev.credentials) {
    let permissions = gone ? c.permissions.filter((p) => parsePermission(p)?.server !== gone) : c.permissions;
    if (lease && c.id === slot!.by && !permissions.includes(lease)) permissions = sortStrings([...permissions, lease]);
    const shared = c.servers?.filter((s) => s !== gone);
    if (permissions.length === 0 || (shared && shared.length === 0)) continue;
    credentials.push({ ...c, permissions, ...(shared ? { servers: shared } : {}) });
  }
  const slots = (prev.slots ?? []).filter((s) => s !== slot);
  const { slots: _s, ...rest } = prev;
  return {
    ...rest,
    version: prev.version + 1,
    prevHash: stateHash(prev),
    transition: "server-join",
    issuedAt,
    servers,
    credentials,
    ...(slots.length ? { slots } : {}),
  };
}

/**
 * §28.12: exactly one slot of `prev` is filled; it is unexpired at the hop's `issuedAt` and its reserver still holds
 * `admin`; the hop is signed by the slot's enrolment key and by the new entry's own STK (both halves); and the body is
 * exactly `applyServerJoin`. A filled slot is gone from the state, so a second fill of it is `slot-unavailable`.
 */
function checkServerJoin(prev: AuthState, body: AuthStateBody, sigs: AuthHopSig[]): void {
  const left = new Set((body.slots ?? []).map((s) => s.domain));
  const filled = (prev.body.slots ?? []).filter((s) => !left.has(s.domain));
  if (filled.length !== 1) refuse("slot-unavailable");
  const slot = filled[0]!;
  if (body.issuedAt > slot.expiresAt) refuse("expired");
  const by = credentialIn(prev.body, slot.by, body.issuedAt);
  if (!by || !by.permissions.includes("admin")) refuse("permission-denied");
  const entry = body.servers.find((s) => s.domain === slot.domain);
  const held = prev.body.servers.find((s) => s.domain === slot.domain);
  if (!entry) refuse("auth-state-scope");
  const roles = sigs.map((s) => s.role);
  if (roles.length !== 2 || !roles.includes("join-slot") || !roles.includes("server")) refuse("auth-state-signers");
  const hash = stateHash(body);
  for (const s of sigs) {
    requireHalves(s);
    const server = s.role === "server";
    const keys = server ? { edPub: entry!.stkEd, mldsaPub: entry!.stkMldsa } : slot.enrolKey;
    const r = verifySig(keys, TAG_SERVER_JOIN, serverJoinMessage(server ? "server" : "slot", body.accountId, hash), s);
    if (r !== "ok") refuse(r as AuthStateCode);
  }
  if (held?.serverId !== slot.replaces || entry!.unlockMode !== slot.unlockMode) refuse("auth-state-scope");
  if (prev.body.servers.some((s) => s.serverId === entry!.serverId && s.domain !== slot.domain)) refuse("auth-state-scope");
  if (!same(applyServerJoin(prev.body, entry!, body.issuedAt), body)) refuse("auth-state-scope");
}

/** §28.12: the slots a `change` adds or alters: reserved by its signer, short-lived, naming what they replace. */
function checkNewSlots(prev: AuthStateBody, next: AuthStateBody, signer: string): void {
  const before = new Map((prev.slots ?? []).map((s) => [s.domain, s]));
  for (const s of next.slots ?? []) {
    if (same(before.get(s.domain), s)) continue;
    const held = next.servers.find((x) => x.domain === s.domain);
    if (s.by !== signer || held?.serverId !== s.replaces || !(s.expiresAt > next.issuedAt) ||
      s.expiresAt > next.issuedAt + JOIN_SLOT_MAX_MS + AUTH_SKEW_MS) {
      refuse("auth-state-scope");
    }
  }
}

const withoutMode = (e: AuthServerEntry): Omit<AuthServerEntry, "unlockMode"> => {
  const { unlockMode: _m, ...rest } = e;
  return rest;
};
const leaseHolders = (b: AuthStateBody, serverId: string): Set<string> =>
  new Set(b.credentials.filter((c) => c.permissions.includes(`lease:${serverId}`)).map((c) => c.id));

/**
 * §28.13 (P29c): what a `change` may do to the server list. A server enters it only by a `server-join` (§28.12), so a
 * `change` adds none and alters no key of one; it may drop a server and may switch a server's `unlockMode`: to
 * `approve` (the owner's kill switch for unattended starts: no credential keeps `lease:<serverId>`), or to `lease`
 * (the admin's signed consent to unattended starts: only the signer's own credential gains `lease:<serverId>`).
 */
function checkServersChange(prev: AuthStateBody, next: AuthStateBody, signer: string): void {
  const held = new Map(prev.servers.map((s) => [s.serverId, s]));
  for (const s of next.servers) {
    const old = held.get(s.serverId);
    if (!old || !same(withoutMode(old), withoutMode(s))) refuse("auth-state-scope");
    if (old!.unlockMode === s.unlockMode) continue;
    if (s.unlockMode === "approve") {
      if (leaseHolders(next, s.serverId).size > 0) refuse("auth-state-scope");
    } else {
      const before = leaseHolders(prev, s.serverId);
      for (const id of leaseHolders(next, s.serverId)) if (id !== signer && !before.has(id)) refuse("auth-state-scope");
    }
  }
}

/** §28.4 kind limits, the people rules of §28.1 and `servers` references; shared by every full state. */
function checkKindsAndPeople(b: AuthStateBody): void {
  const serverIds = new Set(b.servers.map((s) => s.serverId));
  const people = new Map(b.people.map((p) => [p.id, p]));
  for (const p of b.people) if (p.recovery && p.level !== "admin") refuse("auth-state-scope");
  for (const c of b.credentials) {
    if (c.kind !== "share" && !people.has(c.person!)) refuse("auth-state-scope");
    for (const p of c.permissions) {
      const q = parsePermission(p)!;
      if (q.server && q.server !== "*" && !serverIds.has(q.server)) refuse("auth-state-scope");
      if (c.kind === "browser" && (q.name === "admin" || q.name === "restore-unlock")) refuse("auth-state-scope");
      if (c.kind === "watch" && q.name !== "unlock") refuse("auth-state-scope");
      if (c.kind === "share" && !(q.name === "unlock" && q.server !== "*" && (c.servers ?? []).includes(q.server!)) &&
        q.name !== "order:apps" && q.name !== "order:members" && q.name !== "order:lifecycle") {
        refuse("auth-state-scope");
      }
      if (q.name === "admin" && (!ADMIN_KINDS.includes(c.kind) || people.get(c.person!)?.level !== "admin")) refuse("auth-state-scope");
      if ((q.name === "wallet" || q.name.startsWith("use:")) && (c.kind === "watch" || c.kind === "share")) refuse("auth-state-scope");
    }
    for (const sv of c.servers ?? []) if (!serverIds.has(sv)) refuse("auth-state-scope");
  }
}

function checkStateInvariants(body: AuthStateBody): void {
  if (!body.credentials.some((c) => activeAt(c, body.issuedAt) && c.permissions.includes("admin"))) refuse("no-admin-left");
  const min = body.policy?.minCustody ?? {};
  for (const c of body.credentials) {
    for (const p of c.permissions) {
      const need = min[p];
      if (need && CUSTODY_ORDER.indexOf(c.custody) < CUSTODY_ORDER.indexOf(need)) refuse("custody-below-policy");
    }
  }
}

const withoutRecovery = (people: AuthPerson[], id: string): AuthPerson[] =>
  people.map((p) => {
    if (p.id !== id) return p;
    const { recovery: _r, ...rest } = p;
    return rest;
  });

function checkScope(prev: AuthStateBody | null, b: AuthStateBody, sigs: AuthHopSig[]): void {
  checkKindsAndPeople(b);
  if (prev === null) {
    if (b.umkEpoch !== 1 || b.slots !== undefined) refuse("auth-state-scope");
    // Only the founder's own person may carry a factor set at genesis: nobody sets factors for another person.
    const founder = b.credentials.find((c) => c.id === sigs.find((s) => s.role === "credential")!.cred);
    for (const p of b.people) if (p.recovery && p.id !== founder?.person) refuse("auth-state-scope");
    return;
  }
  const keep = (...fields: (keyof AuthStateBody)[]): void => {
    for (const f of fields) if (!same(prev[f], b[f])) refuse("auth-state-scope");
  };
  switch (b.transition) {
    case "change": {
      keep("umkEpoch", "umkProofKey", "accountBackupRecipient", "recoveryDelaySec");
      // Only the signer's own person's factors may change (set, replace, remove); a person added has none; a person
      // removed takes its factor set with it (§28.3 R2).
      const signer = credentialIn(prev, sigs.find((s) => s.role === "credential")!.cred!, b.issuedAt)!;
      const prevPeople = new Map(prev.people.map((p) => [p.id, p]));
      for (const p of b.people) {
        if (p.id === signer.person) continue;
        const old = prevPeople.get(p.id);
        if (!same(old?.recovery, p.recovery)) refuse("auth-state-scope");
      }
      checkNewSlots(prev, b, signer.id);
      checkServersChange(prev, b, signer.id);
      break;
    }
    case "umk-rotate":
      keep("servers", "slots", "policy", "recoveryDelaySec", "people");
      if (b.umkEpoch !== prev.umkEpoch + 1 || b.umkProofKey.id === prev.umkProofKey.id ||
        b.accountBackupRecipient.keyId === prev.accountBackupRecipient.keyId) {
        refuse("auth-state-scope");
      }
      break;
    case "recovery-retire": {
      // Exactly one person's recovery set removed: the signer's own, or a recovered person's at a cancel (§32.6).
      const removed = prev.people.filter((p) => p.recovery && !personIn(b, p.id)?.recovery);
      if (removed.length !== 1) refuse("auth-state-scope");
      const expect = { ...prev, people: withoutRecovery(prev.people, removed[0]!.id) };
      const strip = (x: AuthStateBody) => ({ ...x, version: 0, prevHash: "", transition: "", issuedAt: 0 });
      if (!same(strip(expect), strip(b))) refuse("auth-state-scope");
      break;
    }
    default:
      refuse("auth-state-chain");
  }
}

/** Verifies a chain of full-state hops from its genesis (no effect entries); the result is the head. */
export function verifyChain(hops: unknown[], now: number, opts: AuthVerifyOptions = {}): { ok: true; state: AuthState } | (AuthRefusal & { at: number }) {
  let state: AuthState | null = null;
  for (let i = 0; i < hops.length; i++) {
    const r = verifyHop(state, hops[i], undefined, now, opts);
    if (!r.ok) return { ...r, at: i };
    state = r.state;
  }
  if (!state) return { ok: false, code: "bad-encoding", at: 0 };
  return { ok: true, state };
}

/**
 * True when the hop from `prev` to `body` touches person `personId`: its person entry, its factor set or any of its
 * credentials changes (§32.3: refused with `recovery-pending` while that person's recovery is pending).
 */
export function hopTouchesPerson(prev: AuthStateBody, body: AuthStateBody, personId: string): boolean {
  if (!same(personIn(prev, personId), personIn(body, personId))) return true;
  const of = (b: AuthStateBody) => b.credentials.filter((c) => c.person === personId);
  return !same(of(prev), of(body));
}

// ── recovery-replace: the per-person delta, its effect (§28.3, §28.10, §32.3) ─

/** A `recovery-replace` hop verified against its base state: signature-valid, never usable before its effect. */
export interface RecoveryProposal {
  hop: RecoveryProposalHop;
  proposalHash: string;
  person: string;
  baseVersion: number;
  baseHash: string;
  /** `delta.issuedAt + recoveryDelaySec·1000` (§32.3): the one deadline every holder computes from signed data. */
  cancelBy: number;
}

/**
 * Verifies a `recovery-replace` delta against its base state `base` (§28.3 R2): encoding; base, account and time
 * (`auth-state-chain`, `not-yet-valid`); P an admin person (`auth-state-scope`) with a factor set (`recovery-retired`);
 * exactly P's recovery authority and the base UMK proof key (`auth-state-signers`, §27.2 codes); the delta only
 * touches P and leaves a valid state (`auth-state-scope`, `no-admin-left`). The result is signature-valid only.
 */
export function verifyProposal(base: AuthState, hopJson: unknown, now: number, opts: AuthVerifyOptions = {}): { ok: true; proposal: RecoveryProposal } | AuthRefusal {
  try {
    const hop = parseProposalOrThrow(hopJson);
    const d = hop.body;
    // Records: exactly the added entries the base does not already name.
    const { fresh } = resolveRecords(d.add, base.body.credentials, hop.records, base.records);
    for (const r of fresh.values()) if (!parseCredentialRecord(r).ok) refuse("bad-public-key");
    if (d.recovery) {
      try {
        parseHybridSigPublicKey(hexToBytes(d.recovery.edPub + d.recovery.mldsaPub));
        parseHybridSealPublicKey(hexToBytes(d.recovery.escrowKemPub));
      } catch {
        refuse("bad-public-key");
      }
    }
    if (d.accountId !== base.body.accountId || d.baseVersion !== base.body.version || d.baseHash !== base.stateHash || !(d.issuedAt > base.body.issuedAt)) {
      refuse("auth-state-chain");
    }
    if (d.issuedAt > now + AUTH_SKEW_MS) refuse("not-yet-valid");
    const p = personIn(base.body, d.person);
    if (!p || p.level !== "admin") refuse("auth-state-scope");
    if (!p!.recovery) refuse("recovery-retired");
    verifyDeltaSigs(base.body, hop);
    applyDeltaOrThrow(base, base, hop, opts, d.issuedAt);
    return {
      ok: true,
      proposal: {
        hop,
        proposalHash: proposalHash(hop),
        person: d.person,
        baseVersion: d.baseVersion,
        baseHash: d.baseHash,
        cancelBy: d.issuedAt + base.body.recoveryDelaySec * 1000,
      },
    };
  } catch (e) {
    return asRefusal(e);
  }
}

function verifyDeltaSigs(base: AuthStateBody, hop: RecoveryProposalHop): void {
  const roles = hop.sigs.map((s) => s.role);
  if (roles.length !== 2 || !roles.includes("recovery-authority") || !roles.includes("umk-proof")) refuse("auth-state-signers");
  const payload = canonicalJsonBytes(hop.body);
  for (const s of hop.sigs) {
    requireHalves(s);
    let keys: { edPub: string; mldsaPub: string };
    if (s.role === "recovery-authority") {
      if (s.person !== hop.body.person) refuse("auth-state-signers");
      keys = personIn(base, s.person!)!.recovery!;
    } else keys = base.umkProofKey;
    const r = verifySig(keys, TAG_AUTH_STATE, payload, s);
    if (r !== "ok") refuse(r as AuthStateCode);
  }
}

/** The person's own view inside a state: its entry and its credentials (what a delta may not find changed). */
const personView = (b: AuthStateBody, id: string) => ({ person: personIn(b, id) ?? null, creds: b.credentials.filter((c) => c.person === id) });

function applyDeltaOrThrow(head: AuthState, base: AuthState, hop: RecoveryProposalHop, opts: AuthVerifyOptions, issuedAt: number): AuthState {
  const d = hop.body;
  const P = d.person;
  // §32.3: nothing touching P was accepted while the delta waited, so P's entry and credentials are as in the base.
  if (!same(personView(head.body, P), personView(base.body, P))) refuse("auth-state-scope");
  if (!(issuedAt > head.body.issuedAt)) refuse("auth-state-chain");
  const ofP = new Set(base.body.credentials.filter((c) => c.person === P).map((c) => c.id));
  for (const id of d.remove) if (!ofP.has(id)) refuse("auth-state-scope");
  const removed = new Set(d.remove);
  const kept = head.body.credentials.filter((c) => !removed.has(c.id));
  for (const a of d.add) if (kept.some((c) => c.id === a.id)) refuse("auth-state-scope");
  const credentials = [...kept, ...d.add].sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
  if (credentials.length > AUTH_CAPS.credentials) refuse("bad-encoding");
  const people = head.body.people.map((p) => (p.id === P && d.recovery ? { ...p, recovery: d.recovery } : p));
  const body: AuthStateBody = {
    ...head.body,
    version: head.body.version + 1,
    prevHash: head.stateHash,
    transition: "recovery-replace",
    issuedAt,
    people,
    credentials,
  };
  const records = new Map(head.records);
  for (const r of hop.records) records.set(recordHash(r), r);
  for (const c of credentials) if (!records.has(c.recordHash)) refuse("bad-encoding");
  const merged = new Map<string, CredentialRecord>();
  for (const c of credentials) merged.set(c.recordHash, records.get(c.recordHash)!);
  checkKindsAndPeople(body);
  checkStateInvariants(body);
  void opts;
  return { body, stateHash: stateHash(body), records: merged };
}

/**
 * §28.3 R2 "the delta": `S' = apply(H, delta)` at effect. `head` is the effective head at that moment, `base` the
 * delta's base state (the chain holds it at `baseVersion`). Refuses a delta whose signatures do not verify under the
 * base, or whose person changed meanwhile (`auth-state-scope`). `S'.issuedAt = cancelBy`.
 */
export function applyRecoveryDelta(head: AuthState, base: AuthState, hopJson: unknown, opts: AuthVerifyOptions = {}): { ok: true; state: AuthState } | AuthRefusal {
  try {
    const hop = parseProposalOrThrow(hopJson);
    const d = hop.body;
    if (d.accountId !== base.body.accountId || d.baseVersion !== base.body.version || d.baseHash !== base.stateHash) refuse("auth-state-chain");
    const p = personIn(base.body, d.person);
    if (!p || p.level !== "admin") refuse("auth-state-scope");
    if (!p!.recovery) refuse("recovery-retired");
    verifyDeltaSigs(base.body, hop);
    return { ok: true, state: applyDeltaOrThrow(head, base, hop, opts, d.issuedAt + base.body.recoveryDelaySec * 1000) };
  } catch (e) {
    return asRefusal(e);
  }
}

/**
 * A `flagship/recovery-decision/v1` whose receipt-key signature P46 (`headReceipt.ts`) has verified: only its fields
 * reach this module (§32.3).
 */
export interface VerifiedRecoveryDecision {
  accountId: string;
  proposalHash: string;
  outcome: "cancelled" | "effective";
  baseVersion: number;
  baseHash: string;
  cancelBy: number;
  decidedAt: number;
  cancelDigest: string;
}
/** P46's hook: verifies a decision's signature and key certificate and returns its fields, or a refusal (`receipt-bad`). */
export type RecoveryDecisionVerifier = (decision: unknown) => VerifiedRecoveryDecision | { ok: false; code: string };

/**
 * The fields of a `flagship/recovery-decision/v1` (§32.3) with their encoding checked and nothing else: P46 wraps this
 * with the receipt-key signature check (`headReceipt.ts`); vectors and tests use it as the stub verifier.
 */
export function decisionFields(x: unknown): VerifiedRecoveryDecision | { ok: false; code: "bad-encoding" | "unsupported-version" } {
  if (!isObj(x)) return { ok: false, code: "bad-encoding" };
  if (x.v !== 1) return { ok: false, code: "unsupported-version" };
  try {
    exactKeys(x, ["v", "accountId", "proposalHash", "outcome", "baseVersion", "baseHash", "cancelBy", "decidedAt", "cancelDigest"], ["sig"]);
  } catch {
    return { ok: false, code: "bad-encoding" };
  }
  if (!isLowerHex(x.accountId, 16) || !isLowerHex(x.proposalHash, 32) || (x.outcome !== "cancelled" && x.outcome !== "effective") ||
    !isPosInt(x.baseVersion) || !isLowerHex(x.baseHash, 32) || !isTime(x.cancelBy) || !isTime(x.decidedAt) ||
    (x.outcome === "effective" ? x.cancelDigest !== "none" : !isLowerHex(x.cancelDigest, 32))) {
    return { ok: false, code: "bad-encoding" };
  }
  const { v: _v, sig: _s, ...fields } = x;
  return fields as unknown as VerifiedRecoveryDecision;
}

/** The decision fields agree with the proposal they decide (§32.3). */
export function decisionMatches(d: VerifiedRecoveryDecision, p: Pick<RecoveryProposal, "proposalHash" | "baseVersion" | "baseHash" | "cancelBy">, accountId: string): boolean {
  return d.accountId === accountId && d.proposalHash === p.proposalHash && d.baseVersion === p.baseVersion && d.baseHash === p.baseHash && d.cancelBy === p.cancelBy;
}

// ── the effective head (§28.10) ───────────────────────────────────────────

export type ChainHolder = "client" | "com" | "box";
export interface EffectiveHeadContext {
  now: number;
  holder: ChainHolder;
  opts?: AuthVerifyOptions;
  /** P46: verifies each effect entry's decision. Without it an effect entry is never effective (it stays pending). */
  verifyDecision?: RecoveryDecisionVerifier;
  /** Box only (§32.3): the box's own wait for `proposalHash` has passed (both clocks). */
  waitPassed?: (proposalHash: string) => boolean;
  /** The highest version a verified head receipt names (§28.5 adoption): entries above it are not effective. */
  receiptVersion?: number;
  /** Called with every effective state in order (holders that keep version → hash, keyd's fork check). */
  onState?: (state: AuthState) => void;
}
export interface EffectiveHead {
  /** The last effective state: the only usable authority. */
  head: AuthState;
  /** Index (in the entries given) of the entry that produced `head`. */
  at: number;
  /** Entries after `at` that were not taken (signature-valid descendants or uncovered hops): never usable. */
  pending: number;
  /** Why the walk stopped early, when it did. */
  stop?: "decision-missing" | "wait" | "receipt";
}

/** An entry of a chain response is a full-state hop or an effect entry (§28.3 R2). */
export function isEffectEntry(x: unknown): boolean {
  return isObj(x) && "effect" in x && "delta" in x;
}

/**
 * §28.10 `effectiveHead`: walks a verified chain from genesis; ordinary hops are effective when their predecessor is;
 * an effect entry is effective when its decision verifies and says `effective`, the recomputed `S'` matches, and for a
 * box its own wait passed. Stops (without refusing) at the first entry that is not yet effective; refuses an entry that
 * does not verify (`at` names it). A decision saying `cancelled` for an effect entry is `equivocation`.
 */
export function effectiveHead(entries: readonly unknown[], ctx: EffectiveHeadContext): { ok: true; result: EffectiveHead } | (AuthRefusal & { at: number }) {
  const opts = ctx.opts ?? {};
  let state: AuthState | null = null;
  let at = -1;
  // version → state: an effect entry's base is an earlier state of this chain.
  const states = new Map<number, AuthState>();
  for (let i = 0; i < entries.length; i++) {
    const e = entries[i];
    if (isEffectEntry(e)) {
      if (!state) return { ok: false, code: "auth-state-chain", at: i };
      const r = verifyEffect(state, states, e, ctx);
      if (!r.ok) return { ...r, at: i };
      if (r.stop) return { ok: true, result: { head: state, at, pending: entries.length - i, stop: r.stop } };
      if (ctx.receiptVersion !== undefined && r.state.body.version > ctx.receiptVersion) {
        return { ok: true, result: { head: state, at, pending: entries.length - i, stop: "receipt" } };
      }
      state = r.state;
    } else {
      const r = verifyHop(state, e, undefined, ctx.now, opts);
      if (!r.ok) return { ...r, at: i };
      if (ctx.receiptVersion !== undefined && r.state.body.version > ctx.receiptVersion) {
        return { ok: true, result: { head: state ?? r.state, at, pending: entries.length - i, stop: "receipt" } };
      }
      state = r.state;
    }
    states.set(state.body.version, state);
    ctx.onState?.(state);
    at = i;
  }
  if (!state) return { ok: false, code: "bad-encoding", at: 0 };
  return { ok: true, result: { head: state, at, pending: 0 } };
}

function verifyEffect(
  head: AuthState,
  states: ReadonlyMap<number, AuthState>,
  entry: unknown,
  ctx: EffectiveHeadContext,
): { ok: true; state: AuthState; stop?: undefined } | { ok: true; stop: "decision-missing" | "wait"; state?: undefined } | AuthRefusal {
  const e = entry as Record<string, unknown>;
  try {
    exactKeys(e, ["effect", "delta", "decision"]);
    if (!isLowerHex(e.effect, 32)) refuse("bad-encoding");
  } catch (x) {
    return asRefusal(x);
  }
  const parsed = parseProposal(e.delta);
  if (!parsed.ok) return parsed;
  const d = parsed.hop.body;
  if (parsed.hop.rp3 !== undefined) return { ok: false, code: "bad-encoding" };
  const base = states.get(d.baseVersion);
  if (!base || base.stateHash !== d.baseHash) return { ok: false, code: "auth-state-chain" };
  const proposal = {
    proposalHash: proposalHash(parsed.hop),
    baseVersion: d.baseVersion,
    baseHash: d.baseHash,
    cancelBy: d.issuedAt + base.body.recoveryDelaySec * 1000,
  };
  if (!ctx.verifyDecision) return { ok: true, stop: "decision-missing" };
  const dec = ctx.verifyDecision(e.decision);
  if ("ok" in dec) return { ok: false, code: (dec.code as AuthStateCode) };
  if (!decisionMatches(dec, proposal, head.body.accountId)) return { ok: false, code: "auth-state-chain" };
  if (dec.outcome !== "effective") return { ok: false, code: "equivocation" };
  if (ctx.holder === "box" && !(ctx.waitPassed?.(proposal.proposalHash) ?? false)) return { ok: true, stop: "wait" };
  const r = applyRecoveryDelta(head, base, parsed.hop, ctx.opts ?? {});
  if (!r.ok) return r;
  if (r.state.stateHash !== e.effect) return { ok: false, code: "auth-state-chain" };
  return { ok: true, state: r.state };
}

/**
 * A consumer's check that the state it is about to use is the effective head (§28.10): `ok` for the head itself,
 * `authority-pending` for a newer version (a descendant not yet effective), `auth-state-fork` for another hash at the
 * head's version, `auth-state-stale` for an older one.
 */
export function requireEffective(effective: AuthHeadRef, used: AuthHeadRef): "ok" | "authority-pending" | "auth-state-fork" | "auth-state-stale" {
  if (used.version > effective.version) return "authority-pending";
  if (used.version < effective.version) return "auth-state-stale";
  return used.stateHash === effective.stateHash ? "ok" : "auth-state-fork";
}

// ── freshness: the receipt hook (§26.7.3) ─────────────────────────────────

/**
 * A head receipt whose receipt-key signature and certificate P46 (`headReceipt.ts`) has verified, with the holder's
 * own measurements: `firstVerifiedAt` on `trustedNow` and `elapsedSinceVerifyMs` on its non-rewindable elapsed clock
 * (TPM clock, CLOCK_BOOTTIME + accumulator, a monotonic process clock; §26.7.4).
 */
export interface VerifiedHeadReceipt {
  accountId: string;
  version: number;
  stateHash: string;
  pending: string;
  issuedAt: number;
  firstVerifiedAt: number;
  elapsedSinceVerifyMs: number;
  /** §26.7.4 reboot rule: `false` for a receipt verified before the holder's last restart (it never counts). */
  verifiedThisBoot?: boolean;
}

/** §26.7.3 rule 1: age = elapsed time since first verification + max(0, firstVerifiedAt − issuedAt). */
export function receiptAgeMs(r: Pick<VerifiedHeadReceipt, "issuedAt" | "firstVerifiedAt" | "elapsedSinceVerifyMs">): number {
  return r.elapsedSinceVerifyMs + Math.max(0, r.firstVerifiedAt - r.issuedAt);
}

/**
 * §26.7.3 `freshness` over verified receipts: a receipt is valid when it names this account, was verified since the
 * holder's last restart, was not issued more than `SKEW` after it was first verified, and is at most 24 h old. Then
 * `needs-fetch` if a valid one names a newer version, `fresh` if one names exactly the effective head, else
 * `auth-state-stale`. A credential's own signature never makes a state fresh.
 */
export function receiptFreshness(
  effective: { accountId: string; version: number; stateHash: string },
  receipts: readonly VerifiedHeadReceipt[],
): "fresh" | "needs-fetch" | "auth-state-stale" {
  const valid = receipts.filter(
    (r) =>
      r.accountId === effective.accountId &&
      r.verifiedThisBoot !== false &&
      r.issuedAt <= r.firstVerifiedAt + AUTH_SKEW_MS &&
      r.elapsedSinceVerifyMs >= 0 &&
      receiptAgeMs(r) <= RECEIPT_MAX_AGE_MS,
  );
  if (valid.some((r) => r.version > effective.version)) return "needs-fetch";
  if (valid.some((r) => r.version === effective.version && r.stateHash === effective.stateHash)) return "fresh";
  return "auth-state-stale";
}

// ── stateful holder: rollback and fork (§28.5) ────────────────────────────

export interface AuthHeadRef {
  version: number;
  stateHash: string;
}

/**
 * The holder's floor rule for an offered head: `advance` (above the floor: verify the hops), `same` (the accepted
 * head again), `auth-state-fork` (another hash at the floor's version, or at an older version whose accepted hash
 * the holder still knows), `auth-state-rollback` (below the floor otherwise).
 */
export function holderCheck(floor: AuthHeadRef | null, offered: AuthHeadRef, accepted?: ReadonlyMap<number, string>): { ok: true; result: "advance" | "same" } | AuthRefusal {
  if (!floor || offered.version > floor.version) return { ok: true, result: "advance" };
  if (offered.version === floor.version) {
    return offered.stateHash === floor.stateHash ? { ok: true, result: "same" } : { ok: false, code: "auth-state-fork" };
  }
  const known = accepted?.get(offered.version);
  if (known !== undefined && known !== offered.stateHash) return { ok: false, code: "auth-state-fork" };
  return { ok: false, code: "auth-state-rollback" };
}

// ── the recovery cancel (§32.6) ───────────────────────────────────────────

export interface RecoveryCancel {
  v: 1;
  accountId: string;
  proposalHash: string;
  canceller: string;
  baseHash: string;
  issuedAt: number;
  sigs: AuthHopSig[];
  retireHop: AuthHop;
  rp3?: string;
}

/** `flagship/recovery-cancel/v1|<accountId>|<proposalHash>|<cancellerPersonId>|<baseHash>|<issuedAt>` (§32.6). */
export function recoveryCancelBytes(c: Pick<RecoveryCancel, "accountId" | "proposalHash" | "canceller" | "baseHash" | "issuedAt">): Bytes {
  return enc.encode([TAG_RECOVERY_CANCEL, c.accountId, c.proposalHash, c.canceller, c.baseHash, String(c.issuedAt)].join("|"));
}

/**
 * Verifies a cancel (§32.6) against the proposal it names and the proposal's base state: encoding, account and base
 * (`auth-state-chain`), the proposal (`recovery-not-pending`), canceller Q an admin person with a factor set in the base
 * and exactly Q's authority + the base UMK proof key (`auth-state-signers`, §27.2 codes). When `head` is given (the
 * state the retire hop follows), `retireHop` must verify after it and remove the recovered person's factor set. The
 * factor grant `rp3` and the receipt time are `.com`'s checks (`recoveryStep`).
 */
export function verifyRecoveryCancel(
  base: AuthState,
  proposal: Pick<RecoveryProposal, "proposalHash" | "person" | "baseHash">,
  cancelJson: unknown,
  head?: AuthState,
  now = Number.MAX_SAFE_INTEGER,
  opts: AuthVerifyOptions = {},
): { ok: true; cancel: RecoveryCancel; retired?: AuthState } | AuthRefusal {
  try {
    const x = typeof cancelJson === "string" ? safeJson(cancelJson) : cancelJson;
    if (!isObj(x)) refuse("bad-encoding");
    const c = x as Record<string, unknown>;
    if (c.v !== 1) refuse("unsupported-version", String(c.v));
    exactKeys(c, ["v", "accountId", "proposalHash", "canceller", "baseHash", "issuedAt", "sigs", "retireHop"], ["rp3"]);
    if (!isLowerHex(c.accountId, 16) || !isLowerHex(c.proposalHash, 32) || !isLowerHex(c.canceller, 16) || !isLowerHex(c.baseHash, 32) ||
      !isTime(c.issuedAt) || !Array.isArray(c.sigs) || c.sigs.length !== 2) {
      refuse("bad-encoding");
    }
    if (c.rp3 !== undefined && (typeof c.rp3 !== "string" || !RP3.test(c.rp3))) refuse("bad-encoding");
    const sigs = (c.sigs as unknown[]).map(parseSig);
    if (!strictlySorted(sigs.map(sigSortKey))) refuse("bad-encoding");
    if (c.accountId !== base.body.accountId || c.baseHash !== base.stateHash || c.baseHash !== proposal.baseHash) refuse("auth-state-chain");
    if (c.proposalHash !== proposal.proposalHash) refuse("recovery-not-pending");
    const q = personIn(base.body, c.canceller as string);
    if (!q || q.level !== "admin" || !q.recovery) refuse("auth-state-signers");
    const roles = sigs.map((s) => s.role).sort();
    if (roles[0] !== "recovery-authority" || roles[1] !== "umk-proof") refuse("auth-state-signers");
    const bytes = recoveryCancelBytes(c as unknown as RecoveryCancel);
    for (const s of sigs) {
      requireHalves(s);
      if (s.role === "recovery-authority" && s.person !== c.canceller) refuse("auth-state-signers");
      const keys = s.role === "recovery-authority" ? q!.recovery! : base.body.umkProofKey;
      const r = verifySig(keys, TAG_RECOVERY_CANCEL, bytes, s);
      if (r !== "ok") refuse(r as AuthStateCode);
    }
    const retire = parseHopOrThrow(c.retireHop, opts);
    if (retire.body.transition !== "recovery-retire") refuse("bad-encoding");
    const rs = retire.sigs.find((s) => s.role === "recovery-authority");
    if (!rs || rs.person !== c.canceller) refuse("auth-state-signers");
    let retired: AuthState | undefined;
    if (head) {
      const r = verifyHop(head, c.retireHop, undefined, now, opts);
      if (!r.ok) refuse(r.code, r.got);
      retired = (r as { state: AuthState }).state;
      if (!personIn(head.body, proposal.person)?.recovery || personIn(retired.body, proposal.person)?.recovery) refuse("auth-state-scope");
    }
    return { ok: true, cancel: { ...(c as unknown as RecoveryCancel), sigs }, ...(retired ? { retired } : {}) };
  } catch (e) {
    return asRefusal(e);
  }
}

// ── recovery: pending, deadline, cancel, effect (§32.3 R2) ─────────────────

export type RecoveryPendingState = "pending" | "cancelled" | "effective";
export interface RecoveryPendingRecord {
  proposalHash: string;
  person: string;
  baseVersion: number;
  baseHash: string;
  hop: RecoveryProposalHop;
  /** `delta.issuedAt + recoveryDelaySec·1000`: one deadline from signed data at every holder. */
  cancelBy: number;
  /** When this holder first saw the proposal, on `trustedNow`. */
  firstSeenAt: number;
  /** Box: the elapsed clock (§26.7.4) at first sight; power-off time never counts. */
  firstSeenElapsed?: number;
  state: RecoveryPendingState;
  decision?: VerifiedRecoveryDecision;
}
export type RecoveryHolder = "com" | "box";
export type RecoveryEvent =
  /** A proposal verified with `verifyProposal`. `.com`: `grant` = P's factor grant checked; box: its elapsed clock. */
  | { type: "proposal"; proposal: RecoveryProposal; grant?: boolean; elapsed?: number }
  /**
   * A cancel verified with `verifyRecoveryCancel`. `.com`: received now, `grant` = Q's factor grant checked; box: the
   * verified `cancelled` decision for it.
   */
  | { type: "cancel"; proposalHash: string; issuedAt: number; grant?: boolean; decision?: VerifiedRecoveryDecision }
  /** Any other hop from the head; `touches` = `hopTouchesPerson(prev, body, record.person)`. */
  | { type: "hop"; touches: boolean }
  /** Time passed. Box: its elapsed clock, the verified decision (if any) and whether receipts cover the effect. */
  | { type: "tick"; elapsed?: number; decision?: VerifiedRecoveryDecision; receiptCovers?: boolean };

export interface RecoveryStepResult {
  ok: true;
  record: RecoveryPendingRecord | null;
  /** The delta takes effect now: the holder computes `S' = applyRecoveryDelta(head, base, record.hop)`. */
  effect?: true;
  /** The cancel committed: the holder adopts the retire hop (`.com` deletes P's passkey, record and seals). */
  retire?: true;
}

const sameDecision = (a: VerifiedRecoveryDecision, b: VerifiedRecoveryDecision): boolean => same(a, b);

/**
 * §32.3 as a pure function. `head` is the holder's effective head; `now` its trusted clock; `holder` says whose rule
 * applies: `.com` judges cancels by receipt time and applies at `now > cancelBy`; a box follows `.com`'s verified
 * decisions and keeps its own wait on both clocks. Conflicting decisions are `equivocation`.
 */
export function recoveryStep(
  record: RecoveryPendingRecord | null,
  head: Pick<AuthState, "body" | "stateHash">,
  event: RecoveryEvent,
  now: number,
  holder: RecoveryHolder = "box",
): RecoveryStepResult | AuthRefusal {
  const pending = record?.state === "pending" ? record : null;
  const delay = head.body.recoveryDelaySec * 1000;
  const conflict = (d?: VerifiedRecoveryDecision): boolean => !!d && !!record?.decision && d.proposalHash === record.proposalHash && !sameDecision(d, record.decision);
  switch (event.type) {
    case "proposal": {
      const p = event.proposal;
      if (pending) return pending.proposalHash === p.proposalHash ? { ok: true, record: pending } : { ok: false, code: "recovery-pending" };
      const person = personIn(head.body, p.person);
      if (!person || person.level !== "admin") return { ok: false, code: "auth-state-scope" };
      if (!person.recovery) return { ok: false, code: "recovery-retired" };
      if (holder === "com") {
        if (p.baseVersion !== head.body.version || p.baseHash !== head.stateHash) return { ok: false, code: "auth-state-chain" };
        const t = p.hop.body.issuedAt;
        if (t > now + AUTH_SKEW_MS) return { ok: false, code: "not-yet-valid" };
        if (now - t > AUTH_SKEW_MS) return { ok: false, code: "expired" };
        if (event.grant !== true) return { ok: false, code: "factors-required" };
      } else if (p.baseVersion > head.body.version) return { ok: false, code: "auth-state-chain" };
      return {
        ok: true,
        record: {
          proposalHash: p.proposalHash,
          person: p.person,
          baseVersion: p.baseVersion,
          baseHash: p.baseHash,
          hop: p.hop,
          cancelBy: p.cancelBy,
          firstSeenAt: now,
          ...(holder === "box" && event.elapsed !== undefined ? { firstSeenElapsed: event.elapsed } : {}),
          state: "pending",
        },
      };
    }
    case "cancel": {
      if (conflict(event.decision)) return { ok: false, code: "equivocation" };
      if (!record || record.proposalHash !== event.proposalHash || record.state === "cancelled") return { ok: false, code: "recovery-not-pending" };
      if (record.state === "effective") return { ok: false, code: "recovery-effective" };
      if (holder === "com") {
        if (now > record.cancelBy) return { ok: false, code: "recovery-late" };
        if (event.issuedAt >= record.cancelBy) return { ok: false, code: "recovery-effective" };
        if (event.grant !== true) return { ok: false, code: "factors-required" };
        return { ok: true, record: { ...record, state: "cancelled" }, retire: true };
      }
      if (event.issuedAt >= record.cancelBy) return { ok: false, code: "recovery-effective" };
      const d = event.decision;
      if (!d || d.proposalHash !== record.proposalHash || d.outcome !== "cancelled") return { ok: true, record };
      return { ok: true, record: { ...record, state: "cancelled", decision: d }, retire: true };
    }
    case "hop":
      if (pending && event.touches) return { ok: false, code: "recovery-pending" };
      return { ok: true, record };
    case "tick": {
      if (conflict(event.decision)) return { ok: false, code: "equivocation" };
      if (!pending) return { ok: true, record };
      if (holder === "com") {
        return now > pending.cancelBy ? { ok: true, record: { ...pending, state: "effective" }, effect: true } : { ok: true, record };
      }
      const d = event.decision;
      if (!d || d.proposalHash !== pending.proposalHash || d.outcome !== "effective") return { ok: true, record };
      const waited = now - pending.firstSeenAt >= delay &&
        pending.firstSeenElapsed !== undefined && event.elapsed !== undefined && event.elapsed - pending.firstSeenElapsed >= delay;
      if (!waited || event.receiptCovers !== true) return { ok: true, record: { ...pending, decision: d } };
      return { ok: true, record: { ...pending, state: "effective", decision: d }, effect: true };
    }
  }
}

// ── the /boot unlock projection (§30.3, written by keyd from the effective head) ─

export interface UnlockProjectionRow {
  id: string;
  edPub: string;
  mldsaPub: string;
  perm: "unlock" | "restore-unlock" | "lease";
  expiresAt?: number;
}
export interface UnlockProjectionBody {
  v: 1;
  accountId: string;
  serverId: string;
  version: number;
  stateHash: string;
  shareGen: number;
  shareId: string;
  issuedAt: number;
  unlockMode: "approve" | "lease";
  unlockers: UnlockProjectionRow[];
  recoveryAuthorities: { person: string; id: string; edPub: string; mldsaPub: string }[];
}

/**
 * The projection body for `serverId` from the effective head (§30.3 R2): one row per credential and unlock-capable
 * permission (`unlock:<this>`/`unlock:*` → `unlock`, `restore-unlock`, `lease:<this>` → `lease`) with the credential's
 * `expiresAt`, sorted by (id, perm); the server's `unlockMode`; every admin person's recovery authority. Credentials
 * expired at `issuedAt` are left out.
 */
export function unlockProjection(head: AuthState, serverId: string, x: { shareGen: number; shareId: string; issuedAt: number }): UnlockProjectionBody | AuthRefusal {
  const server = head.body.servers.find((s) => s.serverId === serverId);
  if (!server) return { ok: false, code: "wrong-server" };
  const rows: UnlockProjectionRow[] = [];
  for (const c of head.body.credentials) {
    if (!activeAt(c, x.issuedAt)) continue;
    const rec = head.records.get(c.recordHash)!;
    const perms = new Set<"unlock" | "restore-unlock" | "lease">();
    for (const p of c.permissions) {
      if (p === "unlock:*" || p === `unlock:${serverId}`) perms.add("unlock");
      else if (p === "restore-unlock") perms.add("restore-unlock");
      else if (p === `lease:${serverId}`) perms.add("lease");
    }
    for (const perm of perms) rows.push({ id: c.id, edPub: rec.edPub, mldsaPub: rec.mldsaPub, perm, ...(c.expiresAt !== undefined ? { expiresAt: c.expiresAt } : {}) });
  }
  rows.sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : a.perm < b.perm ? -1 : a.perm > b.perm ? 1 : 0));
  return {
    v: 1,
    accountId: head.body.accountId,
    serverId,
    version: head.body.version,
    stateHash: head.stateHash,
    shareGen: x.shareGen,
    shareId: x.shareId,
    issuedAt: x.issuedAt,
    unlockMode: server.unlockMode,
    unlockers: rows,
    recoveryAuthorities: recoveryAuthorities(head.body),
  };
}

/** §30.3 R2 "Expiry at boot": the rows still usable at `bootNow` (a row with `expiresAt ≤ bootNow` is absent). */
export function activeUnlockers(body: Pick<UnlockProjectionBody, "unlockers">, bootNow: number): UnlockProjectionRow[] {
  return body.unlockers.filter((u) => u.expiresAt === undefined || u.expiresAt > bootNow);
}

const PROJ_KEYS = ["v", "accountId", "serverId", "version", "stateHash", "shareGen", "shareId", "issuedAt", "unlockMode", "unlockers", "recoveryAuthorities"];
const UNLOCK_PERMS = ["lease", "restore-unlock", "unlock"];

/**
 * The premount's check of `/boot/flagship-unlock-authority` (§30.3): version (`unsupported-version`), encoding,
 * the STK hybrid signature under `stkPub` (1984 bytes, from `/boot/flagship-stk-hybrid.pub`), then the floor
 * (`unlock-below-floor`). Expiry at boot is `activeUnlockers`.
 */
export function verifyUnlockProjection(file: unknown, stkPub: Bytes, floor: number): { ok: true; body: UnlockProjectionBody } | AuthRefusal {
  try {
    const parsed = typeof file === "string" ? safeJson(file) : file;
    if (!isObj(parsed)) refuse("bad-encoding");
    const f = parsed as Record<string, unknown>;
    if (!isObj(f.body)) refuse("bad-encoding");
    const b = f.body as Record<string, unknown>;
    if (b.v !== 1) refuse("unsupported-version", String(b.v));
    exactKeys(f, ["body", "sig"]);
    exactKeys(b, PROJ_KEYS);
    if (!isLowerHex(b.accountId, 16) || !isLowerHex(b.serverId, 32) || !isPosInt(b.version) || !isLowerHex(b.stateHash, 32) ||
      !isPosInt(b.shareGen) || !isLowerHex(b.shareId, 16) || !isTime(b.issuedAt) || !Array.isArray(b.unlockers) ||
      (b.unlockMode !== "approve" && b.unlockMode !== "lease") || !Array.isArray(b.recoveryAuthorities)) {
      refuse("bad-encoding");
    }
    const persons: string[] = [];
    for (const a of b.recoveryAuthorities as unknown[]) {
      const o = parseSignerKey(a, ["person"]);
      if (!isLowerHex(o.person, 16)) refuse("bad-encoding");
      persons.push(o.person as string);
    }
    if (!strictlySorted(persons)) refuse("bad-encoding");
    const keys: string[] = [];
    for (const u of b.unlockers as unknown[]) {
      if (!isObj(u)) refuse("bad-encoding");
      const r = u as Record<string, unknown>;
      exactKeys(r, ["id", "edPub", "mldsaPub", "perm"], ["expiresAt"]);
      if (!isLowerHex(r.id, CREDENTIAL_ID_LEN) || !isLowerHex(r.edPub, 32) || !isLowerHex(r.mldsaPub, 1952) || !UNLOCK_PERMS.includes(r.perm as string) ||
        (r.expiresAt !== undefined && !isTime(r.expiresAt))) {
        refuse("bad-encoding");
      }
      if (credentialId(hexToBytes(r.edPub as string), hexToBytes(r.mldsaPub as string)) !== r.id) refuse("bad-encoding");
      keys.push(`${r.id}\u0000${r.perm}`);
    }
    if (!strictlySorted(keys)) refuse("bad-encoding");
    if (!isLowerHex(f.sig, 3373)) refuse("bad-signature");
    try {
      hybridVerify(stkPub, TAG_UNLOCK_AUTHORITY, canonicalJsonBytes(b), hexToBytes(f.sig as string));
    } catch {
      refuse("bad-signature");
    }
    if ((b.version as number) < floor) refuse("unlock-below-floor");
    return { ok: true, body: b as unknown as UnlockProjectionBody };
  } catch (e) {
    return asRefusal(e);
  }
}

// ── signing (tests, vectors and TS holders; devices sign in their own ports) ─

/** One hop signature (§28.2). `secretKey` is the 64-byte hybrid secret (Ed25519 seed ‖ ML-DSA ξ). */
export function signAuthStateBody(
  body: AuthStateBody | RecoveryDelta,
  role: AuthSignerRole,
  secretKey: Bytes,
  opts: { cred?: string; person?: string; deterministic?: boolean } = {},
): AuthHopSig {
  const sig = hybridSign(secretKey, TAG_AUTH_STATE, canonicalJsonBytes(body), { deterministic: opts.deterministic });
  const out: AuthHopSig = { role };
  if (role === "credential") out.cred = opts.cred;
  if (role === "recovery-authority" || role === "recovery-authority-new") out.person = opts.person;
  out.ed = hex(sig.subarray(0, 64));
  out.mldsa = hex(sig.subarray(64));
  return out;
}

/** Sorts hop signatures into wire order (role, cred or person). */
export function sortHopSigs(sigs: AuthHopSig[]): AuthHopSig[] {
  return [...sigs].sort((a, b) => {
    const ka = sigSortKey(a);
    const kb = sigSortKey(b);
    return ka < kb ? -1 : ka > kb ? 1 : 0;
  });
}

/** One cancel signature (§32.6): `role` is `recovery-authority` (with `person`) or `umk-proof`. */
export function signRecoveryCancel(
  c: Pick<RecoveryCancel, "accountId" | "proposalHash" | "canceller" | "baseHash" | "issuedAt">,
  role: "recovery-authority" | "umk-proof",
  secretKey: Bytes,
  opts: { deterministic?: boolean } = {},
): AuthHopSig {
  const sig = hybridSign(secretKey, TAG_RECOVERY_CANCEL, recoveryCancelBytes(c), { deterministic: opts.deterministic });
  return { role, ...(role === "recovery-authority" ? { person: c.canceller } : {}), ed: hex(sig.subarray(0, 64)), mldsa: hex(sig.subarray(64)) };
}

export function signUnlockProjection(body: UnlockProjectionBody, stkSecret: Bytes, opts: { deterministic?: boolean } = {}): { body: UnlockProjectionBody; sig: string } {
  return { body, sig: hex(hybridSign(stkSecret, TAG_UNLOCK_AUTHORITY, canonicalJsonBytes(body), { deterministic: opts.deterministic })) };
}
