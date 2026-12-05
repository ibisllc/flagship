/**
 * `flagship/auth-state/v1`: the account's authorization state, its hops, checkpoints and the 24-hour rule, the
 * recovery-replace pending/cancel/effect machine, the stateful holder's rollback/fork rule and the `/boot` unlock
 * projection. Spec: docs/architecture-v2/pq-suites.md §28 (also §30.3, §32.3). Vectors:
 * test-vectors/auth-state/ (scripts/q01-vectors/auth-state.mjs). Clean cutover (§26.1): one version only, every
 * other version is refused with `unsupported-version`.
 *
 * Pure functions only: no clock, no storage. Holders (P04 `.com`, P05 the box) persist what these return.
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
import { OPS, canCancelRecovery, commandIsSensitive, COMMAND_WINDOW_R } from "./commandOps.js";
import { parseJsonStrict } from "./strictJson.js";
import { canonicalJson, canonicalJsonBytes, hexToBytes, isLowerHex } from "./webEnvelope.js";
import type { Bytes } from "./types.js";

export const TAG_AUTH_STATE = "flagship/auth-state/v1";
export const TAG_AUTH_CHECKPOINT = "flagship/auth-checkpoint/v1";
export const TAG_UNLOCK_AUTHORITY = "flagship/unlock-authority/v1";
/** §26.2: every freshness rule allows 5 minutes into the future. */
export const AUTH_SKEW_MS = 300_000;
/** §28.7: a checkpoint (or an admin-signed command) counts for 24 hours. */
export const CHECKPOINT_MAX_AGE_MS = 86_400_000;
/** §28.1: exactly 72 h; only a gym build accepts another value. */
export const RECOVERY_DELAY_SEC = 259_200;
export const ZERO_HASH = "0".repeat(64);

/** §26.8 caps (`bad-encoding` above them). */
export const AUTH_CAPS = {
  credentials: 128,
  servers: 64,
  permissions: 64,
  records: 16,
  sigs: 3,
  bodyBytes: 256 * 1024,
} as const;

export const TRANSITIONS = ["genesis", "change", "recovery-replace", "umk-rotate"] as const;
export type AuthTransition = (typeof TRANSITIONS)[number];
export const SIGNER_ROLES = ["credential", "recovery-authority", "umk-proof", "umk-proof-new"] as const;
export type AuthSignerRole = (typeof SIGNER_ROLES)[number];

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
] as const;

const PERM_FIXED = /^(admin|order:(lifecycle|apps|members|debug)|restore-unlock|wallet)$/;
const PERM_SCOPED = /^(unlock|backup-open|restore-to):([0-9a-f]{64}|\*)$/;
const PERM_LEASE = /^lease:([0-9a-f]{64})$/;
const DNS_NAME = /^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;
const RP3 = /^rp3\.[0-9]{1,16}\.[0-9a-f]{64}$/;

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
  | "recovery-pending"
  | "recovery-not-pending"
  | "recovery-effective"
  | "recovery-not-cancellable"
  | "expired"
  | "wrong-server"
  | "not-yet-valid"
  | "unlock-below-floor";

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
  recoveryAuthority: AuthSignerKey;
  recoveryDelaySec: number;
  servers: AuthServerEntry[];
  credentials: AuthCredentialEntry[];
  policy?: { minCustody: Record<string, Custody> };
}
export interface AuthHopSig {
  role: AuthSignerRole;
  cred?: string;
  ed?: string;
  mldsa?: string;
}
export interface AuthHop {
  body: AuthStateBody;
  sigs: AuthHopSig[];
  records: CredentialRecord[];
  rp3?: string;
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

/** stateHash = SHA-256(lp8("flagship/auth-state/v1") ‖ canonicalJson(body)) (§28.2). */
export function stateHash(body: AuthStateBody): string {
  const tag = enc.encode(TAG_AUTH_STATE);
  const b = canonicalJsonBytes(body);
  const m = new Uint8Array(1 + tag.length + b.length);
  m[0] = tag.length;
  m.set(tag, 1);
  m.set(b, 1 + tag.length);
  return hex(sha256(m));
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
 * §28.4 "Sensitive". An op name (`server.update`, …) takes its truth from the §29.5 table (`commandOps.ts`, the one
 * source; `members.invite` is sensitive above Member, so pass `{ op, payload }` for it); a permission string is
 * sensitive when it is `admin`, `order:lifecycle`, `order:debug` or any `restore-to`.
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
/** The unexpired entry for `credId` in `body`, if any (§28.1: an expired credential is absent for every check). */
export function credentialIn(body: AuthStateBody, credId: string, now: number): AuthCredentialEntry | undefined {
  const c = body.credentials.find((e) => e.id === credId);
  return c && activeAt(c, now) ? c : undefined;
}

// ── parsing (§28.1, §28.2) ────────────────────────────────────────────────

function parseSignerKey(x: unknown): AuthSignerKey {
  if (!isObj(x)) refuse("bad-encoding");
  const o = x as Record<string, unknown>;
  exactKeys(o, ["id", "edPub", "mldsaPub"]);
  if (!isLowerHex(o.id, CREDENTIAL_ID_LEN) || !isLowerHex(o.edPub, 32) || !isLowerHex(o.mldsaPub, 1952)) refuse("bad-encoding");
  if (credentialId(hexToBytes(o.edPub as string), hexToBytes(o.mldsaPub as string)) !== o.id) refuse("bad-encoding");
  return o as unknown as AuthSignerKey;
}

function parseBody(x: unknown, opts: AuthVerifyOptions): AuthStateBody {
  if (!isObj(x)) refuse("bad-encoding");
  const b = x as Record<string, unknown>;
  if (b.v !== 1) refuse("unsupported-version", String(b.v));
  if (!TRANSITIONS.includes(b.transition as AuthTransition)) refuse("unsupported-version", String(b.transition));
  exactKeys(
    b,
    ["v", "accountId", "version", "prevHash", "transition", "issuedAt", "umkEpoch", "umkProofKey", "accountBackupRecipient",
      "recoveryAuthority", "recoveryDelaySec", "servers", "credentials"],
    ["policy"],
  );
  if (!isLowerHex(b.accountId, 16) || !isPosInt(b.version) || !isLowerHex(b.prevHash, 32) || !isTime(b.issuedAt) || !isPosInt(b.umkEpoch)) {
    refuse("bad-encoding");
  }
  parseSignerKey(b.umkProofKey);
  parseSignerKey(b.recoveryAuthority);
  if (!isObj(b.accountBackupRecipient)) refuse("bad-encoding");
  const r = b.accountBackupRecipient as Record<string, unknown>;
  exactKeys(r, ["keyId", "xwingPub"]);
  if (!isLowerHex(r.keyId, 32) || !isLowerHex(r.xwingPub, 1216)) refuse("bad-encoding");
  if (hex(pqKeyId(SUITE_HYBRID_SEAL_V1, hexToBytes(r.xwingPub as string))) !== r.keyId) refuse("bad-encoding");
  if (opts.gym ? !isPosInt(b.recoveryDelaySec) : b.recoveryDelaySec !== RECOVERY_DELAY_SEC) refuse("bad-encoding");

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

  if (!Array.isArray(b.credentials) || b.credentials.length > AUTH_CAPS.credentials) refuse("bad-encoding");
  const creds = b.credentials as unknown[];
  for (const c of creds) {
    if (!isObj(c)) refuse("bad-encoding");
    const e = c as Record<string, unknown>;
    if (!CREDENTIAL_KINDS.includes(e.kind as CredentialKind)) refuse("unsupported-version", String(e.kind));
    exactKeys(e, ["id", "kind", "recordHash", "custody", "permissions", ...(e.kind === "share" ? ["servers"] : [])], ["label", "expiresAt"]);
    if (e.kind === "share") {
      const sv = e.servers;
      if (!Array.isArray(sv) || sv.length === 0 || !sv.every((x) => isLowerHex(x, 32)) || !strictlySorted(sv as string[])) refuse("bad-encoding");
    }
    if (!isLowerHex(e.id, CREDENTIAL_ID_LEN) || !isLowerHex(e.recordHash, 32) || !CUSTODY_ORDER.includes(e.custody as Custody)) refuse("bad-encoding");
    if (!Array.isArray(e.permissions) || e.permissions.length === 0 || e.permissions.length > AUTH_CAPS.permissions) refuse("bad-encoding");
    const perms = e.permissions as unknown[];
    for (const p of perms) if (!parsePermission(p)) refuse("bad-encoding");
    if (!strictlySorted(perms as string[])) refuse("bad-encoding");
    if (e.label !== undefined && !(isLowerHex(e.label) && (e.label as string).length >= 56)) refuse("bad-encoding");
    if (e.expiresAt !== undefined && !isTime(e.expiresAt)) refuse("bad-encoding");
  }
  if (!strictlySorted(creds.map((c) => (c as AuthCredentialEntry).id))) refuse("bad-encoding");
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

function parseSig(x: unknown): AuthHopSig {
  if (!isObj(x)) refuse("bad-encoding");
  const s = x as Record<string, unknown>;
  if (!SIGNER_ROLES.includes(s.role as AuthSignerRole)) refuse("bad-encoding");
  if (s.role === "credential") {
    exactKeys(s, ["role", "cred"], ["ed", "mldsa"]);
    if (!isLowerHex(s.cred, CREDENTIAL_ID_LEN)) refuse("bad-encoding");
  } else exactKeys(s, ["role"], ["ed", "mldsa"]);
  for (const k of ["ed", "mldsa"] as const) if (s[k] !== undefined && !isHexDigits(s[k])) refuse("bad-encoding");
  return s as unknown as AuthHopSig;
}

/**
 * Parses a hop's wire form (§28.2): the version and transition first (`unsupported-version`), then every encoding
 * rule (`bad-encoding`). Record presence and key validity need the verifier's record store: `verifyHop`.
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
  const body = parseBody(h.body, opts);
  exactKeys(h, ["body", "sigs", "records"], ["rp3"]);
  if (h.rp3 !== undefined && (body.transition !== "recovery-replace" || typeof h.rp3 !== "string" || !RP3.test(h.rp3))) refuse("bad-encoding");
  if (!Array.isArray(h.sigs) || !Array.isArray(h.records)) refuse("bad-encoding");
  if ((h.sigs as unknown[]).length > AUTH_CAPS.sigs || (h.records as unknown[]).length > AUTH_CAPS.records) refuse("bad-encoding");
  const sigs = (h.sigs as unknown[]).map(parseSig);
  const sortKeys = sigs.map((s) => `${s.role}\u0000${s.cred ?? ""}`);
  if (!strictlySorted(sortKeys)) refuse("bad-encoding");
  // A record whose only fault is a key is kept: §28.3 step 1 checks every encoding before any key.
  const records = (h.records as unknown[]).map((r) => {
    const p = parseCredentialRecord(r);
    if (!p.ok && p.code !== "bad-public-key") refuse(p.code as AuthStateCode, p.got);
    return r as CredentialRecord;
  });
  const ids = records.map((r) => credentialId(hexToBytes(r.edPub), hexToBytes(r.mldsaPub)));
  if (!strictlySorted(ids)) refuse("bad-encoding");
  return { body, sigs, records, ...(h.rp3 !== undefined ? { rp3: h.rp3 as string } : {}) };
}

function safeJson(s: string): unknown {
  try {
    return parseJsonStrict(s);
  } catch {
    return refuse("bad-encoding");
  }
}

// ── verifying a hop (§28.3) ───────────────────────────────────────────────

const REQUIRED_ROLES: Record<AuthTransition, AuthSignerRole[]> = {
  genesis: ["credential", "recovery-authority"],
  change: ["credential"],
  "recovery-replace": ["recovery-authority", "umk-proof"],
  "umk-rotate": ["credential", "umk-proof", "umk-proof-new"],
};

/** §27.2 through credential.ts: a hop's `role` signers (no `cred` on the wire) are checked under their own key id. */
function verifySig(k: { edPub: string; mldsaPub: string }, purpose: string, payload: Bytes, s: { ed?: string; mldsa?: string }) {
  return verifyCredentialSignature(k, purpose, payload, { cred: credentialId(k.edPub, k.mldsaPub), ed: s.ed, mldsa: s.mldsa });
}

/**
 * Verifies hop `hop` after the accepted state `prev` (null for a genesis), in the order of §28.3; the first failure
 * is the code. `records` is the verifier's record store (`prev.records` when omitted). A stateless verifier accepts
 * a valid `recovery-replace` here; a stateful holder takes it as its head only through `recoveryStep` (§32.3).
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
  const fresh = new Map<string, CredentialRecord>();
  for (const r of hop.records) fresh.set(credentialId(hexToBytes(r.edPub), hexToBytes(r.mldsaPub)), r);
  // §26.8 deterministic delivery: the hop carries exactly the records its body names that no entry of S_prev names
  // (every record for a genesis), whatever the verifier already holds.
  const carried = new Set((prev?.body.credentials ?? []).map((c) => c.recordHash));
  const used = new Set<string>();
  const merged = new Map<string, CredentialRecord>();
  for (const c of body.credentials) {
    let rec: CredentialRecord | undefined;
    if (carried.has(c.recordHash)) {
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
  try {
    for (const k of [body.umkProofKey, body.recoveryAuthority]) parseHybridSigPublicKey(hexToBytes(k.edPub + k.mldsaPub));
    for (const s of body.servers) parseHybridSigPublicKey(hexToBytes(s.stkEd + s.stkMldsa));
    parseHybridSealPublicKey(hexToBytes(body.accountBackupRecipient.xwingPub));
  } catch {
    refuse("bad-public-key");
  }
  for (const id of used) if (!parseCredentialRecord(fresh.get(id)).ok) refuse("bad-public-key");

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

  // 4. signatures: exactly the transition's set, each verifying.
  const want = [...REQUIRED_ROLES[body.transition]].sort();
  const got = hop.sigs.map((s) => s.role).sort();
  if (want.length !== got.length || want.some((r, i) => r !== got[i])) refuse("auth-state-signers");
  const payload = canonicalJsonBytes(body);
  const keyState = body.transition === "genesis" ? body : prev!.body;
  const keyRecords = body.transition === "genesis" ? merged : prev!.records;
  for (const s of hop.sigs) {
    if (typeof s.ed !== "string" || s.ed === "" || typeof s.mldsa !== "string" || s.mldsa === "") refuse("signature-missing");
    let keys: { edPub: string; mldsaPub: string };
    let entry: AuthCredentialEntry | undefined;
    if (s.role === "credential") {
      // §28.11 historical validation: the signer must be unexpired at the hop's own issuedAt.
      entry = credentialIn(keyState, s.cred!, body.issuedAt);
      if (!entry) refuse("signer-unknown");
      const rec = keyRecords.get(entry!.recordHash);
      if (!rec) refuse("signer-unknown");
      keys = rec!;
    } else if (s.role === "recovery-authority") keys = keyState.recoveryAuthority;
    else if (s.role === "umk-proof") keys = prev!.body.umkProofKey;
    else keys = body.umkProofKey;
    const r = verifySig(keys, TAG_AUTH_STATE, payload, s);
    if (r !== "ok") refuse(r as AuthStateCode);
    if (entry && !entry.permissions.includes("admin")) refuse("auth-state-signers");
  }

  // 5. scope, an admin left, custody policy.
  checkScope(prev?.body ?? null, body);
  if (!body.credentials.some((c) => activeAt(c, body.issuedAt) && c.permissions.includes("admin"))) refuse("no-admin-left");
  const min = body.policy?.minCustody ?? {};
  for (const c of body.credentials) {
    for (const p of c.permissions) {
      const need = min[p];
      if (need && CUSTODY_ORDER.indexOf(c.custody) < CUSTODY_ORDER.indexOf(need)) refuse("custody-below-policy");
    }
  }
  return { body, stateHash: stateHash(body), records: merged };
}

function checkScope(prev: AuthStateBody | null, b: AuthStateBody): void {
  const serverIds = new Set(b.servers.map((s) => s.serverId));
  for (const c of b.credentials) {
    for (const p of c.permissions) {
      const q = parsePermission(p)!;
      if (q.server && q.server !== "*" && !serverIds.has(q.server)) refuse("auth-state-scope");
      if (c.kind === "browser" && (q.name === "admin" || q.name === "restore-unlock")) refuse("auth-state-scope");
      if (c.kind === "watch" && q.name !== "unlock") refuse("auth-state-scope");
      if (c.kind === "share" && !(q.name === "unlock" && q.server !== "*" && (c.servers ?? []).includes(q.server!)) &&
        q.name !== "order:apps" && q.name !== "order:members" && q.name !== "order:lifecycle") {
        refuse("auth-state-scope");
      }
      if (q.name === "admin" && !ADMIN_KINDS.includes(c.kind)) refuse("auth-state-scope");
      if (q.name === "wallet" && (c.kind === "watch" || c.kind === "share")) refuse("auth-state-scope");
    }
    for (const sv of c.servers ?? []) if (!serverIds.has(sv)) refuse("auth-state-scope");
  }
  if (prev === null) {
    if (b.umkEpoch !== 1) refuse("auth-state-scope");
    return;
  }
  const keep = (...fields: (keyof AuthStateBody)[]): void => {
    for (const f of fields) if (!same(prev[f], b[f])) refuse("auth-state-scope");
  };
  switch (b.transition) {
    case "change":
      keep("umkEpoch", "umkProofKey", "accountBackupRecipient", "recoveryDelaySec");
      break;
    case "recovery-replace":
      keep("umkEpoch", "umkProofKey", "accountBackupRecipient", "servers", "policy", "recoveryDelaySec");
      if (b.recoveryAuthority.id === prev.recoveryAuthority.id) refuse("auth-state-scope");
      break;
    case "umk-rotate":
      keep("servers", "policy", "recoveryDelaySec");
      if (b.umkEpoch !== prev.umkEpoch + 1 || b.umkProofKey.id === prev.umkProofKey.id ||
        b.accountBackupRecipient.keyId === prev.accountBackupRecipient.keyId || b.recoveryAuthority.id === prev.recoveryAuthority.id) {
        refuse("auth-state-scope");
      }
      break;
    default:
      refuse("auth-state-chain");
  }
}

/** Verifies a whole chain from its genesis; the result is the head. */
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

// ── checkpoints and the 24-hour rule (§28.7) ──────────────────────────────

export interface AuthCheckpoint {
  v: 1;
  accountId: string;
  version: number;
  stateHash: string;
  issuedAt: number;
  /**
   * Interim (P01R): R2 deletes checkpoints and the checkpoint key (§28.7; head receipts replace them in P46, and P02R
   * removes this code). Until then a checkpoint is signed by an admin credential's own signing pair.
   */
  sig: { role: "credential"; cred: string; ed?: string; mldsa?: string };
}

/** The signed bytes: `flagship/auth-checkpoint/v1|<accountId>|<version>|<stateHash>|<issuedAt>`. */
export function checkpointBytes(c: Pick<AuthCheckpoint, "accountId" | "version" | "stateHash" | "issuedAt">): Bytes {
  return enc.encode([TAG_AUTH_CHECKPOINT, c.accountId, String(c.version), c.stateHash, String(c.issuedAt)].join("|"));
}

export type AuthCheckpointResult = "ok" | "needs-fetch" | AuthStateCode;

/**
 * One checkpoint against the holder's head, in this order: wire (`unsupported-version`, `bad-encoding`, another
 * account `bad-encoding`), `not-yet-valid`, age over 24 h or a version below the head (`auth-state-stale`), a version
 * above the head (`needs-fetch`: valid-looking, its state is not held yet), another hash at the head's version
 * (`auth-state-fork`), the signature (§27.2 codes), then the signer's permission (`permission-denied` unless it holds
 * `admin` in the head). Interim until P02R/P46 (see `AuthCheckpoint`).
 */
export function verifyCheckpoint(head: AuthState, cp: unknown, now: number): AuthCheckpointResult {
  if (!isObj(cp)) return "bad-encoding";
  const c = cp as Record<string, unknown>;
  if (c.v !== 1) return "unsupported-version";
  try {
    exactKeys(c, ["v", "accountId", "version", "stateHash", "issuedAt", "sig"]);
    if (!isLowerHex(c.accountId, 16) || !isPosInt(c.version) || !isLowerHex(c.stateHash, 32) || !isTime(c.issuedAt)) refuse("bad-encoding");
    if (!isObj(c.sig)) refuse("bad-encoding");
    const s = c.sig as Record<string, unknown>;
    if (s.role !== "credential") refuse("bad-encoding");
    exactKeys(s, ["role", "cred"], ["ed", "mldsa"]);
    if (!isLowerHex(s.cred, CREDENTIAL_ID_LEN)) refuse("bad-encoding");
    for (const k of ["ed", "mldsa"] as const) if (s[k] !== undefined && !isHexDigits(s[k])) refuse("bad-encoding");
  } catch (e) {
    return asRefusal(e).code;
  }
  const x = c as unknown as AuthCheckpoint;
  if (x.accountId !== head.body.accountId) return "bad-encoding";
  if (x.issuedAt > now + AUTH_SKEW_MS) return "not-yet-valid";
  if (now - x.issuedAt > CHECKPOINT_MAX_AGE_MS) return "auth-state-stale";
  if (x.version < head.body.version) return "auth-state-stale";
  if (x.version > head.body.version) return "needs-fetch";
  if (x.stateHash !== head.stateHash) return "auth-state-fork";
  const s = x.sig;
  if (typeof s.ed !== "string" || s.ed === "" || typeof s.mldsa !== "string" || s.mldsa === "") return "signature-missing";
  const entry = credentialIn(head.body, s.cred, now);
  const rec = entry && head.records.get(entry.recordHash);
  if (!entry || !rec) return "signer-unknown";
  const r = verifySig(rec, TAG_AUTH_CHECKPOINT, checkpointBytes(x), s);
  if (r !== "ok") return r as AuthStateCode;
  if (!entry.permissions.includes("admin")) return "permission-denied";
  return "ok";
}

/** A command already verified by the command gate (P03): only its signer and time matter here. */
export interface AuthFreshnessCommand {
  signer: string;
  issuedAt: number;
}

/**
 * §28.7's pure rule: `needs-fetch` when any valid-looking checkpoint names a version above the head; `fresh` when a
 * valid checkpoint names the head, or when `command` is signed by a credential holding `admin` in the head and was
 * issued within the last 24 h; else `auth-state-stale`.
 */
export function freshness(head: AuthState, checkpoints: readonly unknown[], now: number, command?: AuthFreshnessCommand): "fresh" | "needs-fetch" | "auth-state-stale" {
  const d = freshnessDetail(head, checkpoints, now, command);
  return d === "fresh" || d === "needs-fetch" ? d : "auth-state-stale";
}

/**
 * The same rule with the reason kept: when nothing makes the head fresh, the refusal of the first checkpoint
 * offered (holders pass their newest first), or `auth-state-stale` when none was offered. The `freshness` vectors
 * check this form; every non-fresh, non-fetch answer means `auth-state-stale` to a sensitive operation.
 */
export function freshnessDetail(head: AuthState, checkpoints: readonly unknown[], now: number, command?: AuthFreshnessCommand): "fresh" | "needs-fetch" | AuthStateCode {
  const results = checkpoints.map((c) => verifyCheckpoint(head, c, now));
  if (results.includes("needs-fetch")) return "needs-fetch";
  if (results.includes("ok")) return "fresh";
  if (command) {
    const e = credentialIn(head.body, command.signer, now);
    if (e && e.permissions.includes("admin") && command.issuedAt <= now + AUTH_SKEW_MS && now - command.issuedAt <= CHECKPOINT_MAX_AGE_MS) {
      return "fresh";
    }
  }
  return results.length > 0 ? (results[0] as AuthStateCode) : "auth-state-stale";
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

// ── recovery-replace: pending, delay, cancel, competition (§32.3) ─────────

export type RecoveryPendingState = "pending" | "cancelled" | "effective" | "void";
export interface RecoveryPendingRecord {
  proposalHash: string;
  baseVersion: number;
  baseHash: string;
  hop: AuthHop;
  firstSeenAt: number;
  /** `hop.body.issuedAt + delay`: a cancel must be signed before it (the same at every holder). */
  cancelBy: number;
  effectAt: number;
  /** A retry within 30 days of a cancel: 7-day delay, cannot be cancelled, freezes the state (O-12). */
  retry: boolean;
  state: RecoveryPendingState;
  /** The accepted cancel command's `issuedAt`. */
  cancelledAt?: number;
}
export type RecoveryHolder = "com" | "box";
export type RecoveryEvent =
  /** A `recovery-replace` hop the caller verified with `verifyHop(head, hop)`. */
  | { type: "proposal"; hop: AuthHop }
  /** A `recovery.cancel` command verified by `.com`'s gate (box: relayed by `.com`); `qualified` = `canCancelRecovery`. */
  | { type: "cancel"; proposalHash: string; issuedAt: number; qualified: boolean }
  /** A `change` or `umk-rotate` hop from the head the caller verified; `qualified` = its signer passes `canCancelRecovery`. */
  | { type: "hop"; transition: "change" | "umk-rotate"; qualified: boolean }
  /** Time passed. Box: `comHead` = `.com` serves the proposal as its head. */
  | { type: "tick"; comHead?: boolean };

/** §32.3 constants (O-12). Gym builds may pass shorter ones through `opts`. */
export const RECOVERY_RETRY_DELAY_MS = 604_800_000;
export const RECOVERY_RETRY_WINDOW_MS = 2_592_000_000;

/** §28.4 `canCancelRecovery` for `credId` in `head` (unexpired entry; interim until P02R, see `canCancelRecovery`). */
export function canCancelRecoveryIn(head: Pick<AuthState, "body" | "records">, credId: string, now: number): boolean {
  const e = credentialIn(head.body, credId, now);
  return !!e && canCancelRecovery(e, head.records.get(e.recordHash));
}

/**
 * §32.3 as a pure function. `head` is the holder's accepted head; `now` its trusted clock; `holder` says whose rule
 * applies (`.com` decides cancels and applies at `cancelBy + R + SKEW`; a box waits also its own full delay and for
 * `.com`'s head). `accept` is set when the proposal takes effect; `acceptHop` when a hop may be accepted (it voided a
 * pending proposal or none was pending). A hop the holder must refuse returns `recovery-pending`.
 */
export function recoveryStep(
  record: RecoveryPendingRecord | null,
  head: Pick<AuthState, "body" | "stateHash">,
  event: RecoveryEvent,
  now: number,
  holder: RecoveryHolder = "box",
  opts: { retryDelayMs?: number; retryWindowMs?: number } = {},
): { ok: true; record: RecoveryPendingRecord | null; accept?: AuthHop } | AuthRefusal {
  const pending = record?.state === "pending" ? record : null;
  switch (event.type) {
    case "proposal": {
      const body = event.hop.body;
      if (body.transition !== "recovery-replace") return { ok: false, code: "bad-encoding" };
      const ph = stateHash(body);
      if (pending) return pending.proposalHash === ph ? { ok: true, record: pending } : { ok: false, code: "recovery-pending" };
      if (body.version !== head.body.version + 1 || body.prevHash !== head.stateHash) return { ok: false, code: "auth-state-chain" };
      if (holder === "com") {
        if (body.issuedAt > now + AUTH_SKEW_MS) return { ok: false, code: "not-yet-valid" };
        if (now - body.issuedAt > AUTH_SKEW_MS) return { ok: false, code: "expired" };
      }
      const retry = record?.state === "cancelled" && record.cancelledAt !== undefined &&
        body.issuedAt - record.cancelledAt < (opts.retryWindowMs ?? RECOVERY_RETRY_WINDOW_MS);
      const delay = retry ? (opts.retryDelayMs ?? RECOVERY_RETRY_DELAY_MS) : head.body.recoveryDelaySec * 1000;
      const cancelBy = body.issuedAt + delay;
      const comEffect = cancelBy + COMMAND_WINDOW_R + AUTH_SKEW_MS;
      return {
        ok: true,
        record: {
          proposalHash: ph,
          baseVersion: head.body.version,
          baseHash: head.stateHash,
          hop: event.hop,
          firstSeenAt: now,
          cancelBy,
          effectAt: holder === "com" ? comEffect : Math.max(now + delay, comEffect),
          retry,
          state: "pending",
        },
      };
    }
    case "cancel": {
      if (!event.qualified) return { ok: false, code: "permission-denied" };
      if (!record || record.proposalHash !== event.proposalHash) return { ok: false, code: "recovery-not-pending" };
      if (record.state === "effective") return { ok: false, code: "recovery-effective" };
      if (record.state !== "pending") return { ok: false, code: "recovery-not-pending" };
      if (event.issuedAt >= record.cancelBy) return { ok: false, code: "recovery-effective" };
      if (record.retry) return { ok: false, code: "recovery-not-cancellable" };
      return { ok: true, record: { ...record, state: "cancelled", cancelledAt: event.issuedAt } };
    }
    case "hop":
      if (!pending) return { ok: true, record };
      if (pending.retry || !event.qualified) return { ok: false, code: "recovery-pending" };
      return { ok: true, record: { ...pending, state: "void" } };
    case "tick":
      if (pending && now >= pending.effectAt && (holder === "com" || event.comHead === true)) {
        return { ok: true, record: { ...pending, state: "effective" }, accept: pending.hop };
      }
      return { ok: true, record };
  }
}

// ── the /boot unlock projection (§30.3, written by keyd from the head) ────

export interface UnlockProjectionBody {
  v: 1;
  accountId: string;
  serverId: string;
  version: number;
  stateHash: string;
  shareGen: number;
  shareId: string;
  issuedAt: number;
  unlockers: { id: string; edPub: string; mldsaPub: string; perm: "unlock" | "restore-unlock" | "lease" }[];
  recoveryAuthority: AuthSignerKey;
}

/**
 * The projection body for `serverId` from the accepted head: one row per credential and unlock-capable permission
 * (`unlock:<this>`/`unlock:*` → `unlock`, `restore-unlock`, `lease:<this>` → `lease`), sorted by (id, perm).
 * Credentials expired at `issuedAt` are left out.
 */
export function unlockProjection(head: AuthState, serverId: string, x: { shareGen: number; shareId: string; issuedAt: number }): UnlockProjectionBody | AuthRefusal {
  if (!head.body.servers.some((s) => s.serverId === serverId)) return { ok: false, code: "wrong-server" };
  const rows: UnlockProjectionBody["unlockers"] = [];
  for (const c of head.body.credentials) {
    if (!activeAt(c, x.issuedAt)) continue;
    const rec = head.records.get(c.recordHash)!;
    const perms = new Set<"unlock" | "restore-unlock" | "lease">();
    for (const p of c.permissions) {
      if (p === "unlock:*" || p === `unlock:${serverId}`) perms.add("unlock");
      else if (p === "restore-unlock") perms.add("restore-unlock");
      else if (p === `lease:${serverId}`) perms.add("lease");
    }
    for (const perm of perms) rows.push({ id: c.id, edPub: rec.edPub, mldsaPub: rec.mldsaPub, perm });
  }
  rows.sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : a.perm < b.perm ? -1 : a.perm > b.perm ? 1 : 0));
  const ra = head.body.recoveryAuthority;
  return {
    v: 1,
    accountId: head.body.accountId,
    serverId,
    version: head.body.version,
    stateHash: head.stateHash,
    shareGen: x.shareGen,
    shareId: x.shareId,
    issuedAt: x.issuedAt,
    unlockers: rows,
    recoveryAuthority: { id: ra.id, edPub: ra.edPub, mldsaPub: ra.mldsaPub },
  };
}

const PROJ_KEYS = ["v", "accountId", "serverId", "version", "stateHash", "shareGen", "shareId", "issuedAt", "unlockers", "recoveryAuthority"];
const UNLOCK_PERMS = ["lease", "restore-unlock", "unlock"];

/**
 * The premount's check of `/boot/flagship-unlock-authority` (§30.3): version (`unsupported-version`), encoding,
 * the STK hybrid signature under `stkPub` (1984 bytes, from `/boot/flagship-stk-hybrid.pub`), then the floor
 * (`unlock-below-floor`).
 */
export function verifyUnlockProjection(file: unknown, stkPub: Bytes, floor: number): { ok: true; body: UnlockProjectionBody } | AuthRefusal {
  try {
    if (!isObj(file)) refuse("bad-encoding");
    const f = file as Record<string, unknown>;
    if (!isObj(f.body)) refuse("bad-encoding");
    const b = f.body as Record<string, unknown>;
    if (b.v !== 1) refuse("unsupported-version", String(b.v));
    exactKeys(f, ["body", "sig"]);
    exactKeys(b, PROJ_KEYS);
    if (!isLowerHex(b.accountId, 16) || !isLowerHex(b.serverId, 32) || !isPosInt(b.version) || !isLowerHex(b.stateHash, 32) ||
      !isPosInt(b.shareGen) || !isLowerHex(b.shareId, 16) || !isTime(b.issuedAt) || !Array.isArray(b.unlockers)) {
      refuse("bad-encoding");
    }
    parseSignerKey(b.recoveryAuthority);
    const keys: string[] = [];
    for (const u of b.unlockers as unknown[]) {
      if (!isObj(u)) refuse("bad-encoding");
      const r = u as Record<string, unknown>;
      exactKeys(r, ["id", "edPub", "mldsaPub", "perm"]);
      if (!isLowerHex(r.id, CREDENTIAL_ID_LEN) || !isLowerHex(r.edPub, 32) || !isLowerHex(r.mldsaPub, 1952) || !UNLOCK_PERMS.includes(r.perm as string)) refuse("bad-encoding");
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
export function signAuthStateBody(body: AuthStateBody, role: AuthSignerRole, secretKey: Bytes, opts: { cred?: string; deterministic?: boolean } = {}): AuthHopSig {
  const sig = hybridSign(secretKey, TAG_AUTH_STATE, canonicalJsonBytes(body), { deterministic: opts.deterministic });
  const out: AuthHopSig = { role };
  if (role === "credential") out.cred = opts.cred;
  out.ed = hex(sig.subarray(0, 64));
  out.mldsa = hex(sig.subarray(64));
  return out;
}

/** Sorts hop signatures into wire order (role, cred). */
export function sortHopSigs(sigs: AuthHopSig[]): AuthHopSig[] {
  return [...sigs].sort((a, b) => {
    const ka = `${a.role}\u0000${a.cred ?? ""}`;
    const kb = `${b.role}\u0000${b.cred ?? ""}`;
    return ka < kb ? -1 : ka > kb ? 1 : 0;
  });
}

/** `secretKey` = the admin credential's Ed25519 seed ‖ ML-DSA ξ; `cred` = its id (interim, see `AuthCheckpoint`). */
export function signCheckpoint(c: Omit<AuthCheckpoint, "v" | "sig">, cred: string, secretKey: Bytes, opts: { deterministic?: boolean } = {}): AuthCheckpoint {
  const sig = hybridSign(secretKey, TAG_AUTH_CHECKPOINT, checkpointBytes(c), { deterministic: opts.deterministic });
  return { v: 1, ...c, sig: { role: "credential", cred, ed: hex(sig.subarray(0, 64)), mldsa: hex(sig.subarray(64)) } };
}

export function signUnlockProjection(body: UnlockProjectionBody, stkSecret: Bytes, opts: { deterministic?: boolean } = {}): { body: UnlockProjectionBody; sig: string } {
  return { body, sig: hex(hybridSign(stkSecret, TAG_UNLOCK_AUTHORITY, canonicalJsonBytes(body), { deterministic: opts.deterministic })) };
}
